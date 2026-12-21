import pytest, time, json, sqlite3
from datetime import datetime,timezone,timedelta
from math_hub import auto_lean,prechecks,v4_order,verifier as v,literal_index,another
from math_hub.db import sha256_text
from math_hub.models import ConflictError,PermissionBoundaryError
from test_auto_lean import case
from test_exclusive_resources import pre,run,candidate
from test_v38_scheduling import hub,as_


def test_aged_and_fresh(case,monkeypatch):
    svc,args=case
    other=candidate(svc,71)
    past=(datetime.now(timezone.utc)-timedelta(seconds=120)).isoformat()
    with svc.db.write_tx() as c:
        c.execute("update artifacts set created_at=? where artifact_id=?",(past,other["artifact_id"]))
    errors=[]
    monkeypatch.setattr(auto_lean.log,"exception",lambda *a,**kw:errors.append(a))
    auto_lean.Intake(svc,grace_seconds=30).poll()
    assert not errors
    with svc.db.read_tx() as c:
        assert [r[0] for r in c.execute("select artifact_id from lean_prechecks")]==[other["artifact_id"]]


def test_real_queued_running(case):
    svc,args=case
    prechecks.request_lean_precheck(svc,**pre(args))
    svc.request_verification(**args)
    def runner(*args,**kw):return run()
    assert prechecks.process_next(svc.db,runner) is None
    with svc.db.write_tx() as c:
        c.execute("update lean_prechecks set created_at=?",(time.time()-360,))
        c.execute("update verification_jobs set status='RUNNING'")
    assert prechecks.process_next(svc.db,runner) is None
    with svc.db.read_tx() as c:
        assert c.execute("select state from lean_prechecks").fetchone()[0]=="QUEUED"
    with svc.db.write_tx() as c:
        c.execute("update verification_jobs set status='QUEUED'")
    assert prechecks.process_next(svc.db,runner)["state"]=="CHECK_COMPLETED"


def test_fence_and_rollback(case,monkeypatch):
    svc,args=case
    orig=v4_order.choose
    calls=[]
    def race(s,c,*rest):
        assert c.execute("pragma query_only").fetchone()[0]==1
        calls.append(1)
        with svc.db.write_tx() as w:
            w.execute("update problems set title=title||'!'")
        return orig(s,c,*rest)
    monkeypatch.setattr(v4_order,"choose",race)
    with pytest.raises(ConflictError,match="VERIFICATION_SNAPSHOT_CHANGED"):
        svc.request_verification(**args,idempotency_key="race")
    assert len(calls)==3
    monkeypatch.setattr(v4_order,"choose",orig)
    with monkeypatch.context() as m:
        m.setattr(svc.db,"record_event",lambda *a,**kw:(_ for _ in ()).throw(RuntimeError("full")))
        with pytest.raises(RuntimeError):
            svc.request_verification(**args,idempotency_key="r1")
    with svc.db.read_tx() as c:
        assert not c.execute("select 1 from verification_jobs").fetchone()
        assert not c.execute("select 1 from idempotency_keys where idempotency_key in ('race','r1')").fetchone()
    resp=svc.request_verification(**args,idempotency_key="r1")
    assert svc.request_verification(**args,idempotency_key="r1")==resp
    with pytest.raises((ConflictError,PermissionBoundaryError)):
        svc.request_verification(**{**args,**as_(1)},idempotency_key="r1")
    with pytest.raises(ConflictError):
        svc.request_verification(**{**args,"target_declaration":"other"},idempotency_key="r1")
    assert svc.request_verification(**args,idempotency_key="r2")["deduplicated"]


def test_common_then_rare_on_same_connection(tmp_path):
    c=sqlite3.connect(":memory:",uri=True)
    c.execute("create table artifacts(artifact_id,title,content,created_at,content_hash)")
    for i in range(300):
        s="common_value "+("rare_hit" if i==123 else "other")
        c.execute("insert into artifacts values(?,?,?,?,?)",(str(i),"a",s,0,sha256_text(s)))
    c.commit()
    f=tmp_path/"index"
    f.rename(tmp_path/(literal_index.build(c,f)+".sqlite"))
    sql="SELECT * FROM (SELECT title,content,created_at,artifact_id FROM artifacts) WHERE instr(lower(content),lower(?))>0"
    c.execute("BEGIN DEFERRED")
    for q in ("common_value","rare_hit","no_such_hit"):
        s,p=literal_index.candidates(c,sql,(q,),q,tmp_path)
        assert (s==sql)==(q=="common_value")
        assert c.execute(s,p).fetchall()==c.execute(sql,(q,)).fetchall()
        assert [r[1] for r in c.execute("PRAGMA database_list")]==["main"]
    c.close()


def test_diamond(hub):
    args=candidate(hub,33)
    p=args["problem_id"]
    def node(title,*deps):
        return hub.propose_claim(problem_id=p,title=title,statement=title,formal_statement="theorem t : True",dependencies=[x+"@1" for x in deps],**as_(0))["claim_id"]
    root=args["claim_id"]
    a,b=node("a",root),node("b",root)
    c=node("c",a,b)
    d=node("d",c)
    other=node("other")
    art=hub.commit_result(problem_id=p,claim_id=d,title="d",kind="lean_proof",content="theorem t : True := trivial",**as_(0))["artifact_id"]
    hub.request_verification(**{**args,"claim_id":d,"artifact_id":art})
    with hub.db.write_tx() as con:
        con.execute("update claims set formal_status='FORMAL_VERIFIED',alignment_status='ALIGNED' where claim_id!=?",(root,))
        con.execute("update problems set solved_claim_id=?,solved_claim_version=1, progress_status='SOLVED',publication_status='APPROVED'",(d,))
    r=hub.update_claim(claim_id=root,expected_version=1,statement="changed",**as_(0))
    assert set(r["invalidated_dependents"])=={a,b,c,d}
    with hub.db.read_tx() as con:
        assert con.execute("select status from verification_jobs").fetchone()[0]=="STALE"
        assert con.execute("select formal_status from claims where claim_id=?",(other,)).fetchone()[0]=="FORMAL_VERIFIED"
        assert tuple(con.execute("select solved_claim_id,publication_status from problems").fetchone())==(None,"INTERNAL")

def test_leases_tie_at_page_boundary(case):
    svc,args=case
    pid=args["problem_id"]
    with svc.db.write_tx() as c:
        for i in range(21):
            c.execute("""INSERT INTO work_leases
                (lease_id,problem_id,work_key,actor_id,session_id,fencing_token,
                 budget_reserved,budget_spent,status,expires_at,created_at,updated_at)
                VALUES(?,?,?,?,?,1,0,0,'EXPIRED',?,?,?)""",
                (str(i),pid,"work"+str(i),args["actor_id"],args["session_id"],
                 f"2026-11-{23-i:02d}T00:00:00+00:00","2026-10-01T00:00:00+00:00",
                 "2026-12-20T12:00:00+00:00"))
    for compact in (True,False):
        state=svc.read_state(pid,compact=compact)
        assert [l["lease_id"] for l in state["leases"]]==[str(i) for i in range(20)]


def test_parallel_same_key_fenced_replay(case):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    svc,args=case
    barrier=Barrier(6)
    def send(_):
        barrier.wait(timeout=20)
        return svc.request_verification(**args,idempotency_key="same-target")
    with ThreadPoolExecutor(6) as pool:
        replies=list(pool.map(send,range(6)))
    assert all(r==replies[0] for r in replies)
    with svc.db.read_tx() as c:
        assert c.execute("select count(*) from verification_jobs").fetchone()[0]==1
        assert c.execute("select count(*) from events where event_type='VERIFICATION_REQUESTED'").fetchone()[0]==1
        assert c.execute("select count(*) from idempotency_keys where idempotency_key='same-target'").fetchone()[0]==1


def test_corrupted_index_and_uncovered_rows(tmp_path):
    c=sqlite3.connect(":memory:",uri=True)
    c.execute("CREATE TABLE artifacts(artifact_id,title,content,created_at,content_hash)")
    c.execute("INSERT INTO artifacts VALUES('a','t','before',0,?)",(sha256_text("before"),))
    p=tmp_path/"index"
    file=tmp_path/(literal_index.build(c,p)+".sqlite")
    p.rename(file)
    c.execute("UPDATE artifacts SET content='needlex',content_hash=?",(sha256_text("needlex"),))
    c.execute("INSERT INTO artifacts VALUES('b','t','new needlex',1,?)",(sha256_text("new needlex"),))
    sql="SELECT * FROM (SELECT title,content,created_at,artifact_id FROM artifacts) WHERE instr(lower(content),lower(?))>0"
    args=("needlex",)
    fast,values=literal_index.candidates(c,sql,args,args[0],tmp_path)
    assert fast!=sql
    assert c.execute(fast,values).fetchall()==c.execute(sql,args).fetchall()
    with file.open("ab") as f:
        f.write(b"invalid")
    assert literal_index.candidates(c,sql,args,args[0],tmp_path)==(sql,args)
    c.close()


def test_retry_wait_only_after_rollback_and_before_new_read(case,monkeypatch):
    from types import SimpleNamespace
    from math_hub import db as storage
    svc,args=case
    observed=[]
    waits=[]
    choose=v4_order.choose

    def change_once(s,c,*rest):
        observed.append(c)
        if len(observed)==1:
            with svc.db.write_tx() as w:
                w.execute("update problems set title=title||'!'")
        return choose(s,c,*rest)

    def pause(seconds):
        assert not observed[-1].in_transaction
        assert observed[-1].execute("pragma query_only").fetchone()[0]==0
        assert 0<=seconds<0.080
        waits.append(seconds)

    monkeypatch.setattr(v4_order,"choose",change_once)
    monkeypatch.setattr(storage,"time",SimpleNamespace(monotonic=time.monotonic,sleep=pause))
    svc.request_verification(**args,idempotency_key="race-once")
    assert len(observed)==2 and len(waits)==1
    with svc.db.read_tx() as c:
        assert c.execute("select count(*) from verification_jobs").fetchone()[0]==1
