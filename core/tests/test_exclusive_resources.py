import json, threading, time
from datetime import datetime, timezone
import pytest
from math_hub import exclusive_resources as er, prechecks, verifier as v, another
from math_hub.db import HubDatabase
from math_hub.memory_budget import windows_admission, linux_admission, next_memory_tier, validate_memory_tier
from math_hub.mcp_server import tool_catalog, dispatch_tool
from test_v38_scheduling import hub, as_, IDS

HEAVY=dict(resource_mode="exclusive",requested_memory_mb=16384,resource_reason="large immutable proof")

def candidate(hub, n, actor=0):
    p=hub.register_problem(title="resource"+str(n),original_statement="True",source_ref="test",idempotency_key="resource"+str(n),**as_(actor))["problem_id"]
    c=hub.propose_claim(problem_id=p,title="True",statement="True",formal_statement="theorem t : True",math_result_kind="PROOF_CANDIDATE",**as_(actor))["claim_id"]
    a=hub.commit_result(problem_id=p,claim_id=c,kind="lean_proof",title="Lean",content="theorem t : True := trivial",**as_(actor))["artifact_id"]
    return dict(problem_id=p,claim_id=c,artifact_id=a,target_declaration="t",**as_(actor))

def pre(q):
    return {k:q[k] for k in ("artifact_id","target_declaration","actor_id","session_id")} | {"formal_statement":"theorem t : True"}

def run(reason=None):
    return v.LeanRunResult(127 if reason else 0,"" if reason else "'t' does not depend on any axioms","test","test",unavailable=bool(reason),resource_kind=reason)

@pytest.mark.parametrize("args",[("exclusive",16384,None),("normal",16384,"r"),(None,16384,"r"),("exclusive",True,"r"),("exclusive",4096,"r"),("exclusive",16384," "),("exclusive",16384,"r"*1001)])
def test_invalid_request(args):
    with pytest.raises(ValueError):er.parse(*args)

def test_bounds_and_catalog():
    assert len(tool_catalog(True))==84 and len(tool_catalog(False))==83
    for name in ("request_verification","request_lean_precheck"):
        a=next(x for x in tool_catalog(True) if x["name"]==name)["inputSchema"]
        assert a["properties"]["requested_memory_mb"]["enum"]==[8192,12288,16384]
        assert not set(HEAVY)&set(a["required"])
        assert not set(HEAVY)&set(next(x for x in tool_catalog(False) if x["name"]==name)["inputSchema"]["properties"])
    assert validate_memory_tier(16384)==16384 and next_memory_tier(12288) is None
    assert windows_admission(16384,14336) and not windows_admission(16384,14335)
    assert linux_admission(16384,17408) and not linux_admission(16384,17407)

def test_request_quota_dedupe_and_ownership(hub):
    q=[candidate(hub,n,n) for n in range(4)]
    one=hub.request_verification(**q[0],**HEAVY,idempotency_key="one")
    assert hub.request_verification(**q[0],**HEAVY,idempotency_key="one")==one
    assert hub.request_verification(**q[0],**HEAVY)["job_id"]==one["job_id"]
    assert hub.read_verification(job_id=one["job_id"])["resource_request"]==HEAVY
    with pytest.raises(ValueError):hub.request_verification(**q[0],**{**HEAVY,"requested_memory_mb":8192})
    with pytest.raises(ValueError,match="One active"):prechecks.request_lean_precheck(hub,**pre(q[0]),**HEAVY)
    with pytest.raises(ValueError):hub.request_verification(**{**q[0],**as_(1)},**HEAVY)
    two=prechecks.request_lean_precheck(hub,**pre(q[1]),**HEAVY)
    assert prechecks.request_lean_precheck(hub,**pre(q[1]),**HEAVY)==two
    with pytest.raises(ValueError):prechecks.read_lean_precheck(hub,actor_id=IDS[0],precheck_id=two["precheck_id"])
    hub.request_verification(**q[2],**HEAVY)
    with pytest.raises(ValueError,match="queue full"):hub.request_verification(**q[3],**HEAVY)
    with hub.db.read_tx() as c:
        assert c.execute("select count(*) from verification_jobs").fetchone()[0]==2
        assert c.execute("select count(*) from lean_prechecks").fetchone()[0]==1
        assert er.health(c)["active"]==3
        assert not c.execute("pragma foreign_key_check").fetchall()
    assert another.get_research_health(hub)["verification_queue"]["exclusive_resources"]["active"]==3

def test_normal_cannot_be_promoted(hub):
    q=candidate(hub,0)
    old=hub.request_verification(**q,idempotency_key="normal")
    with pytest.raises(ValueError):hub.request_verification(**q,**HEAVY)
    assert hub.request_verification(**q,idempotency_key="normal")==old
    assert "resource_request" not in hub.read_verification(job_id=old["job_id"])

def test_precheck_admission_persistence_and_release(hub,monkeypatch):
    q=candidate(hub,0)
    one=prechecks.request_lean_precheck(hub,**pre(q),**HEAVY)["precheck_id"]
    normal=prechecks.request_lean_precheck(hub,**pre(candidate(hub,1)))["precheck_id"]
    calls=[]
    def runner(*a,**kw):
        calls.append(kw)
        return run("ADMISSION_WAIT" if len(calls)==1 else None)
    r=prechecks.process_next(hub.db,runner,resource_filter="exclusive")
    assert r["next_memory_mb"]==16384 and r["state"]=="QUEUED"
    assert prechecks.process_next(hub.db,runner,resource_filter="exclusive") is None
    assert prechecks.process_next(hub.db,runner,resource_filter="normal")["precheck_id"]==normal
    db=HubDatabase(hub.db.db_path)
    with db.write_tx() as c:c.execute("update lean_precheck_retry_state set ready_at=0")
    r=prechecks.process_next(db,runner,resource_filter="exclusive")
    assert r["precheck_id"]==one and r["state"]=="CHECK_COMPLETED" and r["certification"] is False
    assert calls==[dict(memory_mb=16384,exclusive=True),{},dict(memory_mb=16384,exclusive=True)]
    with db.read_tx() as c:
        assert er.health(c)["active"]==0
        assert c.execute("select count(*) from verification_evidence").fetchone()[0]==0
    assert prechecks.request_lean_precheck(hub,**pre(candidate(hub,2)),**HEAVY)["state"]=="QUEUED"

def test_verification_exclusive_retry_immutable_and_no_promotion(hub,monkeypatch):
    q=candidate(hub,0)
    j=hub.request_verification(**q,**HEAVY)["job_id"]
    normal=hub.request_verification(**candidate(hub,1))["job_id"]
    calls=[]
    def runner(*a,**kw):
        calls.append((a,kw))
        return run("ADMISSION_WAIT" if len(calls)==1 else "MEMORY_LIMIT" if kw.get("exclusive") else None)
    monkeypatch.setattr(v,"_lean_runner_once",runner)
    w=v.TrustedLeanVerifier(hub.db,secret=b"test")
    r=w.process_next_job(resource_filter="exclusive")
    assert r["reason"]=="RESOURCE_ADMISSION" and r["next_memory_mb"]==16384
    assert not hub.read_verification(job_id=j)["evidence"]
    assert w.process_next_job(resource_filter="exclusive") is None
    assert w.process_next_job(resource_filter="normal")["job_id"]==normal
    with hub.db.write_tx() as c:c.execute("update verification_retry_state set ready_at='2000-01-01T00:00:00+00:00'")
    r=v.TrustedLeanVerifier(HubDatabase(hub.db.db_path),secret=b"test").process_next_job(resource_filter="exclusive")
    assert r["verdict"]=="UNVERIFIABLE" and r["job_id"]==j
    assert calls[0][0] == calls[-1][0]
    assert calls[0][1] == dict(memory_mb=16384, exclusive=True)
    assert calls[-1][1] == dict(memory_mb=16384, exclusive=True, prior_waits=1)
    assert w.process_next_job() is None
    with hub.db.read_tx() as c:assert er.health(c)["active"]==0

@pytest.mark.parametrize("exclusive_first",[True,False])
def test_concurrent_claim_drain(hub,monkeypatch,exclusive_first):
    normal=hub.request_verification(**candidate(hub,0))["job_id"]
    heavy=prechecks.request_lean_precheck(hub,**pre(candidate(hub,1,1)),**HEAVY)["precheck_id"]
    entered=threading.Event(); release=threading.Event();out=[]
    def slow(*a,**kw):
        entered.set();assert release.wait(10);return run()
    monkeypatch.setattr(v,"_lean_runner_once",slow)
    w=v.TrustedLeanVerifier(hub.db,secret=b"test")
    f=(lambda:prechecks.process_next(hub.db,slow,resource_filter="exclusive")) if exclusive_first else (lambda:w.process_next_job(resource_filter="normal"))
    g=(lambda:w.process_next_job(resource_filter="normal")) if exclusive_first else (lambda:prechecks.process_next(hub.db,slow,resource_filter="exclusive"))
    t=threading.Thread(target=lambda:out.append(f()));t.start()
    try:
        assert entered.wait(5)
        assert g() is None
    finally:
        release.set();t.join(10)
    assert len(out)==1 and out[0] is not None
    assert g() is not None

def test_scheduler_fairness_and_backoff():
    s=er.SerialScheduler();seq=[]
    def vjob(*,resource_filter):seq.append(("v",resource_filter));return {"done":1}
    def pjob(*,resource_filter):seq.append(("p",resource_filter));return {"done":1}
    for _ in range(24):s.step(vjob,pjob)
    assert [mode for _,mode in seq]==["exclusive","normal"]*12
    assert ("p","normal") in seq and ("p","exclusive") in seq and ("v","exclusive") in seq
    calls=[]
    def waiting(*,resource_filter):calls.append(resource_filter);return None if resource_filter=="exclusive" else {"done":1}
    assert s.step(waiting,waiting) is not None
    assert calls==["exclusive","exclusive","normal"]

def test_legacy_retry_schema_upgrade(hub):
    q=candidate(hub,0);pid=prechecks.request_lean_precheck(hub,**pre(q))["precheck_id"]
    with hub.db.write_tx() as c:
        c.execute("drop table lean_precheck_retry_state")
        c.execute("""create table lean_precheck_retry_state(precheck_id text primary key references lean_prechecks(precheck_id) on delete cascade,memory_mb integer not null check(memory_mb in (4096,8192,12288)),admission_waits integer not null check(admission_waits>=0),ready_at real not null,reason text not null check(reason in ('ADMISSION_WAIT','MEMORY_LIMIT')))""")
        c.execute("insert into lean_precheck_retry_state values (?,?,?,?,?)",(pid,8192,4,12345,"ADMISSION_WAIT"))
    db=HubDatabase(hub.db.db_path)
    with db.write_tx() as c:
        assert tuple(c.execute("select * from lean_precheck_retry_state").fetchone())==(pid,8192,4,12345,"ADMISSION_WAIT")
        c.execute("update lean_precheck_retry_state set memory_mb=16384")
        assert not c.execute("pragma foreign_key_check").fetchall()

def test_explicit_guard_on_host_admission(monkeypatch):
    monkeypatch.setattr(v,"_detect_backend",lambda:"wsl")
    monkeypatch.setattr(v,"windows_available_mb",lambda:14335)
    monkeypatch.delenv("MATH_HUB_WSL_CACHE_ADVICE",raising=False)
    monkeypatch.setattr(v.subprocess,"run",lambda *a,**kw:pytest.fail("must not launch sandbox"))
    args=("theorem t : True := trivial","t")
    with pytest.raises(ValueError):v._lean_runner_once(*args,formal_statement="theorem t : True",memory_mb=16384)
    r=v._lean_runner_once(*args,formal_statement="theorem t : True",memory_mb=16384,exclusive=True)
    assert r.resource_kind=="ADMISSION_WAIT" and r.diagnostics[-1]["host_available_mb"]==14335

def test_v4_transport_optional_args(hub):
    from math_hub import v4_migration
    v4_migration.migrate(hub.db)
    q=candidate(hub,0)
    args={k:val for k,val in q.items() if k not in ("actor_id","session_id")}
    x=dispatch_tool(hub,"request_verification",{**args,**HEAVY},actor_id=IDS[0],auth_token=IDS[0],session_id="test")
    assert x["resource_request"]==HEAVY
    assert x["formal_binding"]["purpose"]=="EXPLORATION"
    assert dispatch_tool(hub,"read_verification",{"job_id":x["job_id"]},actor_id=IDS[0],auth_token=IDS[0],session_id="test")["resource_request"]==HEAVY
