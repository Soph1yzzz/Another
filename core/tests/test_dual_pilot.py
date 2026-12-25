"""Temporary directories only. No network, keys, WSL or host settings."""
import hashlib
import time

import pytest
from test_node_precheck import hub, request, IDS, BODY, SIG, as_
from test_exclusive_resources import run
from math_hub import prechecks
from math_hub.db import HubDatabase
from math_hub.draft_ledger import DispatchLog
from test_dual_compute import Fake, call, BOOT, Intake, Pool, peer
from dual_compute import Pilot


def test_reopened_worker_observes_unresolved_dispatch(hub,tmp_path):
    uid,args=request(hub,opt=False)
    key=IDS[0],args["artifact_id"]
    ledger=DispatchLog(tmp_path)
    assert ledger.reserve(key)
    ledger.finish(key,"unconfirmed")
    other=HubDatabase(hub.db.db_path)
    blocked=lambda: prechecks.process_next(other,lambda *a,**k:pytest.fail("overlap"))
    assert blocked() is None
    with ledger.owner():
        with pytest.raises(ValueError):
            DispatchLog(tmp_path).reconcile(lambda:True)
    with pytest.raises(RuntimeError):
        ledger.reconcile(lambda:False)
    assert blocked() is None
    assert ledger.reconcile(lambda:True)==1
    assert ledger.reconcile(lambda:False)==0
    assert not ledger.reserve(key)
    assert prechecks.process_next(other,lambda *a,**k:run())["state"]=="CHECK_COMPLETED"


def test_completed_new_precheck_between_read_and_claim(hub,tmp_path):
    pid=hub.register_problem(title="p",original_statement="P",source_ref="x",
                             idempotency_key="scope",**as_(0))["problem_id"]
    cid=hub.propose_claim(problem_id=pid,title="t",statement="id",formal_statement=SIG,
                         math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    args=dict(problem_id=pid,claim_id=cid,expected_claim_version=1,
              kind="lean_proof",title="test",content=BODY)
    r=call(hub,"commit_result",args)
    key=IDS[0],r["artifact_id"]
    h=Fake("windows")
    checked=[]
    def race(ds):
        call(hub,"request_lean_precheck",dict(artifact_id=key[1],target_declaration="sample",formal_statement=SIG))
        checked.append(prechecks.process_next(hub.db,lambda *a,**k:run())["state"])
        return 1
    h.capacity=race
    ledger=DispatchLog(tmp_path)
    intake=Intake(hub.db,IDS,Pool([h]),ledger)
    intake.observe(IDS[0],"commit_result",args,r)
    intake.run_once()
    assert checked==["CHECK_COMPLETED"] and not h.work and not ledger.seen(key)


def test_pilot_fails_before_transfer_on_profile_swap_or_expiry(tmp_path,monkeypatch):
    config=tmp_path/"pilot"
    config.write_bytes(b"fixed")
    hello=dict(boot=BOOT,pilot="trial",until=int(time.time())+1000)
    p=Pilot(config,hashlib.sha256(config.read_bytes()).hexdigest(),hello,[])
    monkeypatch.setattr(peer.client,"_exchange",lambda *a:pytest.fail("contacted peer"))
    q=dict(batch=peer.PROFILE,probe=[],after=0,isolated=True,private_boot=BOOT)
    for edit in (dict(private_boot="bad"),dict(isolated=False),dict(extra=True)):
        with pytest.raises(peer.client.BeforeTransfer):
            p.send(q|edit)
    with pytest.raises(peer.client.BeforeTransfer):
        p.send(dict(batch=peer.PROFILE,jobs=[],throttle=0,isolated=True,private_boot=BOOT))
    config.write_bytes(b"withdrawn")
    with pytest.raises(peer.client.BeforeTransfer):
        p.send(q)
    config.write_bytes(b"fixed")
    p.hello["until"]=time.time()+80
    with pytest.raises(peer.client.BeforeTransfer):
        p.send(q)


def test_older_queues_cannot_claim_across_processes(hub,tmp_path):
    uid,args=request(hub,opt=True)
    key=IDS[0],args["artifact_id"]
    allowed={(IDS[0],hashlib.sha256(BODY.encode()).hexdigest())}
    other=HubDatabase(hub.db.db_path)
    with other.read_tx() as conn:
        rows=peer.candidates(conn,allowed)
        assert len(rows)==1 and peer.single.candidate(conn,allowed)["precheck_id"]==uid
    journal=DispatchLog(tmp_path)
    assert journal.reserve(key)
    assert peer.lock_batch(other,allowed,rows,lambda:False) is None
    with other.read_tx() as conn:
        assert peer.single.candidate(conn,allowed) is None
        assert not peer.candidates(conn,allowed)
    journal.finish(key,"compiled")
    with other.read_tx() as conn:
        assert not peer.candidates(conn,allowed)
        assert peer.single.candidate(conn,allowed) is None
    assert prechecks.process_next(other,lambda *a,**kw:run())["state"]=="CHECK_COMPLETED"


def test_missing_paired_ledger_does_not_recreate(tmp_path,hub):
    request(hub,opt=False)
    journal=DispatchLog(tmp_path)
    with journal.owner():
        assert journal.reserve((IDS[0],"test"))
    journal.path.unlink()
    assert prechecks.process_next(hub.db,lambda *a,**k:pytest.fail("ledger lost")) is None
    with pytest.raises(OSError):
        DispatchLog(tmp_path)


def test_pin_scope_and_singleton_cannot_be_overridden(tmp_path,monkeypatch):
    from dual_compute import Mac
    from test_dual_compute import Grant, draft, DIGEST
    cfg=tmp_path/"pilot"
    cfg.write_bytes(b"fixed")
    hello=dict(boot=BOOT,pilot="trial",until=int(time.time())+1000)
    pin=hashlib.sha256(cfg.read_bytes()).hexdigest()
    h=hashlib.sha256(DIGEST.encode()).hexdigest()
    off=Pilot(cfg,pin,hello,[])
    on=Pilot(cfg,pin,hello,[h])
    d=draft()
    node=Mac(off.send,[],boot=BOOT,pilot=off)
    node.grants[id(d)]=(Grant("a","b",DIGEST,time.monotonic()+20),"a","b")
    assert not node.accepts(d)
    monkeypatch.setattr(peer.client,"_exchange",lambda *a:pytest.fail("scope exceeded"))
    with pytest.raises(peer.client.BeforeTransfer):
        off.send(dict(private_boot=BOOT,isolated=True,probe=[DIGEST],after=0,batch=peer.PROFILE))
    job=dict(packet=dict(request=dict(sha256=DIGEST)))
    with pytest.raises(peer.client.BeforeTransfer):
        on.send(dict(private_boot=BOOT,isolated=True,jobs=[job,job],throttle=0,batch=peer.PROFILE),
                confirm=lambda:True)


def test_fast_wave_does_not_wait_for_slow_wave():
    import threading
    from test_dual_compute import draft, Advice
    ready=threading.Event()
    release=threading.Event()
    class Slow(Fake):
        def run(self,ds):
            ready.set()
            if not release.wait(3):
                raise RuntimeError("head of line")
            return [Advice(self.name,"compiled")]
    class Fast(Fake):
        from_tail=True
        def run(self,ds):
            if not ready.wait(3):
                raise RuntimeError("not parallel")
            return [Advice(self.name,"compiled")]
    def commit(d,r):
        if r.host=="fast":
            release.set()
    scheduler=Pool([Slow("slow"),Fast("fast")])
    assert all(r.state=="compiled" for r in scheduler.run([draft(),draft()],completed=commit))
    assert not scheduler.faults


def test_empty_existing_ledger_is_never_reinitialized(tmp_path):
    import sqlite3
    journal=DispatchLog(tmp_path)
    journal.path.write_bytes(b"")
    with pytest.raises(sqlite3.DatabaseError):
        DispatchLog(tmp_path)
    assert journal.path.stat().st_size==0


@pytest.mark.parametrize("msg",[{"probe":["digest"]},{"jobs":[{}]}])
@pytest.mark.parametrize("exit_code",[0,1])
def test_expiry_during_ssh_sends_no_identifier(monkeypatch,tmp_path,msg,exit_code):
    import io
    from types import SimpleNamespace
    from contextlib import nullcontext
    class Buffer(io.BytesIO):
        def close(self):
            pass
    channel=SimpleNamespace(stdin=Buffer(),stdout=Buffer(b'{"pilot":true}\n'),
                            stderr=Buffer(),poll=lambda:0,kill=lambda:None,wait=lambda **kw:exit_code)
    monkeypatch.setattr(peer.client.subprocess,"Popen",lambda *a,**k:nullcontext(channel))
    with pytest.raises(peer.client.BeforeTransfer) as exc:
        peer.client._exchange(tmp_path,msg,True,lambda:False,{"pilot":True})
    assert not exc.value.hold and not channel.stdin.getvalue()


@pytest.mark.parametrize("batch",[True,False])
def test_legacy_first_suppresses_duplicate_after_upgrade(hub,tmp_path,batch):
    from test_node_precheck import DIGEST
    uid,args=request(hub,opt=True)
    ledger=DispatchLog(tmp_path)
    allowed={(IDS[0],DIGEST)}
    with hub.db.read_tx() as conn:
        rows=peer.candidates(conn,allowed)
    row=rows[0]
    started=(peer.lock_batch(hub.db,allowed,rows,lambda:False) if batch else
             peer.single.reserve(hub.db,row,allowed,lambda:False,True))
    assert started and ledger.seen((IDS[0],args["artifact_id"]))
    assert peer.single.finish(hub.db,row,started,"ADVISORY",{"compiled":True})=="ADVISORY"
    assert prechecks.request_lean_precheck(hub,**args)["state"]=="QUEUED"
    host=Fake("windows")
    intake=Intake(hub.db,IDS,Pool([host]),ledger)
    intake.observe(IDS[0],"request_lean_precheck",args,{})
    intake.run_once()
    assert not host.work
    assert prechecks.process_next(hub.db,lambda *a,**k:run())["state"]=="CHECK_COMPLETED"


def test_slow_claim_releases_unsent_reservation(tmp_path):
    from test_dual_compute import draft
    journal=DispatchLog(tmp_path)
    host=Fake("windows")
    key=("one","two")
    def reserve(group):
        assert journal.reserve(key)
        time.sleep(.15)
        return True
    out=Pool([host],claim=reserve).run([draft()],seconds=.1,
        completed=lambda d,r:journal.finish(key,r.state))
    assert out[0].state=="not_sent" and not host.work and not journal.seen(key)


def test_reject_invalid_rows_even_when_injected(tmp_path):
    import sqlite3
    journal=DispatchLog(tmp_path)
    with journal.open() as conn, conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO deliveries VALUES(zeroblob(32),NULL)")
        conn.execute("PRAGMA ignore_check_constraints=ON")
        conn.execute("INSERT INTO deliveries VALUES(zeroblob(32),2)")
    with pytest.raises(sqlite3.DatabaseError):
        journal.snapshot()
    with pytest.raises(sqlite3.DatabaseError):
        DispatchLog(tmp_path)


def test_precheck_finished_before_load(hub,tmp_path):
    pid=hub.register_problem(title="p",original_statement="P",source_ref="x",
                             idempotency_key="scope",**as_(0))["problem_id"]
    cid=hub.propose_claim(problem_id=pid,title="t",statement="id",formal_statement=SIG,
                         math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    args=dict(problem_id=pid,claim_id=cid,expected_claim_version=1,
              kind="lean_proof",title="test",content=BODY)
    r=call(hub,"commit_result",args)
    host=Fake("windows")
    intake=Intake(hub.db,IDS,Pool([host]),DispatchLog(tmp_path))
    intake.observe(IDS[0],"commit_result",args,r)
    call(hub,"request_lean_precheck",dict(artifact_id=r["artifact_id"],target_declaration="sample",formal_statement=SIG))
    assert prechecks.process_next(hub.db,lambda *a,**kw:run())["state"]=="CHECK_COMPLETED"
    intake.run_once()
    assert not host.work and not intake.done


@pytest.mark.parametrize("failure",["before","after_header","timeout"])
def test_uncertain_authorization_never_sends_body(tmp_path,monkeypatch,failure):
    import io
    import sqlite3
    from types import SimpleNamespace
    from contextlib import nullcontext
    class Buffer(io.BytesIO):
        def close(self):
            pass
    def wait(timeout):
        if failure=="timeout":
            raise peer.client.subprocess.TimeoutExpired("mock",timeout)
        return 1
    channel=SimpleNamespace(stdin=Buffer(),stdout=Buffer(b'{"pilot":true}\n{"isolated":true,"accept":"boot"}\n'),
                            stderr=Buffer(),poll=lambda:0,kill=lambda:None,wait=wait)
    monkeypatch.setattr(peer.client.subprocess,"Popen",lambda *a,**k:nullcontext(channel))
    def authorize():
        if failure=="timeout":
            return False
        if failure=="after_header" and not channel.stdin.getvalue():
            return True
        raise sqlite3.OperationalError("blocked")
    job=dict(packet=dict(request=dict(sha256="digest"),source="NEVER_SENT"))
    msg=dict(batch=peer.PROFILE,private_boot="boot",isolated=True,jobs=[job])
    with pytest.raises(peer.client.BeforeTransfer) as exc:
        peer.client._exchange(tmp_path,msg,True,authorize,{"pilot":True})
    sent=channel.stdin.getvalue()
    assert exc.value.hold and b"NEVER_SENT" not in sent
    assert (b"digest" in sent)==(failure=="after_header")
