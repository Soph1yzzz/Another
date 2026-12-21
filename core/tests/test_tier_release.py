"""Placement hints cannot become proof evidence or weaken resource gates."""
from datetime import datetime, timezone, timedelta
import json
import pytest
from math_hub import auto_lean, prechecks, verifier as v, io_pressure, memory_budget
from math_hub.db import canonical_json, sha256_text
from math_hub.models import ConflictError
from test_io3_scheduling import submit
from test_exclusive_resources import candidate, pre, run
from test_auto_lean import case
from test_v38_scheduling import hub


def test_light_skips_fresh_mathlib_and_preserves_retry(hub,monkeypatch):
    heavy=submit(hub)
    small=candidate(hub,22,1)
    first=hub.request_verification(**heavy)
    second=hub.request_verification(**small)
    calls=[]
    def runner(*a,**kw):
        calls.append(kw.get("memory_mb",4096))
        return run()
    monkeypatch.setattr(v,"_lean_runner_once",runner)
    worker=v.TrustedLeanVerifier(hub.db,secret=b"test")
    assert worker.process_next_job(resource_filter="light")["job_id"]==second["job_id"]
    assert worker.process_next_job(resource_filter="light") is None
    assert worker.process_next_job()["job_id"]==first["job_id"]
    assert calls==[4096,8192]


def test_light_skips_fresh_precheck(hub,monkeypatch):
    heavy=prechecks.request_lean_precheck(hub,**pre(submit(hub)))
    small=prechecks.request_lean_precheck(hub,**pre(candidate(hub,22,1)))
    calls=[]
    def runner(*a,**kw):
        calls.append(kw.get("memory_mb",4096))
        return run()
    monkeypatch.setattr(v,"_lean_runner_once",runner)
    assert prechecks.process_next(hub.db,resource_filter="light")["precheck_id"]==small["precheck_id"]
    assert prechecks.process_next(hub.db,resource_filter="light") is None
    assert prechecks.process_next(hub.db)["precheck_id"]==heavy["precheck_id"]
    assert calls==[4096,8192]


@pytest.mark.parametrize("ready",[True,False])
def test_retry_preserves_age_but_obeys_not_before(hub,monkeypatch,ready):
    older=hub.request_verification(**candidate(hub,12))["job_id"]
    newer=hub.request_verification(**candidate(hub,13))["job_id"]
    now=datetime.now(timezone.utc)
    with hub.db.write_tx() as c:
        for job,minutes in ((older,90),(newer,30)):
            c.execute("UPDATE verification_jobs SET created_at=? WHERE job_id=?",
                      ((now-timedelta(minutes=minutes)).isoformat(),job))
        gate=now+timedelta(minutes=-1 if ready else 1)
        c.execute("INSERT INTO verification_retry_state VALUES(?,?,?,?)",
                  (older,0,gate.isoformat(),json.dumps([dict(next_memory_mb=8192)])))
    monkeypatch.setattr(v,"_lean_runner_once",lambda *a,**kw:run())
    worker=v.TrustedLeanVerifier(hub.db,secret=b"test")
    assert worker.process_next_job()["job_id"]==(older if ready else newer)


def test_pressure_resamples_without_bypassing_admission(monkeypatch):
    monkeypatch.setattr(io_pressure,"_heavy_after",0)
    monkeypatch.setattr(io_pressure,"_paused_mb",8192)
    samples=iter([None,4522,6143,6144])
    monkeypatch.setattr(memory_budget,"windows_available_mb",lambda:next(samples))
    io_pressure.defer_heavy(memory_mb=8192)
    assert [io_pressure.heavy_paused() for _ in range(4)]==[True,True,True,False]
    assert not memory_budget.linux_admission(8192,9215)


def test_enqueue_snapshot_invalidation_and_old_receipt_hash(hub,monkeypatch):
    args=candidate(hub,19)
    observed=[]
    orig=hub._dependency_snapshot
    def change(conn,*a,**kw):
        assert conn.execute("PRAGMA query_only").fetchone()[0]
        result=orig(conn,*a,**kw)
        observed.append(1)
        if len(observed)==1:
            with hub.db.write_tx() as other:
                other.execute("UPDATE problems SET title=title||'b' WHERE problem_id=?",(args["problem_id"],))
        return result
    monkeypatch.setattr(hub,"_dependency_snapshot",change)
    resp=hub.request_verification(**args,idempotency_key="stable")
    assert len(observed)==2
    assert hub.request_verification(**args,idempotency_key="stable")==resp
    with hub.db.read_tx() as c:
        assert c.execute("SELECT count(*) FROM verification_jobs").fetchone()[0]==1
        payload=c.execute("SELECT response_json FROM idempotency_keys WHERE idempotency_key='stable'").fetchone()[0]
        assert json.loads(payload)["request_hash"]==sha256_text(canonical_json(
            {k:t for k,t in args.items() if k!="session_id"}))


def test_explicit_job_wins_during_grace(case):
    svc,args=case
    auto_lean.Intake(svc,grace_seconds=30).poll()
    svc.request_verification(**args)
    auto_lean.Intake(svc).poll()
    with svc.db.read_tx() as c:
        assert not c.execute("SELECT 1 FROM lean_prechecks").fetchone()
        assert c.execute("SELECT status FROM verification_jobs").fetchone()[0]=="QUEUED"


def test_running_precheck_never_certifies_formal_job(hub,monkeypatch):
    args=candidate(hub,27)
    prechecks.request_lean_precheck(hub,**pre(args))
    worker=v.TrustedLeanVerifier(hub.db,secret=b"test")
    seen=[]
    def stage(*a,**kw):
        hub.request_verification(**args)
        assert worker.process_next_job() is None
        return run()
    assert prechecks.process_next(hub.db,stage)["state"]=="CHECK_COMPLETED"
    with hub.db.read_tx() as c:
        assert not c.execute("SELECT 1 FROM verification_evidence").fetchone()
    monkeypatch.setattr(v,"_lean_runner_once",lambda *a,**kw:seen.append(1) or run())
    assert worker.process_next_job()["verdict"]=="FORMAL_VERIFIED"
    assert seen==[1]
