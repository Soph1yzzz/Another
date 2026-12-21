import pytest
from math_hub import prechecks
from math_hub.db import HubDatabase
from math_hub.verifier import LeanRunResult
from math_hub.mcp_server import TOOLS
from test_v391 import problem, hub, as_, IDS


def submit(hub, name="t", actor=0):
    p=problem(hub)
    a=hub.commit_result(problem_id=p,kind="lean_proof",title=name,content=f"theorem {name} : True := trivial",**as_(actor))["artifact_id"]
    q=dict(artifact_id=a,target_declaration=name,formal_statement=f"theorem {name} : True",**as_(actor))
    return q,prechecks.request_lean_precheck(hub,**q)["precheck_id"]


def read(hub,pid,actor=0):
    return prechecks.read_lean_precheck(hub,actor_id=IDS[actor],precheck_id=pid)


def result(reason=None):
    return LeanRunResult(137 if reason else 0,"","test","fake",unavailable=bool(reason),resource_kind=reason)


def no_evidence(hub):
    with hub.db.read_tx() as c:
        assert c.execute("SELECT count(*) FROM verification_evidence").fetchone()[0]==0
        assert c.execute("SELECT count(*) FROM verification_jobs").fetchone()[0]==0


def test_memory_tiers_and_success(hub):
    q,pid=submit(hub)
    calls=[]
    def runner(*args, memory_mb=4096):
        calls.append(memory_mb)
        return result("MEMORY_LIMIT" if memory_mb<12288 else None)
    for expected in (8192,12288):
        r=prechecks.process_next(hub.db,runner=runner)
        assert r["state"]=="QUEUED" and r["next_memory_mb"]==expected
        assert prechecks.request_lean_precheck(hub,**q)=={"precheck_id":pid,"state":"QUEUED"}
    assert prechecks.process_next(hub.db,runner=runner)["state"]=="CHECK_COMPLETED"
    assert calls==[4096,8192,12288]
    assert read(hub,pid)["retry"] is None
    assert read(hub,pid)["diagnostics"]["memory_mb"]==12288
    no_evidence(hub)


def test_admission_backoff_fairness_and_restart(hub,monkeypatch):
    q,pid=submit(hub)
    other_q,other=submit(hub,"u")
    clock=[1000.0]
    monkeypatch.setattr(prechecks.time,"time",lambda:clock[0])
    # Existing requests use wall time; normalize for deterministic ordering.
    with hub.db.write_tx() as c:
        c.execute("UPDATE lean_prechecks SET created_at=999 WHERE precheck_id=?",(pid,))
        c.execute("UPDATE lean_prechecks SET created_at=999.5 WHERE precheck_id=?",(other,))
    r=prechecks.process_next(hub.db,runner=lambda *_:result("ADMISSION_WAIT"))
    assert r["precheck_id"]==pid and r["retry_at"]==1030
    assert read(hub,pid)["retry"]["admission_waits"]==1
    assert prechecks.process_next(hub.db,runner=lambda *_:result())["precheck_id"]==other
    assert prechecks.process_next(hub.db,runner=lambda *_:pytest.fail("early retry")) is None
    clock[0]=1031
    db=HubDatabase(hub.db.db_path)
    r=prechecks.process_next(db,runner=lambda *_:result())
    assert r["precheck_id"]==pid and r["state"]=="CHECK_COMPLETED"
    assert read(hub,pid)["diagnostics"]["admission_waits"]==1
    no_evidence(hub)


def test_high_tier_admission_keeps_tier(hub,monkeypatch):
    _,pid=submit(hub)
    clock=[1000.0]
    monkeypatch.setattr(prechecks.time,"time",lambda:clock[0])
    with hub.db.write_tx() as c: c.execute("UPDATE lean_prechecks SET created_at=999")
    prechecks.process_next(hub.db,runner=lambda *_:result("MEMORY_LIMIT"))
    def wait(*args,memory_mb):
        assert memory_mb==8192
        return result("ADMISSION_WAIT")
    prechecks.process_next(hub.db,runner=wait)
    assert read(hub,pid)["retry"]["memory_mb"]==8192
    assert prechecks.process_next(hub.db,runner=wait) is None
    clock[0]+=31
    assert prechecks.process_next(hub.db,runner=lambda *a,memory_mb:result())["state"]=="CHECK_COMPLETED"


def test_bounded_memory_retry_manual_reset(hub):
    q,pid=submit(hub)
    def fail(*a,**kw): return result("MEMORY_LIMIT")
    for _ in range(2): assert prechecks.process_next(hub.db,runner=fail)["state"]=="QUEUED"
    assert prechecks.process_next(hub.db,runner=fail)["state"]=="UNAVAILABLE"
    assert read(hub,pid)["retry"] is None
    assert prechecks.process_next(hub.db,runner=fail) is None
    assert prechecks.request_lean_precheck(hub,**q)["state"]=="QUEUED"
    assert prechecks.process_next(hub.db,runner=lambda *_:result())["state"]=="CHECK_COMPLETED"


def test_admission_limit(hub,monkeypatch):
    _,pid=submit(hub)
    monkeypatch.setattr(prechecks,"MAX_ADMISSION_WAITS",2)
    monkeypatch.setattr(prechecks,"ADMISSION_DELAY_SECONDS",0)
    fail=lambda *_:result("ADMISSION_WAIT")
    assert prechecks.process_next(hub.db,runner=fail)["state"]=="QUEUED"
    assert prechecks.process_next(hub.db,runner=fail)["state"]=="UNAVAILABLE"
    assert read(hub,pid)["diagnostics"]["admission_waits"]==2
    assert prechecks.process_next(hub.db,runner=fail) is None


@pytest.mark.parametrize("kind",["CPU_OR_WALL_LIMIT","HEARTBEAT_LIMIT"])
def test_other_resource_failures_not_retried(hub,kind):
    _,pid=submit(hub)
    assert prechecks.process_next(hub.db,runner=lambda *_:result(kind))["state"]=="UNAVAILABLE"
    assert read(hub,pid)["retry"] is None


def test_checker_errors_not_retried(hub):
    _,pid=submit(hub)
    assert prechecks.process_next(hub.db,runner=lambda *_:LeanRunResult(1,"","type error","fake"))["state"]=="CHECK_FAILED"
    assert read(hub,pid)["retry"] is None
    no_evidence(hub)


def test_stale_completion_does_not_overwrite_retry(hub):
    _,pid=submit(hub)
    def runner(*args):
        with hub.db.write_tx() as c:
            c.execute("UPDATE lean_prechecks SET state='QUEUED',started_at=NULL WHERE precheck_id=?",(pid,))
        return result("MEMORY_LIMIT")
    assert prechecks.process_next(hub.db,runner=runner)["state"]=="STALE"
    assert read(hub,pid)["retry"] is None
    assert read(hub,pid)["state"]=="QUEUED"


def test_retry_occupies_quota_and_is_private(hub):
    q,pid=submit(hub)
    submit(hub,"u")
    prechecks.process_next(hub.db,runner=lambda *_:result("ADMISSION_WAIT"))
    with pytest.raises(ValueError,match="quota"): submit(hub,"v")
    with pytest.raises(ValueError): read(hub,pid,1)
    assert len(TOOLS)==83


def test_additive_upgrade_preserves_existing_precheck(hub):
    _,pid=submit(hub)
    with hub.db.write_tx() as c:
        c.execute("UPDATE lean_prechecks SET state='UNAVAILABLE' WHERE precheck_id=?",(pid,))
        c.execute("DROP TABLE lean_precheck_retry_state")
    reopened=HubDatabase(hub.db.db_path)
    with reopened.read_tx() as c:
        assert c.execute("SELECT state FROM lean_prechecks WHERE precheck_id=?",(pid,)).fetchone()[0]=="UNAVAILABLE"
        assert c.execute("SELECT count(*) FROM lean_precheck_retry_state").fetchone()[0]==0
        assert c.execute("PRAGMA foreign_key_check").fetchall()==[]


def test_rollback_orphan_retry_state_hidden_and_cleaned(hub):
    # B-1 repro: v3.9.2 queues retry -> rollback to v3.9.1 finishes job without deleting retry row -> re-upgrade to v3.9.2.
    _,pid=submit(hub)
    assert prechecks.process_next(hub.db,runner=lambda *_:result("MEMORY_LIMIT"))["state"]=="QUEUED"
    with hub.db.write_tx() as c:
        c.execute("UPDATE lean_prechecks SET state='CHECK_COMPLETED',finished_at=1234.0 WHERE precheck_id=?",(pid,))
    # Completed job must not expose stale retry metadata.
    assert read(hub,pid)["retry"] is None
    # Next worker tick sweeps orphaned retry rows for terminal states.
    assert prechecks.process_next(hub.db,runner=lambda *_:result()) is None
    with hub.db.read_tx() as c:
        assert c.execute("SELECT count(*) FROM lean_precheck_retry_state WHERE precheck_id=?",(pid,)).fetchone()[0]==0


def test_running_null_started_at_recovers_and_unblocks_queue(hub):
    # B-2 repro: a RUNNING row with NULL started_at must not permanently wedge the precheck queue.
    _,pid1=submit(hub,"t1")
    _,pid2=submit(hub,"t2")
    with hub.db.write_tx() as c:
        c.execute("UPDATE lean_prechecks SET state='RUNNING',started_at=NULL WHERE precheck_id=?",(pid1,))
    r=prechecks.process_next(hub.db,runner=lambda *_:result())
    assert r is not None and r["precheck_id"]==pid2 and r["state"]=="CHECK_COMPLETED"
    assert read(hub,pid1)["state"]=="INTERRUPTED"
    assert read(hub,pid1)["retry"] is None


def test_concurrent_process_next_no_duplicate_execution(hub):
    import threading
    _,pid=submit(hub)
    entered=threading.Event()
    release=threading.Event()
    calls=[]
    def slow_runner(*args):
        calls.append(1)
        entered.set()
        release.wait(5)
        return result()
    out=[None,None]
    t1=threading.Thread(target=lambda:out.__setitem__(0,prechecks.process_next(hub.db,runner=slow_runner)))
    t1.start()
    assert entered.wait(5)
    out[1]=prechecks.process_next(hub.db,runner=lambda *_:pytest.fail("duplicate execution"))
    release.set()
    t1.join(5)
    assert len(calls)==1
    assert out[0]["precheck_id"]==pid and out[0]["state"]=="CHECK_COMPLETED"
    assert out[1] is None


def test_memory_escalation_fairness_and_shared_admission_cap(hub,monkeypatch):
    _,p1=submit(hub,"m1")
    _,p2=submit(hub,"m2")
    clock=[1000.0]
    monkeypatch.setattr(prechecks.time,"time",lambda:clock[0])
    monkeypatch.setattr(prechecks,"MAX_ADMISSION_WAITS",3)
    monkeypatch.setattr(prechecks,"ADMISSION_DELAY_SECONDS",0)
    with hub.db.write_tx() as c:
        c.execute("UPDATE lean_prechecks SET created_at=990 WHERE precheck_id=?",(p1,))
        c.execute("UPDATE lean_prechecks SET created_at=995 WHERE precheck_id=?",(p2,))
    # p1 hits MEMORY_LIMIT at t=1000 -> ready_at=1000, behind already-queued p2 (created_at=995).
    assert prechecks.process_next(hub.db,runner=lambda *_:result("MEMORY_LIMIT"))["precheck_id"]==p1
    assert prechecks.process_next(hub.db,runner=lambda *_:result())["precheck_id"]==p2
    # p1 now runs at 8192 and exhausts shared admission wait cap (3 waits total, no infinite loop).
    seen=[]
    def wait_runner(*args,memory_mb=4096):
        seen.append(memory_mb)
        return result("ADMISSION_WAIT")
    assert prechecks.process_next(hub.db,runner=wait_runner)["state"]=="QUEUED"
    assert prechecks.process_next(hub.db,runner=wait_runner)["state"]=="QUEUED"
    assert prechecks.process_next(hub.db,runner=wait_runner)["state"]=="UNAVAILABLE"
    assert seen==[8192,8192,8192]
    assert read(hub,p1)["diagnostics"]["admission_waits"]==3
    assert read(hub,p1)["retry"] is None


def test_crash_during_escalated_tier_resets_on_manual_rerequest(hub):
    q,pid=submit(hub)
    assert prechecks.process_next(hub.db,runner=lambda *_:result("MEMORY_LIMIT"))["next_memory_mb"]==8192
    # Simulate worker crash while RUNNING at 8192 MiB.
    with hub.db.write_tx() as c:
        c.execute("UPDATE lean_prechecks SET state='RUNNING',started_at=1.0 WHERE precheck_id=?",(pid,))
    assert prechecks.process_next(hub.db,runner=lambda *_:result()) is None
    assert read(hub,pid)["state"]=="INTERRUPTED"
    assert read(hub,pid)["retry"] is None
    # Deliberate re-request resets tier back to 4096 MiB.
    assert prechecks.request_lean_precheck(hub,**q)=={"precheck_id":pid,"state":"QUEUED"}
    seen=[]
    def check_tier(*args,memory_mb=4096):
        seen.append(memory_mb)
        return result()
    assert prechecks.process_next(hub.db,runner=check_tier)["state"]=="CHECK_COMPLETED"
    assert seen==[4096]
