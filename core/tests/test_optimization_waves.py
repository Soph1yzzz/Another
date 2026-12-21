"""Stage-only tests for adaptive scheduling and bounded resource admission."""
from math_hub import exclusive_resources as er, prechecks, verifier as v
from math_hub.memory_budget import configured_parallelism
from test_v38_scheduling import hub
from test_exclusive_resources import candidate, pre, HEAVY, run
from math_hub.db import canonical_json
import threading

def test_adaptive_wave_switch_and_precheck():
    scheduler=er.AdaptiveScheduler(available=lambda: 12000)
    seen=[]
    barrier=threading.Barrier(2)
    def verify(*,resource_filter):
        seen.append(("v",resource_filter,configured_parallelism()))
        if resource_filter=="exclusive": return None
        if resource_filter=="light": barrier.wait(5)
        return {"verify":True}
    def precheck(*,resource_filter):
        seen.append(("p",resource_filter,configured_parallelism()))
        if resource_filter=="exclusive": return None
        if resource_filter=="light": barrier.wait(5)
        return {"precheck":True}
    assert len(scheduler.step(verify,precheck))==1
    assert len(scheduler.step(verify,precheck))==2
    assert len(scheduler.step(verify,precheck))==1
    assert ("v","light",2) in seen and ("p","light",2) in seen
    assert all(parallel==1 for _,mode,parallel in seen if mode!="light")

def test_adaptive_low_memory_falls_back_to_serial():
    scheduler=er.AdaptiveScheduler(available=lambda: 11263)
    modes=[]
    def job(*,resource_filter):
        modes.append((resource_filter,configured_parallelism()))
        return {"done":True}
    for _ in range(8): assert len(scheduler.step(job,job))==1
    assert all(parallel==1 and mode!="light" for mode,parallel in modes)
    assert {"exclusive","normal"}=={mode for mode,_ in modes}

def test_light_filter_excludes_elevated_and_exclusive(hub,monkeypatch):
    elevated=hub.request_verification(**candidate(hub,0))["job_id"]
    heavy=hub.request_verification(**candidate(hub,1,1),**HEAVY)["job_id"]
    light=hub.request_verification(**candidate(hub,2,2))["job_id"]
    with hub.db.write_tx() as conn:
        conn.execute("INSERT INTO verification_retry_state VALUES (?,?,?,?)",(elevated,0,"2000-01-01T00:00:00+00:00",canonical_json([{"next_memory_mb":8192}])))
    monkeypatch.setattr(v,"_lean_runner_once",lambda *a,**kw:run())
    worker=v.TrustedLeanVerifier(hub.db,secret=b"test")
    assert worker.process_next_job(resource_filter="light")["job_id"]==light
    assert worker.process_next_job(resource_filter="light") is None
    assert worker.process_next_job(resource_filter="normal")["job_id"]==elevated
    assert worker.process_next_job(resource_filter="exclusive")["job_id"]==heavy

def test_light_precheck_excludes_elevated(hub):
    elevated=prechecks.request_lean_precheck(hub,**pre(candidate(hub,0)))["precheck_id"]
    light=prechecks.request_lean_precheck(hub,**pre(candidate(hub,1,1)))["precheck_id"]
    with hub.db.write_tx() as conn:
        conn.execute("INSERT INTO lean_precheck_retry_state VALUES (?,?,?,?,?)",(elevated,8192,0,0,"MEMORY_LIMIT"))
    assert prechecks.process_next(hub.db,lambda *a,**kw:run(),resource_filter="light")["precheck_id"]==light
    assert prechecks.process_next(hub.db,lambda *a,**kw:run(),resource_filter="light") is None
    assert prechecks.process_next(hub.db,lambda *a,**kw:run(),resource_filter="normal")["precheck_id"]==elevated


def test_general_topic_bonus_and_age_bound(hub,monkeypatch):
    from math_hub import team
    from datetime import datetime,timezone,timedelta
    from test_v38_scheduling import as_
    from test_v390_scale import add_job
    first=hub.register_problem(title="Earlier",original_statement="True",source_ref="test:a",idempotency_key="priority-a",**as_(0))["problem_id"]
    second=hub.register_problem(title="Focus",original_statement="True",source_ref="test:b",idempotency_key="priority-b",**as_(0))["problem_id"]
    assert first!=second
    _,_,old=add_job(hub,first,"earlier")
    _,_,current=add_job(hub,second,"focus")
    monkeypatch.delenv("MATH_HUB_TEAM_MODE",raising=False)
    monkeypatch.setattr(team,"focus",lambda c:second)
    monkeypatch.setattr(v,"_lean_runner_once",lambda *a,**kw:run())
    at=datetime.now(timezone.utc)-timedelta(seconds=10)
    with hub.db.write_tx() as conn:
        conn.execute("UPDATE verification_jobs SET created_at=? WHERE job_id=?",((at-timedelta(seconds=30)).isoformat(),old))
        conn.execute("UPDATE verification_jobs SET created_at=? WHERE job_id=?",(at.isoformat(),current))
    worker=v.TrustedLeanVerifier(hub.db,secret=b"test")
    assert worker.process_next_job()["job_id"]==current
    assert worker.process_next_job()["job_id"]==old

def test_dependency_credit_cannot_starve_old_ready_job(hub,monkeypatch):
    from test_v390_scale import add_job
    from datetime import datetime,timezone,timedelta
    unrelated=candidate(hub,12)
    old=hub.request_verification(**unrelated)["job_id"]
    dep,_,parent=add_job(hub,unrelated["problem_id"],"parent")
    for i in range(7): add_job(hub,unrelated["problem_id"],f"child-{i}",[dep])
    with hub.db.write_tx() as conn:
        conn.execute("UPDATE verification_jobs SET created_at=? WHERE job_id=?",((datetime.now(timezone.utc)-timedelta(minutes=8)).isoformat(),old))
    monkeypatch.setattr(v,"_lean_runner_once",lambda *a,**kw:run())
    worker=v.TrustedLeanVerifier(hub.db,secret=b"test")
    assert worker.process_next_job()["job_id"]==old
    assert worker.process_next_job()["job_id"]==parent


def test_idle_hint_keeps_crash_recovery_and_prechecks(hub):
    assert not er.has_pending_stages(hub.db)
    args=candidate(hub,19)
    job=hub.request_verification(**args)["job_id"]
    assert er.has_pending_stages(hub.db)
    with hub.db.write_tx() as c:
        c.execute("UPDATE verification_jobs SET status='RUNNING' WHERE job_id=?",(job,))
    assert er.has_pending_stages(hub.db)
    with hub.db.write_tx() as c:
        c.execute("UPDATE verification_jobs SET status='DONE' WHERE job_id=?",(job,))
    assert not er.has_pending_stages(hub.db)
    pc=prechecks.request_lean_precheck(hub,**pre(args))["precheck_id"]
    assert er.has_pending_stages(hub.db)
    with hub.db.write_tx() as c:
        c.execute("UPDATE lean_prechecks SET state='RUNNING' WHERE precheck_id=?",(pc,))
    assert er.has_pending_stages(hub.db)
    with hub.db.write_tx() as c:
        c.execute("UPDATE lean_prechecks SET state='INTERRUPTED' WHERE precheck_id=?",(pc,))
    assert not er.has_pending_stages(hub.db)
