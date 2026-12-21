import json
from concurrent.futures import ThreadPoolExecutor
import pytest
from math_hub import auto_lean as auto, v4_migration, prechecks
from math_hub.models import ConflictError
from test_v38_scheduling import hub, as_
from test_exclusive_resources import candidate, pre, run


@pytest.fixture
def case(hub):
    v4_migration.migrate(hub.db)
    return hub, candidate(hub, 1)


def rows(svc, table):
    with svc.db.read_tx() as c:
        return [dict(x) for x in c.execute("SELECT * FROM "+table)]


def tick(svc):
    auto.Intake(svc).poll()


def ready(svc):
    tick(svc)
    assert len(rows(svc,"lean_prechecks")) == 1
    prechecks.process_next(svc.db, runner=lambda *a, **kw: run())
    assert rows(svc,"lean_prechecks")[0]["state"] == "CHECK_COMPLETED"


def test_restart(case):
    svc,q=case
    ready(svc)
    tick(svc)
    tick(svc)
    j,=rows(svc,"verification_jobs")
    assert j["requested_by"]==auto.SYSTEM
    e,=[x for x in rows(svc,"events") if x["event_type"]=="VERIFICATION_REQUESTED"]
    assert json.loads(e["payload_json"])["v4_binding"]["purpose"]=="EXPLORATION"
    assert svc.request_verification(**q)["job_id"]==j["job_id"]
    assert not rows(svc,"formalization_attempts")


@pytest.mark.parametrize("sql",[
    "UPDATE claims SET version=version+1",
    "UPDATE claims SET formal_statement='theorem t : False'",
    "UPDATE claims SET formal_status='FAILED'",
    "UPDATE artifacts SET content='tampered'",
    "UPDATE lean_prechecks SET artifact_hash='wrong'",
    "UPDATE lean_prechecks SET state='CHECK_FAILED'",
    "UPDATE lean_prechecks SET state='INTERRUPTED'",
    "UPDATE lean_prechecks SET state='UNAVAILABLE'",
    "UPDATE lean_prechecks SET target_declaration='other'",
])
def test_fail_closed(case,sql):
    svc,q=case
    ready(svc)
    with svc.db.write_tx() as c:
        c.execute(sql)
    tick(svc)
    assert not rows(svc,"verification_jobs")


def test_concurrent(case):
    svc,q=case
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(tick,[svc]*4))
        ready(svc)
        list(pool.map(tick,[svc]*4))
    assert len(rows(svc,"verification_jobs"))==1
    assert len(rows(svc,"lean_prechecks"))==1


@pytest.mark.parametrize("kind",["lean4_proof","lean_source","LEAN_PROOF"])
def test_legacy(case,kind):
    svc,q=case
    with svc.db.write_tx() as c:
        c.execute("UPDATE artifacts SET kind=?",(kind,))
    ready(svc)
    tick(svc)
    assert len(rows(svc,"verification_jobs"))==1
    assert rows(svc,"artifacts")[0]["kind"]==kind
    with pytest.raises(ConflictError):
        svc.request_verification(**q)


def test_manual_first(case):
    svc,q=case
    svc.request_verification(**q)
    tick(svc)
    assert not rows(svc,"lean_prechecks")
    assert len(rows(svc,"verification_jobs"))==1


def test_quota(case):
    svc,q=case
    for i in range(2,6):
        candidate(svc,i)
    tick(svc)
    assert len(rows(svc,"lean_prechecks"))==2


def test_disabled_before_migration(hub):
    candidate(hub,1)
    tick(hub)
    assert not rows(hub,"lean_prechecks")


def test_formal_requires_submission_and_new_job(hub):
    from math_hub import finalization as f, research_cycle as rc
    from test_v38_scheduling import archive
    p,aid,_=archive(hub,9)
    v4_migration.migrate(hub.db)
    target=f.get_finalization_target(hub,aid)
    c=hub.propose_claim(problem_id=p,title="Lean",statement="True",formal_statement="theorem t : True",math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    a=hub.commit_result(problem_id=p,claim_id=c,kind="lean4_proof",title="Lean",content="theorem t : True := trivial",**as_(0))["artifact_id"]
    assert rows(hub,"artifacts")[-1]["kind"]=="lean_proof"
    ready(hub)
    tick(hub)
    assert len(rows(hub,"verification_jobs"))==1
    attempt=f.submit_formalization(hub,archive_id=aid,expected_target_hash=target["target_hash"],formal_claim_id=c,formal_artifact_id=a,expected_formal_hash=rc.get_lane_target(hub,c,a)["target_hash"],**as_(0))
    tick(hub)
    tick(hub)
    bindings=[json.loads(x["payload_json"])["v4_binding"] for x in rows(hub,"events") if x["event_type"]=="VERIFICATION_REQUESTED"]
    assert [b["purpose"] for b in bindings]==["EXPLORATION","FORMAL"]
    assert bindings[1]["attempt_id"]==attempt["attempt_id"]
    assert not rows(hub,"final_publication_approvals")


def test_real_lean_storage(case,monkeypatch):
    import time
    monkeypatch.setenv("MATH_HUB_WSL_CACHE_ADVICE","1")
    monkeypatch.setenv("MATH_HUB_VERIFIER_PARALLEL","1")
    from math_hub.verifier import TrustedLeanVerifier
    import sys
    from pathlib import Path
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
    from provision_verifier_key import provision
    svc,q=case
    provision(svc.db.db_path.parent)
    svc.register_actor(actor_id=auto.SYSTEM,display_name="test",role="TRUSTED_VERIFIER",auth_token="test-verifier")
    tick(svc)
    deadline=time.monotonic()+360
    while time.monotonic()<deadline:
        prechecks.process_next(svc.db)
        if rows(svc,"lean_prechecks")[0]["state"]!="QUEUED":
            break
        time.sleep(2)
    assert rows(svc,"lean_prechecks")[0]["state"]=="CHECK_COMPLETED",rows(svc,"lean_prechecks")[0]["diagnostics_json"]
    tick(svc)
    worker=TrustedLeanVerifier(svc.db,secret=b"test")
    result=None
    deadline=time.monotonic()+420
    while time.monotonic()<deadline:
        result=worker.process_next_job()
        if result and result["verdict"]!="RETRY_QUEUED":
            break
        tick(svc)
        assert len(rows(svc,"verification_jobs"))==1
        time.sleep(2)
    assert result
    assert result["verdict"]=="FORMAL_VERIFIED", result
    assert len(rows(svc,"verification_evidence"))==1
    tick(svc)
    assert len(rows(svc,"verification_jobs"))==1
    assert not rows(svc,"formalization_attempts")
    assert not rows(svc,"final_publication_approvals")



def test_drain(case):
    svc,q=case
    auto.Intake(svc).poll(lambda: True)
    assert not rows(svc,"lean_prechecks")


def test_late_revision_between_scan_and_enqueue(case):
    svc,q=case
    ready(svc)
    with svc.db.write_tx() as c:
        c.execute("UPDATE claims SET version=2")
    with pytest.raises(ConflictError):
        svc._queue_verification(**(q|dict(actor_id=auto.SYSTEM,automatic=True)))
    assert not rows(svc,"verification_jobs")


def test_public_cannot_set_internal_flag(case):
    svc,q=case
    with pytest.raises(TypeError):
        svc.request_verification(**q,automatic=True)


def test_rollback_on_audit_failure(case,monkeypatch):
    svc,q=case
    def fail(*a,**kw):
        raise RuntimeError("simulated outage")
    with monkeypatch.context() as m:
        m.setattr(svc.db,"record_event",fail)
        tick(svc)
        assert not rows(svc,"lean_prechecks")
    ready(svc)
    with monkeypatch.context() as m:
        m.setattr(svc.db,"record_event",fail)
        tick(svc)
        assert not rows(svc,"verification_jobs")
    tick(svc)
    assert len(rows(svc,"verification_jobs"))==1


def test_manual_auto_race(case):
    svc,q=case
    ready(svc)
    with ThreadPoolExecutor(2) as pool:
        a=pool.submit(tick,svc)
        b=pool.submit(svc.request_verification,**q)
        a.result()
        assert rows(svc,"verification_jobs")[0]["job_id"]==b.result()["job_id"]
    assert len(rows(svc,"verification_jobs"))==1


def test_stale_dependency(case):
    svc,q=case
    dep=q["claim_id"]
    pid=q["problem_id"]
    c=svc.propose_claim(problem_id=pid,title="Dependent",statement="True",formal_statement="theorem u : True",math_result_kind="PROOF_CANDIDATE",dependencies=[dep+"@1"],**as_(0))["claim_id"]
    a=svc.commit_result(problem_id=pid,claim_id=c,kind="lean_proof",title="Derived",content="theorem u : True := trivial",**as_(0))["artifact_id"]
    auto.advance(svc,a,"u")
    prechecks.process_next(svc.db,runner=lambda *a,**kw:run())
    with svc.db.write_tx() as conn:
        conn.execute("UPDATE claims SET version=2,content_hash=? WHERE claim_id=?",("b"*64,dep))
    tick(svc)
    assert not rows(svc,"verification_jobs")


def test_newer_candidate_wins(case):
    svc,q=case
    ready(svc)
    second=svc.commit_result(problem_id=q["problem_id"],claim_id=q["claim_id"],kind="lean4_proof",title="new",content="theorem t : True := by trivial",**as_(0))["artifact_id"]
    tick(svc)
    assert not rows(svc,"verification_jobs")
    assert [r["artifact_id"] for r in rows(svc,"lean_prechecks") if r["state"]=="QUEUED"]==[second]
