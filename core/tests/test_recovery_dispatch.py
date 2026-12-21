"""Regression for generation-120: an immutable, unqueueable attempt."""
import pytest
from math_hub import finalization as f, research_cycle as r, scheduling, v4_migration, v4_trials
from math_hub.models import ConflictError
from test_v38_scheduling import hub, as_, IDS, archive


def test_legacy_bare_statement_repairs_instead_of_reassigning(hub, monkeypatch):
    v4_migration.migrate(hub.db)
    p, aid, _ = archive(hub, "legacy-bare")
    q = f.get_finalization_target(hub, aid)
    c = hub.propose_claim(problem_id=p,title="bare",statement="True",
        formal_statement="True",math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    a = hub.commit_result(problem_id=p,claim_id=c,kind="lean_proof",
        title="proof",content="theorem example_target : True := trivial",**as_(0))["artifact_id"]
    args=dict(archive_id=aid,expected_target_hash=q["target_hash"],formal_claim_id=c,
        formal_artifact_id=a,expected_formal_hash=r.get_lane_target(hub,c,a)["target_hash"],**as_(0))
    with pytest.raises(ConflictError,match="named theorem"):
        f.submit_formalization(hub,**args)
    # Simulate a persisted submission from before the admission check.
    with monkeypatch.context() as mp:
        mp.setattr(v4_trials,"active",lambda _:False)
        x=f.submit_formalization(hub,**args)["attempt_id"]
    att=f.get_finalization_target(hub,aid,attempt_id=x)["selected_attempt"]
    assert att["status"]=="VERIFICATION_RETRY_REQUIRED"
    assert "Missing exact theorem declaration" in att["binding_error"]
    assert f.submit_formalization(hub,**args)["next_action"]=="get_finalization_target"
    with hub.db.read_tx() as db:
        task=next(t for t,_ in scheduling._tasks(hub,db,IDS) if t["archive_id"]==aid)
        assert task["action"]=="FORMALIZE_OR_RETRY"
        old={**task,"action":"REQUEST_TRUSTED_VERIFICATION","attempt_id":x}
        assert not scheduling._retrievable(hub,db,old)
        assert not db.execute("SELECT 1 FROM verification_jobs WHERE claim_id=?",(c,)).fetchone()
    with pytest.raises(ConflictError,match="Missing exact theorem declaration"):
        hub.request_verification(problem_id=p,claim_id=c,artifact_id=a,
            target_declaration="example_target",after_attempt_id=x,**as_(0))
    c2=hub.propose_claim(problem_id=p,title="named",statement="True",
        formal_statement="theorem example_target : True",math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    a2=hub.commit_result(problem_id=p,claim_id=c2,kind="lean_proof",
        title="proof",content="theorem example_target : True := trivial",**as_(0))["artifact_id"]
    args.update(formal_claim_id=c2,formal_artifact_id=a2,
        expected_formal_hash=r.get_lane_target(hub,c2,a2)["target_hash"])
    x2=f.submit_formalization(hub,**args)["attempt_id"]
    with hub.db.read_tx() as db:
        task=next(t for t,_ in scheduling._tasks(hub,db,IDS) if t["archive_id"]==aid)
        assert task["action"]=="REQUEST_TRUSTED_VERIFICATION"
        assert task["attempt_id"]==x2 and task["target_declaration"]=="example_target"
    assert hub.request_verification(problem_id=p,claim_id=c2,artifact_id=a2,
        target_declaration="example_target",after_attempt_id=x2,**as_(0))["formal_binding"]["attempt_id"]==x2


def test_missing_event_not_dispatched(hub):
    v4_migration.migrate(hub.db)
    p,aid,_=archive(hub,"missing-event")
    q=f.get_finalization_target(hub,aid)
    c=hub.propose_claim(problem_id=p,title="named",statement="True",
        formal_statement="theorem t : True",math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    a=hub.commit_result(problem_id=p,claim_id=c,kind="lean_proof",title="proof",
        content="theorem t : True := trivial",**as_(0))["artifact_id"]
    x=f.submit_formalization(hub,archive_id=aid,expected_target_hash=q["target_hash"],
        formal_claim_id=c,formal_artifact_id=a,expected_formal_hash=r.get_lane_target(hub,c,a)["target_hash"],**as_(0))["attempt_id"]
    with hub.db.write_tx() as db:
        db.execute("DELETE FROM events WHERE entity_id=? AND event_type='FORMALIZATION_SUBMITTED'",(x,))
    att=f.get_finalization_target(hub,aid,attempt_id=x)["selected_attempt"]
    assert att["status"]=="VERIFICATION_RETRY_REQUIRED"
    assert "submission event" in att["binding_error"]
    with hub.db.read_tx() as db:
        assert next(t for t,_ in scheduling._tasks(hub,db,IDS) if t["archive_id"]==aid)["action"]=="FORMALIZE_OR_RETRY"
