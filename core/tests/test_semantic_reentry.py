"""A plain identity check may prompt an explicit Next, never assign or attest."""
import sqlite3
from datetime import timedelta

import pytest

from math_hub import finalization, team, v4_migration
from math_hub.models import ConflictError, PermissionBoundaryError
from math_hub.mcp_server import dispatch_tool
from test_team_audit import elect, h
from test_semantic_quorum import signed, review, status
import test_v38_scheduling as scheduling_fixture


def test_idle_worker_receives_blind_reminder_then_real_cross_family_handoff(h, monkeypatch):
    svc, ids, work, _ = h
    elect(h, "DISCOVERY")
    v4_migration.migrate(svc.db)
    # Use enrolled transport identities with the isolated signed evidence fixture.
    monkeypatch.setattr(scheduling_fixture, "IDS", ids)
    _, _, archive, attempt, binding = signed(svc, "CheckIn")
    first = review(svc, attempt, binding, "PASS", 1)
    assert first["missing_families"] == ["gpt"]
    monkeypatch.setenv("MATH_HUB_NEXT_KEY_REQUIRED_ACTORS", ids[2])
    with svc.db.write_tx() as db:
        team.presence(db, ids[2], team.now() - timedelta(hours=1))
    result = work(2, "get_research_identity")
    assert "next_research_problem" in result["team_check_in"]
    assert binding["binding_hash"] not in str(result)
    assert archive not in str(result) and attempt not in str(result)
    with svc.db.read_tx() as db:
        assert ids[2] not in team.active(db, team.now())
        assert not db.execute("SELECT 1 FROM finalization_dispatch").fetchone()
    ballot = work(2, "next_research_problem", idempotency_key="c" * 64)
    assert ballot["action"] == "VOTE"
    reason = {k: "Synthetic open question" for k in (
        "remaining_question", "promising_route", "expected_mathematical_value",
        "difference_from_failed_routes")}
    work(2, "cast_research_vote", round_id=ballot["round_id"], vote="CONTINUE", reason=reason)
    key = "a" * 64
    assigned = work(2, "next_research_problem", idempotency_key=key)
    assert assigned["action"] == "SEMANTIC_ALIGNMENT" and assigned["handoff"]
    assert assigned["attempt_id"] == attempt and assigned["binding_hash"] == binding["binding_hash"]
    assert "team_check_in" not in work(2, "get_research_identity")
    assert status(svc, archive, attempt)["status"] == "WAITING_SEMANTIC_ALIGNMENT"
    repeated = work(2, "next_research_problem", idempotency_key=key)
    assert repeated["historical_not_live_assignment"]
    assert review(svc, attempt, binding, "PASS", 2)["dual_ready"]


def test_only_idle_worker_on_plain_identity(h, monkeypatch):
    svc, ids, work, pid = h
    v4_migration.migrate(svc.db)
    def identity(**kw):
        return work(1, "get_research_identity", **kw)
    assert "team_check_in" not in identity()
    with svc.db.write_tx() as db:
        db.execute("DELETE FROM team_presence WHERE actor_id=?", (ids[1],))
    assert "team_check_in" in identity()
    assert "team_check_in" not in identity(next_receipt_key="b" * 64)
    assert "team_check_in" not in identity(write_receipt_key="unsubmitted")
    assert "team_check_in" not in identity(check_dependencies=dict(problem_id=pid, dependencies=[]))
    bare = dispatch_tool(svc, "get_research_identity", {}, actor_id="neon",
                         auth_token="neon", session_id="unscoped")
    assert "team_check_in" not in bare
    with svc.db.write_tx() as db:
        team.cooldown(db, ids[1], team.now(), "VOTE")
    assert "team_check_in" not in identity()
    def busy(*args):
        raise sqlite3.OperationalError("test")
    monkeypatch.setattr(team, "check_in_due", busy)
    assert identity()["worker_id"] == ids[1]


@pytest.mark.parametrize("invalid", ["enrollment", "evidence"])
def test_check_in_does_not_authorize_a_review(h, monkeypatch, invalid):
    svc, ids, work, _ = h
    v4_migration.migrate(svc.db)
    monkeypatch.setattr(scheduling_fixture, "IDS", ids)
    _, _, _, attempt, binding = signed(svc, "Independent")
    review(svc, attempt, binding, "PASS", 1)
    with svc.db.write_tx() as db:
        team.presence(db, ids[2], team.now() - timedelta(hours=1))
    assert "team_check_in" in work(2, "get_research_identity")
    expected = binding["binding_hash"]
    evidence = binding["evidence_id"]
    with svc.db.write_tx() as db:
        if invalid == "enrollment":
            db.execute("UPDATE research_worker_invites SET credential_version=3, "
                       "activation_existing=0 WHERE redeemed_actor_id=?", (ids[2],))
        else:
            db.execute("UPDATE verification_evidence SET signature_hmac=? WHERE evidence_id=?",
                       ("00" * 64, evidence))
            # Match the altered row exactly, so rejecting a stale binding alone would not pass.
            row = db.execute("SELECT * FROM verification_evidence WHERE evidence_id=?", (evidence,)).fetchone()
            target = db.execute("SELECT * FROM formalization_attempts WHERE attempt_id=?", (attempt,)).fetchone()
            expected = finalization._binding(dict(target), dict(row))
    if invalid == "enrollment":
        with pytest.raises(PermissionBoundaryError):
            work(2, "get_research_identity")
    with pytest.raises(PermissionBoundaryError if invalid == "enrollment" else ConflictError):
        work(2, "record_formal_alignment", attempt_id=attempt, evidence_id=evidence,
             expected_binding_hash=expected, verdict="PASS",
             checks={key: "Synthetic review" for key in finalization.ALIGNMENT_CHECKS})
    with svc.db.read_tx() as db:
        assert db.execute("SELECT count(*) FROM formal_alignment_reviews").fetchone()[0] == 1
