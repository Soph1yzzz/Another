"""Six chat workers, independent provenance, lease fencing, and reconnects."""
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from math_hub.db import HubDatabase
from math_hub.mcp_server import dispatch_tool
from math_hub.models import LeaseError, PermissionBoundaryError
from math_hub.service import ResearchHubService


def test_six_workers(tmp_path):
    db = HubDatabase(tmp_path / "parallel.db")
    svc = ResearchHubService(db, verifier_secret=b"isolated-test")
    for family in ("gpt", "neon"):
        svc.register_actor(actor_id=family, display_name=family, role="AI", auth_token=family+"-test")

    def call(family, name, args, transport="shared"):
        return dispatch_tool(svc, name, args, actor_id=family, auth_token=family+"-test", session_id=transport)

    families = ["gpt"] * 3 + ["neon"] * 3
    with ThreadPoolExecutor(6) as pool:
        workers = list(pool.map(lambda i: call(families[i], "join_research", {}, "join-"+str(i)), range(6)))
    assert len({w["worker_id"] for w in workers}) == 6
    assert len({w["session_id"] for w in workers}) == 6
    with pytest.raises(PermissionBoundaryError):
        call("gpt","join_research",{},"join-0")
    with pytest.raises(PermissionBoundaryError):
        call("gpt","get_research_identity",{"worker_handle":workers[1]["worker_handle"]},"join-0")

    def work(i, name, args, transport=None):
        return call(families[i], name, {**args, "worker_handle": workers[i]["worker_handle"]}, transport or "join-"+str(i))

    for i in range(6):
        assert work(i, "get_research_identity", {}, "new-transport-"+str(i))["worker_id"] == workers[i]["worker_id"]
    with pytest.raises(PermissionBoundaryError):
        call("neon", "get_research_identity", {"worker_handle": workers[0]["worker_handle"]})
    with pytest.raises(PermissionBoundaryError):
        work(0, "register_problem", {"actor_id": workers[1]["worker_id"]})
    with pytest.raises(PermissionBoundaryError):
        call("gpt", "get_research_identity", {"worker_handle": "gpt."+"a"*64})

    pid = work(0, "register_problem", {"title": "test", "original_statement": "test", "idempotency_key": "test-register"})["problem_id"]
    for i in (0, 1):
        request = {"problem_id": pid, "kind": "note", "title": "separate note", "content": str(i), "idempotency_key": "same-local-key"}
        first = work(i, "commit_result", request)
        assert work(i, "commit_result", request) == first

    def race(i):
        try:
            return i, work(i, "reserve_work", {"problem_id": pid, "work_key": "single-lane"})
        except LeaseError:
            return None
    with ThreadPoolExecutor(6) as pool:
        winners = [x for x in pool.map(race, range(6)) if x is not None]
    assert len(winners) == 1
    i, lease = winners[0]
    args = {"problem_id": pid, "kind": "note", "title": "result", "content": "test",
            "lease_id": lease["lease_id"], "fencing_token": lease["fencing_token"]}
    with pytest.raises(LeaseError):
        work((i+1)%6, "commit_result", args)
    result = work(i, "commit_result", args, "reconnected")
    assert work((i+1)%6, "read_artifact", {"artifact_id": result["artifact_id"]})["actor_id"] == workers[i]["worker_id"]

    claim = work(0, "propose_claim", {"problem_id": pid, "title": "claim", "statement": "P"})["claim_id"]
    review = {"expected_claim_version": 1, "claim_id": claim, "kind": "independent", "method": "test", "verdict": "test", "notes": "test"}
    with pytest.raises(PermissionBoundaryError):
        work(0, "record_review", review)
    assert work(1, "record_review", review)["review_relationship"] == "SAME_MODEL_FAMILY"
    assert work(3, "record_review", review)["review_relationship"] == "CROSS_MODEL_FAMILY"
    assert call("gpt", "get_research_identity", {})["worker_id"] == "gpt"
    with db.read_tx() as conn:
        assert conn.execute("SELECT COUNT(*) FROM actors WHERE role='AI'").fetchone()[0] == 8
