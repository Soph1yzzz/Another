import pytest
from math_hub import worker_identity as wi
from math_hub.db import HubDatabase, sha256_text
from math_hub.service import ResearchHubService
from math_hub.mcp_server import dispatch_tool
from math_hub.models import ConflictError, PermissionBoundaryError
from test_team_audit import h, proposed


def test_operator_rotation_preserves_identity(tmp_path, monkeypatch):
    monkeypatch.setenv("MATH_HUB_TEAM_MODE", "1")
    svc = ResearchHubService(HubDatabase(tmp_path / "recovery.db"), verifier_secret=b"test")
    invite = wi.issue_invite(svc.db, "gpt")
    old = wi.join(svc, "gpt", invite_code=invite, transport="shared")
    other = wi.join(svc, "gpt", invite_code=wi.issue_invite(svc.db, "gpt"), transport="shared")
    actor = old["worker_id"]
    with pytest.raises(PermissionBoundaryError):
        wi.rotate_worker_handle(svc.db, "gpt")
    with pytest.raises(PermissionBoundaryError):
        wi.rotate_worker_handle(svc.db, "gpt-" + "0" * 32)
    new = wi.rotate_worker_handle(svc.db, actor)
    assert wi.authenticate(svc, "gpt", new, transport="new") == (actor, old["session_id"])
    assert wi.authenticate(svc, "gpt", other["worker_handle"], transport="new")[0] == other["worker_id"]
    for family, handle in [("gpt", old["worker_handle"]), ("neon", new), ("gpt", new.replace(actor.split("-")[1], other["worker_id"].split("-")[1]))]:
        with pytest.raises(PermissionBoundaryError):
            wi.authenticate(svc, family, handle)
    with pytest.raises(PermissionBoundaryError):
        wi.join(svc, "gpt", invite_code=invite)
    with svc.db.read_tx() as c:
        assert c.execute("SELECT count(*) FROM actors").fetchone()[0] == 2
        assert c.execute("SELECT token_hash FROM actors WHERE actor_id=?", (actor,)).fetchone()[0] == sha256_text(new)
        row = c.execute("SELECT * FROM events WHERE event_type='WORKER_CREDENTIAL_ROTATED'").fetchone()
        assert row["entity_id"] == actor and new not in row["payload_json"]
    newer = wi.rotate_worker_handle(svc.db, actor)
    with pytest.raises(PermissionBoundaryError):
        wi.authenticate(svc, "gpt", new)
    assert wi.authenticate(svc, "gpt", newer) == (actor, old["session_id"])


def test_rotation_keeps_fixed_electorate_and_vote(h):
    svc, ids, work, _ = h
    eid, election = proposed(h)
    choice = election["proposals"][0]["proposal_id"]
    work(0, "cast_topic_vote", election_id=eid, proposal_id=choice, rationale="Original vote")
    recovered = wi.rotate_worker_handle(svc.db, ids[0])
    def call(name, **args):
        return dispatch_tool(svc, name, {**args, "worker_handle": recovered}, actor_id="gpt", auth_token="gpt", session_id="new-transport")
    assert call("get_research_identity")["worker_id"] == ids[0]
    with pytest.raises(PermissionBoundaryError):
        work(0,"get_research_identity")
    with pytest.raises(ConflictError):
        call("cast_topic_vote", election_id=eid, proposal_id="ABSTAIN", rationale="Changed vote")
    assert call("get_team_state")["election"]["electorate"] == election["electorate"]
    recovered_second = wi.rotate_worker_handle(svc.db, ids[2])
    result = dispatch_tool(svc, "cast_topic_vote", {"worker_handle":recovered_second,"election_id":eid,"proposal_id":choice,"rationale":"Independent vote"}, actor_id="gpt",auth_token="gpt",session_id="another-new-transport")
    assert result["status"] == "VOTING"  # Same-family votes cannot finalize consensus.
    assert work(1,"cast_topic_vote",election_id=eid,proposal_id=choice,rationale="Cross-family vote")["status"] == "SELECTED"
