import pytest
from math_hub import finalization,team,adversarial,attachments
from math_hub.db import HubDatabase
from math_hub.models import ConflictError,PermissionBoundaryError
from math_hub.mcp_server import dispatch_tool,tool_catalog
from math_hub.verifier import _mask_comments,default_lean_runner
from test_team_audit import h,elect
from datetime import datetime,timezone,timedelta

def test_result_kind_guard():
    for kind in ("CONDITIONAL","COMPUTATIONAL_EXPERIMENT","UNDECIDED"):
        with pytest.raises(ConflictError):
            finalization._require_result_kind({"claim":{"math_result_kind":"PROOF_CANDIDATE"}},{"claim":{"math_result_kind":kind}})
    with pytest.raises(ConflictError):
        finalization._require_result_kind({"claim":{"math_result_kind":"COUNTEREXAMPLE_CANDIDATE"}},{"claim":{"math_result_kind":"PROOF_CANDIDATE"}})

def test_team_budget_no_longer_blocks_research(h):
    svc,ids,work,old=h
    with svc.db.write_tx() as c:
        c.execute("UPDATE problems SET budget_spent=budget_limit WHERE problem_id=?",(old,))
    _,p=elect(h,"DISCOVERY")
    assert p==old
    assert work(0,"next_research_problem")["action"]=="RESEARCH"
    with pytest.raises(ConflictError,match="Archive reviewed progress first"):
        work(0,"request_team_review",problem_id=p,reason="Legacy budget no longer gates research.")
    lease=work(0,"reserve_work",problem_id=p,work_key="over-limit",budget_amount=2.0)
    assert lease["budget_reserved"]==2.0

def test_dynamic_schema_and_required_worker(h,monkeypatch):
    svc,ids,work,old=h
    monkeypatch.delenv("MATH_HUB_REQUIRE_WORKER",raising=False)
    schema=next(t for t in tool_catalog() if t["name"]=="next_research_problem")
    assert "worker_handle" in schema["inputSchema"]["required"]
    with pytest.raises(PermissionBoundaryError):
        dispatch_tool(svc,"next_research_problem",{},actor_id="gpt",auth_token="gpt",session_id="other")

def test_read_snapshot(tmp_path):
    db=HubDatabase(tmp_path/"snapshot.db")
    with db.read_tx() as c:
        assert c.execute("SELECT count(*) FROM actors").fetchone()[0]==0
        with db.write_tx() as w:
            w.execute("INSERT INTO actors VALUES ('a','a','AI','x','now')")
        assert c.execute("SELECT count(*) FROM actors").fetchone()[0]==0
    with db.read_tx() as c:assert c.execute("SELECT count(*) FROM actors").fetchone()[0]==1

def test_source_aliases():
    assert adversarial._source_key("https://arxiv.org/abs/2401.12345v2")==adversarial._source_key("http://export.arxiv.org/pdf/2401.12345v1.pdf")

def test_lean_comments_and_notation():
    assert "sorry" not in _mask_comments("-- sorry\n/- axiom /- sorry -/ -/ theorem t : True := trivial")
    proof="import Mathlib.Data.Finset.Card\nopen scoped Finset\n-- sorry is forbidden, but this is a comment\ntheorem ct (n : Nat) : #({n} : Finset Nat) = 1 := by simp"
    r=default_lean_runner(proof,"ct",formal_statement="theorem ct (m : Nat) : #({m} : Finset Nat) = 1")
    assert r.exit_code==0,r

def test_expired_budget_is_reaped(h):
    svc,ids,work,old=h
    _,pid=elect(h,"DISCOVERY")
    with svc.db.read_tx() as c:
        budget=c.execute("SELECT budget_limit FROM problems WHERE problem_id=?",(pid,)).fetchone()[0]
    lease=work(0,"reserve_work",problem_id=pid,work_key="crashed",budget_amount=budget)
    with svc.db.write_tx() as c:
        c.execute("UPDATE work_leases SET expires_at=? WHERE lease_id=?",((datetime.now(timezone.utc)-timedelta(seconds=1)).isoformat(),lease["lease_id"]))
    assert work(1,"next_research_problem")["action"]=="RESEARCH"
    with svc.db.read_tx() as c:
        assert c.execute("SELECT budget_reserved FROM problems WHERE problem_id=?",(pid,)).fetchone()[0]==0

def test_survey_consumed_between_proposal_and_vote(h):
    from test_team_audit import RATIONALE,SOURCE
    from test_discovery import survey_candidates
    svc,ids,work,old=h
    work(0,"next_research_problem")
    e=team.get_team_state(svc)["election"]
    di=ids.index(e["discovery_actor"]);ai=ids.index(e["audit_actor"])
    candidates=survey_candidates()
    survey=work(di,"record_discovery_survey",candidates=candidates,selected_index=0,rationale="The selected problem has more mathematical value than the other candidates and a promising independent route.",idempotency_key="race-survey")
    eid=e["election_id"]
    work(di,"submit_topic_proposal",election_id=eid,mode="DISCOVERY",candidate={"survey_id":survey["survey_id"]},rationale=RATIONALE)
    work(ai,"submit_topic_proposal",election_id=eid,mode="ADVERSARIAL_AUDIT",candidate=SOURCE,rationale=RATIONALE)
    pid=work(di,"register_problem",title=candidates[0]["title"],original_statement=candidates[0]["statement"],source_ref=candidates[0]["source_url"],discovery_survey_id=survey["survey_id"],idempotency_key="consumed")["problem_id"]
    e=team.get_team_state(svc)["election"]
    winner=next(x["proposal_id"] for x in e["proposals"] if x["mode"]=="DISCOVERY")
    work(0,"cast_topic_vote",election_id=eid,proposal_id=winner,rationale="Value")
    assert work(1,"cast_topic_vote",election_id=eid,proposal_id=winner,rationale="Value")["problem_id"]==pid

def test_split_vote_runoff(h):
    from test_team_audit import proposed
    svc,ids,work,old=h
    eid,e=proposed(h)
    choices=[x["proposal_id"] for x in e["proposals"]]
    work(0,"cast_topic_vote",election_id=eid,proposal_id=choices[0],rationale="First route")
    work(1,"cast_topic_vote",election_id=eid,proposal_id=choices[1],rationale="Second route")
    result=work(2,"cast_topic_vote",election_id=eid,proposal_id="ABSTAIN",rationale="Need discussion")
    assert result["status"]=="EXPIRED"
    work(0,"next_research_problem")
    rematch=team.get_team_state(svc)["election"]
    assert rematch["status"]=="VOTING"
    assert rematch["round_no"]==e["round_no"]+1
    assert {x["proposal_hash"] for x in rematch["proposals"]}=={x["proposal_hash"] for x in e["proposals"]}
    assert rematch["vote_count"]==0


def test_model_family_gate():
    g1="gpt-"+"1"*32
    g2="gpt-"+"2"*32
    g3="gpt-"+"3"*32
    n1="neon-"+"4"*32
    assert not finalization._mixed_review({"author_actor_id":g1,"reviewer_actor_id":g2},g3)
    assert finalization._mixed_review({"author_actor_id":g1,"reviewer_actor_id":g2},n1)
