from datetime import datetime, timezone, timedelta
import pytest
from math_hub import finalization as f, research_cycle as r, research_governance as g, scheduling as s, team, another
from math_hub.db import HubDatabase, canonical_json
from math_hub.models import ConflictError
from math_hub.service import ResearchHubService

IDS=["gpt-"+"1"*32,"neon-"+"2"*32,"gpt-"+"3"*32,"neon-"+"4"*32,"gpt-"+"5"*32]
def as_(i): return {"actor_id":IDS[i],"session_id":"test"}

@pytest.fixture
def hub(tmp_path,monkeypatch):
    monkeypatch.delenv("MATH_HUB_TEAM_MODE",raising=False)
    monkeypatch.delenv("MATH_HUB_REQUIRE_NOVELTY",raising=False)
    svc=ResearchHubService(HubDatabase(tmp_path/"isolated.db"),verifier_secret=b"test")
    for a in IDS: svc.register_actor(actor_id=a,display_name=a,role="AI",auth_token=a)
    monkeypatch.setattr(team,"active",lambda conn,at:IDS)
    return svc

def archive(svc,n,audit=True):
    p=svc.register_problem(title=f"True {n}",original_statement="True",source_ref="test",**as_(0),idempotency_key=f"p{n}")["problem_id"]
    c=svc.propose_claim(problem_id=p,title="True",statement="True",math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    a=svc.commit_result(problem_id=p,claim_id=c,kind="proof",title="proof",content="True by trivial",**as_(0))["artifact_id"]
    target={"claim_id":c,"artifact_id":a}
    h=r.get_lane_target(svc,**target)["target_hash"]
    rv=r.record_lane_review(svc,**target,expected_target_hash=h,verdict="ALIGNED",checks={k:"checked" for k in r.CHECKS},**as_(1))
    ar=r.archive_research(svc,**target,expected_target_hash=h,review_id=rv["review_id"],disposition="PROOF_CANDIDATE",**as_(0))
    aid=ar["archive_id"]
    if audit:
        q=f.get_finalization_target(svc,aid)
        f.record_lane_audit(svc,archive_id=aid,expected_target_hash=h,expected_review_hash=q["review_hash"],verdict="PASS",checks={k:"checked" for k in f.AUDIT_CHECKS},**as_(2))
    return p,aid,ar["round_id"]

def assign(svc,i,at=None):
    with svc.db.write_tx() as conn: return s.finalization_assignment(svc,conn,IDS[i],at or datetime.now(timezone.utc))

def test_primary_capacity_sticky_and_distinct(hub,monkeypatch):
    a=[archive(hub,i) for i in range(5)]
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    with hub.db.write_tx() as conn: conn.execute("UPDATE research_rounds SET decision='ARCHIVE' WHERE decision='PENDING'")
    monkeypatch.setattr(team,"dispatch",lambda *args:{"action":"RESEARCH","problem_id":a[0][0]})
    first=r.next_research_problem(hub,**as_(0))
    second=r.next_research_problem(hub,**as_(1))
    assert first["action"]==second["action"]=="FORMALIZE_OR_RETRY"
    assert first["archive_id"]==a[0][1] and second["archive_id"]==a[1][1]
    assert first["finalization_capacity"]==2
    assert r.next_research_problem(hub,**as_(0))["archive_id"]==first["archive_id"]
    assert r.next_research_problem(hub,**as_(2))["action"]=="RESEARCH"
    with hub.db.read_tx() as conn:
        assert not conn.execute("SELECT 1 FROM research_dispatch WHERE actor_id IN (?,?)",(IDS[0],IDS[1])).fetchone()
        assert conn.execute("SELECT problem_id FROM research_dispatch WHERE actor_id=?",(IDS[2],)).fetchone()[0]==a[0][0]
    # Reconnect and expiry: same stage moves to a different eligible worker.
    recreated=ResearchHubService(HubDatabase(hub.db.db_path),verifier_secret=b"test")
    assert assign(recreated,0)["archive_id"]==a[0][1]
    with hub.db.write_tx() as conn: conn.execute("UPDATE finalization_dispatch SET expires_at='2000-01-01T00:00:00+00:00' WHERE actor_id=?",(IDS[0],))
    assert assign(hub,2)["archive_id"]==a[0][1]

def test_audit_independence_and_async_verifier(hub,monkeypatch):
    p,aid,_=archive(hub,1,audit=False)
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    assert assign(hub,0) is None and assign(hub,1) is None
    assert assign(hub,2)["action"]=="LANE_REAUDIT"
    q=f.get_finalization_target(hub,aid)
    f.record_lane_audit(hub,archive_id=aid,expected_target_hash=q["target_hash"],expected_review_hash=q["review_hash"],verdict="PASS",checks={k:"checked" for k in f.AUDIT_CHECKS},**as_(2))
    assert assign(hub,0)["action"]=="FORMALIZE_OR_RETRY"
    c=hub.propose_claim(problem_id=p,title="Lean True",statement="True",formal_statement="theorem t : True",math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    a=hub.commit_result(problem_id=p,claim_id=c,kind="lean_proof",title="Lean",content="theorem t : True := trivial",**as_(0))["artifact_id"]
    f.submit_formalization(hub,archive_id=aid,expected_target_hash=q["target_hash"],formal_claim_id=c,formal_artifact_id=a,expected_formal_hash=r.get_lane_target(hub,c,a)["target_hash"],**as_(0))
    assert assign(hub,1)["action"]=="REQUEST_TRUSTED_VERIFICATION"
    hub.request_verification(problem_id=p,claim_id=c,artifact_id=a,target_declaration="t",**as_(1))
    assert assign(hub,1) is None
    with hub.db.read_tx() as conn: assert conn.execute("SELECT count(*) FROM finalization_dispatch").fetchone()[0]==0

def test_concurrent_claims_and_small_queue_capacity(hub,monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    archive(hub,1); archive(hub,2)
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    with ThreadPoolExecutor(max_workers=5) as pool: results=list(pool.map(lambda i:assign(hub,i),range(5)))
    assert sum(x is not None for x in results)==1
    assert next(x for x in results if x)["finalization_capacity"]==1

def test_ready_lean_backlog_precedes_more_lane_audits(hub,monkeypatch):
    archive(hub,0,audit=False)
    _,a1,_=archive(hub,1); _,a2,_=archive(hub,2)
    archive(hub,3); archive(hub,4)
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    assert assign(hub,2)["archive_id"]==a1
    assert assign(hub,3)["archive_id"]==a2

def test_documented_formalization_block_reassigns(hub,monkeypatch):
    p,aid,_=archive(hub,1)
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    assert assign(hub,0)["archive_id"]==aid
    a=hub.commit_result(problem_id=p,kind="note",title="Lean obstacle",content="Missing exact lemma; actual attempt.",**as_(0))["artifact_id"]
    another.record_strategy_outcome(hub,artifact_id=a,strategy="formalization",outcome="INCONCLUSIVE",findings="Type mismatch",limitations="Not a mathematical refutation",transferable="Try a different lemma",idempotency_key="s",**as_(0))
    assert assign(hub,0) is None
    assert assign(hub,1)["archive_id"]==aid

def _open_team_round(hub,monkeypatch):
    p,aid,old=archive(hub,1)
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    now=datetime.now(timezone.utc)
    with hub.db.write_tx() as c:
        c.execute("UPDATE research_rounds SET decision='CONTINUE' WHERE round_id=?",(old,))
        c.execute("INSERT INTO team_elections VALUES (?,?,?,?,?,?,?,?,?,?,?)",("e",1,canonical_json(IDS),IDS[0],IDS[1],now.isoformat(),(now+timedelta(minutes=20)).isoformat(),"SELECTED",None,p,now.isoformat()))
        rr=g.open_round(hub,c,p,aid,IDS[0],"s")
    return p,rr["round_id"]

REASON={k:"A substantial concrete route and its constraints: "+k for k in ("remaining_question","promising_route","expected_mathematical_value","difference_from_failed_routes")}
def _vote(hub,rid,i,vote):
    return g.cast_research_vote(hub,round_id=rid,vote=vote,reason=REASON,**as_(i))

def test_late_dissent_has_bounded_extra_route_then_independent_vote(hub,monkeypatch):
    p,rid=_open_team_round(hub,monkeypatch)
    with hub.db.write_tx() as c:
        c.execute("UPDATE problems SET budget_spent=budget_limit+10 WHERE problem_id=?",(p,))
    for i in range(4): assert _vote(hub,rid,i,"ARCHIVE")["decision"]=="PENDING"
    result=_vote(hub,rid,4,"CONTINUE")
    assert result["decision"]=="TIE_CONTINUE" and result["closure_reconsideration"]["actor_id"]==IDS[4]
    assert r.next_research_problem(hub,**as_(4))["action"]=="CLOSURE_RECONSIDERATION"
    with pytest.raises(ConflictError): team.request_team_review(hub,problem_id=p,reason="too early",**as_(0))
    a=hub.commit_result(problem_id=p,kind="note",title="Alternative route",content="A new actual test reaches a precise obstruction.",**as_(4))["artifact_id"]
    another.record_strategy_outcome(hub,artifact_id=a,strategy="Alternative",outcome="FAILED",findings="Obstruction",limitations="Scoped",transferable="None",idempotency_key="new",**as_(4))
    assert r.next_research_problem(hub,**as_(4))["action"]=="CLOSURE_REVIEW_READY"
    fresh=team.request_team_review(hub,problem_id=p,reason="Consider actual attempt",**as_(4))["round_id"]
    for i in range(4): assert _vote(hub,fresh,i,"ARCHIVE")["decision"]=="PENDING"
    assert _vote(hub,fresh,4,"CONTINUE")["decision"]=="ARCHIVE"

def test_no_provenance_and_expiry_do_not_auto_close(hub,monkeypatch):
    p,rid=_open_team_round(hub,monkeypatch)
    for i in range(5): result=_vote(hub,rid,i,"ARCHIVE")
    assert result["decision"]=="TIE_CONTINUE" and result["closure_reconsideration"]["reason"]=="MISSING_STRATEGY_RECORD"
    with hub.db.write_tx() as c: c.execute("UPDATE closure_reconsiderations SET deadline='2000-01-01T00:00:00+00:00'")
    assert g.get_research_vote(hub,p)["decision"]=="TIE_CONTINUE"
    assert r.next_research_problem(hub,**as_(1))["action"]=="CLOSURE_REVIEW_READY"
    fresh=team.request_team_review(hub,problem_id=p,reason="Fresh vote after opportunity",**as_(0))["round_id"]
    for i in range(5): result=_vote(hub,fresh,i,"ARCHIVE")
    assert result["decision"]=="ARCHIVE"

@pytest.mark.parametrize("phase,expected",[("PROPOSING","TEAM_PROPOSE"),("VOTING","TEAM_VOTE")])
def test_topic_obligation_preempts_sticky_finalization(hub,monkeypatch,phase,expected):
    _,aid,_=archive(hub,1)
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    assert assign(hub,0)["archive_id"]==aid
    now=datetime.now(timezone.utc)
    with hub.db.write_tx() as c:
        c.execute("UPDATE research_rounds SET decision='ARCHIVE' WHERE decision='PENDING'")
        c.execute("INSERT INTO team_elections VALUES (?,?,?,?,?,?,?,?,?,?,?)",("e",1,canonical_json(IDS),IDS[0],IDS[1],now.isoformat(),(now+timedelta(minutes=20)).isoformat(),phase,None,None,None))
    assert r.next_research_problem(hub,**as_(0))["action"]==expected
    with hub.db.read_tx() as c: assert c.execute("SELECT archive_id FROM finalization_dispatch WHERE actor_id=?",(IDS[0],)).fetchone()[0]==aid

def test_lane_review_preempts_finalization(hub,monkeypatch):
    _,aid,_=archive(hub,1)
    p=hub.register_problem(title="Review test",original_statement="True",source_ref="test",**as_(1),idempotency_key="review")["problem_id"]
    c=hub.propose_claim(problem_id=p,title="True",statement="True",math_result_kind="PROOF_CANDIDATE",**as_(1))["claim_id"]
    a=hub.commit_result(problem_id=p,claim_id=c,kind="proof",title="proof",content="True",**as_(1))["artifact_id"]
    r.request_lane_review(hub,claim_id=c,artifact_id=a,expected_target_hash=r.get_lane_target(hub,c,a)["target_hash"],disposition="PROOF_CANDIDATE",**as_(1))
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    with hub.db.write_tx() as conn: conn.execute("UPDATE research_rounds SET decision='ARCHIVE' WHERE decision='PENDING'")
    assert assign(hub,0)["archive_id"]==aid
    assert r.next_research_problem(hub,**as_(0))["action"]=="REVIEW"

def test_solved_topic_does_not_get_stuck_in_reconsideration(hub,monkeypatch):
    p,rid=_open_team_round(hub,monkeypatch)
    for i in range(4): _vote(hub,rid,i,"ARCHIVE")
    result=_vote(hub,rid,4,"CONTINUE")
    assert result["decision"]=="TIE_CONTINUE"
    with hub.db.write_tx() as c:
        claim=c.execute("SELECT claim_id FROM claims WHERE problem_id=?",(p,)).fetchone()[0]
        # Simulate the already-completed human certification transition only.
        c.execute("UPDATE problems SET solved_claim_id=?,solved_claim_version=1 WHERE problem_id=?",(claim,p))
        assert s.closure_assignment(c,p,IDS[4],datetime.now(timezone.utc)) is None
    r.next_research_problem(hub,**as_(4))
    with hub.db.read_tx() as c: assert team.latest(c)["round_no"]==2

@pytest.mark.parametrize("status",["DONE","RUNNING"])
def test_pre_submission_verification_does_not_mask_recovery(hub,monkeypatch,status):
    p,aid,_=archive(hub,1)
    q=f.get_finalization_target(hub,aid)
    c=hub.propose_claim(problem_id=p,title="Lean True",statement="True",formal_statement="theorem t : True",math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    a=hub.commit_result(problem_id=p,claim_id=c,kind="lean_proof",title="Lean",content="theorem t : True := trivial",**as_(0))["artifact_id"]
    job=hub.request_verification(problem_id=p,claim_id=c,artifact_id=a,target_declaration="t",**as_(0))
    with hub.db.write_tx() as conn: conn.execute("UPDATE verification_jobs SET status=?,created_at='2000-01-01T00:00:00+00:00' WHERE job_id=?",(status,job["job_id"]))
    f.submit_formalization(hub,archive_id=aid,expected_target_hash=q["target_hash"],formal_claim_id=c,formal_artifact_id=a,expected_formal_hash=r.get_lane_target(hub,c,a)["target_hash"],**as_(0))
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    assert assign(hub,1)["action"]=="REQUEST_TRUSTED_VERIFICATION"

def test_reconsideration_assignment_not_biased_to_gpt(hub,monkeypatch):
    p,rid=_open_team_round(hub,monkeypatch)
    # First dissent is Neon; the lexicographic family prefix must not override it.
    for i in (1,0): _vote(hub,rid,i,"CONTINUE")
    for i in (2,3,4): result=_vote(hub,rid,i,"ARCHIVE")
    assert result["closure_reconsideration"]["actor_id"]==IDS[1]
