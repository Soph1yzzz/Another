import pytest
from datetime import datetime,timezone,timedelta
from math_hub import team,adversarial as audit,research_cycle as cycle,research_governance as gov,finalization as fin
from math_hub.db import HubDatabase
from math_hub.service import ResearchHubService
from math_hub.models import ConflictError,PermissionBoundaryError,CertificationError
from math_hub.mcp_server import dispatch_tool
from math_hub.verifier import TrustedLeanVerifier
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from provision_verifier_key import provision

def as_(a):return {"actor_id":a,"session_id":"test"}
RATIONALE={k:"Substantive and worthwhile research for "+k for k in ("curiosity","mathematical_value","route","uncertainty")}
SOURCE={"title":"Test theorem (synthetic source)","statement":"Every natural number equals zero.","source_url":"https://example.org/synthetic-proof-v1","source_version":"v1","locator":"Theorem 1, p. 1","proof_text":"Every natural number equals zero. Assume arbitrary n. Incorrectly infer n=0.","scope":"Natural numbers","assumptions":[],"field":"NUMBER_THEORY"}
DETAILS={"locator":"Theorem 1, p. 1","exact_excerpt":"Every natural number equals zero.","reasoning":"Instantiate n=1","counterexample_or_evidence":"1 is a natural number and 1 != 0","hypotheses_and_scope":"All natural numbers, no extra hypothesis","limitations":"Synthetic test only","proof_fidelity":"Refutes statement, not an assessment of all proof steps."}

@pytest.fixture
def h(tmp_path,monkeypatch):
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    monkeypatch.delenv("MATH_HUB_REQUIRE_NOVELTY",raising=False)
    monkeypatch.delenv("MATH_HUB_REQUIRE_DISCOVERY_SURVEY",raising=False)
    provision(tmp_path)
    svc=ResearchHubService(HubDatabase(tmp_path/"team.db"),verifier_secret=b"test")
    for family in ("gpt","neon"):
        svc.register_actor(actor_id=family,display_name=family,role="AI",auth_token=family)
    svc.register_actor(actor_id="human",display_name="human",role="HUMAN",auth_token="human")
    def call(f,n,**args):return dispatch_tool(svc,n,args,actor_id=f,auth_token=f,session_id=(__import__("uuid").uuid4().hex if n=="join_research" else args.get("worker_handle","anonymous")))
    from math_hub.worker_identity import issue_invite
    ws=[call(f,"join_research",invite_code=issue_invite(svc.db,f)) for f in ("gpt","neon","gpt")]
    ids=[w["worker_id"] for w in ws]
    def work(i,n,**args):return call(ws[i]["model_family"],n,worker_handle=ws[i]["worker_handle"],**args)
    p=work(0,"register_problem",title="old",original_statement="old open statement",source_ref="test",idempotency_key="old")["problem_id"]
    # Roster has settled. All three authenticated workers have reported presence.
    with svc.db.write_tx() as c:
        for a in ids:team.presence(c,a,datetime.now(timezone.utc)-timedelta(seconds=60))
    return svc,ids,work,p

def proposed(h):
    svc,ids,work,p=h
    work(0,"next_research_problem")
    e=work(0,"get_team_state")["election"]
    assert set(e["electorate"])==set(ids)
    d=ids.index(e["discovery_actor"]);a=ids.index(e["audit_actor"])
    eid=e["election_id"]
    with pytest.raises(PermissionBoundaryError):work(a,"submit_topic_proposal",election_id=eid,mode="DISCOVERY",candidate={"problem_id":p},rationale=RATIONALE)
    work(d,"submit_topic_proposal",election_id=eid,mode="DISCOVERY",candidate={"problem_id":p},rationale=RATIONALE)
    state=work(a,"submit_topic_proposal",election_id=eid,mode="ADVERSARIAL_AUDIT",candidate=SOURCE,rationale=RATIONALE)
    assert state["status"]=="VOTING"
    return eid,state

def elect(h,mode):
    svc,ids,work,p=h
    eid,e=proposed(h)
    winner=next(p["proposal_id"] for p in e["proposals"] if p["mode"]==mode)
    s=work(0,"cast_topic_vote",election_id=eid,proposal_id=winner,rationale="valuable")
    assert s["status"]=="VOTING"
    with pytest.raises(ConflictError):work(0,"cast_topic_vote",election_id=eid,proposal_id="ABSTAIN",rationale="changed")
    s=work(1,"cast_topic_vote",election_id=eid,proposal_id=winner,rationale="valuable")
    assert s["status"]=="SELECTED"
    return eid,s["problem_id"]

def test_team_election_and_message(h):
    svc,ids,work,p=h
    eid,pid=elect(h,"DISCOVERY")
    assert pid==p
    assert all(work(i,"next_research_problem")["problem_id"]==p for i in range(3))
    m=work(0,"send_team_message",election_id=eid,kind="QUESTION",body="Can you check the boundary?",idempotency_key="m")
    assert m["recipient_count"]==2
    assert work(1,"next_research_problem")["action"]=="TEAM_INBOX"
    work(1,"send_team_message",election_id=eid,kind="RESPONSE",body="Yes, checking now.",reply_to=m["message_id"],idempotency_key="answer")
    assert len(work(2,"list_team_messages",election_id=eid))==2
    with pytest.raises(PermissionBoundaryError):work(0,"acknowledge_team_message",message_id=m["message_id"])
    assert work(2,"acknowledge_team_message",message_id=m["message_id"])["acknowledged"]
    # Reopen DB without losing election or discussion.
    svc2=ResearchHubService(HubDatabase(svc.db.db_path),verifier_secret=b"test")
    assert team.get_team_state(svc2)["election"]["problem_id"]==p

def test_no_consensus_and_timeout(h):
    svc,ids,work,p=h
    eid,e=proposed(h)
    work(0,"cast_topic_vote",election_id=eid,proposal_id=e["proposals"][0]["proposal_id"],rationale="vote")
    with svc.db.write_tx() as c:c.execute("UPDATE team_elections SET deadline=? WHERE election_id=?",((datetime.now(timezone.utc)-timedelta(seconds=1)).isoformat(),eid))
    assert work(1,"next_research_problem")["action"]=="TEAM_WAIT"
    assert team.list_topic_proposals(svc,eid)["status"]=="EXPIRED"
    with svc.db.read_tx() as c:assert team.focus(c) is None
    work(1,"next_research_problem")
    assert team.get_team_state(svc)["election"]["status"]=="EXPIRED"
    with svc.db.write_tx() as c:
        c.execute("UPDATE team_closure_cooldown SET until_at='2000-01-01T00:00:00+00:00'")
        for a in ids:team.presence(c,a)
    work(1,"next_research_problem")
    e2=team.get_team_state(svc)["election"]
    assert e2["round_no"]==2 and e2["discovery_actor"]!=e["discovery_actor"]

def test_audit_finding_retry_contract(h):
    svc,ids,work,old=h
    _,pid=elect(h,"ADVERSARIAL_AUDIT")
    source=work(0,"get_audit_target",problem_id=pid)
    cid=work(0,"propose_claim",problem_id=pid,title="Counterexample",statement="n=1",math_result_kind="COUNTEREXAMPLE_CANDIDATE")["claim_id"]
    aid=work(0,"commit_result",problem_id=pid,claim_id=cid,kind="proof",title="Refutation",content="Take n=1.")["artifact_id"]
    args=dict(claim_id=cid,artifact_id=aid,expected_source_hash=source["target_hash"],classification="THEOREM_COUNTEREXAMPLE",details=DETAILS)
    assert work(0,"submit_audit_finding",**args)==work(0,"submit_audit_finding",**args)
    with pytest.raises(ConflictError): work(0,"submit_audit_finding",**{**args,"details":{**DETAILS,"limitations":"Changed"}})

def test_audit_formal_pipeline_and_copy_queue(h):
    svc,ids,work,old=h
    eid,p=elect(h,"ADVERSARIAL_AUDIT")
    s=work(0,"get_audit_target",problem_id=p)
    assert s["source"]==SOURCE
    blind=work(0,"get_audit_target",problem_id=p,blinded=True)
    assert "source_url" not in blind["source"] and blind["target_hash"]==s["target_hash"]
    assert work(0,"get_audit_target",problem_id=p)["source"]==SOURCE
    assert work(0,"read_state",problem_id=p)["problem"]["research_mode"]=="ADVERSARIAL_AUDIT"
    lit=svc.add_literature(problem_id=old,citation="Synthetic proof",url=SOURCE["source_url"],reference_section="Theorem 1",relation_to_problem="Possible dependency",checked_scope="Test",**as_(ids[0]))
    old_before=svc.read_state(old)["problem"].copy()
    c=work(0,"propose_claim",problem_id=p,title="Counterexample",statement="1 is a natural number and not zero",math_result_kind="COUNTEREXAMPLE_CANDIDATE")["claim_id"]
    a=work(0,"commit_result",problem_id=p,claim_id=c,kind="proof",title="Refutation",content="Take n=1.")["artifact_id"]
    t={"claim_id":c,"artifact_id":a};pre=work(0,"get_lane_target",**t)
    with pytest.raises(ConflictError):work(0,"request_lane_review",**t,expected_target_hash=pre["target_hash"],disposition="PROOF_CANDIDATE")
    with pytest.raises(ConflictError):work(0,"submit_audit_finding",**t,expected_source_hash=s["target_hash"],classification="THEOREM_COUNTEREXAMPLE",details={**DETAILS,"exact_excerpt":"not the source"})
    binding=work(0,"submit_audit_finding",**t,expected_source_hash=s["target_hash"],classification="THEOREM_COUNTEREXAMPLE",details=DETAILS)
    assert work(0,"submit_audit_finding",**t,expected_source_hash=s["target_hash"],classification="THEOREM_COUNTEREXAMPLE",details=DETAILS)==binding
    assert binding["target_hash"]!=pre["target_hash"]
    hsh=binding["target_hash"]
    with pytest.raises(ConflictError):work(0,"submit_audit_finding",**t,expected_source_hash=s["target_hash"],classification="PROOF_INVALID",details=DETAILS)
    checks={k:"Independently inspected synthetic example" for k in cycle.CHECKS+audit.AUDIT_CHECKS}
    with pytest.raises(PermissionBoundaryError):work(0,"record_lane_review",**t,expected_target_hash=hsh,verdict="ALIGNED",checks=checks)
    with pytest.raises(ValueError):work(1,"record_lane_review",**t,expected_target_hash=hsh,verdict="ALIGNED",checks={k:"test" for k in cycle.CHECKS})
    rv=work(1,"record_lane_review",**t,expected_target_hash=hsh,verdict="ALIGNED",checks=checks)
    ar=work(0,"archive_research",**t,expected_target_hash=hsh,review_id=rv["review_id"],disposition="PROOF_CANDIDATE")
    aid=ar["archive_id"];q=work(0,"get_finalization_target",archive_id=aid)
    assert q["audit_classification"]=="THEOREM_COUNTEREXAMPLE"
    # One ARCHIVE vote and missing votes cannot end team research.
    rid=ar["round_id"]
    reason={k:"Substantive test" for k in ("remaining_question","promising_route","expected_mathematical_value","difference_from_failed_routes")}
    work(0,"cast_research_vote",round_id=rid,vote="ARCHIVE",reason=reason)
    with svc.db.write_tx() as conn:
        conn.execute("UPDATE research_rounds SET deadline=? WHERE round_id=?",((datetime.now(timezone.utc)-timedelta(seconds=1)).isoformat(),rid))
        r=conn.execute("SELECT * FROM research_rounds WHERE round_id=?",(rid,)).fetchone()
        assert gov.finish(svc,conn,r,datetime.now(timezone.utc))["decision"]=="TIE_CONTINUE"
    auditargs={"archive_id":aid,"expected_target_hash":hsh,"expected_review_hash":q["review_hash"],"verdict":"PASS","checks":{k:"Independent audit of source and classification" for k in q["audit_checks"]}}
    with pytest.raises(PermissionBoundaryError):work(1,"record_lane_audit",**auditargs)
    work(2,"record_lane_audit",**auditargs)
    # No queue before the exact trusted proof.
    assert not work(0,"list_deferred_revalidation")
    fc=work(0,"propose_claim",problem_id=p,title="Formal counterexample",statement="Not all natural numbers equal zero",formal_statement="theorem refute : ¬ (∀ n : Nat, n = 0)",math_result_kind="COUNTEREXAMPLE_CANDIDATE")["claim_id"]
    fa=work(0,"commit_result",problem_id=p,claim_id=fc,kind="lean_proof",title="Lean",content="theorem refute : ¬ (∀ n : Nat, n = 0) := by intro h; exact Nat.one_ne_zero (h 1)")["artifact_id"]
    fh=work(0,"get_lane_target",claim_id=fc,artifact_id=fa)["target_hash"]
    attempt=work(0,"submit_formalization",archive_id=aid,expected_target_hash=hsh,formal_claim_id=fc,formal_artifact_id=fa,expected_formal_hash=fh)["attempt_id"]
    work(0,"request_verification",problem_id=p,claim_id=fc,artifact_id=fa,target_declaration="refute")
    v=TrustedLeanVerifier(svc.db,secret=b"test").process_next_job()
    assert v["verdict"]=="FORMAL_VERIFIED",v
    q=work(0,"get_finalization_target",archive_id=aid); x=q["attempts"][0]
    assert x["status"]=="WAITING_SEMANTIC_ALIGNMENT"
    align={"attempt_id":attempt,"evidence_id":x["evidence_id"],"expected_binding_hash":x["binding_hash"],"verdict":"PASS","checks":{k:"Verified precise source and refutation" for k in q["alignment_checks"]}}
    with pytest.raises(PermissionBoundaryError):work(0,"record_formal_alignment",**align)
    assert work(1,"record_formal_alignment",**align)["status"]=="WAITING_SEMANTIC_ALIGNMENT"
    assert work(2,"record_formal_alignment",**align)["status"]=="FORMALLY_CERTIFIED"
    assert work(0,"list_audit_findings",problem_id=p)[0]["status"]=="AUDIT_FORMALLY_SUPPORTED"
    copy=work(0,"list_deferred_revalidation",problem_id=old)
    assert len(copy)==1 and copy[0]["status"]=="WAITING_EXTERNAL_CONFIRMATION" and copy[0]["current_support"]
    assert svc.read_state(old)["problem"]==old_before
    with pytest.raises(CertificationError):svc.mark_problem_solved(problem_id=p,claim_id=fc,human_actor_id="human")
    with pytest.raises(PermissionBoundaryError):audit.approve_deferred(svc,deferred_id=copy[0]["deferred_id"],expected_snapshot_hash=copy[0]["snapshot_hash"],external_confirmation="test",human_actor_id=ids[0])
    audit.approve_deferred(svc,deferred_id=copy[0]["deferred_id"],expected_snapshot_hash=copy[0]["snapshot_hash"],external_confirmation="Synthetic external test confirmation",human_actor_id="human")
    assert svc.read_state(old)["problem"]==old_before
    # New explicit dependency at the same problem version produces a new immutable advisory copy.
    work(0,"record_audit_dependency",target_hash=s["target_hash"],problem_id=old,lit_id=lit["lit_id"],relation="New documented reference")
    snapshots=work(0,"list_deferred_revalidation",problem_id=old)
    assert len(snapshots)==2 and len({x["snapshot_hash"] for x in snapshots})==2
    assert svc.read_state(old)["problem"]==old_before
    # Reopening old discovery is not required for audited external source; state unchanged.
    assert any(x["status"]=="APPROVED_FOR_REVIEW" for x in work(0,"list_deferred_revalidation",problem_id=old))

def test_no_flaw_not_proof(h):
    svc,ids,work,old=h
    _,p=elect(h,"ADVERSARIAL_AUDIT")
    c=work(0,"propose_claim",problem_id=p,title="No flaw",statement="Exploratory observation",math_result_kind="PROOF_CANDIDATE")["claim_id"]
    a=work(0,"commit_result",problem_id=p,claim_id=c,kind="proof",title="Observed",content="Limited trial")["artifact_id"]
    t={"claim_id":c,"artifact_id":a}
    b=work(0,"submit_audit_finding",**t,expected_source_hash=work(0,"get_audit_target",problem_id=p)["target_hash"],classification="NO_FLAW_FOUND",details=DETAILS)
    with pytest.raises(ConflictError):work(0,"request_lane_review",**t,expected_target_hash=b["target_hash"],disposition="PROOF_CANDIDATE")
    r=work(1,"record_lane_review",**t,expected_target_hash=b["target_hash"],verdict="STALLED",checks={k:"Scoped test" for k in cycle.CHECKS+audit.AUDIT_CHECKS})
    work(0,"archive_research",**t,expected_target_hash=b["target_hash"],review_id=r["review_id"],disposition="STALLED")
    assert work(0,"list_audit_findings",problem_id=p)[0]["status"]=="SCOPED_OBSERVATION_NOT_CERTIFIED"
    assert not work(0,"list_deferred_revalidation")
