import pytest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from provision_verifier_key import provision
from math_hub.db import HubDatabase
from math_hub.service import ResearchHubService
from math_hub import finalization as f, research_cycle as r
from math_hub.models import ConflictError, PermissionBoundaryError, CertificationError
from math_hub.verifier import TrustedLeanVerifier, default_lean_runner

def test_real_finalization_chain(tmp_path,monkeypatch):
    monkeypatch.delenv("MATH_HUB_REQUIRE_NOVELTY",raising=False)
    provision(tmp_path)
    db=HubDatabase(tmp_path/"test.db")
    svc=ResearchHubService(db,verifier_secret=b"test")
    for who in ("gpt-11111111111111111111111111111111","neon-22222222222222222222222222222222","gpt-33333333333333333333333333333333","human","trusted-lean4-verifier"):
        svc.register_actor(actor_id=who,display_name=who,role="HUMAN" if who=="human" else ("TRUSTED_VERIFIER" if who=="trusted-lean4-verifier" else "AI"),auth_token=who+"-key")
    p=svc.register_problem(title="True",original_statement="True",source_ref="test",actor_id="gpt-11111111111111111111111111111111",session_id="s",idempotency_key="p")["problem_id"]
    def as_(who): return {"actor_id":who,"session_id":"s"}
    c=svc.propose_claim(problem_id=p,title="True",statement="True",math_result_kind="PROOF_CANDIDATE",**as_("gpt-11111111111111111111111111111111"))["claim_id"]
    a=svc.commit_result(problem_id=p,claim_id=c,kind="proof",title="proof",content="Trivial",**as_("gpt-11111111111111111111111111111111"))["artifact_id"]
    target={"claim_id":c,"artifact_id":a}
    h=r.get_lane_target(svc,**target)["target_hash"]
    rv=r.record_lane_review(svc,**target,expected_target_hash=h,verdict="ALIGNED",checks={k:"independently checked" for k in r.CHECKS},**as_("neon-22222222222222222222222222222222"))
    archive=r.archive_research(svc,**target,expected_target_hash=h,review_id=rv["review_id"],disposition="PROOF_CANDIDATE",**as_("gpt-11111111111111111111111111111111"))["archive_id"]
    q=f.get_finalization_target(svc,archive)
    assert q["status"]=="WAITING_LANE_AUDIT"
    audit={"archive_id":archive,"expected_target_hash":h,"expected_review_hash":q["review_hash"],"verdict":"PASS","checks":{k:"independently checked" for k in f.AUDIT_CHECKS}}
    with pytest.raises(PermissionBoundaryError): f.record_lane_audit(svc,**audit,**as_("neon-22222222222222222222222222222222"))
    with pytest.raises(PermissionBoundaryError): f.record_lane_audit(svc,**audit,**as_("gpt-11111111111111111111111111111111"))
    with pytest.raises(CertificationError): svc.approve_publication(problem_id=p,human_actor_id="human")
    original_audit=f.record_lane_audit(svc,**audit,**as_("gpt-33333333333333333333333333333333"))
    assert f.record_lane_audit(svc,**audit,**as_("gpt-33333333333333333333333333333333"))==original_audit
    with pytest.raises(ConflictError): f.record_lane_audit(svc,**{**audit,"verdict":"REJECT"},**as_("gpt-33333333333333333333333333333333"))
    fc=svc.propose_claim(problem_id=p,title="Formal True",statement="True",formal_statement="theorem t : True",math_result_kind="PROOF_CANDIDATE",**as_("gpt-11111111111111111111111111111111"))["claim_id"]
    fa=svc.commit_result(problem_id=p,claim_id=fc,kind="lean_proof",title="Lean",content="theorem t : True := trivial",**as_("gpt-11111111111111111111111111111111"))["artifact_id"]
    fh=r.get_lane_target(svc,fc,fa)["target_hash"]
    attempt=f.submit_formalization(svc,archive_id=archive,expected_target_hash=h,formal_claim_id=fc,formal_artifact_id=fa,expected_formal_hash=fh,**as_("gpt-11111111111111111111111111111111"))["attempt_id"]
    assert f.get_finalization_target(svc,archive)["attempts"][0]["status"]=="WAITING_TRUSTED_VERIFICATION"
    job=svc.request_verification(problem_id=p,claim_id=fc,artifact_id=fa,target_declaration="t",**as_("gpt-11111111111111111111111111111111"))
    v=TrustedLeanVerifier(db,secret=b"test").process_next_job()
    assert v["verdict"]=="FORMAL_VERIFIED",v
    assert v["policy_version"]==4
    q=f.get_finalization_target(svc,archive)["attempts"][0]
    assert q["status"]=="WAITING_SEMANTIC_ALIGNMENT"
    with db.write_tx() as conn:
        conn.execute("UPDATE verification_evidence SET signature_hmac=? WHERE evidence_id=?",("00"*64,v["evidence_id"]))
    assert f.get_finalization_target(svc,archive)["attempts"][0]["status"]=="VERIFICATION_RETRY_REQUIRED"
    with db.write_tx() as conn:
        conn.execute("UPDATE verification_evidence SET signature_hmac=? WHERE evidence_id=?",(v["signature_hmac"],v["evidence_id"]))

    align={"attempt_id":attempt,"evidence_id":q["evidence_id"],"expected_binding_hash":q["binding_hash"],"verdict":"PASS","checks":{k:"independently checked" for k in f.ALIGNMENT_CHECKS}}
    with pytest.raises(PermissionBoundaryError): f.record_formal_alignment(svc,**align,**as_("gpt-11111111111111111111111111111111"))
    assert f.record_formal_alignment(svc,**align,**as_("neon-22222222222222222222222222222222"))["status"]=="WAITING_SEMANTIC_ALIGNMENT"
    assert f.record_formal_alignment(svc,**align,**as_("gpt-"+"3"*32))["status"]=="FORMALLY_CERTIFIED"
    assert f.record_formal_alignment(svc,**align,**as_("neon-22222222222222222222222222222222"))["status"]=="FORMALLY_CERTIFIED"
    with pytest.raises(ConflictError): f.record_formal_alignment(svc,**{**align,"verdict":"REJECT"},**as_("neon-22222222222222222222222222222222"))
    svc.certify_alignment(claim_id=fc,expected_claim_version=1,alignment_status="SUFFICIENT",notes="Exact True",human_actor_id="human")
    assert svc.mark_problem_solved(problem_id=p,claim_id=fc,human_actor_id="human")["solved_claim_id"]==fc
    with pytest.raises(CertificationError):
        svc.approve_publication(problem_id=p,human_actor_id="human",attempt_id=attempt,expected_binding_hash="wrong")
    svc.approve_publication(problem_id=p,human_actor_id="human",attempt_id=attempt,expected_binding_hash=q["binding_hash"])
    assert svc.attempt_external_publish(problem_id=p,actor_id="human")["binding_hash"]==q["binding_hash"]
    skeptic="neon-"+"4"*32
    svc.register_actor(actor_id=skeptic,display_name="skeptic",role="AI",auth_token="skeptic")
    rejected=f.record_formal_alignment(svc,**{**align,"verdict":"REJECT"},**as_(skeptic))
    assert rejected["status"]=="ALIGNMENT_REJECTED"
    selected=f.get_finalization_target(svc,archive,attempt_id=attempt)["selected_attempt"]
    assert selected["status"]=="ALIGNMENT_REJECTED"
    assert any(row["verdict"]=="REJECT" for row in selected["alignment_reviews"])
    with db.read_tx() as conn:
        with pytest.raises(CertificationError): f.require_certification(svc,conn,p,fc)
    assert f.record_formal_alignment(svc,**{**align,"verdict":"REJECT"},**as_(skeptic))==rejected
    with db.read_tx() as conn:
        assert conn.execute("SELECT count(*) FROM formal_alignment_reviews WHERE verdict='REJECT'").fetchone()[0]==1
    assert svc.read_state(p)["problem"]["solved_claim_id"] is None
    with pytest.raises(PermissionBoundaryError): svc.attempt_external_publish(problem_id=p,actor_id="human")
    f.record_lane_audit(svc,**{**audit,"verdict":"REJECT"},**as_(skeptic))
    assert f.get_finalization_target(svc,archive)["status"]=="BLOCKED_OR_STALE"
    assert svc.read_state(p)["problem"]["solved_claim_id"] is None
    with pytest.raises(PermissionBoundaryError): svc.attempt_external_publish(problem_id=p,actor_id="human")
    svc.update_claim(claim_id=c,expected_version=1,statement="Changed",**as_("gpt-11111111111111111111111111111111"))
    assert f.get_finalization_target(svc,archive)["status"]=="BLOCKED_OR_STALE"
    with pytest.raises(PermissionBoundaryError): svc.attempt_external_publish(problem_id=p,actor_id="human")
    assert svc.read_state(p)["problem"]["solved_claim_id"] is None

def test_unused_sorry_denied():
    result=default_lean_runner("theorem unused : False := by sorry\ntheorem t : True := trivial","t",formal_statement="theorem t : True")
    assert result.exit_code != 0 and "sorry" in result.stderr


def test_unused_axiom_denied():
    result=default_lean_runner("axiom bad : False\ntheorem t : True := trivial","t",formal_statement="theorem t : True")
    assert result.exit_code != 0 and "axiom" in result.stderr
