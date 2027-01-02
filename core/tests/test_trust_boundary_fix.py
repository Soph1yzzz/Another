import json, uuid, pytest
from math_hub.models import ConflictError, NotFoundError, PermissionBoundaryError
from math_hub import finalization as f, research_cycle as r, v4_migration
from math_hub.db import utc_now, canonical_json
from math_hub.verifier import evidence_payload
from math_hub.trusted_profile import LEAN_VERSION, LEAN_COMMIT, PROFILE_SHA256
from test_v400_d2_audit import hub, as_, _ensure_keys
def _problem(h,title):
    return h.register_problem(title=title,original_statement='Synthetic '+title,source_ref='test:'+title,idempotency_key='p:'+title,**as_(0))['problem_id']
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

def sign(h, j):
    sk = Ed25519PrivateKey.from_private_bytes(_ensure_keys(h).read_bytes())
    with h.db.write_tx() as c:
        job=dict(c.execute("SELECT * FROM verification_jobs WHERE job_id=?", (j,)).fetchone())
        e={k:job[k] for k in ("job_id","claim_id","claim_version","artifact_id","artifact_hash","target_declaration","claim_hash","dependencies_snapshot_json")}
        e.update(evidence_id="ev_"+uuid.uuid4().hex,verdict="FORMAL_VERIFIED",axioms_used_json='["propext"]',unauthorized_axioms_json="[]",toolchain_version=f"Lean (version {LEAN_VERSION}, commit {LEAN_COMMIT}, x86_64-unknown-linux-gnu) profile-sha256={PROFILE_SHA256}",verifier_id="test_verifier",log_excerpt="synthetic fixture, no Lean run",policy_version=4,created_at=utc_now())
        e["signature_hmac"]=sk.sign(evidence_payload(e)).hex()
        c.execute("INSERT INTO verification_evidence ("+",".join(e)+") VALUES ("+",".join("?" for _ in e)+")",tuple(e.values()))
        c.execute("UPDATE verification_jobs SET status='DONE' WHERE job_id=?",(j,))
        c.execute("UPDATE claims SET formal_status='FORMAL_VERIFIED' WHERE claim_id=?",(job["claim_id"],))
    return e["evidence_id"]

def source(h,p,title,stmt,dep=None,formal=None):
    c=h.propose_claim(problem_id=p,title=title,statement=stmt,formal_statement=formal or "",dependencies=dep or [],math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    a=h.commit_result(problem_id=p,claim_id=c,kind="lean_proof" if formal else "proof",title=title,content=formal+" := trivial" if formal else stmt,**as_(0))["artifact_id"]
    t=r.get_lane_target(h,c,a)["target_hash"]
    rv=r.record_lane_review(h,claim_id=c,artifact_id=a,expected_target_hash=t,verdict="ALIGNED",checks={k:"checked" for k in r.CHECKS},**as_(1))
    ar=r.archive_research(h,claim_id=c,artifact_id=a,expected_target_hash=t,review_id=rv["review_id"],disposition="PROOF_CANDIDATE",**as_(0))["archive_id"]
    q=f.get_finalization_target(h,ar)
    f.record_lane_audit(h,archive_id=ar,expected_target_hash=t,expected_review_hash=q["review_hash"],verdict="PASS",checks={k:"checked" for k in f.AUDIT_CHECKS},**as_(2))
    return c,a,ar,t

def formal(h,p,title):
    decl=title
    stmt="theorem "+decl+" : True"
    cl=h.propose_claim(problem_id=p,title=title,statement="True",formal_statement=stmt,math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    ar=h.commit_result(problem_id=p,claim_id=cl,kind="lean_proof",title=title,content=stmt+" := trivial",**as_(0))["artifact_id"]
    return cl,ar

def complete(h,p,c,a,ar,t,decl):
    x=f.submit_formalization(h,archive_id=ar,expected_target_hash=t,formal_claim_id=c,formal_artifact_id=a,expected_formal_hash=r.get_lane_target(h,c,a)["target_hash"],**as_(0))["attempt_id"]
    j=h.request_verification(problem_id=p,claim_id=c,artifact_id=a,target_declaration=decl,after_attempt_id=x,**as_(0))["job_id"]
    sign(h,j)
    q=f.get_finalization_target(h,ar,attempt_id=x)["selected_attempt"]
    assert q["status"]=="WAITING_SEMANTIC_ALIGNMENT",q
    return x,q

def review(h,x,q,v,actor=1):
    return f.record_formal_alignment(h,attempt_id=x,evidence_id=q["evidence_id"],expected_binding_hash=q["binding_hash"],verdict=v,checks={k:"checked" for k in f.ALIGNMENT_CHECKS},**as_(actor))

def test_rejected_source_dependency(hub):
    v4_migration.migrate(hub.db)
    p=_problem(hub,"A")
    c,a,ar,t=source(hub,p,"A","The source assertion needs fidelity",formal="theorem a : True")
    x,q=complete(hub,p,c,a,ar,t,"a")
    print("A",review(hub,x,q,"REJECT"))
    print("A archive",f.get_finalization_target(hub,ar,attempt_id=x)["selected_attempt"])
    p2=_problem(hub,"B")
    c2,a2,ar2,t2=source(hub,p2,"B","An argument invokes source A",dep=[c+"@1"])
    fc,fa=formal(hub,p2,"b")
    x2=f.submit_formalization(hub,archive_id=ar2,expected_target_hash=t2,formal_claim_id=fc,formal_artifact_id=fa,expected_formal_hash=r.get_lane_target(hub,fc,fa)["target_hash"],**as_(0))["attempt_id"]
    j=hub.request_verification(problem_id=p2,claim_id=fc,artifact_id=fa,target_declaration="b",after_attempt_id=x2,**as_(0))["job_id"]
    sign(hub,j)
    q2=f.get_finalization_target(hub,ar2,attempt_id=x2)["selected_attempt"]
    assert q2["status"]=="WAITING_SOURCE_DEPENDENCY_CERTIFICATION"
    assert c in q2["unverified_dependency_ids"]
    with hub.db.read_tx() as conn:
        assert f._trusted(hub,conn,c,a) # kernel trust remains available
        assert not f._semantic_trusted(hub,conn,c,hub._dependency_snapshot(conn,c2,p2)[c])

def test_separate_source_certificate_unlocks_existing_signed_parent(hub):
    v4_migration.migrate(hub.db)
    p=_problem(hub,"source separation")
    c,a,ar,t=source(hub,p,"A","Source A")
    fc,fa=formal(hub,p,"a")
    x,q=complete(hub,p,fc,fa,ar,t,"a")
    p2=_problem(hub,"dependent")
    c2,a2,ar2,t2=source(hub,p2,"B","Source B",dep=[c+"@1"])
    fc2,fa2=formal(hub,p2,"b")
    x2=f.submit_formalization(hub,archive_id=ar2,expected_target_hash=t2,formal_claim_id=fc2,formal_artifact_id=fa2,expected_formal_hash=r.get_lane_target(hub,fc2,fa2)["target_hash"],**as_(0))["attempt_id"]
    j=hub.request_verification(problem_id=p2,claim_id=fc2,artifact_id=fa2,target_declaration="b",after_attempt_id=x2,**as_(0))["job_id"]
    sign(hub,j)
    assert f.get_finalization_target(hub,ar2,attempt_id=x2)["selected_attempt"]["status"]=="WAITING_SOURCE_DEPENDENCY_CERTIFICATION"
    assert review(hub,x,q,"PASS")["status"]=="WAITING_SEMANTIC_ALIGNMENT"
    assert review(hub,x,q,"PASS",actor=2)["status"]=="FORMALLY_CERTIFIED"
    q2=f.get_finalization_target(hub,ar2,attempt_id=x2)["selected_attempt"]
    assert q2["status"]=="WAITING_SEMANTIC_ALIGNMENT"
    assert review(hub,x2,q2,"PASS",actor=3)["status"]=="WAITING_SEMANTIC_ALIGNMENT"
    assert review(hub,x2,q2,"PASS",actor=2)["status"]=="FORMALLY_CERTIFIED"
    with hub.db.read_tx() as conn:
        assert not f._trusted(hub,conn,c)
        assert f.require_certification(hub,conn,p2,fc2)["status"]=="FORMALLY_CERTIFIED"
        assert conn.execute("SELECT COUNT(*) FROM verification_jobs WHERE claim_id=?",(fc2,)).fetchone()[0]==1
    # Later source rejection should withdraw the downstream derived certificate.
    assert review(hub,x,q,"REJECT",actor=3)["status"]=="ALIGNMENT_REJECTED"
    assert f.get_finalization_target(hub,ar2,attempt_id=x2)["selected_attempt"]["status"]!="FORMALLY_CERTIFIED"

def test_original_author_noop_review_and_semantic_excluded(hub):
    v4_migration.migrate(hub.db)
    p=_problem(hub,"author")
    c=hub.propose_claim(problem_id=p,title="A",statement="True",math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    hub.commit_result(problem_id=p,claim_id=c,kind="proof",title="A",content="proof",**as_(0))
    with pytest.raises(PermissionBoundaryError):
        hub.update_claim(claim_id=c,expected_version=1,statement="True",**as_(1))
    hub.update_claim(claim_id=c,expected_version=1,statement="True",**as_(0))
    a=hub.commit_result(problem_id=p,claim_id=c,kind="proof",title="A",content="proof",expected_claim_version=2,**as_(1))["artifact_id"]
    t=r.get_lane_target(hub,c,a)["target_hash"]
    def lane(i): return r.record_lane_review(hub,claim_id=c,artifact_id=a,expected_target_hash=t,verdict="ALIGNED",checks={k:"checked" for k in r.CHECKS},**as_(i))
    with pytest.raises(PermissionBoundaryError): lane(0)
    rv=lane(2)
    ar=r.archive_research(hub,claim_id=c,artifact_id=a,expected_target_hash=t,review_id=rv["review_id"],disposition="PROOF_CANDIDATE",**as_(1))["archive_id"]
    q=f.get_finalization_target(hub,ar)
    f.record_lane_audit(hub,archive_id=ar,expected_target_hash=t,expected_review_hash=q["review_hash"],verdict="PASS",checks={k:"checked" for k in f.AUDIT_CHECKS},**as_(3))
    fc=hub.propose_claim(problem_id=p,title="formal",statement="True",formal_statement="theorem t : True",math_result_kind="PROOF_CANDIDATE",**as_(1))["claim_id"]
    fa=hub.commit_result(problem_id=p,claim_id=fc,kind="lean_proof",title="formal",content="theorem t : True := trivial",**as_(1))["artifact_id"]
    x=f.submit_formalization(hub,archive_id=ar,expected_target_hash=t,formal_claim_id=fc,formal_artifact_id=fa,expected_formal_hash=r.get_lane_target(hub,fc,fa)["target_hash"],**as_(1))["attempt_id"]
    j=hub.request_verification(problem_id=p,claim_id=fc,artifact_id=fa,target_declaration="t",after_attempt_id=x,**as_(1))["job_id"]
    sign(hub,j)
    q=f.get_finalization_target(hub,ar,attempt_id=x)["selected_attempt"]
    with pytest.raises(PermissionBoundaryError): review(hub,x,q,"PASS",actor=0)
    assert review(hub,x,q,"PASS",actor=4)["status"]=="WAITING_SEMANTIC_ALIGNMENT"
    assert review(hub,x,q,"PASS",actor=3)["status"]=="FORMALLY_CERTIFIED"

def test_invalid_graph_writes_atomic_and_pinned(hub):
    p=_problem(hub,"graph")
    p2=_problem(hub,"other graph")
    def make(p, deps=()): return hub.propose_claim(problem_id=p,title="A",statement="True",dependencies=list(deps),**as_(0))["claim_id"]
    a=make(p)
    b=make(p,[a])
    with hub.db.read_tx() as conn:
        assert json.loads(conn.execute("SELECT dependencies_json FROM claims WHERE claim_id=?",(b,)).fetchone()[0])==[a+"@1"]
        before=conn.execute("SELECT COUNT(*) FROM claims").fetchone()[0]
    with pytest.raises(NotFoundError): make(p,["missing"])
    with pytest.raises(ConflictError): make(p2,[a])
    with pytest.raises(ConflictError): hub.update_claim(claim_id=a,expected_version=1,dependencies=[b],**as_(0))
    with pytest.raises(ConflictError): hub.update_claim(claim_id=a,expected_version=1,dependencies=[a],**as_(0))
    with hub.db.read_tx() as conn:
        assert conn.execute("SELECT COUNT(*) FROM claims").fetchone()[0]==before
        assert conn.execute("SELECT version FROM claims WHERE claim_id=?",(a,)).fetchone()[0]==1

def test_pinned_legacy_parent_does_not_float(hub):
    p=_problem(hub,"legacy")
    def make(deps=()): return hub.propose_claim(problem_id=p,title="A",statement="True",dependencies=list(deps),**as_(0))["claim_id"]
    a=make()
    b=make([a])
    # Simulate legacy rows written before explicit normalization only.
    with hub.db.write_tx() as conn:
        for table in ("claims","claim_revisions"):
            conn.execute("UPDATE "+table+" SET dependencies_json=? WHERE claim_id=?",(json.dumps([a]),b))
    c=make([b+"@1"])
    with hub.db.read_tx() as conn: old=hub._dependency_snapshot(conn,c,p)
    hub.update_claim(claim_id=a,expected_version=1,statement="True changed",**as_(0))
    with hub.db.read_tx() as conn:
        assert hub._dependency_snapshot(conn,c,p)==old
        assert old[a]["version"]==1
