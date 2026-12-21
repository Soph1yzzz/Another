import pytest
from test_collaboration import hub
from math_hub.models import ConflictError, PermissionBoundaryError
from math_hub.research_cycle import CHECKS

def test_direction_lineage_and_registration(hub,monkeypatch):
    svc,call,work,workers,pid,cid=hub
    monkeypatch.setenv("MATH_HUB_REQUIRE_DISCOVERY_SURVEY","1")
    args=dict(problem_id=pid,kind="GENERALIZE",title="Generalized bound",statement="For arbitrary graphs, bound B.",rationale="Structural insight",route="Induction on components",uncertainty="May have counterexample",idempotency_key="direction")
    with pytest.raises(PermissionBoundaryError): call("gpt","evolve_research_problem",args)
    parent=work("a","propose_research_direction",**args)
    args={**args,"parent_direction_id":parent["direction_id"],"idempotency_key":"evolve"}
    d=work("a","evolve_research_problem",**args)
    assert work("a","evolve_research_problem",**args)==d
    assert d["origin"]=="GENERATED_CONJECTURE" and not d["certified_novel"]
    assert len(work("b","list_research_directions",problem_id=pid))==2
    reg=dict(title=args["title"],original_statement=args["statement"],source_ref=d["registration_source_ref"],direction_id=d["direction_id"],idempotency_key="derived")
    with pytest.raises(ConflictError): work("b","register_problem",**{**reg,"original_statement":"tampered"})
    with pytest.raises(ConflictError): work("b","register_problem",**{k:v for k,v in reg.items() if k!="direction_id"})
    new=work("b","register_problem",**reg)
    assert work("b","register_problem",**reg)==new
    assert work("c","register_problem",**reg)["problem_id"]==new["problem_id"]
    assert any(r["registered_problem_id"]==new["problem_id"] for r in work("b","list_research_directions"))
    assert work("a","get_research_portfolio")["source_families"]["GENERATED_CONJECTURE"]==1
    monkeypatch.setenv("MATH_HUB_REQUIRE_NOVELTY","1")
    assert work("b","next_research_problem")["action"]=="PREFLIGHT"

def test_strategy_facts_health_search_and_profile(hub):
    svc,call,work,workers,pid,cid=hub
    aid=work("a","commit_result",problem_id=pid,claim_id=cid,expected_claim_version=1,kind="proof",title="Graph rank argument",content="rank method failed for disconnected cases")["artifact_id"]
    args=dict(artifact_id=aid,strategy="rank method",outcome="FAILED",findings="disconnected counterexample",limitations="not general",transferable="test connectedness",idempotency_key="outcome")
    with pytest.raises(PermissionBoundaryError): work("b","record_strategy_outcome",**args)
    result=work("a","record_strategy_outcome",**args)
    assert work("a","record_strategy_outcome",**args)==result
    assert result["status"]=="SELF_REPORTED"
    lit=work("a","add_literature",problem_id=pid,citation="Example source",url="https://example.org/paper",reference_section="2",relation_to_problem="bound",checked_scope="finite")["lit_id"]
    fact=dict(lit_id=lit,kind="LEMMA",statement="rank bound",locator="Lemma 2",limitations="finite only",idempotency_key="fact")
    with pytest.raises(PermissionBoundaryError): work("b","record_literature_fact",**fact)
    assert work("a","record_literature_fact",**fact)["status"]=="REPORTED_EXTRACTION_NOT_VERIFIED"
    p=work("a","propose_harness_improvement",title="Improve search",observation="duplicate attempts",change_proposal="index failure context",evaluation_plan="compare retrieval",risks="false positives",idempotency_key="improve")
    assert p["applied"] is False
    results=work("b","search_research_knowledge",query="rank")["results"]
    assert {"ARTIFACT","STRATEGY","LITERATURE_FACT"}<={r["kind"] for r in results}
    assert not work("b","search_research_knowledge",query="' OR 1=1 --")["results"]
    t=dict(claim_id=cid,artifact_id=aid)
    h=work("a","get_lane_target",**t)["target_hash"]
    work("b","record_lane_review",**t,expected_target_hash=h,verdict="MISALIGNED",checks={k:"Detailed limitation" for k in CHECKS},methods={"INDEPENDENT_REASONING":"Counterexample"})
    profile=work("a","get_verification_profile",**t)
    assert profile["conflicting_lane_review"] and profile["reported_methods_are_not_certification"]
    assert profile["lane_reviews"][0]["relationship"]=="CROSS_MODEL_FAMILY" and not profile["trusted_verifier_evidence"]
    health=work("b","get_research_health")
    assert health["reported_strategy_outcomes"]=={"FAILED":1}
    assert health["historical_misaligned_targets"]==1 and health["recent_pending_improvement_proposals"][0]["proposal_id"]==p["proposal_id"]

def test_catalog_fixed_endpoint_and_rate_limit(hub,monkeypatch):
    import json
    import urllib.request
    svc,call,work,workers,pid,cid=hub
    captured=[]
    class Response:
        def __enter__(self): return self
        def __exit__(self,*a): pass
        def read(self,n): return json.dumps({"message":{"items":[{"DOI":"10.1/example","title":["Example"],"author":[]}]}}).encode()
    class Opener:
        def open(self,req,timeout): captured.append(req.full_url); return Response()
    monkeypatch.setattr(urllib.request,"build_opener",lambda *args:Opener())
    with pytest.raises(ValueError): work("a","search_literature_catalog",provider="https://evil.test",query="rank")
    r=work("a","search_literature_catalog",provider="CROSSREF",query="rank & x")
    assert r["results"][0]["doi"]=="10.1/example" and captured[0].startswith("https://api.crossref.org/works?")
    assert "rank+%26+x" in captured[0]
    with pytest.raises(ConflictError): work("b","search_literature_catalog",provider="CROSSREF",query="rank")


def test_improvement_dispositions_are_advisory_and_local(hub):
    import importlib.util
    from pathlib import Path
    svc,call,work,workers,pid,cid=hub
    args=dict(title="Improve search",observation="duplicate attempts",change_proposal="index failure context",evaluation_plan="compare retrieval",risks="false positives",idempotency_key="disposition")
    p=work("a","propose_harness_improvement",**args)
    spec=importlib.util.spec_from_file_location("admin_improvement_status",Path(__file__).resolve().parents[1]/"scripts/admin_improvement_status.py")
    admin=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(admin)
    with svc.db.read_tx() as conn:
        db=conn.execute("PRAGMA database_list").fetchone()[2]
        original=tuple(conn.execute("SELECT * FROM harness_improvement_proposals WHERE proposal_id=?",(p["proposal_id"],)).fetchone())
    assert admin.run(db)[0]["status"]=="OPEN"
    with pytest.raises(ValueError):admin.run(db,proposal_id=p["proposal_id"],status="RESOLVED",note=" ")
    with pytest.raises(ValueError):admin.run(db,proposal_id="unknown",status="RESOLVED",note="checked")
    with pytest.raises(ValueError):admin.run(db,proposal_id=p["proposal_id"],status="CERTIFIED",note="checked")
    for status in ("IN_PROGRESS","DEFERRED","DUPLICATE","REJECTED","RESOLVED","OPEN"):
        assert admin.run(db,proposal_id=p["proposal_id"],status=status,note="local test")[0]["status"]==status
        health=work("b","get_research_health")
        assert health["improvement_proposal_counts"]=={status:1}
        assert health["recent_improvement_proposals"][0]["status"]==status
        assert bool(health["recent_pending_improvement_proposals"])==(status in ("OPEN","IN_PROGRESS"))
    assert work("a","propose_harness_improvement",**args)==p
    with svc.db.read_tx() as conn:
        assert tuple(conn.execute("SELECT * FROM harness_improvement_proposals WHERE proposal_id=?",(p["proposal_id"],)).fetchone())==original


def test_legacy_improvement_table_preserved_on_schema_upgrade(hub):
    from math_hub.db import HubDatabase
    svc,call,work,workers,pid,cid=hub
    p=work("a","propose_harness_improvement",title="Legacy issue",observation="old report",change_proposal="fix",evaluation_plan="test",risks="low",idempotency_key="legacy-improve")
    with svc.db.write_tx() as conn:
        original=tuple(conn.execute("SELECT * FROM harness_improvement_proposals").fetchone())
        conn.execute("DROP TABLE harness_improvement_dispositions")
    for _ in range(2):
        db=HubDatabase(svc.db.db_path)
        with db.read_tx() as conn:
            assert tuple(conn.execute("SELECT * FROM harness_improvement_proposals").fetchone())==original
            assert conn.execute("SELECT count(*) FROM harness_improvement_dispositions").fetchone()[0]==0
            assert not conn.execute("PRAGMA foreign_key_check").fetchall()
    assert work("b","get_research_health")["recent_pending_improvement_proposals"][0]["proposal_id"]==p["proposal_id"]
