import sys
from pathlib import Path
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from math_hub.db import HubDatabase
from math_hub.service import ResearchHubService
from math_hub.mcp_server import dispatch_tool
from math_hub.models import ConflictError,PermissionBoundaryError
from math_hub.research_cycle import CHECKS

def test_novelty_gate(tmp_path,monkeypatch):
    monkeypatch.setenv("MATH_HUB_REQUIRE_NOVELTY","1")
    svc=ResearchHubService(HubDatabase(tmp_path/"novelty.db"),verifier_secret=b"test")
    for family in ("gpt","neon"):
        svc.register_actor(actor_id=family,display_name=family,role="AI",auth_token=family+"-test")
    def call(f,n,a):
        return dispatch_tool(svc,n,a,actor_id=f,auth_token=f+"-test",session_id=(__import__("uuid").uuid4().hex if n=="join_research" else a.get("worker_handle","anonymous")))
    handles={f:call(f,"join_research",{})["worker_handle"] for f in ("gpt","neon")}
    def work(f,n,**a): return call(f,n,{**a,"worker_handle":handles[f]})
    pid=work("gpt","register_problem",title="Example",original_statement="Open example",source_ref="https://example.org/problem",idempotency_key="p")["problem_id"]
    assert work("gpt","get_novelty_status",problem_id=pid)["preflight"] is None
    assert work("gpt","next_research_problem")["action"]=="PREFLIGHT"
    with pytest.raises(ConflictError): work("gpt","reserve_work",problem_id=pid,work_key="explore")
    with pytest.raises(ConflictError): work("gpt","propose_claim",problem_id=pid,title="proof",statement="theorem")
    with pytest.raises(ConflictError): work("gpt","create_branch",problem_id=pid,name="branch",hypothesis="hypothesis")
    def sources(f):
        return [work(f,"add_literature",problem_id=pid,citation="Prior result "+str(i),url="https://example.org/paper"+str(i),reference_section="Theorem 2",relation_to_problem="Compare exact bounds",checked_scope="Read full theorem and hypotheses")["lit_id"] for i in range(2)]
    lit={f:sources(f) for f in ("gpt","neon")}
    def evidence(f,classification):
        return dict(classification=classification,queries=["example theorem bounds","example equivalent formulation"],literature_ids=lit[f],baseline="Known theorem proves a bound of 12.",delta="The candidate proves a bound of 13.",limitations="Unindexed papers and unpublished work remain.")
    with pytest.raises(ConflictError): work("neon","record_research_preflight",problem_id=pid,**evidence("gpt","OPEN"))
    with pytest.raises(ValueError): work("gpt","record_research_preflight",problem_id=pid,**{**evidence("gpt","OPEN"),"queries":["one query","one query"]})
    work("gpt","record_research_preflight",problem_id=pid,**evidence("gpt","OPEN"))
    assert work("neon","get_novelty_status",problem_id=pid)["preflight"]["findings"]["classification"]=="OPEN"
    assert work("gpt","next_research_problem")["action"]=="RESEARCH"
    assert work("gpt","reserve_work",problem_id=pid,work_key="explore")["lease_id"]
    cid=work("gpt","propose_claim",problem_id=pid,title="proof",statement="candidate",math_result_kind="PROOF_CANDIDATE")["claim_id"]
    aid=work("gpt","commit_result",problem_id=pid,claim_id=cid,expected_claim_version=1,kind="proof",title="proof",content="proof candidate")["artifact_id"]
    target=dict(claim_id=cid,artifact_id=aid)
    h=work("gpt","get_lane_target",**target)["target_hash"]
    assert work("gpt","get_novelty_status",**target)==dict(target_hash=h,status="UNASSESSED",classification="UNCERTAIN",certified_novel=False)
    args={**target,"expected_target_hash":h}
    work("gpt","request_lane_review",**args,disposition="PROOF_CANDIDATE")
    rev=work("neon","record_lane_review",**args,verdict="ALIGNED",checks={k:"finding" for k in CHECKS})
    archive={**args,"review_id":rev["review_id"],"disposition":"PROOF_CANDIDATE"}
    with pytest.raises(ConflictError): work("gpt","archive_research",**archive)
    assert work("gpt","next_research_problem")["action"]=="NOVELTY_REPORT"
    report=work("gpt","submit_novelty_report",**args,**evidence("gpt","PARTIAL_ADVANCE"))
    assert work("neon","get_novelty_status",**target)["status"]=="AWAITING_INDEPENDENT_REVIEW"
    with pytest.raises(PermissionBoundaryError): work("gpt","review_novelty",report_id=report["report_id"],expected_target_hash=h,**evidence("gpt","PARTIAL_ADVANCE"))
    with pytest.raises(ConflictError): work("neon","review_novelty",report_id=report["report_id"],expected_target_hash="old",**evidence("neon","KNOWN"))
    assert work("neon","next_research_problem")["action"]=="NOVELTY_REVIEW"
    with pytest.raises(ConflictError): work("neon","archive_research",**archive)
    assessment=work("neon","review_novelty",report_id=report["report_id"],expected_target_hash=h,**evidence("neon","KNOWN"))
    assert assessment["classification"]=="UNCERTAIN" and not assessment["certified_novel"]
    assert work("gpt","get_novelty_status",**target)==dict(target_hash=h,**assessment)
    assert work("gpt","next_research_problem")["action"]=="ARCHIVE_READY"
    arc=work("gpt","archive_research",**archive)
    snap=work("gpt","read_research_archive",archive_id=arc["archive_id"])
    assert snap["snapshot"]["novelty"]["classification"]=="UNCERTAIN"
    assert len(snap["snapshot"]["novelty"]["reviews"])==1
    assert not arc["certified_novel"] and not arc["certified_solved"]
    assert work("gpt","list_research_archive")[0]["novelty_classification"]=="UNCERTAIN"
    assert work("gpt","archive_research",**archive)["archive_id"]==arc["archive_id"]
