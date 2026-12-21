import sys
from pathlib import Path
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from math_hub.db import HubDatabase
from math_hub.service import ResearchHubService
from math_hub.mcp_server import dispatch_tool
from math_hub.models import ConflictError, PermissionBoundaryError

def candidate(title,field,url):
    return dict(title=title,statement="Open statement "+title,source_url=url,field=field,significance="A structural general theorem",known_frontier="Known bounds but the general case remains open",feasible_route="Investigate a structural lemma and counterexamples",uncertainty="Check precise status and recent papers")

def survey_candidates():
    return [
        candidate("Erdos Problem #99", "NUMBER_THEORY","https://www.erdosproblems.com/99"),
        candidate("Analysis candidate","ANALYSIS","https://arxiv.org/abs/0000.00000"),
        candidate("Topology candidate","TOPOLOGY","https://example.org/open-topology"),
    ]

@pytest.fixture
def hub(tmp_path,monkeypatch):
    monkeypatch.setenv("MATH_HUB_REQUIRE_WORKER","1")
    monkeypatch.setenv("MATH_HUB_REQUIRE_DISCOVERY_SURVEY","1")
    monkeypatch.delenv("MATH_HUB_REQUIRE_NOVELTY",raising=False)
    svc=ResearchHubService(HubDatabase(tmp_path/"discovery.db"),verifier_secret=b"test")
    for family in ("gpt","neon"):
        svc.register_actor(actor_id=family,display_name=family,role="AI",auth_token=family+"-test")
    def call(f,n,a):
        return dispatch_tool(svc,n,a,actor_id=f,auth_token=f+"-test",session_id=(__import__("uuid").uuid4().hex if n=="join_research" else a.get("worker_handle","anonymous")))
    workers={k:call(f,"join_research",{}) for k,f in (("a","gpt"),("b","neon"),("c","gpt"))}
    def work(k,n,**a):
        w=workers[k]
        return call(w["model_family"],n,{**a,"worker_handle":w["worker_handle"]})
    ids=[work("a","register_problem",title="Erdos Problem #"+str(i),original_statement="Legacy open statement "+str(i),source_ref="https://www.erdosproblems.com/"+str(i),idempotency_key=str(i))["problem_id"] for i in range(3)]
    return svc,work,ids

def test_concentrated_portfolio_proactive_compare_and_value_first(hub):
    svc,work,ids=hub
    p=work("a","get_research_portfolio")
    assert p["dominant_source"]=="ERDOS_PROBLEMS" and p["dominant_source_share"]==1 and p["concentration_detected"]
    assert p["unclassified_legacy_problems"]==3
    # Active computation is not interrupted.
    work("a","reserve_work",problem_id=ids[0],work_key="live",ttl_seconds=300)
    assert work("a","next_research_problem")["action"]=="RESEARCH"
    task=work("b","next_research_problem")
    assert task["action"]=="DISCOVER" and task["stage"]=="COMPARE" and task["required_tools"]==["record_discovery_survey"]
    assert work("c","next_research_problem")["action"]=="RESEARCH"
    candidates=survey_candidates()
    rationale="The stronger general theorem has more mathematical value than easier isolated cases."
    with pytest.raises(ValueError): work("b","record_discovery_survey",candidates=[{**x,"field":"ANALYSIS"} for x in candidates],selected_index=1,rationale=rationale,idempotency_key="bad")
    with pytest.raises(ValueError): work("b","record_discovery_survey",candidates=[{**x,"title":"Erdos Problem #"+str(i),"source_url":"https://erdosproblems.ai/"+str(i)} for i,x in enumerate(candidates)],selected_index=1,rationale=rationale,idempotency_key="bad2")
    with pytest.raises(ConflictError): work("b","register_problem",title="unsurveyed",original_statement="another",idempotency_key="unsurveyed")
    # The selected candidate remains free to be Erdős when it has greatest merit.
    args=dict(candidates=candidates,selected_index=0,rationale=rationale,idempotency_key="survey")
    survey=work("b","record_discovery_survey",**args)
    assert work("b","record_discovery_survey",**args)==survey
    step=work("b","next_research_problem")
    assert step["stage"]=="REGISTER_SELECTED" and step["survey_id"]==survey["survey_id"]
    registration=dict(title=candidates[0]["title"],original_statement=candidates[0]["statement"],source_ref=candidates[0]["source_url"],discovery_survey_id=survey["survey_id"],idempotency_key="chosen")
    with pytest.raises(PermissionBoundaryError): work("c","register_problem",**registration)
    with pytest.raises(ConflictError): work("b","register_problem",**{**registration,"title":"different"})
    result=work("b","register_problem",**registration)
    assert work("b","register_problem",**registration)==result
    p=work("b","get_research_portfolio")
    assert p["source_families"]=={"ERDOS_PROBLEMS":4} and p["fields"]["NUMBER_THEORY"]==1
    next_step=work("b","next_research_problem")
    assert next_step["action"]=="RESEARCH" and next_step["problem_id"]==result["problem_id"]
    assert work("c","next_research_problem")["action"]=="RESEARCH"  # portfolio cooldown

def test_no_selection_supersedes_and_varied_candidate_registration(hub):
    _,work,_=hub
    candidates=survey_candidates()
    rationale="The candidate mathematical impact and feasibility justify the selection."
    first=work("b","record_discovery_survey",candidates=candidates,selected_index=1,rationale=rationale,idempotency_key="first")
    work("b","record_discovery_survey",candidates=candidates,selected_index=-1,rationale="No sufficiently new or tractable result after additional investigation.",idempotency_key="none")
    assert work("b","next_research_problem")["action"]=="RESEARCH"
    args=dict(title=candidates[1]["title"],original_statement=candidates[1]["statement"],source_ref=candidates[1]["source_url"],idempotency_key="reg")
    with pytest.raises(PermissionBoundaryError): work("b","register_problem",**args,discovery_survey_id=first["survey_id"])
    second=work("b","record_discovery_survey",candidates=candidates,selected_index=1,rationale=rationale,idempotency_key="second")
    work("b","register_problem",**args,discovery_survey_id=second["survey_id"])
    p=work("b","get_research_portfolio")
    assert p["source_families"]["arxiv.org"]==1 and p["fields"]["ANALYSIS"]==1
    # Duplicate selection resolves without adding rows or changing provenance.
    third=work("b","record_discovery_survey",candidates=candidates,selected_index=1,rationale=rationale,idempotency_key="third")
    dup=work("b","register_problem",**{**args,"idempotency_key":"dup"},discovery_survey_id=third["survey_id"])
    assert dup["duplicate"] and work("b","get_research_portfolio")["registered_problems"]==4
    assert work("b","next_research_problem")["action"]=="RESEARCH"
