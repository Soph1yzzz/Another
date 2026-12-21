import sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from math_hub.db import HubDatabase
from math_hub.service import ResearchHubService
from math_hub.mcp_server import dispatch_tool
from math_hub.models import ConflictError,PermissionBoundaryError
from math_hub.research_cycle import CHECKS

def test_archive_and_next(tmp_path):
    svc=ResearchHubService(HubDatabase(tmp_path/"cycle.db"), verifier_secret=b"test")
    for f in ("gpt","neon"):
        svc.register_actor(actor_id=f,display_name=f,role="AI",auth_token=f+"-test")
    def call(f,n,a): return dispatch_tool(svc,n,a,actor_id=f,auth_token=f+"-test",session_id=(__import__("uuid").uuid4().hex if n=="join_research" else a.get("worker_handle","anonymous")))
    handles={f:call(f,"join_research",{})["worker_handle"] for f in ("gpt","neon")}
    def work(f,n,a): return call(f,n,{**a,"worker_handle":handles[f]})
    p={"title":"P","original_statement":"All n have P","source_ref":"source","idempotency_key":"p"}
    pid=work("gpt","register_problem",p)["problem_id"]
    assert work("neon","register_problem",p)["problem_id"]==pid
    with svc.db.write_tx() as conn:
        conn.execute("UPDATE problems SET budget_spent=budget_limit+10 WHERE problem_id=?",(pid,))
    assert work("gpt","next_research_problem",{})["problem_id"]==pid
    assert work("neon","next_research_problem",{})["problem_id"]==pid
    c=work("gpt","propose_claim",{"problem_id":pid,"title":"candidate","statement":"P","math_result_kind":"PROOF_CANDIDATE"})
    cid=c["claim_id"]
    a=work("gpt","commit_result",{"problem_id":pid,"claim_id":cid,"expected_claim_version":1,"kind":"proof","title":"proof","content":"candidate proof"})
    target={"claim_id":cid,"artifact_id":a["artifact_id"]}
    h=work("neon","get_lane_target",target)["target_hash"]
    args={**target,"expected_target_hash":h,"verdict":"ALIGNED","checks":{k:"review finding" for k in CHECKS}}
    with pytest.raises(PermissionBoundaryError): work("gpt","record_lane_review",args)
    with pytest.raises(ConflictError): work("neon","record_lane_review",{**args,"expected_target_hash":"old"})
    with pytest.raises(ConflictError): work("gpt","archive_research",{**target,"expected_target_hash":h,"review_id":"missing","disposition":"PROOF_CANDIDATE"})
    same_family=call("gpt","join_research",{})["worker_handle"]
    review=call("gpt","record_lane_review",{**args,"worker_handle":same_family})
    assert review["review_relationship"]=="SAME_MODEL_FAMILY"
    # Neon also submits a proof; GPT may review it, and Neon cannot review its own.
    nc=work("neon","propose_claim",{"problem_id":pid,"title":"neon candidate","statement":"Q","math_result_kind":"PROOF_CANDIDATE"})
    na=work("neon","commit_result",{"problem_id":pid,"claim_id":nc["claim_id"],"expected_claim_version":1,"kind":"proof","title":"proof","content":"other proof"})
    nt={"claim_id":nc["claim_id"],"artifact_id":na["artifact_id"]}
    nh=work("gpt","get_lane_target",nt)["target_hash"]
    narg={**args,**nt,"expected_target_hash":nh}
    with pytest.raises(PermissionBoundaryError): work("neon","record_lane_review",narg)
    assert work("gpt","record_lane_review",narg)["review_relationship"]=="CROSS_MODEL_FAMILY"
    archive_args={**target,"expected_target_hash":h,"review_id":review["review_id"],"disposition":"PROOF_CANDIDATE"}
    with ThreadPoolExecutor(2) as pool:
        archives=list(pool.map(lambda f:work(f,"archive_research",archive_args),("gpt","neon")))
    assert archives[0]["archive_id"]==archives[1]["archive_id"]
    aid=archives[0]["archive_id"]
    snap=work("neon","read_research_archive",{"archive_id":aid})
    assert snap["snapshot"]["target"]["artifact"]["content"]=="candidate proof"
    assert "NOT_CERTIFIED" in snap["status"]
    vote=work("gpt","next_research_problem",{})
    assert vote["action"]=="VOTE"
    assert len(vote["eligible"])==3
    reason={k:"substantive finding" for k in ("remaining_question","promising_route","expected_mathematical_value","difference_from_failed_routes")}
    ballot={"round_id":vote["round_id"],"vote":"ARCHIVE","reason":reason}
    first=work("gpt","cast_research_vote",ballot)
    assert first["decision"]=="PENDING" and "votes" not in first
    assert work("gpt","next_research_problem",{})["action"]=="DISCOVER"
    assert work("gpt","cast_research_vote",ballot)["votes_received"]==1
    with pytest.raises(ConflictError): work("gpt","cast_research_vote",{**ballot,"vote":"CONTINUE"})
    outsider=call("neon","join_research",{})["worker_handle"]
    with pytest.raises(PermissionBoundaryError): call("neon","cast_research_vote",{**ballot,"worker_handle":outsider})
    with pytest.raises(ConflictError): work("gpt","reserve_work",{"problem_id":pid,"work_key":"blocked"})
    assert work("neon","cast_research_vote",ballot)["decision"]=="PENDING"
    assert call("gpt","cast_research_vote",{**ballot,"worker_handle":same_family})["decision"]=="ARCHIVE"
    assert work("gpt","next_research_problem",{})["action"]=="DISCOVER"
    assert not work("gpt","read_state",{"problem_id":pid})["problem"]["solved_claim_id"]
    assert len(work("neon","list_research_archive",{}))==1
    assert work("neon","next_research_problem",{})["action"]=="DISCOVER"
    reopened=work("gpt","reopen_research",{"problem_id":pid,"reason":"New generalization route"})
    assert reopened["decision"]=="PENDING"
    result=work("gpt","cast_research_vote",{**ballot,"round_id":reopened["round_id"],"vote":"CONTINUE"})
    assert result["decision"]=="CONTINUE"
    assert work("gpt","next_research_problem",{})["problem_id"]==pid
    assert work("neon","next_research_problem",{})["problem_id"]==pid
    assert not work("gpt","read_state",{"problem_id":pid})["problem"]["solved_claim_id"]
    # An independently reviewed second artifact starts a new round.
    nr=work("gpt","record_lane_review",narg)
    second=work("neon","archive_research",{**nt,"expected_target_hash":nh,"review_id":nr["review_id"],"disposition":"PROOF_CANDIDATE"})
    b={**ballot,"round_id":second["round_id"]}
    assert work("gpt","cast_research_vote",{**b,"vote":"CONTINUE"})["decision"]=="PENDING"
    assert work("neon","cast_research_vote",b)["decision"]=="TIE_CONTINUE"
    assert work("gpt","next_research_problem",{})["problem_id"]==pid
    # Timeout counts missing ballots as abstentions, not as approval.
    from math_hub import research_governance as gov
    with svc.db.write_tx() as conn:
        r=gov.open_round(svc,conn,pid,second["archive_id"],work_id:=work_identity(svc,handles["gpt"]),"test")
        conn.execute("UPDATE research_rounds SET deadline='2000-01-01T00:00:00+00:00' WHERE round_id=?",(r["round_id"],))
    assert work("gpt","next_research_problem",{})["action"]=="DISCOVER"
    assert work("gpt","get_research_vote",{"problem_id":pid})["decision"]=="ARCHIVE"

def work_identity(svc, handle):
    from math_hub.worker_identity import authenticate
    return authenticate(svc,"gpt",handle)[0]

def test_cross_problem_pins_and_async_review(tmp_path):
    svc=ResearchHubService(HubDatabase(tmp_path/"async.db"), verifier_secret=b"test")
    for f in ("gpt","neon"):
        svc.register_actor(actor_id=f,display_name=f,role="AI",auth_token=f+"-test")
    def call(f,n,a):
        return dispatch_tool(svc,n,a,actor_id=f,auth_token=f+"-test",session_id=(__import__("uuid").uuid4().hex if n=="join_research" else a.get("worker_handle","anonymous")))
    handles={f:call(f,"join_research",{})["worker_handle"] for f in ("gpt","neon")}
    def work(f,n,**a): return call(f,n,{**a,"worker_handle":handles[f]})
    p=work("gpt","register_problem",title="P",original_statement="P",idempotency_key="p")["problem_id"]
    q=work("gpt","register_problem",title="Q",original_statement="Q",idempotency_key="q")["problem_id"]
    dep=work("gpt","propose_claim",problem_id=p,title="lemma",statement="lemma")["claim_id"]
    c=work("gpt","propose_claim",problem_id=q,title="claim",statement="Q",dependencies=[dep+"@1"],math_result_kind="PROOF_CANDIDATE")["claim_id"]
    a=work("gpt","commit_result",problem_id=q,claim_id=c,expected_claim_version=1,kind="proof",title="proof",content="proof from lemma")["artifact_id"]
    target=dict(claim_id=c,artifact_id=a)
    t=work("gpt","get_lane_target",**target)
    assert t["target"]["dependency_snapshot"][dep]["version"]==1
    work("gpt","update_claim",claim_id=dep,expected_version=1,statement="updated lemma")
    assert work("gpt","get_lane_target",**target)["target_hash"]==t["target_hash"]
    args={**target,"expected_target_hash":t["target_hash"],"disposition":"PROOF_CANDIDATE"}
    with pytest.raises(PermissionBoundaryError): work("neon","request_lane_review",**args)
    assert work("gpt","request_lane_review",**args)["status"]=="QUEUED"
    assert work("gpt","request_lane_review",**args)["status"]=="QUEUED"
    assert work("gpt","next_research_problem")["problem_id"]==p
    assert work("neon","next_research_problem")["action"]=="REVIEW"
    rev={**target,"expected_target_hash":t["target_hash"],"verdict":"ALIGNED","checks":{k:"finding" for k in CHECKS},"methods":{"DIFFERENT_SOLVER":"reported cross-check"}}
    with pytest.raises(PermissionBoundaryError): work("gpt","record_lane_review",**rev)
    review=work("neon","record_lane_review",**rev)
    assert work("gpt","next_research_problem")["action"]=="ARCHIVE_READY"
    arc=work("gpt","archive_research",**args,review_id=review["review_id"])
    snap=work("gpt","read_research_archive",archive_id=arc["archive_id"])["snapshot"]
    assert snap["dependency_revisions"][dep]["revision"]["version"]==1
    assert snap["reported_verification_methods"]["DIFFERENT_SOLVER"]=="reported cross-check"
    assert work("gpt","list_lane_queue")[0]["status"]=="ARCHIVED"
