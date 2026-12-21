"""Independent D2 audit, explicit original contract cases. Expected correct behavior."""
import pytest
from math_hub.models import ConflictError, PermissionBoundaryError
from math_hub import v4_migration as migration,v4_graph as graph,v4_composition as comp,finalization as f,research_cycle as r,v4_order as order
from test_v400_d2_audit import hub,as_,_scope,_problem,_add_signed_evidence
from test_v38_scheduling import archive

def fixture_graph(hub, *, second=True, conditions=False):
    p=_problem(hub,"g05 original contract")
    migration.migrate(hub.db)
    c=hub.propose_claim(problem_id=p,title="A",statement="A",formal_statement="theorem a : True",math_result_kind="PROOF_CANDIDATE",**as_(0))
    a=hub.commit_result(problem_id=p,claim_id=c["claim_id"],kind="lean_proof",title="A",content="theorem a : True := trivial",**as_(0))
    ev,_=_add_signed_evidence(hub,p,c["claim_id"],a["artifact_id"],"a")
    inputs=[{"goal_ref":{"local_id":"A"},"role":"first","substitution":{"n":"16"},"side_conditions":[]}]
    if second:inputs.append({"goal_ref":{"local_id":"A"},"role":"second","substitution":{"n":"17"},"side_conditions":["n must be odd"] if conditions else []})
    plan=graph.record_research_plan(hub,p,"plan",[
      {"op":"goal_revision","local_id":"T","statement":"T","scope":_scope()},
      {"op":"goal_revision","local_id":"A","statement":"A","scope":_scope()},
      {"op":"route_revision","local_id":"R","parent":{"local_id":"T"},"rule_kind":"APPLY","inference":{"schema_version":1,"explanation":"A implies T","unmet_conditions":[]},"inputs":inputs},
      {"op":"link","local_id":"L","goal_ref":{"local_id":"A"},"claim_id":c["claim_id"],"claim_version":1,"claim_hash":c["content_hash"],"artifact_id":a["artifact_id"],"artifact_hash":a["content_hash"],"evidence_id":ev,"relation":"EXACT_CANDIDATE","locator":{}}
    ],**as_(0))["results"]
    rr={"route_id":plan["R"]["route_id"],"rev":1}
    gr={"goal_id":plan["A"]["goal_id"],"rev":1}
    refs={"verdict":"APPLICABLE","route_ref":rr,"goal_ref":gr,"ordinal":0,"substitution":{"n":"16"},"hypotheses":"checked n=16 only","quantifiers":"checked","domain":"Nat","evidence_id":ev,"artifact_hash":a["content_hash"],"claim_hash":c["content_hash"]}
    note=graph.record_research_plan(hub,p,"review",[{"op":"note","local_id":"n","link_id":plan["L"]["link_id"],"kind":"APPLY_REVIEW","reason":"Only first substitution is checked", "refs":refs}],**as_(1))["results"]["n"]["note_id"]
    return p,rr,gr,note

def test_original_g05_review_is_per_ordinal_and_substitution(hub):
    p,rr,_,_=fixture_graph(hub,conditions=True)
    v=graph.graph_view(hub,p,{"route_ref":rr})["records"][0]
    print("G05",[(x["ordinal"],x["substitution"],x["A"],x["ready"]) for x in v["inputs"]],v["display_status"])
    assert not v["inputs"][1]["ready"] and v["display_status"]!="CHECK_JOIN"

def test_original_g01_join_requires_every_review_and_connection(hub):
    p,rr,_,_=fixture_graph(hub,second=False)
    try:
        graph.record_research_plan(hub,p,"emptyjoin",[{"op":"note","local_id":"j","route_ref":rr,"kind":"JOIN_REVIEW","reason":"No connection checked","refs":{"verdict":"REVIEWED","apply_review_ids":[]}}],**as_(2))
    except (ValueError,ConflictError,PermissionBoundaryError):
        return
    v=graph.graph_view(hub,p,{"route_ref":rr})["records"][0]
    print("G01 incomplete join",v["J"])
    assert v["J"]!="REVIEWED"

def test_original_h09_clock_inversion_does_not_create_freshness(hub,monkeypatch):
    import math_hub.service as sm
    p,aid,_=archive(hub,17);migration.migrate(hub.db)
    c=hub.propose_claim(problem_id=p,title="Lean",statement="True",formal_statement="theorem t : True",math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    a=hub.commit_result(problem_id=p,claim_id=c,kind="lean_proof",title="Lean",content="theorem t : True := trivial",**as_(0))["artifact_id"]
    args=dict(problem_id=p,claim_id=c,artifact_id=a,target_declaration="t",**as_(0))
    monkeypatch.setattr(sm,"utc_now",lambda:"2030-01-01T00:00:00+00:00")
    early=hub.request_verification(**args,idempotency_key="early")
    monkeypatch.setattr(f,"utc_now",lambda:"2029-01-01T00:00:00+00:00")
    q=f.get_finalization_target(hub,aid)
    x=f.submit_formalization(hub,archive_id=aid,expected_target_hash=q["target_hash"],formal_claim_id=c,formal_artifact_id=a,expected_formal_hash=r.get_lane_target(hub,c,a)["target_hash"],**as_(0))["attempt_id"]
    monkeypatch.setattr(sm,"utc_now",lambda:"2028-01-01T00:00:00+00:00")
    late=hub.request_verification(**args,after_attempt_id=x,idempotency_key="late")
    assert late["job_id"]!=early["job_id"]
    with hub.db.read_tx() as conn:
        att=conn.execute("SELECT * FROM formalization_attempts WHERE attempt_id=?",(x,)).fetchone()
        jobs={j["job_id"]:j for j in conn.execute("SELECT * FROM verification_jobs")}
        assert not order.matches(hub,conn,att,jobs[early["job_id"]])
        assert order.matches(hub,conn,att,jobs[late["job_id"]])
    assert hub.request_verification(**args,idempotency_key="early")==early

def test_original_g02_revised_goal_cannot_remain_ready(hub):
    p,rr,gr,_=fixture_graph(hub,second=False)
    graph.record_research_plan(hub,p,"revise",[{"op":"goal_revision","local_id":"A2","goal_id":gr["goal_id"],"expected_rev":1,"statement":"A stronger condition","scope":_scope()}],**as_(0))
    v=graph.graph_view(hub,p,{"route_ref":rr})["records"][0]
    print("G02 revised input",v["inputs"][0]["ready"],v["display_status"])
    assert not v["inputs"][0]["ready"] and v["display_status"]!="CHECK_JOIN"


def _original_review(hub,note):
    import json
    with hub.db.read_tx() as conn:
        row=conn.execute("SELECT link_id,refs_json FROM v4_note WHERE note_id=?",(note,)).fetchone()
        return row["link_id"],json.loads(row["refs_json"])

def test_exact_second_review_requires_side_condition_and_preserves_or(hub):
    p,rr,gr,note=fixture_graph(hub,conditions=True)
    lid,refs=_original_review(hub,note)
    bad=dict(refs,ordinal=1,substitution={"n":"17"})
    def apply(key,ref):
        return graph.record_research_plan(hub,p,key,[{"op":"note","local_id":"a","link_id":lid,"kind":"APPLY_REVIEW","reason":"exact input check","refs":ref}],**as_(1))
    with pytest.raises(ConflictError):
        apply("no_side_condition",bad)
    with pytest.raises(ConflictError):
        apply("wrong_substitution",dict(bad,substitution={"n":"16"},side_condition_checks={"n must be odd":"17 is odd"}))
    correct=dict(bad,hypotheses="n=17 verified",side_condition_checks={"n must be odd":"17=2*8+1"})
    apply("checked_second",correct)
    v=graph.graph_view(hub,p,{"route_ref":rr})["records"][0]
    assert [i["ready"] for i in v["inputs"]]==[True,True]
    assert v["display_status"]=="CHECK_JOIN" and v["J"]=="UNCHECKED"
    with hub.db.read_tx() as c:
        parent=dict(c.execute("SELECT parent_goal_id,parent_rev FROM v4_route WHERE route_id=? AND rev=?",(rr["route_id"],rr["rev"])).fetchone())
        link=dict(c.execute("SELECT * FROM v4_link WHERE link_id=?",(lid,)).fetchone())
    independent=graph.record_research_plan(hub,p,"or",[
        {"op":"goal_revision","local_id":"D","statement":"D","scope":_scope()},
        {"op":"route_revision","local_id":"R","parent":{"goal_id":parent["parent_goal_id"],"rev":parent["parent_rev"]},"rule_kind":"APPLY","inference":{"schema_version":1,"explanation":"D implies T","unmet_conditions":[]},"inputs":[{"goal_ref":{"local_id":"D"},"role":"independent","substitution":{},"side_conditions":[]}]},
        {"op":"link","local_id":"L","goal_ref":{"local_id":"D"},**{k:link[k] for k in ("claim_id","claim_version","claim_hash","artifact_id","artifact_hash","evidence_id","relation")},"locator":{}}
    ],**as_(0))["results"]
    r2={"route_id":independent["R"]["route_id"],"rev":1}
    r2refs=dict(refs,route_ref=r2,goal_ref={"goal_id":independent["D"]["goal_id"],"rev":1},substitution={},hypotheses="D exact independent input")
    graph.record_research_plan(hub,p,"or_apply",[{"op":"note","local_id":"a","link_id":independent["L"]["link_id"],"kind":"APPLY_REVIEW","reason":"independent path checked","refs":r2refs}],**as_(1))
    graph.record_research_plan(hub,p,"revise_A",[{"op":"goal_revision","local_id":"A2","goal_id":gr["goal_id"],"expected_rev":1,"statement":"revised A","scope":_scope()}],**as_(0))
    assert graph.graph_view(hub,p,{"route_ref":rr})["records"][0]["display_status"]=="STALE"
    assert graph.graph_view(hub,p,{"route_ref":r2})["records"][0]["display_status"]=="CHECK_JOIN"
    with hub.db.read_tx() as c:
        assert c.execute("SELECT count(*) FROM v4_goal WHERE goal_id=?",(gr["goal_id"],)).fetchone()[0]==2

def test_join_exact_selection_and_nonformal_connection(hub):
    p,rr,gr,note=fixture_graph(hub,second=False)
    c=hub.propose_claim(problem_id=p,title="Connection",statement="A implies T",**as_(0))
    a=hub.commit_result(problem_id=p,claim_id=c["claim_id"],kind="note",title="Connection argument",content="A fixed natural language connection argument.",**as_(0))
    l=graph.record_research_plan(hub,p,"basis",[{"op":"link","local_id":"l","route_ref":rr,"claim_id":c["claim_id"],"claim_version":1,"claim_hash":c["content_hash"],"artifact_id":a["artifact_id"],"artifact_hash":a["content_hash"],"relation":"SUFFICIENT","locator":{}}],**as_(0))["results"]["l"]["link_id"]
    def join(key,ids,who=2):
        return graph.record_research_plan(hub,p,key,[{"op":"note","local_id":"j","route_ref":rr,"kind":"JOIN_REVIEW","reason":"independent connection assessment","refs":{"verdict":"REVIEWED","apply_review_ids":ids,"connection_basis":{"link_id":l,"reason":"reviewed exact argument with pinned input"}}}],**as_(who))
    with pytest.raises(ConflictError):join("missing_A",[])
    with pytest.raises(PermissionBoundaryError):join("own_basis",[note],0)
    join("exact_join",[note])
    assert graph.graph_view(hub,p,{"route_ref":rr})["records"][0]["J"]=="REVIEWED"
    graph.record_research_plan(hub,p,"basis_objection",[{"op":"note","local_id":"obj","link_id":l,"kind":"OBJECTION","reason":"missing implication","refs":{}}],**as_(3))
    assert graph.graph_view(hub,p,{"route_ref":rr})["records"][0]["J"]=="STALE"
    with hub.db.read_tx() as conn:
        assert conn.execute("SELECT formal_status FROM claims WHERE claim_id=?",(c["claim_id"],)).fetchone()[0]!="FORMAL_VERIFIED"
