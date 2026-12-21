"""Reproduce Astra A1-A3/B1-B6 with disposable databases."""
import pytest
from datetime import datetime, timezone, timedelta
from math_hub import v4_graph as graph, v4_migration as migration, v4_trials as trials, v4_composition as comp, finalization as f, research_cycle as r, another
from math_hub.models import ConflictError
from test_v400_d2_audit import hub, as_, _scope, _problem, _add_signed_evidence, IDS, archive
from test_v400_gpt_contract import fixture_graph

def test_a1_rejection_survives_unrelated_link(hub):
    p,rr,_,_=fixture_graph(hub,second=False)
    graph.record_research_plan(hub,p,"reject",[{"op":"note","local_id":"n","route_ref":rr,"kind":"JOIN_REVIEW","reason":"gap","refs":{"verdict":"REJECTED","apply_review_ids":[],"connection_basis":{"reason":"gap"}}}],**as_(2))
    def status():return graph.graph_view(hub,p,{"route_ref":rr})["records"][0]["display_status"]
    assert status()=="REJECTED"
    c=hub.propose_claim(problem_id=p,title="reference",statement="other",**as_(2))
    graph.record_research_plan(hub,p,"ref",[{"op":"link","local_id":"l","route_ref":rr,"claim_id":c["claim_id"],"claim_version":1,"claim_hash":c["content_hash"],"relation":"RELATED","locator":{}}],**as_(2))
    assert status()=="REJECTED"

@pytest.mark.parametrize("scope",[
    _scope(),dict(_scope(),bounds="UNKNOWN"),dict(_scope(),definitions=["UNKNOWN"]),dict(_scope(),assumptions=["UNKNOWN"]),dict(_scope(),binders=[{"name":"n","type":"UNKNOWN","quantifier":"FORALL"}]),_scope(domain="UNKNOWN")
])
def test_a2_counterexample_requires_known_scope(hub,scope):
    p=_problem(hub,"counterexample")
    migration.migrate(hub.db)
    c=hub.propose_claim(problem_id=p,title="CE",statement="not P",formal_statement="theorem ce : True",math_result_kind="COUNTEREXAMPLE_CANDIDATE",**as_(0))
    a=hub.commit_result(problem_id=p,claim_id=c["claim_id"],kind="lean_proof",title="CE",content="theorem ce : True := trivial",**as_(0))
    ev,_=_add_signed_evidence(hub,p,c["claim_id"],a["artifact_id"],"ce")
    plan=graph.record_research_plan(hub,p,"plan",[
        {"op":"goal_revision","local_id":"G","statement":"P","scope":scope},
        {"op":"link","local_id":"L","goal_ref":{"local_id":"G"},"claim_id":c["claim_id"],"claim_version":1,"claim_hash":c["content_hash"],"artifact_id":a["artifact_id"],"artifact_hash":a["content_hash"],"evidence_id":ev,"relation":"CONTRADICTS","locator":{}}
    ],**as_(0))["results"]
    gr={"goal_id":plan["G"]["goal_id"],"rev":1}
    refs={"verdict":"APPLICABLE","goal_ref":gr,"route_ref":None,"ordinal":None,"substitution":{},"hypotheses":"checked","quantifiers":"checked","domain":"Nat","definitions":"checked","claim_hash":c["content_hash"],"artifact_hash":a["content_hash"],"evidence_id":ev,"counterexample":{"instance":"n=1","assumptions_satisfied":"checked","conclusion_negated":"checked"}}
    graph.record_research_plan(hub,p,"review",[{"op":"note","local_id":"n","link_id":plan["L"]["link_id"],"kind":"APPLY_REVIEW","reason":"checked","refs":refs}],**as_(1))
    assert graph.graph_view(hub,p,{"goal_ref":gr})["records"][0]["counterexample_warning_all_routes"]==(scope==_scope())

def formal_fixture(hub,migrated):
    p,aid,_=archive(hub,17)
    if migrated:migration.migrate(hub.db)
    c=hub.propose_claim(problem_id=p,title="Lean",statement="True",formal_statement="theorem t : True",math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    a=hub.commit_result(problem_id=p,claim_id=c,kind="lean_proof",title="Lean",content="theorem t : True := trivial",**as_(0))["artifact_id"]
    q=f.get_finalization_target(hub,aid)
    x=f.submit_formalization(hub,archive_id=aid,expected_target_hash=q["target_hash"],formal_claim_id=c,formal_artifact_id=a,expected_formal_hash=r.get_lane_target(hub,c,a)["target_hash"],**as_(0))["attempt_id"]
    return p,c,a,x

def test_b1_mismatched_declaration_rejected_before_job(hub):
    p,c,a,x=formal_fixture(hub,True)
    with pytest.raises(ConflictError):
        hub.request_verification(problem_id=p,claim_id=c,artifact_id=a,target_declaration="different",after_attempt_id=x,**as_(0))
    with hub.db.read_tx() as conn:assert conn.execute("SELECT count(*) FROM verification_jobs").fetchone()[0]==0
    assert hub.request_verification(problem_id=p,claim_id=c,artifact_id=a,target_declaration="t",after_attempt_id=x,**as_(0))["job_id"]

@pytest.mark.parametrize("mutation",["missing","duplicate"])
def test_b2_legacy_audit_missing_or_duplicate_request(hub,mutation):
    p,c,a,x=formal_fixture(hub,False)
    j=hub.request_verification(problem_id=p,claim_id=c,artifact_id=a,target_declaration="t",**as_(0))["job_id"]
    assert migration.audit_legacy_order_compatibility(hub)["clean_for_cutover"]
    with hub.db.write_tx() as conn:
        row=conn.execute("SELECT * FROM events WHERE entity_id=? AND event_type='VERIFICATION_REQUESTED'",(j,)).fetchone()
        if mutation=="missing":conn.execute("DELETE FROM events WHERE event_id=?",(row["event_id"],))
        else:
            cols=[k for k in row.keys() if k!="event_id"]
            conn.execute("INSERT INTO events ("+",".join(cols)+") VALUES ("+",".join("?" for _ in cols)+")",tuple(row[k] for k in cols))
    audit=migration.audit_legacy_order_compatibility(hub)
    assert not audit["clean_for_cutover"]
    assert any(e.get("job_id")==j for e in audit["ambiguous_or_missing"])

@pytest.mark.parametrize("expired",[False,True])
def test_b3_b4_owned_trial_strategy_without_scope(hub,expired):
    import time
    p=_problem(hub,"history")
    migration.migrate(hub.db)
    future=(datetime.now(timezone.utc)+timedelta(seconds=1.2 if expired else 60)).isoformat()
    with hub.db.write_tx() as conn:
        conn.execute("INSERT INTO research_dispatch VALUES(?,?,?)",(IDS[0],p,future))
        ref=trials.ref_of(conn.execute("SELECT * FROM v4_trial WHERE actor_id=? AND state='ACTIVE'",(IDS[0],)).fetchone())
    a=hub.commit_result(problem_id=p,kind="note",title="note",content="search",trial_ref=ref,**as_(0))
    if expired:time.sleep(1.3)
    args=dict(artifact_id=a["artifact_id"],strategy="enumerate",outcome="PARTIAL",findings="found",limitations="limited",transferable="no",trial_ref=ref,close_as="blocked",idempotency_key="strategy",**as_(0))
    outcome=another.record_strategy_outcome(hub,**args)
    assert outcome["attribution"]["historical_only"]==expired
    assert not outcome["attribution"]["released"]
    assert another.record_strategy_outcome(hub,**args)==outcome
    result=another.search_research_knowledge(hub,query="enumerate",problem_id=p,view="evidence",scope={"trial_ref":{"trial_id":ref["trial_id"]}},actor_id=IDS[0])
    assert [x["outcome_id"] for x in result["results"]]==[outcome["outcome_id"]]
    assert result["results"][0]["failure_scope_kind"]=="LEGACY_UNSCOPED"

def test_b5_goal_route_pagination(hub):
    p=_problem(hub,"pages")
    migration.migrate(hub.db)
    changes=[{"op":"goal_revision","local_id":"G","statement":"G","scope":_scope()}]
    changes += [{"op":"route_revision","local_id":"R"+str(i),"parent":{"local_id":"G"},"rule_kind":"DIRECT","inference":{"schema_version":1,"explanation":"route "+str(i),"unmet_conditions":[]},"inputs":[]} for i in range(3)]
    plan=graph.record_research_plan(hub,p,"pages",changes,**as_(0))["results"]
    q={"goal_ref":{"goal_id":plan["G"]["goal_id"],"rev":1}}
    a=graph.graph_view(hub,p,q,limit=1)
    b=graph.graph_view(hub,p,dict(q,cursor=a["next_cursor"]),limit=1)
    c=graph.graph_view(hub,p,dict(q,cursor=b["next_cursor"]),limit=1)
    ids=[v["records"][0]["routes"][0]["route_id"] for v in (a,b,c)]
    assert len(set(ids))==3 and not c["has_more"]
    assert graph.graph_view(hub,p,q,limit=1,offset=1)["records"][0]["routes"][0]["route_id"]==ids[1]

@pytest.mark.parametrize("pin",["not_a_version",True,{"version":1,"unexpected":"x"},{"version":True}])
def test_b6_expected_revision_strict(hub,pin):
    p=_problem(hub,"pin")
    migration.migrate(hub.db)
    with pytest.raises(ValueError):
        comp.composition_profile(hub,"clm_missing","art_missing",{"destination_problem_id":p,"expected_revisions":{"clm_missing":pin}})
