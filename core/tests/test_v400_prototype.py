from datetime import datetime,timezone,timedelta
import pytest
from math_hub import v4_migration as migration,v4_trials as t,v4_graph as g,mcp_server
from math_hub.models import ConflictError
from test_v38_scheduling import hub,as_,IDS

def problem(h):
    return h.register_problem(title="D2 test",original_statement="True",source_ref="test",idempotency_key="p",**as_(0))["problem_id"]

def scope():
    return dict(schema_version=1,binders=[],domain="Prop",assumptions=[],definitions=[],bounds="none",unknown_reason="none")

def test_migrate_root_and_artifact(hub):
    p=problem(hub)
    assert migration.migrate(hub.db)["tables"]==11
    assert migration.migrate(hub.db)["status"]=="ALREADY_MIGRATED"
    with hub.db.write_tx() as c:
        c.execute("INSERT INTO research_dispatch VALUES(?,?,?)",(IDS[0],p,(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()))
        root=t.ref_of(c.execute("SELECT * FROM v4_trial WHERE actor_id=?",(IDS[0],)).fetchone())
        assert root["generation"]==1
    art=hub.commit_result(problem_id=p,kind="note",title="test",content="real test",trial_ref=root,idempotency_key="a",**as_(0))
    assert hub.commit_result(problem_id=p,kind="note",title="test",content="real test",trial_ref=root,idempotency_key="a",**as_(0))==art
    with hub.db.write_tx() as c:
        assert c.execute("SELECT count(*) FROM v4_trial_ref WHERE ref_id=?",(art["artifact_id"],)).fetchone()[0]==1
        c.execute("DELETE FROM research_dispatch WHERE actor_id=?",(IDS[0],))
        assert c.execute("SELECT state FROM v4_trial WHERE trial_id=?",(root["trial_id"],)).fetchone()[0]=="RELEASED"
        c.execute("INSERT INTO research_dispatch VALUES(?,?,?)",(IDS[0],p,(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()))
        assert c.execute("SELECT generation FROM v4_trial WHERE state='ACTIVE'").fetchone()[0]==2
    with pytest.raises(ConflictError):
        hub.commit_result(problem_id=p,kind="note",title="stale",content="test",trial_ref=root,**as_(0))

def test_plan_batch_atomic_and_catalog(hub):
    p=problem(hub);migration.migrate(hub.db)
    changes=[dict(op="goal_revision",local_id="g",statement="True",scope=scope())]
    result=g.record_research_plan(hub,p,"plan",changes,**as_(0))
    assert g.record_research_plan(hub,p,"plan",changes,**as_(0))==result
    with pytest.raises(ConflictError):
        g.record_research_plan(hub,p,"plan",[dict(changes[0],statement="False")],**as_(0))
    with pytest.raises(ValueError):
        g.record_research_plan(hub,p,"bad",changes+[dict(op="bad",local_id="bad")],**as_(0))
    with hub.db.read_tx() as c:
        assert c.execute("SELECT count(*) FROM v4_goal").fetchone()[0]==1
        assert migration.validate(c,require_active=True)
        assert not c.execute("PRAGMA foreign_key_check").fetchone()
    assert len(mcp_server.tool_catalog(False))==83
    assert len(mcp_server.tool_catalog(True))==84
    assert g.graph_view(hub,p,{})["records"][0]["J"]=="UNCHECKED"


def test_formal_binding_order(hub):
    from test_v38_scheduling import archive
    from math_hub import finalization as f,research_cycle as r,v4_order as order
    p,aid,_=archive(hub,17)
    migration.migrate(hub.db)
    c=hub.propose_claim(problem_id=p,title="Lean",statement="True",formal_statement="theorem t : True",math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    a=hub.commit_result(problem_id=p,claim_id=c,kind="lean_proof",title="Lean",content="theorem t : True := trivial",**as_(0))["artifact_id"]
    args=dict(problem_id=p,claim_id=c,artifact_id=a,target_declaration="t",**as_(0))
    early=hub.request_verification(**args,idempotency_key="early")
    assert early["formal_binding"]["purpose"]=="EXPLORATION"
    q=f.get_finalization_target(hub,aid)
    x=f.submit_formalization(hub,archive_id=aid,expected_target_hash=q["target_hash"],formal_claim_id=c,formal_artifact_id=a,expected_formal_hash=r.get_lane_target(hub,c,a)["target_hash"],**as_(0))["attempt_id"]
    assert hub.request_verification(**args,idempotency_key="early")==early
    new=hub.request_verification(**args,after_attempt_id=x,idempotency_key="late")
    assert new["job_id"]!=early["job_id"]
    assert new["formal_binding"]["attempt_id"]==x
    assert hub.request_verification(**args,after_attempt_id=x,idempotency_key="late2")["job_id"]==new["job_id"]
    with hub.db.read_tx() as conn:
        att=conn.execute("SELECT * FROM formalization_attempts WHERE attempt_id=?",(x,)).fetchone()
        jobs={j["job_id"]:j for j in conn.execute("SELECT * FROM verification_jobs")}
        assert not order.matches(hub,conn,att,jobs[early["job_id"]])
        assert order.matches(hub,conn,att,jobs[new["job_id"]])


def test_composition_candidate_only(hub):
    from math_hub.v4_composition import composition_profile
    p=problem(hub);migration.migrate(hub.db)
    c=hub.propose_claim(problem_id=p,title="Lean",statement="True",formal_statement="theorem t : True",math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    a=hub.commit_result(problem_id=p,claim_id=c,kind="lean_proof",title="Lean",content="theorem t : True := trivial",**as_(0))["artifact_id"]
    x=composition_profile(hub,c,a,{"destination_problem_id":p})
    assert x["advisory_only"] and not x["lean_typecheck_performed"]
    assert x["status"]=="CANDIDATES_ONLY"
    assert x["candidates"][0]["status"]=="UNVERIFIED_CANDIDATE"
