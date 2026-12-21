from types import SimpleNamespace
import pytest
from math_hub import verifier as v, scheduling as s, team, finalization as f, research_cycle as r
from math_hub.mcp_server import TOOLS
from test_v38_scheduling import hub, archive, assign, IDS, as_

def test_high_backlog_two_gpt_one_neon(hub, monkeypatch):
    for i in range(10): archive(hub,i)
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    assert assign(hub,0)["finalization_capacity"]==3
    assert assign(hub,2)["actionable_backlog"]==10
    assert assign(hub,4) is None
    assert assign(hub,1)["finalization_capacity"]==3
    assert assign(hub,3) is None
    with hub.db.read_tx() as c:
        assert {row[0] for row in c.execute("SELECT actor_id FROM finalization_dispatch")}=={IDS[0],IDS[2],IDS[1]}

def test_small_backlog_capacity(hub,monkeypatch):
    for i in range(4): archive(hub,i)
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    assert assign(hub,0)["finalization_capacity"]==1
    assert assign(hub,1) is None

def test_fair_persistent_retry(hub,monkeypatch):
    def job(n):
        p=hub.register_problem(title=str(n),original_statement="True",source_ref="test",idempotency_key=str(n),**as_(0))["problem_id"]
        c=hub.propose_claim(problem_id=p,title="True",statement="True",formal_statement="theorem t : True",math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
        a=hub.commit_result(problem_id=p,claim_id=c,kind="lean_proof",title="Lean",content="theorem t : True := trivial -- "+str(n),**as_(0))["artifact_id"]
        return hub.request_verification(problem_id=p,claim_id=c,artifact_id=a,target_declaration="t",**as_(0))["job_id"]
    a,b=job(1),job(2)
    calls=[]
    def runner(source,target,budget,signature):
        calls.append((source,target,budget,signature))
        return v.LeanRunResult(124,"","timeout","test",timed_out=True) if source.endswith("1") and budget==120 else v.LeanRunResult(0,"'t' does not depend on any axioms","","test")
    monkeypatch.setattr(v,"_lean_runner_once",runner)
    w=v.TrustedLeanVerifier(hub.db,secret=b"test")
    out=w.process_next_job()
    assert out["job_id"]==a and out["verdict"]=="RETRY_QUEUED"
    with hub.db.read_tx() as c:
        assert c.execute("SELECT count(*) FROM verification_evidence").fetchone()[0]==0
    w=v.TrustedLeanVerifier(hub.db,secret=b"test")
    assert w.process_next_job()["job_id"]==b
    out=w.process_next_job()
    assert out["job_id"]==a and out["verdict"]=="FORMAL_VERIFIED"
    assert calls[0][:2]==calls[2][:2] and calls[0][3]==calls[2][3]
    assert [x[2] for x in calls]==[120,120,300]

def test_schema_and_diagnostic():
    import jsonschema
    for name,keys in [("record_lane_review",r.CHECKS),("record_lane_audit",f.AUDIT_CHECKS),("record_formal_alignment",f.ALIGNMENT_CHECKS)]:
        schema=next(t for t in TOOLS if t["name"]==name)["inputSchema"]["properties"]["checks"]
        checks={k:"actual finding" for k in keys}
        jsonschema.validate(checks,schema)
        jsonschema.validate({**checks,"source_fidelity":"checked","classification_and_scope":"checked"},schema)
        with pytest.raises(jsonschema.ValidationError): jsonschema.validate({**checks,"source_fidelity":"checked"},schema)
        with pytest.raises(jsonschema.ValidationError): jsonschema.validate({**checks,keys[0]:""},schema)

def test_resource_exit_classification(monkeypatch):
    import sys
    from pathlib import Path
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1]/"src"/"math_hub"))
    from isolated_lean import classify_exit
    metric={"wall_seconds":122,"wall_limit_seconds":120,"cpu_seconds":80,"cpu_limit_seconds":240}
    assert classify_exit(SimpleNamespace(returncode=-9,stdout="",stderr=""),metric)==(True,False)
    assert classify_exit(SimpleNamespace(returncode=-9,stdout="",stderr=""),{**metric,"wall_seconds":1})==(False,True)
    assert classify_exit(SimpleNamespace(returncode=1,stdout="error: (deterministic) timeout, maximum number of heartbeats (200000) has been reached",stderr=""),metric)==(True,False)
