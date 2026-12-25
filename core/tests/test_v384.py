from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from pathlib import Path
import pytest
from math_hub import verifier as v, team, scheduling as s, finalization as f, research_cycle as r
from math_hub.mcp_server import TOOLS
from test_v38_scheduling import hub, archive, assign, IDS, as_

def make_job(hub):
    p=hub.register_problem(title="test",original_statement="True",source_ref="test",idempotency_key="v384",**as_(0))["problem_id"]
    c=hub.propose_claim(problem_id=p,title="True",statement="True",formal_statement="theorem t : True",math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    a=hub.commit_result(problem_id=p,claim_id=c,kind="lean_proof",title="Lean",content="theorem t : True := trivial",**as_(0))["artifact_id"]
    return c,hub.request_verification(problem_id=p,claim_id=c,artifact_id=a,target_declaration="t",**as_(0))["job_id"]

def assert_stale(hub,j):
    with hub.db.read_tx() as conn:
        row=conn.execute("SELECT status,finished_at FROM verification_jobs WHERE job_id=?",(j,)).fetchone()
        assert row["status"]=="STALE" and row["finished_at"]
        assert not conn.execute("SELECT 1 FROM verification_retry_state WHERE job_id=?",(j,)).fetchone()
        assert not conn.execute("SELECT 1 FROM verification_evidence WHERE job_id=?",(j,)).fetchone()

@pytest.mark.parametrize("stage",["queued","running","retry"])
def test_stale_owned_jobs(hub,monkeypatch,stage):
    c,j=make_job(hub)
    def change():
        with hub.db.write_tx() as conn: conn.execute("UPDATE claims SET content_hash='changed' WHERE claim_id=?",(c,))
    if stage=="queued": change()
    def run(*args):
        assert stage!="queued"
        change()
        return v.LeanRunResult(124,"","timeout","test",timed_out=True) if stage=="retry" else v.LeanRunResult(0,"'t' does not depend on any axioms","","test")
    monkeypatch.setattr(v,"_lean_runner_once",run)
    w=v.TrustedLeanVerifier(hub.db,secret=b"test")
    assert w.process_next_job()["verdict"]=="STALE"
    assert_stale(hub,j)
    assert w.process_next_job() is None

def test_reclaim_stage_and_fence(hub,monkeypatch):
    c,j=make_job(hub)
    with hub.db.write_tx() as conn:
        stamp=(datetime.now(timezone.utc)-timedelta(seconds=1200)).isoformat()
        conn.execute("UPDATE verification_jobs SET status='RUNNING',started_at=? WHERE job_id=?",(stamp,j))
    def run(*args):
        with hub.db.write_tx() as conn:
            conn.execute("UPDATE verification_jobs SET started_at='replacement' WHERE job_id=?",(j,))
        return v.LeanRunResult(0,"'t' does not depend on any axioms","","test")
    monkeypatch.setattr(v,"_lean_runner_once",run)
    assert v.TrustedLeanVerifier(hub.db,secret=b"test").process_next_job()["verdict"]=="STALE"
    with hub.db.read_tx() as conn:
        assert tuple(conn.execute("SELECT status,started_at FROM verification_jobs WHERE job_id=?",(j,)).fetchone())==("RUNNING","replacement")
        assert conn.execute("SELECT count(*) FROM verification_evidence").fetchone()[0]==0

def test_skewed_roster(hub,monkeypatch):
    extra="neon-"+"6"*32
    hub.register_actor(actor_id=extra,display_name=extra,role="AI",auth_token=extra)
    for i in range(10): archive(hub,i)
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    monkeypatch.setattr(team,"active",lambda *args:[IDS[0],IDS[1],IDS[3],extra])
    assert assign(hub,1)
    assert assign(hub,3)
    with hub.db.write_tx() as conn:
        assert s.finalization_assignment(hub,conn,extra,datetime.now(timezone.utc)) is None
    assert assign(hub,0)

def test_signal_and_heartbeat(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1]/"src"/"math_hub"))
    from isolated_lean import classify_exit,resource_kind
    metric={"wall_seconds":5,"wall_limit_seconds":120,"cpu_seconds":2,"cpu_limit_seconds":240}
    def result(code,msg=""): return SimpleNamespace(returncode=code,stdout=msg,stderr="")
    assert classify_exit(result(137),metric)==(False,True)
    assert classify_exit(result(139),metric)==(False,True)
    assert classify_exit(result(137),{**metric,"wall_seconds":119.5})==(True,False)
    assert resource_kind(result(137,"error: (kernel) excessive memory consumption detected"),{**metric,"wall_seconds":120})=="MEMORY_LIMIT"
    assert classify_exit(result(1,"error: type mismatch, (deterministic) timeout and heartbeats"),metric)==(False,False)
    assert classify_exit(result(1,"Candidate.lean:3:2: error: (deterministic) timeout at isDefEq, maximum number of heartbeats (200000) has been reached"),metric)==(True,False)

def test_schema_bounds():
    catalog={t["name"]:t["inputSchema"]["properties"] for t in TOOLS}
    for n in ("record_lane_review","record_lane_audit","record_formal_alignment"):
        assert all(v["maxLength"]==16000 for v in catalog[n]["checks"]["properties"].values())
    assert catalog["submit_topic_proposal"]["candidate"]["properties"]["field"]["enum"]
    assert catalog["submit_topic_proposal"]["candidate"]["properties"]["source_kind"]["enum"]==["ORIGINAL_PAPER","AI_FORMALIZATION"]
    for props in catalog.values():
        if "idempotency_key" in props: assert props["idempotency_key"]["maxLength"]==128

def test_revision_terminalizes_retry(hub,monkeypatch):
    c,j=make_job(hub)
    monkeypatch.setattr(v,"_lean_runner_once",lambda *args:v.LeanRunResult(124,"","timeout","test",timed_out=True))
    w=v.TrustedLeanVerifier(hub.db,secret=b"test")
    assert w.process_next_job()["verdict"]=="RETRY_QUEUED"
    hub.update_claim(claim_id=c,expected_version=1,statement="Changed",**as_(0))
    assert_stale(hub,j)
    assert w.process_next_job() is None

def test_legacy_key_bounds(hub,monkeypatch):
    from math_hub.mcp_server import dispatch_tool
    monkeypatch.delenv("MATH_HUB_REQUIRE_WORKER",raising=False)
    for key in ("","x"*129):
        with pytest.raises(ValueError,match="idempotency_key"):
            dispatch_tool(hub,"register_problem",{"idempotency_key":key},actor_id=IDS[0],auth_token=IDS[0],session_id="test")

def test_skewed_unretrievable_target(hub,monkeypatch):
    for i in range(10): archive(hub,i)
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    assert assign(hub,0) and assign(hub,2)
    original=s._tasks
    def tasks(svc,c,roster,cache=None,**options):
        for i,(t,eligible) in enumerate(original(svc,c,roster,cache,**options)):
            yield t, (eligible if i<2 else ({IDS[1]} if i==2 else {IDS[4]}))
    monkeypatch.setattr(s,"_tasks",tasks)
    # The only Neon-eligible unoccupied target cannot be retrieved.
    old=s._retrievable
    def retrievable(svc,c,t,cache=None):
        return old(svc,c,t,cache) and t["archive_id"]!=third
    with hub.db.write_tx() as conn:
        third=list(original(hub,conn,set(IDS)))[2][0]["archive_id"]
    monkeypatch.setattr(s,"_retrievable",retrievable)
    assert assign(hub,4)
