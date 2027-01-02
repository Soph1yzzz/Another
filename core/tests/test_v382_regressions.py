from datetime import datetime, timezone
from types import SimpleNamespace
import pytest
from math_hub import verifier as v, finalization as f, scheduling as s
from test_v38_scheduling import hub, archive, assign, IDS


def test_retry_only_timeout_preserves_exact_input(monkeypatch):
    calls=[]
    def run(source,target,budget,signature):
        calls.append((source,target,budget,signature))
        return v.LeanRunResult(124,"","timeout","profile",timed_out=True) if budget<600 else v.LeanRunResult(0,"'t' does not depend on any axioms","","profile")
    monkeypatch.setattr(v,"_lean_runner_once",run)
    result=v.default_lean_runner("source","t",formal_statement="signature")
    assert calls==[("source","t",b,"signature") for b in (120,300,600)]
    assert result.exit_code==0 and not result.timed_out and len(result.diagnostics)==3
    assert v.parse_print_axioms(result.stdout,"t")==[]


@pytest.mark.parametrize("result",[v.LeanRunResult(1,"","Lean error","profile"),v.LeanRunResult(127,"","sandbox","profile",unavailable=True)])
def test_no_retry_on_non_timeout(monkeypatch,result):
    calls=[]
    monkeypatch.setattr(v,"_lean_runner_once",lambda *args: (calls.append(args),result)[1])
    assert v.default_lean_runner("source","t").exit_code==result.exit_code
    assert len(calls)==1


def test_exhausted_timeout_remains_unverifiable(monkeypatch):
    monkeypatch.setattr(v,"_lean_runner_once",lambda *args:v.LeanRunResult(1,"","CPU limit","profile",timed_out=True))
    result=v.default_lean_runner("source","t")
    assert result.timed_out and result.exit_code==1
    assert [d["budget_seconds"] for d in result.diagnostics]==[120,300,600]


def test_assignment_alias_and_typo_hint(hub,monkeypatch):
    _,aid,_=archive(hub,1,audit=False)
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    assert assign(hub,2)["archive_id"]==aid
    actual=f.get_finalization_target(hub,"assigned",actor_id=IDS[2])
    assert actual["archive_id"]==aid and actual["status"]=="WAITING_LANE_AUDIT"
    assert f.get_finalization_target(hub,"assigned",actor_id=IDS[3])["status"]=="BLOCKED_OR_STALE"
    assert f.get_finalization_target(hub,"assigned")["status"]=="BLOCKED_OR_STALE"
    bad=f.get_finalization_target(hub,"archive_nonexistent",actor_id=IDS[2])
    assert bad["status"]=="BLOCKED_OR_STALE" and bad["assigned_archive_id"]==aid
    assert "source_target" not in bad
    assert "assigned_archive_id" not in f.get_finalization_target(hub,"archive_nonexistent",actor_id=IDS[3])


def test_full_getter_rejects_unretrievable_lease(hub,monkeypatch):
    _,a,_=archive(hub,1,audit=False)
    _,b,_=archive(hub,2,audit=False)
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    assert assign(hub,2)["archive_id"]==a
    verdict={}
    real=f._archive_status
    def status(svc,conn,archive_id,*args,**kwargs):
        if archive_id==a and not kwargs.get("advisory"):
            return {"archive_id":a,"status":"BLOCKED_OR_STALE","reason":"Missing attachment",**verdict}
        return real(svc,conn,archive_id,*args,**kwargs)
    monkeypatch.setattr(f,"_archive_status",status)
    # An inconclusive lookup must not evict a live lease or grant a second one.
    assert assign(hub,2) is None
    with hub.db.read_tx() as c:
        assert c.execute("SELECT archive_id FROM finalization_dispatch WHERE actor_id=?",
                         (IDS[2],)).fetchall()[0][0] == a
    verdict.update(complete=True, current_verdict="REJECTED")
    assert assign(hub,2)["archive_id"]==b
    with hub.db.read_tx() as c:
        assert c.execute("SELECT count(*) FROM finalization_dispatch WHERE archive_id=?",(a,)).fetchone()[0]==0

def test_sandbox_exit_classification(monkeypatch):
    from pathlib import Path
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1]/"src"/"math_hub"))
    from isolated_lean import classify_exit
    metric={"cpu_seconds":241,"cpu_limit_seconds":240,"wall_seconds":120,"wall_limit_seconds":120}
    masked=SimpleNamespace(returncode=1,stdout="",stderr="unshare: sigprocmask unblock failed: Invalid argument\n")
    assert classify_exit(masked,metric)==(True,False)
    assert classify_exit(masked,{**metric,"cpu_seconds":1,"wall_seconds":1})==(False,True)
    assert classify_exit(SimpleNamespace(returncode=1,stdout="Candidate.lean:1: error: type mismatch",stderr=""),metric)==(False,False)
    assert classify_exit(SimpleNamespace(returncode=1,stdout="Candidate.lean:1: error: (kernel) excessive memory consumption detected",stderr=""),metric)==(False,True)
    assert classify_exit(SimpleNamespace(returncode=0,stdout="proof",stderr=""),metric)==(False,False)

def test_assigned_alias_mcp_authentication(hub,monkeypatch):
    from math_hub import worker_identity as wi
    from math_hub.mcp_server import dispatch_tool, TOOLS
    from math_hub.models import PermissionBoundaryError
    from math_hub import team
    _,aid,_=archive(hub,1,audit=False)
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    hub.register_actor(actor_id="gpt",display_name="GPT",role="AI",auth_token="transport")
    one=wi.join(hub,"gpt",invite_code=wi.issue_invite(hub.db,"gpt"),transport="test")
    two=wi.join(hub,"gpt",invite_code=wi.issue_invite(hub.db,"gpt"),transport="test")
    monkeypatch.setattr(team,"active",lambda conn,at:[*IDS,one["worker_id"],two["worker_id"]])
    with hub.db.write_tx() as conn:
        task=s.finalization_assignment(hub,conn,one["worker_id"],datetime.now(timezone.utc))
    assert task["archive_id"]==aid
    def call(handle=None,**args):
        return dispatch_tool(hub,"get_finalization_target",{**args,**({"worker_handle":handle} if handle else {})},actor_id="gpt",auth_token="transport",session_id="test")
    assert call(one["worker_handle"],archive_id="assigned")["archive_id"]==aid
    assert call(two["worker_handle"],archive_id="assigned")["status"]=="BLOCKED_OR_STALE"
    assert call(archive_id="assigned")["status"]=="BLOCKED_OR_STALE"
    with pytest.raises(PermissionBoundaryError):
        call(two["worker_handle"],archive_id="assigned",actor_id=one["worker_id"])
    assert len(TOOLS)==83

def test_dependency_block_explained(hub):
    from math_hub import research_cycle as r
    p,aid,_=archive(hub,1)
    act={"actor_id":IDS[0],"session_id":"test"}
    dep=hub.propose_claim(problem_id=p,title="dep",statement="True",**act)["claim_id"]
    c=hub.propose_claim(problem_id=p,title="Formal True",statement="True",formal_statement="theorem t : True",math_result_kind="PROOF_CANDIDATE",dependencies=[dep],**act)["claim_id"]
    a=hub.commit_result(problem_id=p,claim_id=c,kind="lean_proof",title="Lean",content="theorem t : True := trivial",**act)["artifact_id"]
    q=f.get_finalization_target(hub,aid)
    f.submit_formalization(hub,archive_id=aid,expected_target_hash=q["target_hash"],formal_claim_id=c,formal_artifact_id=a,expected_formal_hash=r.get_lane_target(hub,c,a)["target_hash"],**act)
    hub.request_verification(problem_id=p,claim_id=c,artifact_id=a,target_declaration="t",**act)
    v.TrustedLeanVerifier(hub.db,secret=b"test",runner=lambda *args:v.LeanRunResult(0,"'t' does not depend on any axioms","","test")).process_next_job()
    attempt=f.get_finalization_target(hub,aid)["attempts"][0]
    assert attempt["status"]=="VERIFICATION_RETRY_REQUIRED" and attempt["unverified_dependency_ids"]==[dep]
