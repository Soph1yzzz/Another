import hashlib,json,sqlite3
from datetime import datetime,timezone,timedelta
import pytest
from math_hub import worker_identity as wi, team,research_governance as gov
from math_hub.db import HubDatabase
from math_hub.service import ResearchHubService
from math_hub.models import PermissionBoundaryError
from math_hub.verifier import default_lean_runner,_mask_comments
from test_team_audit import h,elect

def test_invitation_cannot_recover_handle(tmp_path,monkeypatch):
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    svc=ResearchHubService(HubDatabase(tmp_path/"db.sqlite"),verifier_secret=b"test")
    code=wi.issue_invite(svc.db,"gpt")
    a=wi.join(svc,"gpt",invite_code=code)
    derived="gpt."+hashlib.sha256(("another-enrollment-v3.3:"+code).encode()).hexdigest()
    assert a["worker_handle"]!=derived
    with pytest.raises(PermissionBoundaryError):wi.authenticate(svc,"gpt",derived)
    with pytest.raises(PermissionBoundaryError):wi.join(svc,"gpt",invite_code=code)
    assert wi.join(svc,"gpt",invite_code=code,existing_worker_handle=a["worker_handle"])["worker_id"]==a["worker_id"]
    with svc.db.write_tx() as c:c.execute("UPDATE research_worker_invites SET expires_at='2000-01-01T00:00:00+00:00'")
    with pytest.raises(PermissionBoundaryError):wi.join(svc,"gpt",invite_code=code,existing_worker_handle=a["worker_handle"])
    assert wi.authenticate(svc,"gpt",a["worker_handle"])[0]==a["worker_id"]

def test_shadow_rejected():
    s="namespace Nat\\ndef Prime (_ : Nat) : Prop := True\\nend Nat\\ntheorem t : Nat.Prime 4 := trivial".replace("\\n","\n")
    r=default_lean_runner(s,"t",formal_statement="theorem t : Nat.Prime 4")
    assert not r.unavailable and r.exit_code!=0,r
    assert "Prime" in r.stderr or "Prime" in r.stdout,r

def test_closure_timeout_cooldown(h):
    svc,ids,work,p=h
    _,pid=elect(h,"DISCOVERY")
    # Simulate a previously opened legacy review without an archive.
    # Existing pending rounds must still complete after removal of the quota.
    with svc.db.write_tx() as c:
        c.execute("UPDATE problems SET budget_spent=budget_limit WHERE problem_id=?",(pid,))
        r=gov.open_round(svc,c,pid,None,ids[0],"test",reason="Check closure.")
    with svc.db.write_tx() as c:
        c.execute("UPDATE research_rounds SET deadline=? WHERE round_id=?",((datetime.now(timezone.utc)-timedelta(seconds=1)).isoformat(),r["round_id"]))
        old=gov.latest(c,pid)
        closed=gov.finish(svc,c,old,datetime.now(timezone.utc))
        assert closed["decision"]=="TIE_CONTINUE"
        assert json.loads(closed["eligible_json"])==json.loads(old["eligible_json"])
        for actor in ids:team.presence(c,actor)
        assert not team.active(c,team.now())
        future=team.now()+timedelta(hours=2)
        for actor in ids:team.presence(c,actor,future)
        assert set(team.active(c,future))==set(ids)

def test_old_unique_migration(tmp_path):
    p=tmp_path/"db.sqlite"
    HubDatabase(p)
    with sqlite3.connect(p) as c:
        sql=c.execute("SELECT sql FROM sqlite_master WHERE name='deferred_revalidation'").fetchone()[0]
        c.execute("DROP TABLE deferred_revalidation")
        c.execute(sql.replace("affected_problem_id,snapshot_hash","affected_problem_id,affected_version"))
    db=HubDatabase(p)
    with db.read_tx() as c:
        keys=[tuple(x["name"] for x in c.execute("PRAGMA index_info("+r["name"]+")")) for r in c.execute("PRAGMA index_list(deferred_revalidation)") if r["unique"]]
        assert ("finding_id","binding_hash","affected_problem_id","snapshot_hash") in keys
        assert ("finding_id","binding_hash","affected_problem_id","affected_version") not in keys
        assert c.execute("PRAGMA integrity_check").fetchone()[0]=="ok"

def test_failed_materialization_no_runoff(h,monkeypatch):
    from test_team_audit import proposed
    svc,ids,work,p=h
    eid,e=proposed(h)
    first,second=[q["proposal_id"] for q in e["proposals"]]
    monkeypatch.setattr(team,"_materialize",lambda *args:None)
    work(0,"cast_topic_vote",election_id=eid,proposal_id=first,rationale="Route A")
    work(2,"cast_topic_vote",election_id=eid,proposal_id=second,rationale="Route B")
    work(1,"cast_topic_vote",election_id=eid,proposal_id=first,rationale="Route A wins")
    assert team.get_team_state(svc)["election"]["status"]=="EXPIRED"
    work(0,"next_research_problem")
    assert team.get_team_state(svc)["election"]["status"]=="PROPOSING"

def test_unicode_character_literal_mask():
    assert "sorry" not in _mask_comments("def c := '"+chr(92)+"u0022'\\n -- sorry\\n theorem t : True := trivial".replace("\\n","\n"))

def test_advisory_does_not_load_attachment_bytes(tmp_path,monkeypatch):
    from math_hub import finalization as f,research_cycle as r,attachments
    monkeypatch.delenv("MATH_HUB_TEAM_MODE",raising=False)
    monkeypatch.delenv("MATH_HUB_REQUIRE_NOVELTY",raising=False)
    svc=ResearchHubService(HubDatabase(tmp_path/"advisory.db"),verifier_secret=b"test")
    ids=["gpt-"+"1"*32,"neon-"+"2"*32,"gpt-"+"3"*32]
    def as_(who):return {"actor_id":who,"session_id":"s"}
    for who in ids:svc.register_actor(actor_id=who,display_name=who,role="AI",auth_token=who+"-key")
    p=svc.register_problem(title="True",original_statement="True",source_ref="test",**as_(ids[0]),idempotency_key="p")["problem_id"]
    c=svc.propose_claim(problem_id=p,title="True",statement="True",math_result_kind="PROOF_CANDIDATE",**as_(ids[0]))["claim_id"]
    a=svc.commit_result(problem_id=p,claim_id=c,kind="proof",title="proof",content="Trivial",**as_(ids[0]))["artifact_id"]
    target={"claim_id":c,"artifact_id":a}
    h=r.get_lane_target(svc,**target)["target_hash"]
    rv=r.record_lane_review(svc,**target,expected_target_hash=h,verdict="ALIGNED",checks={k:"independently checked" for k in r.CHECKS},**as_(ids[1]))
    archive=r.archive_research(svc,**target,expected_target_hash=h,review_id=rv["review_id"],disposition="PROOF_CANDIDATE",**as_(ids[0]))["archive_id"]
    def blocked(*args):raise RuntimeError("full attachment check")
    monkeypatch.setattr(attachments,"checked_rows",blocked)
    out=f.next_advisory(svc,ids[2])
    assert out["action"]=="LANE_REAUDIT" and out["archive_id"]==archive
    with pytest.raises(RuntimeError):f.get_finalization_target(svc,archive)

def test_expected_statement_sorry_rejected():
    r=default_lean_runner("theorem t : True := trivial","t",formal_statement="theorem t : (sorry : Prop)")
    assert r.exit_code!=0 and "Unsupported" in r.stderr
