import json,sqlite3
from datetime import timedelta
import pytest
from math_hub import team, research_governance as gov, research_cycle as cycle, worker_identity as wi, formal_papers as fp
from math_hub.db import HubDatabase
from math_hub.models import ConflictError,PermissionBoundaryError
from math_hub.literature_text import normalize
from test_team_audit import h,elect,proposed,as_

@pytest.mark.parametrize("mode",["empty","single"])
def test_archive_independent_of_closure(h,mode):
    svc,ids,work,p=h
    _,pid=elect(h,"DISCOVERY")
    c=work(0,"propose_claim",problem_id=pid,title="Claim",statement="True",math_result_kind="PROOF_CANDIDATE")["claim_id"]
    a=work(0,"commit_result",problem_id=pid,claim_id=c,kind="proof",title="proof",content="Trivial")["artifact_id"]
    t={"claim_id":c,"artifact_id":a}
    target=work(0,"get_lane_target",**t)["target_hash"]
    rv=work(1,"record_lane_review",**t,expected_target_hash=target,verdict="ALIGNED",checks={k:"Independent check" for k in cycle.CHECKS})
    with svc.db.write_tx() as conn:
        for actor in ids:
            if mode=="empty" or wi.family_of(actor)=="neon":team.cooldown(conn,actor,team.now(),"VOTING")
    result=work(0,"archive_research",**t,expected_target_hash=target,review_id=rv["review_id"],disposition="PROOF_CANDIDATE")
    assert result["round_id"] is None and result["closure_deferred"]
    assert cycle.read_research_archive(svc,result["archive_id"])
    with pytest.raises(ConflictError,match="Both model families"):work(0,"request_team_review",problem_id=pid,reason="Consider closure")
    with svc.db.write_tx() as conn:
        conn.execute("UPDATE team_closure_cooldown SET until_at='2000-01-01T00:00:00+00:00'")
        for actor in ids:team.presence(conn,actor)
    assert work(0,"request_team_review",problem_id=pid,reason="Consider closure")["decision"]=="PENDING"

@pytest.mark.parametrize("phase",["PROPOSING","VOTING"])
def test_nonresponders_cannot_poll_back_in(h,phase):
    svc,ids,work,p=h
    if phase=="VOTING":
        eid,e=proposed(h)
        work(0,"cast_topic_vote",election_id=eid,proposal_id=e["proposals"][0]["proposal_id"],rationale="choice")
        missing=set(ids[1:])
    else:
        work(0,"next_research_problem")
        e=team.get_team_state(svc)["election"];eid=e["election_id"]
        missing={e["discovery_actor"],e["audit_actor"]}
    with svc.db.write_tx() as conn:
        now=team.now()
        conn.execute("UPDATE team_elections SET deadline=? WHERE election_id=?",((now-timedelta(seconds=1)).isoformat(),eid))
        team._advance(svc,conn,team._get(conn,eid),now)
        for actor in missing:team.presence(conn,actor,now)
        assert missing.isdisjoint(team.active(conn,now))
        assert json.loads(team._get(conn,eid)["electorate_json"])==e["electorate"]
        for actor in missing:team.presence(conn,actor,now+timedelta(hours=2))
        assert missing.issubset(team.active(conn,now+timedelta(hours=2)))

def test_legacy_invite_reactivation_rejected(h):
    svc,ids,work,p=h
    with svc.db.write_tx() as c:
        c.execute("UPDATE research_worker_invites SET credential_version=3,activation_existing=0 WHERE redeemed_actor_id=?",(ids[0],))
    # Construct independent legacy enrollment with a known handle.
    handle="gpt."+"1"*64
    actor,_=wi._identity(handle,"gpt")
    svc.register_actor(actor_id=actor,display_name=actor,role="AI",auth_token=handle)
    code=wi.issue_invite(svc.db,"gpt")
    import hashlib
    with svc.db.write_tx() as c:c.execute("UPDATE research_worker_invites SET redeemed_actor_id=?,credential_version=3,activation_existing=0 WHERE code_hash=?",(actor,hashlib.sha256(code.encode()).hexdigest()))
    new=wi.issue_invite(svc.db,"gpt")
    with pytest.raises(PermissionBoundaryError,match="fresh random"):wi.join(svc,"gpt",invite_code=new,existing_worker_handle=handle)
    assert wi.join(svc,"gpt",invite_code=new)["worker_id"]!=actor

def test_formal_catalog_is_not_truth(tmp_path,monkeypatch):
    repo="formal-papers-2026";sub="arxiv/2601.00032/"
    row={"repo_name":repo,"repo_subdir":sub,"slug":"arxiv-2601.00032","title":"Graph theory example","arxiv_id":"2601.00032","primary_category":"math.CO","is_disproof":1,"has_errata":1,"megatheorem_count":2}
    path=tmp_path/"catalog.json"
    path.write_text(json.dumps({"built_at":"test","rows":[row]}))
    monkeypatch.setattr(fp,"_fetch_ref",lambda repo,etag:("a"*40,"etag",0))
    x=fp.search("category:math flag:disproof",path=path)
    assert x["matches"]==1 and "not original-paper errors" in x["notice"]
    assert "repository_commit" not in x["results"][0]
    y=fp.search("id:2601.00032",path=path)["results"][0]
    assert y["repository_commit"]=="a"*40 and normalize(y["notes_url"])==y["notes_url"]
    assert fp.search("flag:megatheorem",offset=1,path=path)["results"]==[]
    for url in [y["notes_url"].replace("a"*40,"main"),y["notes_url"].replace("README.md","../../secret"),y["notes_url"].replace("README.md","lakefile.toml"),y["notes_url"].replace("google-deepmind","other")]:
        with pytest.raises(ValueError):normalize(url)

from test_hardening import hub,claim,artifact,queue
def test_policy3_migration_preserves_evidence(hub):
    from math_hub.verifier import TrustedLeanVerifier,LeanRunResult
    db,svc,pid=hub
    cid=claim(svc,pid,"t")
    aid=artifact(svc,pid,cid)
    queue(svc,pid,cid,aid)
    assert TrustedLeanVerifier(db,secret=b"test",runner=lambda src,decl,timeout:LeanRunResult(0,f"'{decl}' does not depend on any axioms","","test")).process_next_job()["verdict"]=="FORMAL_VERIFIED"
    with db.write_tx() as c:
        c.execute("UPDATE verification_evidence SET policy_version=3")
        c.execute("UPDATE problems SET solved_claim_id=?,solved_claim_version=1,publication_status='APPROVED',publication_approved_by='human' WHERE problem_id=?",(cid,pid))
        c.execute("PRAGMA user_version=3")
    new=HubDatabase(db.db_path)
    with new.read_tx() as c:
        assert c.execute("PRAGMA user_version").fetchone()[0]==4
        assert c.execute("SELECT formal_status FROM claims WHERE claim_id=?",(cid,)).fetchone()[0]=="REVERIFY_REQUIRED"
        assert c.execute("SELECT solved_claim_id,publication_status FROM problems WHERE problem_id=?",(pid,)).fetchone()[0] is None
        assert c.execute("SELECT count(*) FROM verification_evidence WHERE policy_version=3").fetchone()[0]==1
