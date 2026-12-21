import pytest
import hashlib,json,time
from math_hub import worker_identity as wi, team,literature_text as lt
from math_hub.db import HubDatabase
from math_hub.service import ResearchHubService
from math_hub.models import PermissionBoundaryError
from math_hub.verifier import _mask_comments,default_lean_runner
from test_team_audit import h,proposed

def test_shared_transport_six_distinct(tmp_path,monkeypatch):
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    svc=ResearchHubService(HubDatabase(tmp_path/"enrollment.db"),verifier_secret=b"test")
    workers=[]
    for family in ("gpt","neon"):
        for i in range(3):
            code=wi.issue_invite(svc.db,family)
            a=wi.join(svc,family,transport="shared",invite_code=code)
            with pytest.raises(PermissionBoundaryError):wi.join(svc,family,transport="shared",invite_code=code)
            assert wi.join(svc,family,transport="shared",invite_code=code,existing_worker_handle=a["worker_handle"])["worker_id"]==a["worker_id"]
            assert wi.authenticate(svc,family,a["worker_handle"],transport="new")[0]==a["worker_id"]
            with pytest.raises(PermissionBoundaryError):
                wi.join(svc,"neon" if family=="gpt" else "gpt",transport="shared",invite_code=code)
            workers.append(a)
    assert len({a["worker_id"] for a in workers})==6
    with pytest.raises(PermissionBoundaryError):wi.join(svc,"gpt",transport="shared")
    with svc.db.read_tx() as c:
        assert c.execute("SELECT count(*) FROM research_worker_invites WHERE redeemed_actor_id IS NOT NULL").fetchone()[0]==6

def test_legacy_activation(tmp_path,monkeypatch):
    monkeypatch.delenv("MATH_HUB_TEAM_MODE",raising=False)
    monkeypatch.delenv("MATH_HUB_REQUIRE_INVITES",raising=False)
    svc=ResearchHubService(HubDatabase(tmp_path/"legacy.db"),verifier_secret=b"test")
    a=wi.join(svc,"gpt")
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    with pytest.raises(PermissionBoundaryError):wi.authenticate(svc,"gpt",a["worker_handle"])
    code=wi.issue_invite(svc.db,"gpt")
    b=wi.join(svc,"gpt",existing_worker_handle=a["worker_handle"],invite_code=code)
    assert a["worker_handle"]==b["worker_handle"] and a["worker_id"]==b["worker_id"]

def test_cached_literature(tmp_path,monkeypatch):
    monkeypatch.setattr(lt,"__file__",str(tmp_path/"src"/"math_hub"/"literature_text.py"))
    url="https://arxiv.org/pdf/2401.12345"
    cache=tmp_path/"data"/"literature_cache"
    cache.mkdir(parents=True)
    (cache/(hashlib.sha256(url.encode()).hexdigest()+".json")).write_text(json.dumps({"source_url":url,"retrieved_at_unix":time.time(),"source_sha256":"x","media_type":"application/pdf","text":"cached source text","truncated":False}))
    assert "cached source text" in str(lt.read_literature_text(url))
    assert "cached source text" in str(lt.read_literature_text(url))

def test_runoff_retains_thread(h):
    svc,ids,work,old=h
    eid,e=proposed(h)
    m=work(0,"send_team_message",election_id=eid,kind="QUESTION",body="Question about the first route?",idempotency_key="runoff-q")
    for i,choice in enumerate([e["proposals"][0]["proposal_id"],e["proposals"][1]["proposal_id"],"ABSTAIN"]):
        work(i,"cast_topic_vote",election_id=eid,proposal_id=choice,rationale="Test")
    work(0,"next_research_problem")
    r=team.get_team_state(svc)["election"]
    rid=r["election_id"]
    assert rid!=eid
    assert any(q["message_id"]==m["message_id"] for q in work(1,"list_team_messages",election_id=rid))
    work(1,"send_team_message",election_id=rid,kind="RESPONSE",body="Answer in runoff.",reply_to=m["message_id"],idempotency_key="runoff-a")

def test_character_literal_mask():
    assert "sorry" in _mask_comments('def c := \'"\'\n theorem t : True := sorry')
    assert "sorry" not in _mask_comments('def c := \'"\'\n -- sorry\n theorem t : True := trivial')
    assert "n'" in _mask_comments("def n' := 1")

def test_rigid_universe_permutation():
    source="universe u v\ntheorem t (A : Type u) (B : Type v) : A = A \\u2227 B = B := by constructor <;> rfl"
    source=source.replace("\\u2227","\u2227")
    r=default_lean_runner(source,"t",formal_statement="theorem t (A : Type v) (B : Type u) : A = A \u2227 B = B")
    assert r.exit_code==0,r

def test_deadline_removes_nonresponders_not_electorate(h):
    from datetime import datetime,timezone,timedelta
    svc,ids,work,old=h
    eid,e=proposed(h)
    work(0,"cast_topic_vote",election_id=eid,proposal_id=e["proposals"][0]["proposal_id"],rationale="Vote")
    work(1,"get_team_state")
    with svc.db.write_tx() as c:
        team.presence(c,ids[1],datetime.now(timezone.utc))
        c.execute("UPDATE team_elections SET deadline=? WHERE election_id=?",((datetime.now(timezone.utc)-timedelta(seconds=1)).isoformat(),eid))
    work(0,"next_research_problem")
    with svc.db.read_tx() as c:
        assert ids[1] not in team.active(c,team.now())
        assert json.loads(c.execute("SELECT electorate_json FROM team_elections WHERE election_id=?",(eid,)).fetchone()[0])==e["electorate"]
