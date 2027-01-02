"""Isolated regression: no live workers, claims, credentials or verifier."""
import pytest
from math_hub import research_cycle as r, scheduling, team
from math_hub import finalization_coverage as cover
from test_semantic_quorum import hub, signed, review, f, status, v4_migration, legacy_fixture
from test_v38_scheduling import IDS, as_, assign, archive


def lane(h):
    p=h.register_problem(title="Lane",original_statement="True",source_ref="test",
                         **as_(1),idempotency_key="review")["problem_id"]
    c=h.propose_claim(problem_id=p,title="True",statement="True",
                      math_result_kind="PROOF_CANDIDATE",**as_(1))["claim_id"]
    a=h.commit_result(problem_id=p,claim_id=c,kind="proof",title="proof",
                      content="True",**as_(1))["artifact_id"]
    r.request_lane_review(h,claim_id=c,artifact_id=a,
        expected_target_hash=r.get_lane_target(h,c,a)["target_hash"],
        disposition="PROOF_CANDIDATE",**as_(1))


def enable(h, monkeypatch):
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    with h.db.write_tx() as conn:
        conn.execute("UPDATE research_rounds SET decision='ARCHIVE' WHERE decision='PENDING'")


@pytest.mark.parametrize("dependent",[False,True])
def test_lane_competes_with_exact_handoff(hub,monkeypatch,dependent):
    v4_migration.migrate(hub.db)
    p,c,ar,x,q=signed(hub,"Root")
    review(hub,x,q,"PASS",1)
    if dependent:
        legacy_fixture(hub)
        signed(hub,"Dependent",[c])
    lane(hub)
    enable(hub,monkeypatch)
    before=f.list_finalization_queue(hub,p)[0]["attempts"][0]
    assert "excluded_reviewers" not in before and "alignment_reviews" not in before
    assert before["review_capacity"]["gpt"]["recent"]==2
    task=r.next_research_problem(hub,**as_(2))
    assert task["action"]=="SEMANTIC_ALIGNMENT" and task["handoff"]
    assert task["binding_hash"]==q["binding_hash"] and task["attempt_id"]==x
    assert "_excluded" not in task and "alignment_reviews" not in task
    assert r.next_research_problem(hub,**as_(4))["action"]=="REVIEW"
    assert review(hub,x,q,"PASS",2)["dual_ready"]


def test_last_reviewer_reserved_and_new_worker_restores(hub,monkeypatch):
    _,aid,_=archive(hub,1)
    enable(hub,monkeypatch)
    # One independent GPT, one author, one Neon.
    active=[IDS[0],IDS[1],IDS[2]]
    monkeypatch.setattr(team,"active",lambda *a:active)
    assert assign(hub,1) is None
    assert assign(hub,2) is None
    active.append(IDS[3])
    assert assign(hub,1)["archive_id"]==aid


def test_pinch_hitter_only_missing_family_can_resume():
    neon=["neon-"+str(i)*32 for i in range(1,5)]
    gpt=["gpt-"+str(i)*32 for i in range(1,7)]
    for i in range(4):
        attempt=dict(excluded_reviewers=neon[:3],missing_families=["neon"],
                     attempt_id=str(i),binding_hash=str(i),status="WAITING_SEMANTIC_ALIGNMENT")
        a=dict(archive_id=str(i),target_hash="synthetic-target",review_hash="synthetic-review",
               status="FORMALIZATION_QUEUE",attempts=[attempt])
        group=gpt+neon[:3]
        assert cover.describe(attempt,group,group)["neon"]["state"]=="NO_INDEPENDENT_REVIEWER"
        assert cover.describe(attempt,group+[neon[3]],group)["neon"]["state"]=="NO_RECENT_REVIEWER"
        assert not list(scheduling._tasks(None,None,group,prepared_archives=[a]))
        [(task,eligible)]=scheduling._tasks(None,None,group+[neon[3]],prepared_archives=[a])
        assert eligible=={neon[3]} and task["attempt_id"]==str(i)


def test_presence_is_independent_of_ballots_and_cooldown(hub,monkeypatch):
    archive(hub,1)
    monkeypatch.setattr(team,"active",lambda *args:[])
    now=team.now()
    with hub.db.write_tx() as db:
        db.execute("DELETE FROM team_presence")
        assert IDS[0] in cover.pools(db,now)[1]
        assert not db.execute("SELECT * FROM team_presence").fetchall()
        team.cooldown(db,IDS[0],now,"VOTING")
        assert IDS[0] not in cover.pools(db,now)[1]
        monkeypatch.setattr(team,"requires_invite",lambda:True)
        assert not cover.pools(db,now)[1]


def test_three_authors_then_independent_substitute(hub,monkeypatch):
    from test_trust_boundary_fix import sign, _problem
    from math_hub.models import PermissionBoundaryError
    v4_migration.migrate(hub.db)
    people = IDS+["neon-"+ch*32 for ch in "67"]
    for actor in people[5:]:
        hub.register_actor(actor_id=actor,display_name=actor,role="AI",auth_token=actor)
    def who(i):
        return dict(actor_id=people[i],session_id="synthetic")
    p=_problem(hub,"Separate")
    c=hub.propose_claim(problem_id=p,title="s",statement="True",
        math_result_kind="PROOF_CANDIDATE",**who(1))["claim_id"]
    art=hub.commit_result(problem_id=p,claim_id=c,kind="proof",title="p",
        content="Trivial",**who(1))["artifact_id"]
    pair=dict(claim_id=c,artifact_id=art)
    h=r.get_lane_target(hub,c,art)["target_hash"]
    rev=r.record_lane_review(hub,**pair,expected_target_hash=h,verdict="ALIGNED",
        checks={k:"checked" for k in r.CHECKS},**who(0))
    ar=r.archive_research(hub,**pair,expected_target_hash=h,review_id=rev["review_id"],
        disposition="PROOF_CANDIDATE",**who(1))["archive_id"]
    f.record_lane_audit(hub,archive_id=ar,expected_target_hash=h,
        expected_review_hash=f.get_finalization_target(hub,ar)["review_hash"],
        verdict="PASS",checks={k:"checked" for k in f.AUDIT_CHECKS},**who(2))
    fc=hub.propose_claim(problem_id=p,title="f",statement="True",formal_statement="theorem F : True",
        math_result_kind="PROOF_CANDIDATE",**who(3))["claim_id"]
    fa=hub.commit_result(problem_id=p,claim_id=fc,kind="lean_proof",title="lean",
        content="theorem F : True := trivial",**who(5))["artifact_id"]
    x=f.submit_formalization(hub,archive_id=ar,expected_target_hash=h,formal_claim_id=fc,
        formal_artifact_id=fa,expected_formal_hash=r.get_lane_target(hub,fc,fa)["target_hash"],
        **who(5))["attempt_id"]
    j=hub.request_verification(problem_id=p,claim_id=fc,artifact_id=fa,target_declaration="F",
        after_attempt_id=x,**who(5))["job_id"]
    sign(hub,j)
    q=status(hub,ar,x)
    def check(i):
        return f.record_formal_alignment(hub,attempt_id=x,evidence_id=q["evidence_id"],
            expected_binding_hash=q["binding_hash"],verdict="PASS",
            checks={k:"checked" for k in f.ALIGNMENT_CHECKS},**who(i))
    for i in (1,3,5):
        with pytest.raises(PermissionBoundaryError):check(i)
    assert check(0)["missing_families"]==["neon"]  # Lane reviewer remains eligible
    enable(hub,monkeypatch)
    active=people[:6]
    monkeypatch.setattr(team,"active",lambda *a:active)
    data=f.list_finalization_queue(hub,p)[0]["attempts"][0]
    assert data["review_capacity"]["neon"]["state"]=="NO_INDEPENDENT_REVIEWER"
    assert assign(hub,1) is None
    active.append(people[6])
    task=r.next_research_problem(hub,**who(6))
    assert task["action"]=="SEMANTIC_ALIGNMENT" and task["binding_hash"]==q["binding_hash"]
    assert check(6)["dual_ready"]
    with hub.db.read_tx() as db:
        assert db.execute("SELECT count(*) FROM verification_jobs").fetchone()[0]==1
        assert db.execute("SELECT count(*) FROM formal_alignment_reviews").fetchone()[0]==2

def focus_fixture(hub,monkeypatch,workers):
    from math_hub import research_priority
    p,aid,_=archive(hub,12)
    topic=hub.register_problem(title="Open",original_statement="Different open synthetic problem",
        source_ref="test",**as_(0),idempotency_key="open")["problem_id"]
    enable(hub,monkeypatch)
    monkeypatch.setattr(team,"active",lambda *a:workers)
    monkeypatch.setattr(team,"focus",lambda *a:topic)
    monkeypatch.setattr(team,"dispatch",lambda *a:{"action":"RESEARCH","problem_id":topic})
    monkeypatch.setattr(research_priority,"preferred_ids",lambda:frozenset([IDS[0]]))
    return p,aid,topic


@pytest.mark.parametrize("migrated",[False,True])
def test_return_to_original_immediately_after_one_submission(hub,monkeypatch,migrated):
    from test_trust_boundary_fix import formal
    from math_hub.db import HubDatabase
    if migrated:
        v4_migration.migrate(hub.db)
    p,aid,topic=focus_fixture(hub,monkeypatch,IDS[:3])
    task=r.next_research_problem(hub,**as_(0))
    assert task["action"]=="FORMALIZE_OR_RETRY" and task["archive_id"]==aid
    assert r.next_research_problem(hub,**as_(0))["archive_id"]==aid
    fc,fa=formal(hub,p,"TakeOne")
    x=f.submit_formalization(hub,archive_id=aid,expected_target_hash=task["target_hash"],
        formal_claim_id=fc,formal_artifact_id=fa,expected_formal_hash=r.get_lane_target(hub,fc,fa)["target_hash"],
        **as_(0))["attempt_id"]
    hub.request_verification(problem_id=p,claim_id=fc,artifact_id=fa,target_declaration="TakeOne",
        after_attempt_id=x if migrated else None,**as_(0))
    # The verifier can still be running. A second archive and an ordinary
    # review must not capture the author on the way back.
    archive(hub,13)
    lane(hub)
    enable(hub,monkeypatch)
    hub.db=HubDatabase(hub.db.db_path)
    key="wk_"+"7"*64
    result=r.next_research_problem(hub,**as_(0),idempotency_key=key)
    assert (result["action"],result["problem_id"])==("RESEARCH",topic)
    r.next_research_problem(hub,**as_(0),idempotency_key=key)
    with hub.db.read_tx() as db:
        assert db.execute("SELECT problem_id FROM research_dispatch WHERE actor_id=?",(IDS[0],)).fetchone()[0]==topic
        assert not scheduling.current_assignment(db,IDS[0])
        assert not db.execute("SELECT 1 FROM formalization_return").fetchone()
        if migrated:
            assert tuple(db.execute("SELECT assignment_kind,problem_id FROM v4_trial WHERE actor_id=? AND state='ACTIVE'",(IDS[0],)).fetchone())==("RESEARCH",topic)


def test_author_keeps_research_if_qualified_peer_available(hub,monkeypatch):
    p,aid,topic=focus_fixture(hub,monkeypatch,IDS[:4])
    assert r.next_research_problem(hub,**as_(0))["action"]=="RESEARCH"
    assert r.next_research_problem(hub,**as_(1))["archive_id"]==aid


def test_release_before_return_and_changed_focus(hub,monkeypatch):
    p,aid,topic=focus_fixture(hub,monkeypatch,IDS[:3])
    assert r.next_research_problem(hub,**as_(0))["archive_id"]==aid
    with hub.db.write_tx() as db:
        db.execute("DELETE FROM finalization_dispatch WHERE actor_id=?",(IDS[0],))
        monkeypatch.setattr(team,"focus",lambda *a:p)
        assert scheduling.resume_topic(hub,db,IDS[0],team.now()) is None
        assert not db.execute("SELECT 1 FROM formalization_return").fetchone()


def test_internal_lease(hub,monkeypatch):
 from test_trust_boundary_fix import source,formal,complete,_problem
 from datetime import timedelta
 from math_hub import scheduling as s,finalization as f
 v4_migration.migrate(hub.db)
 p=_problem(hub,"Multiple")
 c,a,ar,t=source(hub,p,"Original","True")
 first,q=complete(hub,p,*formal(hub,p,"First"),ar,t,"First")
 second,w=complete(hub,p,*formal(hub,p,"Second"),ar,t,"Second")
 monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
 initial=assign(hub,1)
 assert initial["attempt_id"]==first
 review(hub,second,w,"PASS",3)
 more=assign(hub,2)
 with hub.db.read_tx() as db:
  lease=scheduling.current_assignment(db,IDS[1])
  assert lease and not more


def test_retry_slot(hub,monkeypatch):
 from test_trust_boundary_fix import source,formal,complete,_problem
 from datetime import timedelta
 from math_hub import scheduling as s,finalization as f
 items=[archive(hub,i) for i in range(20)]
 monkeypatch.setenv('MATH_HUB_TEAM_MODE','1')
 roster=IDS+["gpt-"+"6"*32]
 monkeypatch.setattr(team,'active',lambda *a:roster)
 with hub.db.write_tx() as db:
  pool=[f._archive_status(hub,db,aid,scheduler=True) for _,aid,_ in items]
  # Synthetic advisory retry from a different GPT, all others have no prior attempts.
  retry=pool[3]
  retry["attempts"]=[dict(status="STALE",attempt_id="old",excluded_reviewers=[IDS[0],IDS[4]])]
  tasks=list(s._tasks(hub,db,roster,prepared_archives=pool))
  now=team.now()
  for (t,_),i in zip(tasks,[0,1,3]):
   db.execute("INSERT INTO finalization_dispatch VALUES(?,?,?,?,?)",(t["archive_id"],IDS[i],s._key(t),now.isoformat(),(now+timedelta(minutes=15)).isoformat()))
  selected=s.finalization_assignment(hub,db,IDS[2],now,prepared_archives=pool)
  assert selected["archive_id"]==retry["archive_id"]


def test_previous_activity_is_not_an_available_reviewer(hub,monkeypatch):
    p,aid,topic=focus_fixture(hub,monkeypatch,IDS[:3])
    monkeypatch.setattr(team,"enrolled",lambda db,actor:actor in IDS)
    with hub.db.write_tx() as db:
        hub.db.record_event(db,problem_id=topic,entity_type="problem",entity_id=topic,
                            event_type="SYNTHETIC_ACTIVITY",payload={},**as_(4))
    with hub.db.read_tx() as db:
        assert IDS[4] in cover.pools(db,team.now())[1]
    assert assign(hub,2) is None
    assert r.next_research_problem(hub,**as_(0))["archive_id"]==aid


def test_occupied_slot_does_not_hide_handoff(hub,monkeypatch):
    v4_migration.migrate(hub.db)
    for i in range(4):
        archive(hub,i+50)
    enable(hub,monkeypatch)
    assert assign(hub,0)["action"]=="FORMALIZE_OR_RETRY"
    p,c,ar,x,q=signed(hub,"SecondSlot")
    review(hub,x,q,"PASS",1)
    lane(hub)
    enable(hub,monkeypatch)
    task=r.next_research_problem(hub,**as_(2))
    assert task["action"]=="SEMANTIC_ALIGNMENT" and task["attempt_id"]==x
    assert task["finalization_capacity"]==2


def test_preflight_does_not_consume_return(hub,monkeypatch):
    p,aid,topic=focus_fixture(hub,monkeypatch,IDS[:3])
    assert r.next_research_problem(hub,**as_(0))["archive_id"]==aid
    with hub.db.write_tx() as db:
        db.execute("DELETE FROM finalization_dispatch WHERE actor_id=?",(IDS[0],))
    monkeypatch.setattr(team,"dispatch",lambda *a:{"action":"PREFLIGHT","problem_id":topic})
    assert r.next_research_problem(hub,**as_(0))["action"]=="PREFLIGHT"
    monkeypatch.setattr(team,"dispatch",lambda *a:{"action":"RESEARCH","problem_id":topic})
    task=r.next_research_problem(hub,**as_(0))
    assert task["action"]=="RESEARCH" and task["problem_id"]==topic
    with hub.db.read_tx() as db:
        assert not db.execute("SELECT 1 FROM formalization_return").fetchone()


def test_expired_preflight_before_author_fallback(hub,monkeypatch):
    p,aid,topic=focus_fixture(hub,monkeypatch,IDS[:3])
    archive(hub,77)
    enable(hub,monkeypatch)
    monkeypatch.setattr(team,"dispatch",lambda *a:{"action":"PREFLIGHT","problem_id":topic})
    first=r.next_research_problem(hub,**as_(0))
    assert (first["action"],first["problem_id"])==("PREFLIGHT",topic)
    with hub.db.read_tx() as db:
        assert not scheduling.current_assignment(db,IDS[0])
    monkeypatch.setattr(team,"dispatch",lambda *a:{"action":"RESEARCH","problem_id":topic})
    assert r.next_research_problem(hub,**as_(0))["archive_id"]==aid
    with hub.db.read_tx() as db:
        assert db.execute("SELECT problem_id FROM formalization_return WHERE actor_id=?",(IDS[0],)).fetchone()[0]==topic


def test_quota_respects_actual_delegation(hub,monkeypatch):
    third="neon-"+"6"*32
    hub.register_actor(actor_id=third,display_name="Third",role="AI",auth_token=third)
    p,aid,topic=focus_fixture(hub,monkeypatch,IDS[:4]+[third])
    for i in range(9):
        archive(hub,100+i)
    enable(hub,monkeypatch)
    for i in (1,3):
        assert r.next_research_problem(hub,**as_(i))["action"]=="FORMALIZE_OR_RETRY"
    assert r.next_research_problem(hub,**as_(0))["action"]=="RESEARCH"
    last=r.next_research_problem(hub,actor_id=third,session_id="test")
    assert last["action"]=="FORMALIZE_OR_RETRY" and last["finalization_capacity"]==3
    with hub.db.read_tx() as db:
        assert db.execute("SELECT count(*) FROM finalization_dispatch").fetchone()[0]==3


def test_completed_lease_cannot_bypass_preflight(hub,monkeypatch):
    p,aid,topic=focus_fixture(hub,monkeypatch,IDS[:3])
    with hub.db.write_tx() as db:
        now=team.now()
        db.execute("INSERT INTO finalization_dispatch VALUES (?,?,?,?,?)",
            (aid,IDS[0],'["SEMANTIC_ALIGNMENT","completed"]',now.isoformat(),"2099-01-01T00:00:00+00:00"))
    monkeypatch.setattr(team,"dispatch",lambda *a:{"action":"PREFLIGHT","problem_id":topic})
    assert r.next_research_problem(hub,**as_(0))["action"]=="PREFLIGHT"
    with hub.db.read_tx() as db:
        assert not scheduling.current_assignment(db,IDS[0])


def test_priority_non_author_also_resumes(hub,monkeypatch):
    from math_hub import research_priority
    p,aid,topic=focus_fixture(hub,monkeypatch,IDS[:3]+[IDS[4]])
    monkeypatch.setattr(research_priority,"preferred_ids",lambda:frozenset([IDS[2],IDS[4]]))
    for i in range(6):
        archive(hub,200+i)
    enable(hub,monkeypatch)
    assert r.next_research_problem(hub,**as_(0))["action"]=="FORMALIZE_OR_RETRY"
    task=r.next_research_problem(hub,**as_(2))
    assert task["action"]=="FORMALIZE_OR_RETRY"
    with hub.db.write_tx() as db:
        assert tuple(db.execute("SELECT problem_id FROM formalization_return WHERE actor_id=?",(IDS[2],)).fetchone() or ())==(topic,)
        db.execute("DELETE FROM finalization_dispatch WHERE actor_id=?",(IDS[2],))
    result=r.next_research_problem(hub,**as_(2))
    assert (result["action"],result["problem_id"])==("RESEARCH",topic)


def test_deferred_handoff_does_not_hide_other_attempt(hub,monkeypatch):
    from test_trust_boundary_fix import source,formal,complete,_problem
    v4_migration.migrate(hub.db)
    p=_problem(hub,"Multi")
    c,a,ar,t=source(hub,p,"Original","True")
    x,q=complete(hub,p,*formal(hub,p,"First"),ar,t,"First")
    y,w=complete(hub,p,*formal(hub,p,"Second"),ar,t,"Second")
    review(hub,y,w,"PASS",1)
    enable(hub,monkeypatch)
    monkeypatch.setattr(team,"active",lambda *a:IDS[:4])
    assert assign(hub,2)["attempt_id"]==y
    with hub.db.write_tx() as db:
        db.execute("UPDATE finalization_dispatch SET expires_at='2001-01-01T00:00:00+00:00'")
    assert assign(hub,3)["attempt_id"]==x
    with hub.db.read_tx() as db:
        assert db.execute("SELECT 1 FROM finalization_deferrals WHERE actor_id=?",(IDS[2],)).fetchone()


def test_legacy_blocked_author_returns_before_new_assignment(hub,monkeypatch):
    from math_hub import another
    p,aid,topic=focus_fixture(hub,monkeypatch,IDS[:3])
    archive(hub,503)
    enable(hub,monkeypatch)
    assert r.next_research_problem(hub,**as_(0))["archive_id"]==aid
    a=hub.commit_result(problem_id=p,kind="note",title="Lean obstacle",content="Missing exact lemma; actual attempt.",**as_(0))["artifact_id"]
    another.record_strategy_outcome(hub,artifact_id=a,strategy="formalization",outcome="INCONCLUSIVE",findings="Type mismatch",limitations="Not a mathematical refutation",transferable="Try a different lemma",idempotency_key="s",**as_(0))
    ret=r.next_research_problem(hub,**as_(0))
    assert (ret["action"],ret["problem_id"])==("RESEARCH",topic)
    with hub.db.read_tx() as db:
        assert not scheduling.current_assignment(db,IDS[0])
        assert db.execute("SELECT archive_id FROM finalization_deferrals WHERE actor_id=?",(IDS[0],)).fetchone()[0]==aid


def test_lane_handoff_waits_for_selected_preflight(hub,monkeypatch):
    from math_hub import research_priority
    v4_migration.migrate(hub.db)
    p,c,ar,x,q=signed(hub,"Base")
    review(hub,x,q,"PASS",1)
    lane(hub)
    enable(hub,monkeypatch)
    monkeypatch.setattr(team,"focus",lambda *a:p)
    monkeypatch.setattr(team,"dispatch",lambda *a:{"action":"PREFLIGHT","problem_id":p})
    monkeypatch.setattr(research_priority,"preferred_ids",lambda:frozenset([IDS[2]]))
    with hub.db.write_tx() as db:
        db.execute("UPDATE research_rounds SET decision='CONTINUE' WHERE problem_id=?",(p,))
    assert r.next_research_problem(hub,**as_(2))["action"]=="PREFLIGHT"
    with hub.db.read_tx() as db:
        assert not scheduling.current_assignment(db,IDS[2])


@pytest.mark.parametrize("delegate", [True, False])
def test_team_wait_author_delegation(hub, monkeypatch, delegate):
    from math_hub import research_priority
    _, aid, _ = archive(hub, 12)
    enable(hub, monkeypatch)
    workers = IDS[:4] if delegate else IDS[:3]
    monkeypatch.setattr(team, "active", lambda *a: workers)
    monkeypatch.setattr(research_priority, "preferred_ids", lambda: frozenset([IDS[0]]))
    # Initial enrollment has no selected agenda or return destination.
    result = r.next_research_problem(hub, **as_(0))
    if delegate:
        assert result["action"] == "TEAM_WAIT"
        result = r.next_research_problem(hub, **as_(1))
    assert result["action"] == "FORMALIZE_OR_RETRY" and result["archive_id"] == aid
    with hub.db.read_tx() as db:
        assert not db.execute("SELECT 1 FROM formalization_return").fetchone()


@pytest.mark.parametrize("migrated", [False, True])
def test_return_when_lease_fails_revalidation(hub, monkeypatch, migrated):
    if migrated:
        v4_migration.migrate(hub.db)
    _, aid, topic = focus_fixture(hub, monkeypatch, IDS[:3])
    assert r.next_research_problem(hub, **as_(0))["archive_id"] == aid
    _, other, _ = archive(hub, 93)
    enable(hub, monkeypatch)
    original = scheduling._retrievable
    monkeypatch.setattr(scheduling, "_retrievable",
                        lambda svc, db, task, cache: task["archive_id"] != aid
                        and original(svc, db, task, cache))
    result = r.next_research_problem(hub, **as_(0))
    assert result["action"] == "RESEARCH" and result["problem_id"] == topic
    with hub.db.read_tx() as db:
        # An inconclusive lookup keeps the assignment and its original return marker.
        lease = scheduling.current_assignment(db, IDS[0])
        assert lease["archive_id"] == aid
        marker = db.execute("SELECT * FROM formalization_return WHERE actor_id=?", (IDS[0],)).fetchone()
        assert (marker["archive_id"], marker["assigned_at"]) == (aid, lease["assigned_at"])
    with hub.db.write_tx() as db:
        db.execute("UPDATE finalization_dispatch SET expires_at=? WHERE archive_id=?",
                   ("2000-01-01T00:00:00+00:00", aid))
    result = r.next_research_problem(hub, **as_(0))
    assert result["action"] == "RESEARCH" and result["problem_id"] == topic
    with hub.db.read_tx() as db:
        assert not scheduling.current_assignment(db, IDS[0])
        assert not db.execute("SELECT 1 FROM formalization_return").fetchone()
        assert db.execute("SELECT problem_id FROM research_dispatch WHERE actor_id=?",
                          (IDS[0],)).fetchone()[0] == topic
    assert r.next_research_problem(hub, **as_(0))["archive_id"] == other
