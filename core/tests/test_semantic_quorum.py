from datetime import datetime, timezone

import pytest

from math_hub import scheduling, semantic_quorum, archive_cache
from math_hub.db import HubDatabase
from math_hub.models import CertificationError, ConflictError, PermissionBoundaryError
from test_trust_boundary_fix import hub, _problem, source, formal, complete, review, f, v4_migration
from test_v38_scheduling import IDS


def signed(h, title, deps=()):
    p = _problem(h, title)
    c, a, ar, t = source(h, p, title, "True", dep=[cid + "@1" for cid in deps])
    fc, fa = formal(h, p, title)
    x, q = complete(h, p, fc, fa, ar, t, title)
    return p, c, ar, x, q


def legacy_fixture(h):
    # Model the first startup on a pre-upgrade database.
    with h.db.write_tx() as db:
        db.execute("DROP TABLE alignment_v1_passes")
        semantic_quorum.freeze_previous_policy(db)


def status(h, ar, x):
    return f.get_finalization_target(h, ar, attempt_id=x)["selected_attempt"]


@pytest.mark.parametrize("first,same,other,missing", [(1,3,2,"gpt"),(2,4,1,"neon")])
def test_quorum_binding_and_blind_handoff(hub, monkeypatch, first, same, other, missing):
    v4_migration.migrate(hub.db)
    p,c,ar,x,q = signed(hub,"Mapping")
    with pytest.raises(PermissionBoundaryError):
        review(hub,x,q,"PASS",0)
    with pytest.raises(ConflictError):
        review(hub,x,dict(q,binding_hash="invalid"),"PASS",first)
    for actor in (first,first,same):
        result=review(hub,x,q,"PASS",actor)
        assert result["status"]=="WAITING_SEMANTIC_ALIGNMENT"
        assert result["missing_families"]==[missing]
        assert "alignment_reviews" not in result
        assert "alignment_reviews" not in status(hub,ar,x)
    HubDatabase(hub.db.db_path)
    with hub.db.write_tx() as db:
        with pytest.raises(CertificationError):
            f.require_certification(hub,db,p)
        monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
        now=datetime.now(timezone.utc)
        assert not scheduling.finalization_assignment(hub,db,IDS[first],now)
        assert not scheduling.finalization_assignment(hub,db,IDS[0],now)
        task=scheduling.finalization_assignment(hub,db,IDS[other],now,proof_peers=IDS)
        assert task["action"]=="SEMANTIC_ALIGNMENT" and task["handoff"]
        assert task["binding_hash"]==q["binding_hash"] and task["attempt_id"]==x
    result=review(hub,x,q,"PASS",other)
    assert result["dual_ready"] and result["status"]=="FORMALLY_CERTIFIED"
    assert len(result["alignment_reviews"])==3
    with hub.db.read_tx() as db:
        assert not db.execute("SELECT 1 FROM alignment_v1_passes").fetchone()
        assert db.execute("SELECT COUNT(*) FROM verification_jobs").fetchone()[0]==1


def test_legacy_is_exact_transitive_and_supplemental(hub,monkeypatch):
    v4_migration.migrate(hub.db)
    _,c,a,x,q=signed(hub,"Root")
    review(hub,x,q,"PASS",1)
    legacy_fixture(hub)
    assert status(hub,a,x)["alignment_policy"]=="legacy"
    with hub.db.read_tx() as db:
        problem=db.execute("SELECT problem_id FROM claims WHERE claim_id=?",(c,)).fetchone()[0]
        assert f.require_certification(hub,db,problem)["alignment_policy"]=="legacy"
        with pytest.raises(CertificationError):
            f.require_certification(hub,db,problem,require_dual=True)
        with pytest.raises(CertificationError):
            f.approve(hub,db,problem,"human",attempt_id=x,expected_binding_hash=q["binding_hash"])
    _,c2,b,y,r=signed(hub,"Middle",[c])
    review(hub,y,r,"PASS",1)
    legacy_fixture(hub)
    _,_,d,z,s=signed(hub,"Final",[c2])
    review(hub,z,s,"PASS",1)
    hub.db=HubDatabase(hub.db.db_path)
    assert status(hub,d,z)["status"]=="WAITING_SEMANTIC_ALIGNMENT"
    assert review(hub,z,s,"PASS",2)["status"]=="WAITING_SOURCE_DEPENDENCY_CERTIFICATION"
    assert review(hub,y,r,"PASS",2)["status"]=="FORMALLY_CERTIFIED"
    assert not status(hub,b,y)["dual_ready"]
    assert status(hub,d,z)["requires_alignment"]==[a]
    with hub.db.write_tx() as db:
        monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
        task=scheduling.finalization_assignment(hub,db,IDS[2],datetime.now(timezone.utc),proof_peers=IDS)
        assert task["archive_id"]==a and task["handoff"] and task["supplemental"]
    review(hub,x,q,"PASS",2)
    assert status(hub,d,z)["dual_ready"]
    assert review(hub,x,q,"REJECT",3)["status"]=="ALIGNMENT_REJECTED"
    assert status(hub,d,z)["status"]!="FORMALLY_CERTIFIED"
    with hub.db.read_tx() as db:
        assert db.execute("SELECT COUNT(*) FROM verification_jobs").fetchone()[0]==3


def test_next_handoff_precedes_discretionary_research(hub,monkeypatch):
    from math_hub import research_cycle, team, research_priority
    v4_migration.migrate(hub.db)
    p,c,ar,x,q = signed(hub,"Prompt")
    review(hub,x,q,"PASS",1)
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    monkeypatch.setattr(team,"focus",lambda conn:p)
    monkeypatch.setattr(team,"dispatch",lambda *a:dict(action="RESEARCH",problem_id=p))
    monkeypatch.setattr(research_priority,"proof_peers",lambda *a:set(IDS[3:]))
    result=research_cycle.next_research_problem(hub,actor_id=IDS[2],session_id="test")
    assert result["action"]=="SEMANTIC_ALIGNMENT" and result["handoff"]
    assert result["attempt_id"]==x and result["binding_hash"]==q["binding_hash"]
    assert "_excluded" not in result
    with hub.db.read_tx() as conn:
        assert not conn.execute("SELECT 1 FROM research_dispatch WHERE actor_id=?",(IDS[2],)).fetchone()
    result=research_cycle.next_research_problem(hub,actor_id=IDS[4],session_id="test")
    assert result["action"]=="RESEARCH"


def test_legacy_is_not_transferred_to_later_evidence(hub):
    v4_migration.migrate(hub.db)
    _,_,ar,x,q = signed(hub,"Bound")
    review(hub,x,q,"PASS",1)
    legacy_fixture(hub)
    with hub.db.read_tx() as db:
        row=dict(db.execute("SELECT * FROM formal_alignment_reviews").fetchone())
        assert semantic_quorum.decision(db,[row])==(["gpt"],True)
        for field in ("attempt_id","binding_hash","actor_id","alignment_id","evidence_id"):
            assert not semantic_quorum.decision(db,[dict(row,**{field:"other"})])[1]
    assert status(hub,ar,x)["status"]=="FORMALLY_CERTIFIED"
