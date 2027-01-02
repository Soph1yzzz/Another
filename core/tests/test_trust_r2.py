"""Isolated R2 checks. Uses synthetic fixtures only, no Lean process."""
import json
import pytest
from math_hub import archive_cache, scheduling
from math_hub.models import ConflictError
from test_trust_boundary_fix import (hub, as_, _problem, source, formal,
                                     complete, review, sign, f, r, v4_migration)
from test_v38_scheduling import IDS


def _certify(h, i, deps=()):
    p = _problem(h, "node" + str(i))
    c, a, ar, t = source(h, p, "source", "True", dep=[d + "@1" for d in deps])
    decl = "lem" + str(i)
    fc, fa = formal(h, p, decl)
    x, q = complete(h, p, fc, fa, ar, t, decl)
    assert review(h, x, q, "PASS")["status"] == "WAITING_SEMANTIC_ALIGNMENT"
    assert review(h, x, q, "PASS", actor=2)["status"] == "FORMALLY_CERTIFIED"
    return p, c, ar, fc, fa, x, q


def test_diamond_cap_and_cross_problem_invalidation(hub, monkeypatch):
    v4_migration.migrate(hub.db)
    p, a, _, _, _, xa, qa = _certify(hub, 0)
    b = _certify(hub, 1, [a])[1]
    c = _certify(hub, 2, [a])[1]
    _, _, ar, _, _, x, _ = _certify(hub, 3, [c, b])
    reused = {}
    with hub.db.write_tx() as db:
        assert archive_cache.advisory_status(hub, db, ar)["status"] == "FORMALLY_CERTIFIED"
        assert db.execute("SELECT 1 FROM archive_cache_dependencies WHERE archive_id=? AND problem_id=?", (ar,p)).fetchone()
        assert f._archive_status(hub, db, ar, trusted_cache=reused)["status"] == "FORMALLY_CERTIFIED"
    with monkeypatch.context() as m:
        m.setattr(f, "MAX_TRUST_WORK", 2)
        assert f.get_finalization_target(hub, ar)["status"] == "BLOCKED_OR_STALE"
    review(hub, xa, qa, "REJECT", actor=3)
    with hub.db.write_tx() as db:
        assert not db.execute("SELECT 1 FROM archive_status_cache WHERE archive_id=?", (ar,)).fetchone()
        assert f._archive_status(hub, db, ar, trusted_cache=reused)["status"] == "FORMALIZATION_QUEUE"
        task = next(t for t, _ in scheduling._tasks(hub, db, IDS) if t["archive_id"] == ar)
        assert task["action"] == "REPAIR_SOURCE_DEPENDENCY"
        assert task["dependency"]["claim_id"] == a
        assert scheduling._retrievable(hub, db, task)
        assert task == next(t for t, _ in scheduling._tasks(hub, db, IDS) if t["archive_id"] == ar)


@pytest.mark.parametrize("state", ["NO_SOURCE", "PENDING", "REJECTED", "STALE"])
def test_source_diagnostics_and_retained_job(hub, state):
    h = hub
    v4_migration.migrate(h.db)
    p = _problem(h, "dep")
    if state == "NO_SOURCE":
        d, _ = formal(h, p, "dep")
    else:
        d, _, dar, dt = source(h, p, "src", "True")
        if state == "REJECTED":
            fc, fa = formal(h, p, "dep")
            dx, dq = complete(h, p, fc, fa, dar, dt, "dep")
            review(h, dx, dq, "REJECT")
    pp = _problem(h, "parent")
    _, _, ar, t = source(h, pp, "src", "True", dep=[d+"@1"])
    fc, fa = formal(h, pp, "parent")
    args = dict(archive_id=ar, expected_target_hash=t, formal_claim_id=fc,
                formal_artifact_id=fa, expected_formal_hash=r.get_lane_target(h,fc,fa)["target_hash"], **as_(0))
    x = f.submit_formalization(h, **args)["attempt_id"]
    job = dict(problem_id=pp, claim_id=fc, artifact_id=fa, after_attempt_id=x,
               target_declaration="parent", **as_(0))
    ev = sign(h, h.request_verification(**job)["job_id"])
    if state == "STALE":
        h.update_claim(claim_id=d, expected_version=1, statement="changed", **as_(0))
    att = f.get_finalization_target(h, ar, attempt_id=x)["selected_attempt"]
    assert att["status"] == "WAITING_SOURCE_DEPENDENCY_CERTIFICATION"
    assert att["source_dependency_diagnostics"][0]["state"] == state
    assert att["evidence_id"] == ev and not att["parent_verification_required"]
    assert f.submit_formalization(h, **args)["next_action"] == "get_finalization_target"
    with pytest.raises(ConflictError):
        h.request_verification(**job)
    with h.db.write_tx() as db:
        assert db.execute("SELECT COUNT(*) FROM verification_jobs WHERE claim_id=?", (fc,)).fetchone()[0] == 1
        tasks = [t["action"] for t, _ in scheduling._tasks(h,db,IDS) if t["archive_id"] == ar]
        assert tasks == ([] if state=="PENDING" else ["REPAIR_SOURCE_DEPENDENCY"])


def test_repackaged_formal_and_new_content(hub):
    v4_migration.migrate(hub.db)
    p, _, ar, fc, fa, x, q = _certify(hub, 1)
    review(hub, x, q, "REJECT", actor=3)
    t = f.get_finalization_target(hub, ar)["target_hash"]
    def new_art(content):
        return hub.commit_result(problem_id=p, claim_id=fc, kind="lean_proof",
                                 title="renamed", content=content, **as_(0))["artifact_id"]
    duplicate = new_art("theorem lem1 : True := trivial")
    assert duplicate != fa
    with pytest.raises(ConflictError):
        complete(hub,p,fc,duplicate,ar,t,"lem1")
    changed = new_art("theorem lem1 : True := by exact True.intro")
    y, z = complete(hub,p,fc,changed,ar,t,"lem1")
    assert z["evidence_id"] != q["evidence_id"]
    # Changing the formal proof does not erase the prior review of the source.
    with pytest.raises(ConflictError):
        review(hub,y,z,"PASS")
    issues = z["objection_set"]
    assert issues["count"] == 1
    def reassess(actor):
        return f.record_formal_alignment(
            hub, attempt_id=y, evidence_id=z["evidence_id"],
            expected_binding_hash=z["binding_hash"], verdict="PASS",
            checks={k: "checked" for k in f.ALIGNMENT_CHECKS},
            objection_set=issues, responses=[dict(first=1,last=1,
                finding="Rechecked the revised proof of True against the original statement.")],
            **as_(actor))
    assert reassess(1)["status"] == "WAITING_SEMANTIC_ALIGNMENT"
    assert reassess(2)["status"] == "FORMALLY_CERTIFIED"


def test_ambiguous_history_is_not_reconstructed(hub):
    p = _problem(hub, "legacy")
    a, _ = formal(hub, p, "a")
    b = hub.propose_claim(problem_id=p, title="b", statement="True", dependencies=[a], **as_(0))["claim_id"]
    with hub.db.write_tx() as db:
        for table in ("claims", "claim_revisions"):
            db.execute("UPDATE "+table+" SET dependencies_json=? WHERE claim_id=?", (json.dumps([a]),b))
        db.execute("""INSERT INTO events(problem_id,entity_type,entity_id,event_type,payload_json,actor_id,session_id,created_at)
                      SELECT problem_id,entity_type,entity_id,event_type,payload_json,actor_id,session_id,created_at
                      FROM events WHERE event_type='CLAIM_PROPOSED' AND entity_id=?""",(b,))
        with pytest.raises(ConflictError,match="history"):
            hub._dependency_snapshot(db,b,p)


def test_deep_chain_linear_source_count(hub, monkeypatch):
    v4_migration.migrate(hub.db)
    deps = []
    n = 20
    for i in range(n):
        _, cid, ar, *_ = _certify(hub,i,deps)
        deps = [cid]
    original = f._source
    calls = []
    def check(*args,**kwargs):
        calls.append(args[2])
        return original(*args,**kwargs)
    monkeypatch.setattr(f, "_source", check)
    assert f.get_finalization_target(hub, ar)["status"] == "FORMALLY_CERTIFIED"
    print("deep",n,"source calls",len(calls))
    assert len(calls) == len(set(calls)) == n
