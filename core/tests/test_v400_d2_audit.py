"""Independent D2 audit & acceptance test suite (non-real-Lean isolated tests)."""
from __future__ import annotations
from datetime import datetime, timezone, timedelta
import json
import time
import pytest

from math_hub import (
    v4_migration as migration,
    v4_trials as trials,
    v4_graph as graph,
    v4_order as order,
    v4_composition as comp,
    finalization,
    research_cycle,
    another,
    archive_cache,
    mcp_server,
)
from math_hub.db import canonical_json, sha256_text, utc_now
from math_hub.models import ConflictError, NotFoundError, PermissionBoundaryError
from math_hub.trusted_profile import LEAN_VERSION, LEAN_COMMIT, PROFILE_SHA256
from math_hub.verifier import evidence_payload, private_key_path, public_key_path
from test_v38_scheduling import hub, as_, IDS, archive


def _scope(domain="Nat", unknown_reason="none", binders=None):
    return {
        "schema_version": 1,
        "binders": binders if binders is not None else [],
        "domain": domain,
        "assumptions": [],
        "definitions": [],
        "bounds": "none",
        "unknown_reason": unknown_reason,
    }


def _problem(h, title="D2 audit"):
    return h.register_problem(
        title=title,
        original_statement="For all n, P(n)",
        source_ref="test:d2",
        idempotency_key="prob_" + title,
        **as_(0),
    )["problem_id"]


def _ensure_keys(h):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    sk_path = private_key_path(h.db)
    pk_path = public_key_path(h.db)
    if not sk_path.exists():
        sk_path.parent.mkdir(parents=True, exist_ok=True)
        pk_path.parent.mkdir(parents=True, exist_ok=True)
        sk = Ed25519PrivateKey.generate()
        sk_path.write_bytes(sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
        pk_path.write_bytes(sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    return sk_path


def _add_signed_evidence(h, problem_id, claim_id, artifact_id, decl="t", *, axioms=None, unauth=None, toolchain=None, verdict="FORMAL_VERIFIED", created_at=None, valid_sig=True):
    sk_path = _ensure_keys(h)
    axioms = axioms if axioms is not None else ["propext"]
    unauth = unauth if unauth is not None else []
    toolchain = toolchain or f"Lean (version {LEAN_VERSION}, commit {LEAN_COMMIT}, x86_64-unknown-linux-gnu) profile-sha256={PROFILE_SHA256}"
    created_at = created_at or utc_now()
    with h.db.write_tx() as conn:
        cl = conn.execute("SELECT * FROM claims WHERE claim_id=?", (claim_id,)).fetchone()
        art = conn.execute("SELECT * FROM artifacts WHERE artifact_id=?", (artifact_id,)).fetchone()
        prob = conn.execute("SELECT * FROM problems WHERE problem_id=?", (problem_id,)).fetchone()
        deps = h._dependency_snapshot(conn, claim_id, problem_id)
        job_id = "vjob_" + sha256_text(f"{claim_id}:{artifact_id}:{created_at}:{verdict}:{toolchain}:{valid_sig}")[:10]
        conn.execute(
            """INSERT INTO verification_jobs (
                job_id, problem_id, claim_id, claim_version, artifact_id, artifact_hash,
                target_declaration, allowed_axioms_json, status, requested_by, session_id, created_at,
                claim_hash, formal_statement, dependencies_snapshot_json
            ) VALUES (?,?,?,?,?,?,?,?,'DONE',?,?,?,?,?,?)""",
            (
                job_id, problem_id, claim_id, cl["version"], artifact_id, art["content_hash"],
                decl, prob["allowed_axioms_json"], cl["actor_id"], "s", created_at,
                cl["content_hash"], cl["formal_statement"], canonical_json(deps),
            ),
        )
        ev_id = "ev_" + sha256_text(job_id + ":ev")[:12]
        row = {
            "evidence_id": ev_id,
            "job_id": job_id,
            "claim_id": claim_id,
            "claim_version": cl["version"],
            "artifact_id": artifact_id,
            "artifact_hash": art["content_hash"],
            "target_declaration": decl,
            "verdict": verdict,
            "axioms_used_json": canonical_json(axioms),
            "unauthorized_axioms_json": canonical_json(unauth),
            "toolchain_version": toolchain,
            "verifier_id": "test_verifier",
            "log_excerpt": "ok",
            "policy_version": 4,
            "created_at": created_at,
            "claim_hash": cl["content_hash"],
            "dependencies_snapshot_json": canonical_json(deps),
        }
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        sig = Ed25519PrivateKey.from_private_bytes(sk_path.read_bytes()).sign(evidence_payload(row)).hex() if valid_sig else "00" * 64
        conn.execute(
            """INSERT INTO verification_evidence (
                evidence_id, job_id, claim_id, claim_version, artifact_id, artifact_hash,
                target_declaration, verdict, axioms_used_json, unauthorized_axioms_json,
                toolchain_version, verifier_id, log_excerpt, signature_hmac, created_at,
                claim_hash, dependencies_snapshot_json, policy_version
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                ev_id, job_id, claim_id, cl["version"], artifact_id, art["content_hash"],
                decl, verdict, row["axioms_used_json"], row["unauthorized_axioms_json"],
                toolchain, "test_verifier", "ok", sig, created_at, cl["content_hash"],
                row["dependencies_snapshot_json"], 4,
            ),
        )
        if verdict == "FORMAL_VERIFIED" and valid_sig and not unauth:
            conn.execute("UPDATE claims SET formal_status='FORMAL_VERIFIED' WHERE claim_id=?", (claim_id,))
    return ev_id, job_id


# ---------------------------------------------------------------------------
# G01, G02, G03, G04, G05, G06, G07: Proof Graph E/A/J, Objections, Cycles, Counterexamples
# ---------------------------------------------------------------------------

def test_g01_g06_eaj_independence_objection_and_withdraw(hub):
    p = _problem(hub, "g01_g06")
    migration.migrate(hub.db)
    cA = hub.propose_claim(problem_id=p, title="A", statement="A", formal_statement="theorem a : True", math_result_kind="PROOF_CANDIDATE", **as_(0))
    aA = hub.commit_result(problem_id=p, claim_id=cA["claim_id"], kind="lean_proof", title="A", content="theorem a : True := trivial", **as_(0))
    evA, _ = _add_signed_evidence(hub, p, cA["claim_id"], aA["artifact_id"], "a")

    cB = hub.propose_claim(problem_id=p, title="B", statement="B", formal_statement="theorem b : True", math_result_kind="PROOF_CANDIDATE", **as_(0))
    aB = hub.commit_result(problem_id=p, claim_id=cB["claim_id"], kind="lean_proof", title="B", content="theorem b : True := trivial", **as_(0))
    evB, _ = _add_signed_evidence(hub, p, cB["claim_id"], aB["artifact_id"], "b")

    plan = graph.record_research_plan(
        hub, p, "plan_g01",
        [
            {"op": "goal_revision", "local_id": "T", "statement": "Target T", "scope": _scope()},
            {"op": "goal_revision", "local_id": "A", "statement": "Lemma A", "scope": _scope()},
            {"op": "goal_revision", "local_id": "B", "statement": "Lemma B", "scope": _scope()},
            {"op": "goal_revision", "local_id": "C", "statement": "Lemma C", "scope": _scope()},
            {
                "op": "route_revision", "local_id": "R1", "parent": {"local_id": "T"},
                "rule_kind": "APPLY", "inference": {"schema_version": 1, "explanation": "A and B -> T", "unmet_conditions": []},
                "inputs": [
                    {"goal_ref": {"local_id": "A"}, "role": "left", "substitution": {}, "side_conditions": []},
                    {"goal_ref": {"local_id": "B"}, "role": "right", "substitution": {}, "side_conditions": []},
                ],
            },
            {
                "op": "route_revision", "local_id": "R2", "parent": {"local_id": "T"},
                "rule_kind": "APPLY", "inference": {"schema_version": 1, "explanation": "B and C -> T", "unmet_conditions": []},
                "inputs": [
                    {"goal_ref": {"local_id": "B"}, "role": "left", "substitution": {}, "side_conditions": []},
                    {"goal_ref": {"local_id": "C"}, "role": "right", "substitution": {}, "side_conditions": []},
                ],
            },
            {
                "op": "link", "local_id": "LA", "goal_ref": {"local_id": "A"},
                "claim_id": cA["claim_id"], "claim_version": 1, "claim_hash": cA["content_hash"],
                "artifact_id": aA["artifact_id"], "artifact_hash": aA["content_hash"], "evidence_id": evA,
                "relation": "EXACT_CANDIDATE", "locator": {"line": 1},
            },
            {
                "op": "link", "local_id": "LB", "goal_ref": {"local_id": "B"},
                "claim_id": cB["claim_id"], "claim_version": 1, "claim_hash": cB["content_hash"],
                "artifact_id": aB["artifact_id"], "artifact_hash": aB["content_hash"], "evidence_id": evB,
                "relation": "SUFFICIENT", "locator": {"line": 1},
            },
        ],
        **as_(0),
    )["results"]

    # Signed evidence alone does NOT promote A or trigger CHECK_JOIN.
    v1 = graph.graph_view(hub, p, {"route_ref": {"route_id": plan["R1"]["route_id"], "rev": 1}})["records"][0]
    assert v1["inputs"][0]["E"] == "FORMAL_CURRENT"
    assert v1["inputs"][0]["A"] == "UNREVIEWED"
    assert v1["display_status"] == "OPEN_INPUTS"

    # Self-review by author must be rejected.
    with pytest.raises(PermissionBoundaryError):
        graph.record_research_plan(
            hub, p, "self_apply",
            [{"op": "note", "local_id": "n", "link_id": plan["LA"]["link_id"], "kind": "APPLY_REVIEW", "reason": "self", "refs": {"verdict": "APPLICABLE"}}],
            **as_(0),
        )

    # The former verdict-only payload is incomplete under frozen D2.
    with pytest.raises(ValueError):
        graph.record_research_plan(hub,p,"incomplete_apply",[
            {"op":"note","local_id":"n","link_id":plan["LA"]["link_id"],"kind":"APPLY_REVIEW","reason":"incomplete","refs":{"verdict":"APPLICABLE"}}
        ],**as_(1))
    def apply_refs(label,ordinal,claim,artifact,evidence):
        return {"verdict":"APPLICABLE","route_ref":{"route_id":plan["R1"]["route_id"],"rev":1},
                "goal_ref":{"goal_id":plan[label]["goal_id"],"rev":1},"ordinal":ordinal,"substitution":{},
                "hypotheses":"all fixed hypotheses checked","quantifiers":"fixed quantifiers checked","domain":"Nat",
                "claim_hash":claim["content_hash"],"artifact_hash":artifact["content_hash"],"evidence_id":evidence}
    # Independent reviewer approves A and B applicability, for R1 only.
    rev_notes = graph.record_research_plan(
        hub, p, "ind_apply",
        [
            {"op": "note", "local_id": "nA", "link_id": plan["LA"]["link_id"], "kind": "APPLY_REVIEW", "reason": "checked A", "refs": apply_refs("A",0,cA,aA,evA)},
            {"op": "note", "local_id": "nB", "link_id": plan["LB"]["link_id"], "kind": "APPLY_REVIEW", "reason": "checked B", "refs": apply_refs("B",1,cB,aB,evB)},
        ],
        **as_(1),
    )["results"]

    # R1 is now CHECK_JOIN while R2 (missing C) remains OPEN_INPUTS; J is still UNCHECKED.
    v_r1 = graph.graph_view(hub, p, {"route_ref": {"route_id": plan["R1"]["route_id"], "rev": 1}})["records"][0]
    v_r2 = graph.graph_view(hub, p, {"route_ref": {"route_id": plan["R2"]["route_id"], "rev": 1}})["records"][0]
    assert v_r1["display_status"] == "CHECK_JOIN" and v_r1["J"] == "UNCHECKED"
    assert v_r2["display_status"] == "OPEN_INPUTS"

    # A connection is its own pinned basis, independent from A/B reviews.
    cJ=hub.propose_claim(problem_id=p,title="Join",statement="A and B imply T",formal_statement="theorem join : True -> True -> True",math_result_kind="PROOF_CANDIDATE",**as_(0))
    aJ=hub.commit_result(problem_id=p,claim_id=cJ["claim_id"],kind="lean_proof",title="Join",content="theorem join : True -> True -> True := fun a b => a",**as_(0))
    evJ,_=_add_signed_evidence(hub,p,cJ["claim_id"],aJ["artifact_id"],"join")
    linkJ=graph.record_research_plan(hub,p,"connection",[{"op":"link","local_id":"LJ","route_ref":{"route_id":plan["R1"]["route_id"],"rev":1},"claim_id":cJ["claim_id"],"claim_version":1,"claim_hash":cJ["content_hash"],"artifact_id":aJ["artifact_id"],"artifact_hash":aJ["content_hash"],"evidence_id":evJ,"relation":"SUFFICIENT","locator":{"line":1}}],**as_(0))["results"]["LJ"]["link_id"]
    with pytest.raises(ValueError):
        graph.record_research_plan(hub,p,"incomplete_join",[{"op":"note","local_id":"j","route_ref":{"route_id":plan["R1"]["route_id"],"rev":1},"kind":"JOIN_REVIEW","reason":"missing connection","refs":{"verdict":"REVIEWED","apply_review_ids":[rev_notes["nA"]["note_id"],rev_notes["nB"]["note_id"]]}}],**as_(2))
    # Independent JOIN_REVIEW marks J=REVIEWED; parent formal certification is NOT changed.
    graph.record_research_plan(
        hub, p, "ind_join",
        [{"op": "note", "local_id": "j1", "route_ref": {"route_id": plan["R1"]["route_id"], "rev": 1}, "kind": "JOIN_REVIEW", "reason": "valid join", "refs": {"verdict": "REVIEWED", "apply_review_ids": [rev_notes["nA"]["note_id"], rev_notes["nB"]["note_id"]],"connection_basis":{"link_id":linkJ,"reason":"checked exact connection"}}}],
        **as_(2),
    )
    v_r1_j = graph.graph_view(hub, p, {"route_ref": {"route_id": plan["R1"]["route_id"], "rev": 1}})["records"][0]
    assert v_r1_j["J"] == "REVIEWED"

    # Objection by third actor on LB flips A=DISPUTED and J=STALE (never erased by prior review).
    obj_note = graph.record_research_plan(
        hub, p, "obj_b",
        [{"op": "note", "local_id": "o1", "link_id": plan["LB"]["link_id"], "kind": "OBJECTION", "reason": "domain gap", "refs": {"issue": "odd vs real"}}],
        **as_(3),
    )["results"]["o1"]["note_id"]
    v_r1_disp = graph.graph_view(hub, p, {"route_ref": {"route_id": plan["R1"]["route_id"], "rev": 1}})["records"][0]
    assert v_r1_disp["inputs"][1]["A"] == "DISPUTED"
    assert v_r1_disp["J"] == "STALE"

    # Non-author (link author as_(0)) CANNOT withdraw actor 3's objection!
    with pytest.raises(PermissionBoundaryError):
        graph.record_research_plan(
            hub, p, "bad_withdraw",
            [{"op": "note", "local_id": "w", "link_id": plan["LB"]["link_id"], "kind": "WITHDRAW", "parent_note_id": obj_note, "reason": "dismiss", "refs": {}}],
            **as_(0),
        )

    # Actor 3 withdraws own objection -> R1 restores cleanly.
    graph.record_research_plan(
        hub, p, "own_withdraw",
        [{"op": "note", "local_id": "w", "link_id": plan["LB"]["link_id"], "kind": "WITHDRAW", "parent_note_id": obj_note, "reason": "resolved", "refs": {}}],
        **as_(3),
    )
    v_r1_restored = graph.graph_view(hub, p, {"route_ref": {"route_id": plan["R1"]["route_id"], "rev": 1}})["records"][0]
    assert v_r1_restored["inputs"][1]["A"] == "APPLICABLE"
    assert v_r1_restored["J"] == "REVIEWED"


def test_g02_g03_g05_g07_cycles_empty_inputs_and_counterexample_propagation(hub):
    p = _problem(hub, "g03_g07")
    migration.migrate(hub.db)
    # G03: empty inputs never CHECK_JOIN; cycle A -> B -> A stays CYCLE_DETECTED; induction self-ref rejected.
    res = graph.record_research_plan(
        hub, p, "cyc_plan",
        [
            {"op": "goal_revision", "local_id": "A", "statement": "A", "scope": _scope()},
            {"op": "goal_revision", "local_id": "B", "statement": "B", "scope": _scope()},
            {"op": "route_revision", "local_id": "EMPTY", "parent": {"local_id": "A"}, "rule_kind": "DIRECT", "inference": {"schema_version": 1, "explanation": "fact", "unmet_conditions": []}, "inputs": []},
            {"op": "route_revision", "local_id": "AB", "parent": {"local_id": "A"}, "rule_kind": "APPLY", "inference": {"schema_version": 1, "explanation": "B->A", "unmet_conditions": []}, "inputs": [{"goal_ref": {"local_id": "B"}, "role": "in", "substitution": {}, "side_conditions": []}]},
            {"op": "route_revision", "local_id": "BA", "parent": {"local_id": "B"}, "rule_kind": "APPLY", "inference": {"schema_version": 1, "explanation": "A->B", "unmet_conditions": []}, "inputs": [{"goal_ref": {"local_id": "A"}, "role": "in", "substitution": {}, "side_conditions": []}]},
        ],
        **as_(0),
    )["results"]
    assert graph.graph_view(hub, p, {"route_ref": {"route_id": res["EMPTY"]["route_id"], "rev": 1}})["records"][0]["display_status"] == "OPEN_INPUTS"
    cyc_view = graph.graph_view(hub, p, {"route_ref": {"route_id": res["AB"]["route_id"], "rev": 1}})["records"][0]
    assert cyc_view["cycle_detected"] is True and cyc_view["display_status"] == "CYCLE_DETECTED"

    # Induction self-reference rejected.
    with pytest.raises(ValueError):
        graph.record_research_plan(
            hub, p, "bad_ind",
            [{
                "op": "route_revision", "local_id": "IND", "parent": {"goal_id": res["A"]["goal_id"], "rev": 1},
                "rule_kind": "INDUCTION",
                "inference": {"schema_version": 1, "explanation": "ind", "unmet_conditions": [], "induction_hypothesis": "IH", "decrease": "n-1", "induction_principle": "Nat.rec"},
                "inputs": [{"goal_ref": {"goal_id": res["A"]["goal_id"], "rev": 1}, "role": "self", "substitution": {}, "side_conditions": []}],
            }],
            **as_(0),
        )

    # G07: Parent counterexample propagation ONLY when scope has no UNKNOWN, E current, A=APPLICABLE, zero objections.
    cCE = hub.propose_claim(problem_id=p, title="CE", statement="not P", formal_statement="theorem ce : True", math_result_kind="COUNTEREXAMPLE_CANDIDATE", **as_(0))
    aCE = hub.commit_result(problem_id=p, claim_id=cCE["claim_id"], kind="lean_proof", title="CE", content="theorem ce : True := trivial", **as_(0))
    evCE, _ = _add_signed_evidence(hub, p, cCE["claim_id"], aCE["artifact_id"], "ce")

    g_unk = graph.record_research_plan(
        hub, p, "g_unk",
        [
            {"op": "goal_revision", "local_id": "GU", "statement": "Unknown goal", "scope": _scope(unknown_reason="domain unclear")},
            {"op": "link", "local_id": "LU", "goal_ref": {"local_id": "GU"}, "claim_id": cCE["claim_id"], "claim_version": 1, "claim_hash": cCE["content_hash"], "artifact_id": aCE["artifact_id"], "artifact_hash": aCE["content_hash"], "evidence_id": evCE, "relation": "CONTRADICTS", "locator": {}},
            {"op": "link", "local_id": "LA_CE", "goal_ref": {"goal_id": res["A"]["goal_id"], "rev": 1}, "claim_id": cCE["claim_id"], "claim_version": 1, "claim_hash": cCE["content_hash"], "artifact_id": aCE["artifact_id"], "artifact_hash": aCE["content_hash"], "evidence_id": evCE, "relation": "CONTRADICTS", "locator": {}},
        ],
        **as_(0),
    )["results"]
    def ce_refs(gid):
        return {"verdict":"APPLICABLE","goal_ref":{"goal_id":gid,"rev":1},"route_ref":None,"ordinal":None,"substitution":{},
                "hypotheses":"fixed hypotheses checked","quantifiers":"fixed quantifiers checked","domain":"Nat","definitions":"fixed definitions checked",
                "claim_hash":cCE["content_hash"],"artifact_hash":aCE["content_hash"],"evidence_id":evCE,
                "counterexample":{"instance":"n=1","assumptions_satisfied":"all assumptions checked","conclusion_negated":"conclusion checked"}}
    # Even with APPLY_REVIEW(APPLICABLE), GU has UNKNOWN scope -> must NOT warn all routes.
    graph.record_research_plan(
        hub, p, "ce_rev",
        [
            {"op": "note", "local_id": "r1", "link_id": g_unk["LU"]["link_id"], "kind": "APPLY_REVIEW", "reason": "ok", "refs": ce_refs(g_unk["GU"]["goal_id"])},
            {"op": "note", "local_id": "r2", "link_id": g_unk["LA_CE"]["link_id"], "kind": "APPLY_REVIEW", "reason": "exact match", "refs": ce_refs(res["A"]["goal_id"])},
        ],
        **as_(1),
    )
    assert graph.graph_view(hub, p, {"goal_ref": {"goal_id": g_unk["GU"]["goal_id"], "rev": 1}})["records"][0]["counterexample_warning_all_routes"] is False
    assert graph.graph_view(hub, p, {"goal_ref": {"goal_id": res["A"]["goal_id"], "rev": 1}})["records"][0]["counterexample_warning_all_routes"] is True


# ---------------------------------------------------------------------------
# T01, T02, T03 & Usage/Offer Accounting
# ---------------------------------------------------------------------------

def test_t01_t03_root_lifecycle_submit_trial_ref_and_usage(hub):
    p, aid, _ = archive(hub, 17)
    migration.migrate(hub.db)
    future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()

    # RESEARCH -> FINAL -> RESEARCH generation monotonicity (1 -> 2 -> 3).
    with hub.db.write_tx() as c:
        c.execute("INSERT INTO research_dispatch VALUES(?,?,?)", (IDS[0], p, future))
        t1 = dict(c.execute("SELECT * FROM v4_trial WHERE actor_id=? AND state='ACTIVE'", (IDS[0],)).fetchone())
        assert t1["generation"] == 1 and t1["assignment_kind"] == "RESEARCH"
        c.execute("INSERT INTO finalization_dispatch VALUES(?,?,?,?,?)", (aid, IDS[0], '["FORMALIZE_OR_RETRY"]', utc_now(), future))
        t2 = dict(c.execute("SELECT * FROM v4_trial WHERE actor_id=? AND state='ACTIVE'", (IDS[0],)).fetchone())
        assert t2["generation"] == 2 and t2["assignment_kind"] == "FINAL" and t2["prior_trial_id"] == t1["trial_id"]
        assert c.execute("SELECT state FROM v4_trial WHERE trial_id=?", (t1["trial_id"],)).fetchone()[0] == "SUPERSEDED"

    # Commit artifact in FINAL trial + submit_formalization with trial_ref.
    t2_ref = trials.ref_of(t2)
    cl = hub.propose_claim(problem_id=p, title="Formal", statement="True", formal_statement="theorem t : True", math_result_kind="PROOF_CANDIDATE", **as_(0))
    art = hub.commit_result(problem_id=p, claim_id=cl["claim_id"], kind="lean_proof", title="Formal", content="theorem t : True := trivial", trial_ref=t2_ref, idempotency_key="art_t2", **as_(0))
    tgt = finalization.get_finalization_target(hub, aid)
    sub = finalization.submit_formalization(
        hub, archive_id=aid, expected_target_hash=tgt["target_hash"],
        formal_claim_id=cl["claim_id"], formal_artifact_id=art["artifact_id"],
        expected_formal_hash=research_cycle.get_lane_target(hub, cl["claim_id"], art["artifact_id"])["target_hash"],
        trial_ref=t2_ref, **as_(0),
    )
    assert sub["after_attempt_id"] == sub["attempt_id"]
    assert sub["trial_ref"]["trial_id"] == t2["trial_id"]

    # Verification job + deduplicated repeat must record v4_usage ONCE (no double counting).
    j1 = hub.request_verification(problem_id=p, claim_id=cl["claim_id"], artifact_id=art["artifact_id"], target_declaration="t", after_attempt_id=sub["attempt_id"], idempotency_key="j1", **as_(0))
    j2 = hub.request_verification(problem_id=p, claim_id=cl["claim_id"], artifact_id=art["artifact_id"], target_declaration="t", after_attempt_id=sub["attempt_id"], idempotency_key="j2", **as_(0))
    assert j2["job_id"] == j1["job_id"] and j2["deduplicated"] is True
    with hub.db.read_tx() as c:
        u = c.execute("SELECT count(*), sum(quantity) FROM v4_usage WHERE source_kind='job' AND source_id=?", (j1["job_id"],)).fetchone()
        assert u[0] == 1 and u[1] == 1.0

    # close_as='completed' succeeds because formalization attempt progressed in this FINAL trial;
    # deleting finalization_dispatch triggers RESEARCH generation 3!
    res = another.record_strategy_outcome(
        hub, artifact_id=art["artifact_id"], strategy="formalized", outcome="PROMISING",
        findings="submitted formalization", limitations="none yet", transferable="yes",
        trial_ref=t2_ref, close_as="completed", idempotency_key="so_done", **as_(0),
    )
    assert res["attribution"]["completed_closed"] is True and res["attribution"]["released"] is True
    with hub.db.read_tx() as c:
        t3 = dict(c.execute("SELECT * FROM v4_trial WHERE actor_id=? AND state='ACTIVE'", (IDS[0],)).fetchone())
        assert t3["generation"] == 3 and t3["assignment_kind"] == "RESEARCH"

    # Attempt to hijack existing formalization attempt onto generation 3 must fail.
    with pytest.raises(ConflictError):
        finalization.submit_formalization(
            hub, archive_id=aid, expected_target_hash=tgt["target_hash"],
            formal_claim_id=cl["claim_id"], formal_artifact_id=art["artifact_id"],
            expected_formal_hash=research_cycle.get_lane_target(hub, cl["claim_id"], art["artifact_id"])["target_hash"],
            trial_ref=trials.ref_of(t3), **as_(0),
        )


# ---------------------------------------------------------------------------
# H07, H08: Shared Resolver, Composition Profile, commit_result composition_check
# ---------------------------------------------------------------------------

def test_h07_h08_composition_profile_and_commit_check(hub):
    p = _problem(hub, "h07_h08")
    migration.migrate(hub.db)
    c1 = hub.propose_claim(problem_id=p, title="L1", statement="True", formal_statement="theorem l1 : True", math_result_kind="PROOF_CANDIDATE", **as_(0))
    a1 = hub.commit_result(problem_id=p, claim_id=c1["claim_id"], kind="lean_proof", title="L1", content="theorem l1 : True := trivial", **as_(0))
    # Add an eligible signed evidence first (older) and an ineligible newer one (bad signature) -> must skip bad sig and pick eligible one!
    ev_ok, _ = _add_signed_evidence(hub, p, c1["claim_id"], a1["artifact_id"], "l1", created_at="2026-12-12T00:00:01+00:00", valid_sig=True)
    _add_signed_evidence(hub, p, c1["claim_id"], a1["artifact_id"], "l1", created_at="2026-12-12T00:00:05+00:00", valid_sig=False)

    prof = comp.composition_profile(hub, c1["claim_id"], a1["artifact_id"], {"destination_problem_id": p})
    assert prof["advisory_only"] is True and prof["lean_typecheck_performed"] is False
    assert prof["candidates"][0]["eligible"] is True
    assert prof["candidates"][0]["evidence_id"] == ev_ok
    assert prof["import_lines"] == ["import HubDep_" + a1["content_hash"]]
    plan_digest = prof["plan_digest"]

    # expected_revisions mismatch triggers PIN_CONFLICT and suppresses ready import_lines.
    bad_pin = comp.composition_profile(hub, c1["claim_id"], a1["artifact_id"], {"destination_problem_id": p, "expected_revisions": {c1["claim_id"]: 99}})
    assert "PIN_CONFLICT" in bad_pin["diagnostics"] and bad_pin["import_lines"] == []

    # Commit parent with matching composition_check -> MATCHED_ADVISORY.
    parent_c = hub.propose_claim(
        problem_id=p, title="Parent", statement="True", formal_statement="theorem p : True",
        dependencies=[f"{c1['claim_id']}@1"], math_result_kind="PROOF_CANDIDATE", **as_(0),
    )
    parent_src = f"import HubDep_{a1['content_hash']}\ntheorem p : True := trivial"
    ok_commit = hub.commit_result(
        problem_id=p, claim_id=parent_c["claim_id"], kind="lean_proof", title="Parent",
        content=parent_src, idempotency_key="pc_ok",
        composition_check={"plan_digest": plan_digest, "refs": [{"claim_id": c1["claim_id"], "artifact_id": a1["artifact_id"]}]},
        **as_(0),
    )
    assert ok_commit["composition_check"]["status"] == "MATCHED_ADVISORY"
    assert ok_commit["composition_check"]["lean_typecheck_performed"] is False

    # Wrong plan_digest or wrong import -> diagnostic fails, BUT artifact is STILL committed (never deleted/rolled back)!
    bad_commit = hub.commit_result(
        problem_id=p, claim_id=parent_c["claim_id"], kind="lean_proof", title="ParentBad",
        content="theorem p : True := trivial", idempotency_key="pc_bad",
        composition_check={"plan_digest": "0" * 64, "refs": [{"claim_id": c1["claim_id"], "artifact_id": a1["artifact_id"]}]},
        **as_(0),
    )
    assert bad_commit["composition_check"]["status"] == "IMPORT_MISMATCH"
    assert hub.read_artifact(bad_commit["artifact_id"])["artifact_id"] == bad_commit["artifact_id"]


# ---------------------------------------------------------------------------
# H09, H10, P01, P03: Legacy Order Ambiguity, Operational Modes, Cache Invalidation
# ---------------------------------------------------------------------------

def test_h10_p01_p03_operational_modes_and_partial_migration_fail_closed(hub):
    p, aid, _ = archive(hub, 17)
    with hub.db.read_tx() as c:
        uv_before = c.execute("PRAGMA user_version").fetchone()[0]
    key_before = archive_cache.policy_key(hub)
    migration.migrate(hub.db)
    with hub.db.read_tx() as c:
        assert c.execute("PRAGMA user_version").fetchone()[0] == uv_before
    key_after = archive_cache.policy_key(hub)
    assert key_after != key_before

    # Operational mode READ_ONLY bumps generation, invalidates archive_cache policy_key and cursors, blocks plan writes.
    st_ro = migration.set_mode(hub.db, "READ_ONLY")
    assert st_ro["generation"] == 2
    assert archive_cache.policy_key(hub) != key_after
    with pytest.raises(ConflictError):
        graph.record_research_plan(hub, p, "ro_plan", [{"op": "goal_revision", "local_id": "g", "statement": "x", "scope": _scope()}], **as_(0))
    # Section 4.1 order binding STILL active in READ_ONLY and ORDER_ONLY!
    st_oo = migration.set_mode(hub.db, "ORDER_ONLY")
    assert st_oo["generation"] == 3
    with hub.db.read_tx() as c:
        assert trials.active(c) is True
        assert trials.advisory_readable(c) is False
    with pytest.raises(ConflictError):
        graph.graph_view(hub, p, {})

    # Tampering with v4_meta or dropping a v4 table fails closed (never falls back to unmigrated).
    with hub.db.write_tx() as c:
        c.execute("DELETE FROM v4_meta WHERE component='core'")
    with hub.db.read_tx() as c:
        with pytest.raises(ConflictError):
            trials.active(c)


# ---------------------------------------------------------------------------
# M04, M05, C02, C04: Scoped Search Conditional Auth, Cursor Staleness, Read Budgets
# ---------------------------------------------------------------------------

def test_m04_c02_c04_scoped_search_auth_no_oracle_and_budgets(hub):
    p = _problem(hub, "m04_c04")
    migration.migrate(hub.db)
    future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    with hub.db.write_tx() as c:
        c.execute("INSERT INTO research_dispatch VALUES(?,?,?)", (IDS[0], p, future))
        t0 = dict(c.execute("SELECT * FROM v4_trial WHERE actor_id=? AND state='ACTIVE'", (IDS[0],)).fetchone())

    # Legacy search works anonymously.
    legacy = another.search_research_knowledge(hub, query="audit", problem_id=p)
    assert "results" in legacy

    # Private scope without actor_id must be rejected.
    with pytest.raises(PermissionBoundaryError):
        another.search_research_knowledge(hub, query="audit", view="evidence", scope={"mine_only": True}, actor_id=None)

    # Actor 1 querying Actor 0's trial_id vs nonexistent trial_id gets IDENTICAL empty response (no existence oracle).
    r_other = another.search_research_knowledge(hub, query="audit", view="evidence", scope={"trial_ref": {"trial_id": t0["trial_id"]}}, actor_id=IDS[1])
    r_fake = another.search_research_knowledge(hub, query="audit", view="evidence", scope={"trial_ref": {"trial_id": "trial_nonexistent"}}, actor_id=IDS[1])
    assert r_other["results"] == [] and r_fake["results"] == []
    assert r_other["has_more"] == r_fake["has_more"] and r_other["notice"] == r_fake["notice"]

    # Cursor rejected after generation bump.
    for i in range(3):
        graph.record_research_plan(hub, p, f"g_{i}", [{"op": "goal_revision", "local_id": "g", "statement": f"Goal {i}", "scope": _scope()}], **as_(0))
    page1 = graph.graph_view(hub, p, {}, limit=1)
    assert page1["has_more"] and page1["next_cursor"]
    migration.set_mode(hub.db, "ACTIVE")  # bumps generation
    with pytest.raises(ConflictError):
        graph.graph_view(hub, p, {"cursor": page1["next_cursor"]}, limit=1)

    # C04: Budget exhaustion returns UNKNOWN instead of partial-as-success.
    c1 = hub.propose_claim(problem_id=p, title="B1", statement="True", formal_statement="theorem b1 : True", math_result_kind="PROOF_CANDIDATE", **as_(0))
    a1 = hub.commit_result(problem_id=p, claim_id=c1["claim_id"], kind="lean_proof", title="B1", content="theorem b1 : True := trivial", **as_(0))
    tiny_budget = comp._CompositionBudget(max_candidates=0)
    res_b = comp.composition_profile(hub, c1["claim_id"], a1["artifact_id"], {"destination_problem_id": p}, budget_override=tiny_budget)
    assert res_b["status"] == "UNKNOWN" and "CANDIDATE_BUDGET_EXCEEDED" in res_b["diagnostics"]


# ---------------------------------------------------------------------------
# Scale & Index Verification (10,000 rows)
# ---------------------------------------------------------------------------

def test_scale_10k_goals_index_usage_and_l0_bound(hub):
    p = _problem(hub, "scale_10k")
    migration.migrate(hub.db)
    now = utc_now()
    scope_s = canonical_json(_scope())
    snap_s = canonical_json({"problem_id": p})
    # Bulk insert 10,000 goals in a single transaction to measure indexed page latency.
    with hub.db.write_tx() as c:
        c.executemany(
            "INSERT INTO v4_goal VALUES(?,?,?,?,?,?,?,?,?,?,?,?,NULL)",
            [(f"goal_{i:05d}", 1, p, 1, "ph", snap_s, scope_s, f"Goal {i}", None, f"gh_{i}", IDS[0], now) for i in range(10000)],
        )
        plan = c.execute(
            "EXPLAIN QUERY PLAN SELECT * FROM v4_goal WHERE problem_id=? ORDER BY goal_id, rev LIMIT 20",
            (p,),
        ).fetchall()
        plan_text = " ".join(str(r[3]) for r in plan)
        assert "idx_v4_goal_problem" in plan_text

    latencies = []
    for _ in range(5):
        t0 = time.monotonic()
        page = graph.graph_view(hub, p, {}, limit=10)
        latencies.append((time.monotonic() - t0) * 1000.0)
        assert len(page["records"]) <= 10
        assert len(canonical_json(page["records"]).encode("utf-8")) <= 8192
    assert max(latencies) < 1000.0
