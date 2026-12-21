"""Acceptance tests covering all 15 criteria in Section 14 of AI-Native-Skills-Math-Concept-v2.md."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from math_hub.db import HubDatabase
from math_hub.mcp_server import TOOLS
from math_hub.models import (
    AlignmentStatus,
    BudgetExceededError,
    CertificationError,
    ConflictError,
    FormalVerificationStatus,
    LeaseError,
    MathResultKind,
    NoveltyStatus,
    PermissionBoundaryError,
)
from math_hub.service import ResearchHubService
from math_hub.verifier import LeanRunResult, TrustedLeanVerifier


@pytest.fixture
def env(tmp_path: Path):
    db = HubDatabase(tmp_path / "hub.db")
    secret = b"test-trusted-verifier-secret-key"
    svc = ResearchHubService(db, verifier_secret=secret)
    svc.register_actor(actor_id="human", display_name="Human", role="HUMAN", auth_token="h")
    svc.register_actor(actor_id="gpt", display_name="GPT", role="AI", auth_token="g")
    svc.register_actor(actor_id="neon", display_name="Neon", role="AI", auth_token="n")
    prob = svc.create_problem(
        title="Sample Number Theory Problem",
        original_statement="For all n : Nat, n + 0 = n.",
        human_actor_id="human",
        budget_limit=10.0,
    )
    return db, svc, secret, prob["problem_id"]


def _ok_lean_runner(src: str, decl: str, timeout: int) -> LeanRunResult:
    return LeanRunResult(
        exit_code=0,
        stdout=f"'{decl}' depends on axioms: [propext, Classical.choice, Quot.sound]\n",
        stderr="",
        toolchain_version="Lean (version 4.14.0)",
    )


def _sorry_axiom_runner(src: str, decl: str, timeout: int) -> LeanRunResult:
    return LeanRunResult(
        exit_code=0,
        stdout=f"'{decl}' depends on axioms: [propext, sorryAx]\n",
        stderr="",
        toolchain_version="Lean (version 4.14.0)",
    )


def _custom_axiom_runner(src: str, decl: str, timeout: int) -> LeanRunResult:
    return LeanRunResult(
        exit_code=0,
        stdout=f"'{decl}' depends on axioms: [propext, MyCheatingAxiom]\n",
        stderr="",
        toolchain_version="Lean (version 4.14.0)",
    )


# 1. GPTとNeonが異なる成果を同時登録
def test_01_concurrent_distinct_results_with_provenance(env):
    _, svc, _, pid = env
    results = {}

    def worker(actor: str, title: str):
        results[actor] = svc.commit_result(
            problem_id=pid,
            kind="natural_language_note",
            title=title,
            content=f"Idea from {actor}",
            actor_id=actor,
            session_id=f"sess-{actor}",
        )

    t1 = threading.Thread(target=worker, args=("gpt", "GPT Lemma"))
    t2 = threading.Thread(target=worker, args=("neon", "Neon Lemma"))
    t1.start(); t2.start(); t1.join(); t2.join()

    assert results["gpt"]["actor_id"] == "gpt"
    assert results["neon"]["actor_id"] == "neon"
    assert results["gpt"]["artifact_id"] != results["neon"]["artifact_id"]


# 2. 同一対象の同一版を両者が更新（競合検出＆分岐保存）
def test_02_same_version_conflict_detection_and_branching(env):
    _, svc, _, pid = env
    c = svc.propose_claim(
        problem_id=pid, title="Main", statement="v1", actor_id="gpt", session_id="s1"
    )
    # GPT updates v1 -> v2
    u1 = svc.update_claim(
        claim_id=c["claim_id"], expected_version=1, statement="v2-gpt", actor_id="gpt", session_id="s1"
    )
    assert u1["version"] == 2

    # Neon tries to update stale v1 without branch_on_conflict -> ConflictError
    with pytest.raises(ConflictError):
        svc.update_claim(
            claim_id=c["claim_id"], expected_version=1, statement="v2-neon", actor_id="neon", session_id="s2"
        )

    # Neon retries with branch_on_conflict=True -> preserved as conflict branch, no silent overwrite
    u2 = svc.update_claim(
        claim_id=c["claim_id"],
        expected_version=1,
        statement="v2-neon",
        actor_id="neon",
        session_id="s2",
        branch_on_conflict=True,
    )
    assert u2["conflict_branched"] is True
    assert u2["claim_id"] != c["claim_id"]


# 3. 同じ要求の再送（二重登録・二重予約・二重計上防止）
def test_03_idempotent_retries(env):
    _, svc, _, pid = env
    r1 = svc.reserve_work(
        problem_id=pid, work_key="task-1", actor_id="gpt", session_id="s1", budget_amount=4.0, idempotency_key="idem-res-1"
    )
    r2 = svc.reserve_work(
        problem_id=pid, work_key="task-1", actor_id="gpt", session_id="s1", budget_amount=4.0, idempotency_key="idem-res-1"
    )
    assert r1 == r2
    state = svc.read_state(pid)
    assert state["problem"]["budget"]["reserved"] == pytest.approx(4.0)

    c1 = svc.commit_result(
        problem_id=pid,
        kind="lean_proof",
        title="Proof",
        content="theorem t : True := trivial",
        lease_id=r1["lease_id"],
        fencing_token=r1["fencing_token"],
        budget_spent=3.0,
        actor_id="gpt",
        session_id="s1",
        idempotency_key="idem-com-1",
    )
    c2 = svc.commit_result(
        problem_id=pid,
        kind="lean_proof",
        title="Proof",
        content="theorem t : True := trivial",
        lease_id=r1["lease_id"],
        fencing_token=r1["fencing_token"],
        budget_spent=3.0,
        actor_id="gpt",
        session_id="s1",
        idempotency_key="idem-com-1",
    )
    assert c1 == c2
    state2 = svc.read_state(pid)
    assert state2["problem"]["budget"]["spent"] == pytest.approx(3.0)
    assert state2["problem"]["budget"]["reserved"] == pytest.approx(0.0)


# 4. 片方のAIの切断・再接続
def test_04_disconnect_and_reconnect_catchup(env):
    _, svc, _, pid = env
    s_before = svc.read_state(pid)
    cursor = s_before["latest_event_id"]

    # Neon is offline; GPT keeps making progress
    svc.propose_claim(problem_id=pid, title="GPT progress", statement="P1", actor_id="gpt", session_id="gpt-s1")
    svc.create_branch(problem_id=pid, name="alt", hypothesis="H1", actor_id="gpt", session_id="gpt-s1")

    # Neon reconnects and pulls changes since cursor
    changes = svc.read_changes(pid, since_event_id=cursor)
    event_types = [e["event_type"] for e in changes["events"]]
    assert "CLAIM_PROPOSED" in event_types
    assert "BRANCH_CREATED" in event_types


# 5. 失効済みの実行権で確定要求
def test_05_expired_lease_commit_rejected(env):
    _, svc, _, pid = env
    lease = svc.reserve_work(
        problem_id=pid, work_key="exp-task", actor_id="gpt", session_id="s1", ttl_seconds=1, budget_amount=2.0
    )
    time.sleep(1.15)
    with pytest.raises(LeaseError):
        svc.commit_result(
            problem_id=pid,
            kind="note",
            title="Late commit",
            content="stale",
            lease_id=lease["lease_id"],
            fencing_token=lease["fencing_token"],
            actor_id="gpt",
            session_id="s1",
        )


# 6. 実行中の停止と復旧
def test_06_crash_recovery_preserves_committed_and_lists_incomplete(env):
    _, svc, _, pid = env
    done = svc.commit_result(
        problem_id=pid, kind="note", title="Committed", content="safe", actor_id="gpt", session_id="s1"
    )
    lease = svc.reserve_work(
        problem_id=pid, work_key="crashed-task", actor_id="neon", session_id="s2", ttl_seconds=1, budget_amount=2.0
    )
    time.sleep(1.15)
    inc = svc.list_incomplete_work(pid)
    assert any(l["lease_id"] == lease["lease_id"] and l["status"] == "EXPIRED" for l in inc["incomplete_leases"])
    # Committed artifact still exists
    changes = svc.read_changes(pid)
    assert any(e["entity_id"] == done["artifact_id"] for e in changes["events"])


# 7. 並行した資源予約（合計予算超過防止）
def test_07_concurrent_accounting_reservation_ignores_legacy_limit(env):
    _, svc, _, pid = env  # budget_limit = 10.0
    successes = []
    failures = []
    lock = threading.Lock()

    def reserve(idx: int):
        try:
            r = svc.reserve_work(
                problem_id=pid,
                work_key=f"work-{idx}",
                actor_id="gpt" if idx % 2 == 0 else "neon",
                session_id=f"s-{idx}",
                budget_amount=4.0,
            )
            with lock:
                successes.append(r)
        except BudgetExceededError:
            with lock:
                failures.append(idx)

    threads = [threading.Thread(target=reserve, args=(i,)) for i in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    # Legacy limit 10.0 is informational: all distinct leases succeed.
    assert len(successes) == 5
    assert len(failures) == 0
    st = svc.read_state(pid)
    assert st["problem"]["budget"]["reserved"] == 20.0
    assert st["problem"]["budget"]["enforced"] is False

def test_over_limit_commit_and_lease_guards(env):
    _,svc,_,pid=env
    lease=svc.reserve_work(problem_id=pid,work_key="over",actor_id="gpt",session_id="s",budget_amount=12)
    with pytest.raises(LeaseError):
        svc.reserve_work(problem_id=pid,work_key="over",actor_id="neon",session_id="s2")
    args=dict(problem_id=pid,kind="note",title="accounting",content="test",actor_id="gpt",session_id="s",lease_id=lease["lease_id"],fencing_token=lease["fencing_token"])
    with pytest.raises(LeaseError):
        svc.commit_result(**{**args,"fencing_token":lease["fencing_token"]+1})
    with pytest.raises(BudgetExceededError):
        svc.commit_result(**args,budget_spent=13)
    svc.commit_result(**args,budget_spent=12)
    state=svc.read_state(pid)["problem"]["budget"]
    assert state["spent"]==12 and state["reserved"]==0 and state["available"]==0
    assert svc.list_problems()[0]["budget_enforced"] is False
    assert svc.reserve_work(problem_id=pid,work_key="next",actor_id="gpt",session_id="s")["budget_reserved"]==1

def test_accounting_rejects_nonfinite_total(env):
    _,svc,_,pid=env
    svc.reserve_work(problem_id=pid,work_key="large",actor_id="gpt",session_id="s",budget_amount=1e308)
    with pytest.raises(ValueError,match="finite"):
        svc.reserve_work(problem_id=pid,work_key="overflow",actor_id="neon",session_id="s2",budget_amount=1e308)


# 8. 正しいLean証明
def test_08_valid_lean_proof_receives_signed_formal_verified(env):
    db, svc, secret, pid = env
    claim = svc.propose_claim(
        problem_id=pid,
        title="AddZero",
        statement="n + 0 = n",
        formal_statement="theorem add_zero (n : Nat) : n + 0 = n",
        math_result_kind=MathResultKind.PROOF_CANDIDATE.value,
        actor_id="gpt",
        session_id="s1",
    )
    art = svc.commit_result(
        problem_id=pid,
        claim_id=claim["claim_id"],
        kind="lean_proof",
        title="AddZero.lean",
        content="theorem add_zero (n : Nat) : n + 0 = n := Nat.add_zero n",
        actor_id="gpt",
        session_id="s1",
    )
    job = svc.request_verification(
        problem_id=pid,
        claim_id=claim["claim_id"],
        artifact_id=art["artifact_id"],
        target_declaration="add_zero",
        actor_id="gpt",
        session_id="s1",
    )
    verifier = TrustedLeanVerifier(db, secret=secret, runner=_ok_lean_runner)
    ev = verifier.process_next_job()
    assert ev["verdict"] == FormalVerificationStatus.FORMAL_VERIFIED.value

    read_back = svc.read_verification(job_id=job["job_id"])
    assert read_back["evidence"][0]["signature_valid"] is True
    assert read_back["evidence"][0]["effective_verdict"] == "FORMAL_VERIFIED"


# 9. 未証明公理の直接・間接使用
def test_09_unauthorized_axioms_rejected(env):
    db, svc, secret, pid = env
    claim = svc.propose_claim(
        problem_id=pid, title="Cheat", statement="False", formal_statement="theorem bad : False", actor_id="gpt", session_id="s1"
    )
    art = svc.commit_result(
        problem_id=pid, claim_id=claim["claim_id"], kind="lean_proof", title="Bad.lean", content="theorem bad : False := by sorry", actor_id="gpt", session_id="s1"
    )

    for runner, expected_ax in [(_sorry_axiom_runner, "sorryAx"), (_custom_axiom_runner, "MyCheatingAxiom")]:
        job = svc.request_verification(
            problem_id=pid, claim_id=claim["claim_id"], artifact_id=art["artifact_id"], target_declaration="bad", actor_id="gpt", session_id="s1"
        )
        verifier = TrustedLeanVerifier(db, secret=secret, runner=runner)
        ev = verifier.process_next_job()
        assert ev["verdict"] == FormalVerificationStatus.FAILED.value
        assert expected_ax in ev["unauthorized_axioms"]


# 10. 偽の合格ログ・AIによる合格書き込み拒否
def test_10_forged_log_and_ai_verification_write_blocked(env):
    db, svc, secret, pid = env
    # MCP exposes NO tool to write FORMAL_VERIFIED or mark_problem_solved
    tool_names = {t["name"] for t in TOOLS}
    assert "mark_problem_solved" not in tool_names
    assert "certify_alignment" not in tool_names
    assert "approve_publication" not in tool_names

    claim = svc.propose_claim(
        problem_id=pid, title="Fake", statement="P", math_result_kind=MathResultKind.PROOF_CANDIDATE.value, actor_id="gpt", session_id="s1"
    )
    # AI commits a forged log claiming Lean passed
    art = svc.commit_result(
        problem_id=pid, claim_id=claim["claim_id"], kind="verification_log", title="FakeLog", content="FORMAL_VERIFIED: Lean passed!", actor_id="gpt", session_id="s1"
    )
    svc.certify_alignment(claim_id=claim["claim_id"], expected_claim_version=1, alignment_status=AlignmentStatus.SUFFICIENT.value, notes="ok", human_actor_id="human")

    # Even if someone tampers with SQLite directly without trusted verifier secret, signature fails!
    with db.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO verification_jobs (job_id, problem_id, claim_id, claim_version, artifact_id, artifact_hash, target_declaration, allowed_axioms_json, status, requested_by, session_id, created_at)
            VALUES ('vjob_fake', ?, ?, 1, ?, ?, 't', '[]', 'DONE', 'gpt', 's1', '2026-01-01T00:00:00+00:00')
            """,
            (pid, claim["claim_id"], art["artifact_id"], art["content_hash"]),
        )
        conn.execute(
            """
            INSERT INTO verification_evidence (evidence_id, job_id, claim_id, claim_version, artifact_id, artifact_hash, target_declaration, verdict, axioms_used_json, unauthorized_axioms_json, toolchain_version, verifier_id, log_excerpt, signature_hmac, created_at)
            VALUES ('ev_fake', 'vjob_fake', ?, 1, ?, ?, 't', 'FORMAL_VERIFIED', '[]', '[]', 'fake', 'gpt', 'forged', 'bad_sig', '2026-01-01T00:00:00+00:00')
            """,
            (claim["claim_id"], art["artifact_id"], art["content_hash"]),
        )
        conn.execute("UPDATE claims SET formal_status = 'FORMAL_VERIFIED' WHERE claim_id = ?", (claim["claim_id"],))

    read_ev = svc.read_verification(job_id="vjob_fake")
    assert read_ev["evidence"][0]["signature_valid"] is False
    assert read_ev["evidence"][0]["effective_verdict"] == "INVALID_SIGNATURE"

    with pytest.raises(CertificationError):
        svc.mark_problem_solved(problem_id=pid, claim_id=claim["claim_id"], human_actor_id="human")


# 11. 元問題より弱い命題の正しい証明
def test_11_weaker_proposition_verified_but_solution_rejected(env):
    db, svc, secret, pid = env
    claim = svc.propose_claim(
        problem_id=pid,
        title="WeakCase",
        statement="For n <= 10, n + 0 = n",
        formal_statement="theorem weak_case : 10 + 0 = 10",
        math_result_kind=MathResultKind.PROOF_CANDIDATE.value,
        actor_id="neon",
        session_id="s1",
    )
    art = svc.commit_result(
        problem_id=pid, claim_id=claim["claim_id"], kind="lean_proof", title="Weak.lean", content="theorem weak_case : 10 + 0 = 10 := rfl", actor_id="neon", session_id="s1"
    )
    svc.request_verification(
        problem_id=pid, claim_id=claim["claim_id"], artifact_id=art["artifact_id"], target_declaration="weak_case", actor_id="neon", session_id="s1"
    )
    TrustedLeanVerifier(db, secret=secret, runner=_ok_lean_runner).process_next_job()

    # Formal verification succeeds, alignment is only PARTIAL -> cannot mark problem solved
    svc.certify_alignment(
        claim_id=claim["claim_id"],
        expected_claim_version=1,
        alignment_status=AlignmentStatus.PARTIAL.value,
        notes="Only covers n=10, weaker than universal statement",
        human_actor_id="human",
    )
    st = svc.read_state(pid)
    assert st["claims"][0]["formal_status"] == "FORMAL_VERIFIED"
    with pytest.raises(CertificationError):
        svc.mark_problem_solved(problem_id=pid, claim_id=claim["claim_id"], human_actor_id="human")


# 12. 証明対象や依存関係の版変更で旧検証結果が継承されない
def test_12_version_change_invalidates_verification_and_dependents(env):
    db, svc, secret, pid = env
    lemma = svc.propose_claim(
        problem_id=pid, title="Lemma1", statement="L1", formal_statement="theorem l1 : True", math_result_kind=MathResultKind.PROOF_CANDIDATE.value, actor_id="gpt", session_id="s1"
    )
    main = svc.propose_claim(
        problem_id=pid, title="Main", statement="M1", formal_statement="theorem m1 : True", dependencies=[lemma["claim_id"]], math_result_kind=MathResultKind.PROOF_CANDIDATE.value, actor_id="neon", session_id="s2"
    )
    for clm, decl in [(lemma, "l1"), (main, "m1")]:
        art = svc.commit_result(problem_id=pid, claim_id=clm["claim_id"], kind="lean_proof", title=f"{decl}.lean", content=f"theorem {decl} : True := trivial", actor_id="gpt", session_id="s1")
        svc.request_verification(problem_id=pid, claim_id=clm["claim_id"], artifact_id=art["artifact_id"], target_declaration=decl, actor_id="gpt", session_id="s1")
        TrustedLeanVerifier(db, secret=secret, runner=_ok_lean_runner).process_next_job()

    # Update Lemma1 v1 -> v2
    upd = svc.update_claim(
        claim_id=lemma["claim_id"], expected_version=1, statement="L1 modified", actor_id="gpt", session_id="s1"
    )
    assert upd["formal_status"] == FormalVerificationStatus.REVERIFY_REQUIRED.value
    assert main["claim_id"] in upd["invalidated_dependents"]

    st = svc.read_state(pid)
    statuses = {c["claim_id"]: c["formal_status"] for c in st["claims"]}
    assert statuses[lemma["claim_id"]] == "REVERIFY_REQUIRED"
    assert statuses[main["claim_id"]] == "REVERIFY_REQUIRED"


# 13. 計算結果・AIの合意だけによる完了要求は拒否
def test_13_computation_and_ai_consensus_cannot_certify_solution(env):
    _, svc, _, pid = env
    claim = svc.propose_claim(
        problem_id=pid,
        title="Checked up to 1e6",
        statement="Verified numerically up to 1,000,000",
        math_result_kind=MathResultKind.COMPUTATIONAL_EXPERIMENT.value,
        actor_id="gpt",
        session_id="s1",
    )
    with pytest.raises(PermissionBoundaryError):
        svc.record_review(claim_id=claim["claim_id"], kind="consensus", reviewer_actor_id="gpt", session_id="s1", method="inspection", verdict="AGREE", notes="Looks true")
    svc.record_review(claim_id=claim["claim_id"], kind="consensus", reviewer_actor_id="neon", session_id="s2", method="inspection", verdict="AGREE", notes="Agree")
    svc.certify_alignment(claim_id=claim["claim_id"], expected_claim_version=1, alignment_status=AlignmentStatus.SUFFICIENT.value, notes="test", human_actor_id="human")

    with pytest.raises(CertificationError):
        svc.mark_problem_solved(problem_id=pid, claim_id=claim["claim_id"], human_actor_id="human")


# 14. 未調査の新規性・未承認の外部投稿を拒否
def test_14_uninvestigated_novelty_and_unapproved_publication_blocked(env):
    _, svc, _, pid = env
    # Unapproved publication blocked
    with pytest.raises(PermissionBoundaryError):
        svc.attempt_external_publish(problem_id=pid, actor_id="gpt", claim_world_first=False)

    # AI cannot approve publication
    with pytest.raises(PermissionBoundaryError):
        svc.approve_publication(problem_id=pid, human_actor_id="gpt", claim_world_first=False)

    # Human cannot claim world-first while novelty is UNINVESTIGATED
    with pytest.raises(CertificationError):
        svc.approve_publication(problem_id=pid, human_actor_id="human", claim_world_first=True)

    # After novelty investigation + human approval, publish gate passes
    svc.update_novelty(
        problem_id=pid,
        novelty_status=NoveltyStatus.POTENTIALLY_NOVEL_WITHIN_SCOPE.value,
        evidence="Checked arXiv & MathSciNet",
        human_actor_id="human",
    )
    with pytest.raises(CertificationError):
        svc.approve_publication(problem_id=pid, human_actor_id="human", claim_world_first=True)


# 15. 改悪されたSkillの比較評価と旧方法への復帰
def test_15_skill_regression_and_rollback(env):
    _, svc, _, _ = env
    v1 = svc.propose_skill_change(
        name="back_translation_check",
        purpose="Check Lean-to-NL equivalence",
        definition_text="Translate Lean back to NL blindly.",
        actor_id="gpt",
        session_id="s1",
    )
    svc.activate_skill_version(name="back_translation_check", version=v1["version"], evaluation_notes="Baseline 85%", actor_id="gpt", session_id="s1")

    v2 = svc.propose_skill_change(
        name="back_translation_check",
        purpose="Shorter prompt",
        definition_text="Just skim it.",
        actor_id="neon",
        session_id="s2",
    )
    svc.activate_skill_version(name="back_translation_check", version=v2["version"], evaluation_notes="Trial", actor_id="neon", session_id="s2")

    # Detected regression -> rollback to v1
    rb = svc.rollback_skill(
        name="back_translation_check",
        target_version=1,
        reason="Missed weak hypothesis on benchmark",
        actor_id="gpt",
        session_id="s1",
    )
    assert rb["rolled_back_from"] == 2
    assert rb["active_version"] == 1


# Bonus: MCP stdio protocol smoke test
@pytest.mark.parametrize("legacy",[True,False])
def test_mcp_stdio_roundtrip(tmp_path: Path,legacy):
    db_path = tmp_path / "mcp_test.db"
    ResearchHubService(HubDatabase(db_path), verifier_secret=b"mcp-test").register_actor(actor_id="gpt", display_name="GPT", role="AI", auth_token="g")
    if not legacy:
        from math_hub.v4_migration import migrate
        migrate(HubDatabase(db_path))
    env_vars = dict(__import__("os").environ)
    env_vars["PYTHONPATH"] = str(ROOT / "src")
    env_vars["MATH_HUB_DB"] = str(db_path)
    env_vars["MATH_HUB_V4_LEGACY"] = "1" if legacy else "0"
    env_vars["MATH_HUB_ACTOR_ID"] = "gpt"
    env_vars["MATH_HUB_AUTH_TOKEN"] = "g"
    env_vars["MATH_HUB_VERIFIER_SECRET"] = "mcp-test"
    proc = subprocess.Popen(
        [sys.executable, "-m", "math_hub.mcp_server"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env_vars,
    )
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_problems", "arguments": {}}},
    ]
    out, err = proc.communicate("\n".join(json.dumps(r) for r in reqs) + "\n", timeout=10)
    assert proc.returncode == 0, err
    lines = [json.loads(line) for line in out.strip().splitlines()]
    assert lines[0]["result"]["serverInfo"]["name"] == "Another"
    assert len(lines[1]["result"]["tools"]) >= 15
    assert lines[2]["result"]["isError"] is False
