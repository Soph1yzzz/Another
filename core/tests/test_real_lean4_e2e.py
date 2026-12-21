"""Real end-to-end verification tests executing actual Lean 4 in WSL2/local/Docker."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from math_hub.db import HubDatabase
from math_hub.models import FormalVerificationStatus, MathResultKind
from math_hub.service import ResearchHubService
from math_hub.verifier import TrustedLeanVerifier, _detect_backend


def test_real_lean4_end_to_end(tmp_path: Path):
    assert _detect_backend() in ("wsl", "linux")

    db = HubDatabase(tmp_path / "real_lean.db")
    secret = b"real-e2e-secret"
    svc = ResearchHubService(db, verifier_secret=secret)
    svc.register_actor(actor_id="human", display_name="Human", role="HUMAN", auth_token="h")
    svc.register_actor(actor_id="gpt", display_name="GPT", role="AI", auth_token="g")

    prob = svc.create_problem(
        title="Real Lean 4 Test",
        original_statement="For all n : Nat, n + 0 = n",
        human_actor_id="human",
    )
    pid = prob["problem_id"]
    verifier = TrustedLeanVerifier(db, secret=secret)

    # 1. Valid proof -> FORMAL_VERIFIED
    c_ok = svc.propose_claim(
        problem_id=pid,
        title="Valid proof",
        statement="n + 0 = n",
        formal_statement="theorem add_zero_ok (n : Nat) : n + 0 = n",
        math_result_kind=MathResultKind.PROOF_CANDIDATE.value,
        actor_id="gpt",
        session_id="s1",
    )
    a_ok = svc.commit_result(
        problem_id=pid,
        claim_id=c_ok["claim_id"],
        kind="lean_proof",
        title="Valid.lean",
        content="theorem add_zero_ok (n : Nat) : n + 0 = n := Nat.add_zero n\n",
        actor_id="gpt",
        session_id="s1",
    )
    j_ok = svc.request_verification(
        problem_id=pid,
        claim_id=c_ok["claim_id"],
        artifact_id=a_ok["artifact_id"],
        target_declaration="add_zero_ok",
        actor_id="gpt",
        session_id="s1",
    )
    ev_ok = verifier.process_next_job()
    assert ev_ok["verdict"] == FormalVerificationStatus.FORMAL_VERIFIED.value, ev_ok
    assert ev_ok["unauthorized_axioms"] == []
    assert "4.36.0" in ev_ok["toolchain_version"] and "profile-sha256=" in ev_ok["toolchain_version"]
    assert svc.read_verification(job_id=j_ok["job_id"])["evidence"][0]["signature_valid"] is True

    # 2. Proof using sorry -> caught via sorryAx -> FAILED
    c_sorry = svc.propose_claim(
        problem_id=pid, title="Sorry proof", statement="False", formal_statement="theorem bad_sorry : False", actor_id="gpt", session_id="s1"
    )
    a_sorry = svc.commit_result(
        problem_id=pid,
        claim_id=c_sorry["claim_id"],
        kind="lean_proof",
        title="Sorry.lean",
        content="theorem clean : True := trivial\n#print axioms clean\ntheorem bad_sorry : False := by sorry\n",
        actor_id="gpt",
        session_id="s1",
    )
    svc.request_verification(
        problem_id=pid,
        claim_id=c_sorry["claim_id"],
        artifact_id=a_sorry["artifact_id"],
        target_declaration="bad_sorry",
        actor_id="gpt",
        session_id="s1",
    )
    ev_sorry = verifier.process_next_job()
    assert ev_sorry["verdict"] == FormalVerificationStatus.FAILED.value, ev_sorry
    assert "sorry" in ev_sorry["log_excerpt"]

    # 3. Proof using custom unauthorized axiom -> caught via #print axioms -> FAILED
    c_ax = svc.propose_claim(
        problem_id=pid, title="Custom axiom proof", statement="False", formal_statement="theorem bad_ax : False", actor_id="gpt", session_id="s1"
    )
    a_ax = svc.commit_result(
        problem_id=pid,
        claim_id=c_ax["claim_id"],
        kind="lean_proof",
        title="CustomAxiom.lean",
        content="axiom sneaky_axiom : False\ntheorem bad_ax : False := sneaky_axiom\n",
        actor_id="gpt",
        session_id="s1",
    )
    svc.request_verification(
        problem_id=pid,
        claim_id=c_ax["claim_id"],
        artifact_id=a_ax["artifact_id"],
        target_declaration="bad_ax",
        actor_id="gpt",
        session_id="s1",
    )
    ev_ax = verifier.process_next_job()
    assert ev_ax["verdict"] == FormalVerificationStatus.FAILED.value, ev_ax
    assert "axiom" in ev_ax["log_excerpt"]


def test_real_lean_regression_previous_false_positive():
    from math_hub.verifier import default_lean_runner, parse_print_axioms
    source = "theorem clean : True := trivial\n#print axioms clean\ntheorem bad : False := by sorry\n"
    result = default_lean_runner(source, "bad", formal_statement="theorem bad : False")
    assert result.exit_code != 0 and "sorry" in result.stderr, result


def test_real_lean_rejects_different_statement():
    from math_hub.verifier import default_lean_runner
    result = default_lean_runner("theorem bad : True := trivial", "bad", formal_statement="theorem bad : False")
    assert result.exit_code != 0 and not result.unavailable, result
    assert "type differs" in result.stderr + result.stdout, result


def test_sandbox_denies_host_file_access(tmp_path):
    import json
    import os
    import subprocess
    from math_hub.verifier import _detect_backend
    sentinel = tmp_path / "test-sentinel.txt"
    sentinel.write_text("sandbox-test-only", encoding="utf-8")
    helper = ROOT / "src" / "math_hub" / "isolated_lean.py"
    def linux_path(p):
        p = str(p).replace("\\", "/")
        return "/mnt/" + p[0].lower() + p[2:] if os.name == "nt" else p
    cmd = ["wsl", "-d", "Ubuntu", "--exec", "python3", linux_path(helper)] if _detect_backend() == "wsl" else ["python3", str(helper)]
    source = "#eval IO.FS.readFile " + json.dumps(linux_path(sentinel)) + "\n"
    proc = subprocess.run(cmd, input=json.dumps({"source": source, "checker": "", "timeout": 30}), capture_output=True, text=True, encoding="utf-8", timeout=180)
    assert proc.returncode == 0, proc.stderr
    result = json.loads(proc.stdout)
    assert result["exit_code"] != 0
    assert "sandbox-test-only" not in result["stderr"]
    assert "permission denied" in result["stderr"].lower(), result

