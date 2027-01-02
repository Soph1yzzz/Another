"""Regression coverage for previously observed audit defects."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from math_hub.db import HubDatabase
from math_hub.service import ResearchHubService
from math_hub.mcp_server import dispatch_tool
from math_hub.models import ConflictError, PermissionBoundaryError, CertificationError
from math_hub.verifier import parse_print_axioms, LeanRunResult, TrustedLeanVerifier


@pytest.fixture
def hub(tmp_path):
    db = HubDatabase(tmp_path / "audit.db")
    svc = ResearchHubService(db, verifier_secret=b"test")
    for actor, role in (("human", "HUMAN"), ("gpt", "AI"), ("neon", "AI")):
        svc.register_actor(actor_id=actor, display_name=actor, role=role, auth_token=actor + "-token")
    pid = svc.create_problem(title="P", original_statement="P", human_actor_id="human")["problem_id"]
    return db, svc, pid


def claim(svc, pid, name, deps=()):
    return svc.propose_claim(problem_id=pid, title=name, statement="P", formal_statement=f"theorem {name} : True", dependencies=list(deps), math_result_kind="PROOF_CANDIDATE", actor_id="gpt", session_id="s")["claim_id"]


def artifact(svc, pid, cid, version=1, name="t"):
    return svc.commit_result(problem_id=pid, claim_id=cid, expected_claim_version=version, title=name, kind="lean_proof", content=f"theorem {name} : True := trivial", actor_id="gpt", session_id="s")["artifact_id"]


def queue(svc, pid, cid, aid, target="t"):
    return svc.request_verification(problem_id=pid, claim_id=cid, artifact_id=aid, target_declaration=target, actor_id="gpt", session_id="s")


def test_parser_does_not_accept_other_or_duplicate_report():
    assert parse_print_axioms("'clean' does not depend on any axioms\n'bad' depends on axioms: [sorryAx]", "bad") == ["sorryAx"]
    assert parse_print_axioms("'bad' does not depend on any axioms\n'bad' depends on axioms: [sorryAx]", "bad") is None
    assert parse_print_axioms("'other' does not depend on any axioms", "bad") is None


def test_authenticated_actor_and_shared_retrieval(hub):
    _, svc, pid = hub
    def call(name, args, actor="gpt", auth=None):
        return dispatch_tool(svc, name, args, actor_id=actor, auth_token=auth or actor + "-token", session_id="server-s")
    with pytest.raises(PermissionBoundaryError):
        call("list_problems", {}, auth="wrong")
    with pytest.raises(PermissionBoundaryError):
        call("list_problems", {}, actor="human")
    with pytest.raises(PermissionBoundaryError):
        call("propose_claim", {"actor_id": "neon", "problem_id": pid, "title": "a", "statement": "P"})
    a = call("commit_result", {"problem_id": pid, "title": "a", "kind": "note", "content": "shared"})
    assert call("read_artifact", {"artifact_id": a["artifact_id"]}, actor="neon")["content"] == "shared"
    assert call("list_artifacts", {"problem_id": pid}, actor="neon")[0]["actor_id"] == "gpt"
    call("propose_skill_change", {"name": "s", "purpose": "p", "definition_text": "method"})
    assert call("read_skill", {"name": "s", "version": 1}, actor="neon")["definition_text"] == "method"


def test_ai_problem_registration_preserves_governance_and_provenance(hub):
    db, svc, _ = hub
    def call(args, actor="gpt", token=None):
        return dispatch_tool(svc, "register_problem", args, actor_id=actor,
                             auth_token=token or actor + "-token", session_id="server-s")
    args = {"title": "Unsolved example", "original_statement": "Prove P", "idempotency_key": "register-1"}
    first = call(args)
    assert call(args) == first
    assert first["budget_limit"] == 100.0
    from math_hub.models import STANDARD_ALLOWED_AXIOMS
    assert first["allowed_axioms"] == sorted(STANDARD_ALLOWED_AXIOMS)
    assert first["problem_id"] in {p["problem_id"] for p in dispatch_tool(
        svc, "list_problems", {}, actor_id="neon", auth_token="neon-token", session_id="other")}
    with db.read_tx() as conn:
        events = conn.execute("SELECT actor_id, session_id FROM events WHERE problem_id = ? AND event_type = 'PROBLEM_CREATED'", (first["problem_id"],)).fetchall()
    assert [(e["actor_id"], e["session_id"]) for e in events] == [("gpt", "server-s")]
    with pytest.raises(ConflictError):
        call({**args, "title": "Different"})
    with pytest.raises(ConflictError):
        call(args, actor="neon")
    with pytest.raises(PermissionBoundaryError):
        call(args, token="invalid")
    with pytest.raises(PermissionBoundaryError):
        call({**args, "actor_id": "human"})
    with pytest.raises(PermissionBoundaryError):
        call(args, actor="human")
    with pytest.raises(PermissionBoundaryError):
        svc.create_problem(title="X", original_statement="X", human_actor_id="gpt")
    for forbidden in ("budget_limit", "allowed_axioms", "problem_id", "human_actor_id"):
        with pytest.raises(TypeError):
            call({**args, forbidden: "unauthorized"})
    with pytest.raises(ValueError):
        call({**args, "title": " "})
    with pytest.raises(KeyError):
        dispatch_tool(svc, "mark_problem_solved", {}, actor_id="gpt", auth_token="gpt-token", session_id="server-s")


def test_stale_and_cross_claim_artifacts_rejected(hub):
    _, svc, pid = hub
    c1, c2 = claim(svc, pid, "t"), claim(svc, pid, "u")
    a1 = artifact(svc, pid, c1)
    with pytest.raises(ConflictError):
        queue(svc, pid, c2, a1)
    with pytest.raises(PermissionBoundaryError):
        svc.update_claim(claim_id=c1, expected_version=1, statement="changed", actor_id="neon", session_id="s2")
    svc.update_claim(claim_id=c1, expected_version=1, statement="changed", actor_id="gpt", session_id="s")
    with pytest.raises(ConflictError):
        queue(svc, pid, c1, a1)
    with pytest.raises(ConflictError):
        artifact(svc, pid, c1, 1)


def test_transitive_dependency_change_cancels_running_verification(hub):
    db, svc, pid = hub
    leaf = claim(svc, pid, "leaf")
    middle = claim(svc, pid, "middle", [leaf])
    top = claim(svc, pid, "top", [middle])
    queue(svc, pid, top, artifact(svc, pid, top, name="top"), "top")
    def delayed_runner(src, decl, timeout):
        svc.update_claim(claim_id=leaf, expected_version=1, statement="changed", actor_id="gpt", session_id="s")
        return LeanRunResult(0, f"'{decl}' does not depend on any axioms", "", "test")
    result = TrustedLeanVerifier(db, secret=b"test", runner=delayed_runner).process_next_job()
    assert result["verdict"] == "STALE"
    statuses = {c["claim_id"]: c["formal_status"] for c in svc.read_state(pid)["claims"]}
    assert statuses[middle] == statuses[top] == "REVERIFY_REQUIRED"


def test_idempotency_key_cannot_impersonate_other_actor(hub):
    _, svc, pid = hub
    svc.reserve_work(problem_id=pid, work_key="a", actor_id="gpt", session_id="server", idempotency_key="shared")
    with pytest.raises(ConflictError):
        svc.reserve_work(problem_id=pid, work_key="b", actor_id="neon", session_id="other", idempotency_key="shared")
    with pytest.raises(ConflictError):
        svc.reserve_work(problem_id=pid, work_key="b", actor_id="gpt", session_id="server", idempotency_key="shared")


def test_two_authenticated_mcp_processes_share_state(hub):
    import os
    import json
    import subprocess
    from concurrent.futures import ThreadPoolExecutor
    db, _, pid = hub
    clients = []
    try:
        for actor in ("gpt", "neon"):
            env = dict(os.environ, MATH_HUB_V4_LEGACY="1", PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"), MATH_HUB_DB=str(db.db_path), MATH_HUB_ACTOR_ID=actor, MATH_HUB_AUTH_TOKEN=actor+"-token", MATH_HUB_VERIFIER_SECRET="test")
            clients.append(subprocess.Popen([sys.executable, "-m", "math_hub.mcp_server"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", env=env))
        def call(proc, name, args):
            request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}
            proc.stdin.write(json.dumps(request) + "\n")
            proc.stdin.flush()
            reply = json.loads(proc.stdout.readline())["result"]
            assert not reply["isError"], reply
            return json.loads(reply["content"][0]["text"])
        with ThreadPoolExecutor(2) as pool:
            tasks = [pool.submit(call, proc, "commit_result", {"problem_id": pid, "kind": "note", "title": actor, "content": actor + " result"}) for proc, actor in zip(clients, ("gpt", "neon"))]
            results = [task.result(timeout=15) for task in tasks]
        assert {r["actor_id"] for r in results} == {"gpt", "neon"}
        assert call(clients[0], "read_artifact", {"artifact_id": results[1]["artifact_id"]})["content"] == "neon result"
        assert call(clients[1], "read_artifact", {"artifact_id": results[0]["artifact_id"]})["content"] == "gpt result"
    finally:
        for proc in clients:
            proc.terminate()
            proc.communicate(timeout=10)


def test_legacy_evidence_and_token_migration_preserves_history(hub):
    db, svc, pid = hub
    cid = claim(svc, pid, "t")
    aid = artifact(svc, pid, cid)
    job = queue(svc, pid, cid, aid)
    verifier = TrustedLeanVerifier(db, secret=b"test", runner=lambda src, decl, timeout: LeanRunResult(0, f"'{decl}' does not depend on any axioms", "", "test"))
    assert verifier.process_next_job()["verdict"] == "FORMAL_VERIFIED"
    svc.register_actor(actor_id="gpt", display_name="GPT", role="AI", auth_token="local-gpt")
    svc.certify_alignment(claim_id=cid, expected_claim_version=1, alignment_status="SUFFICIENT", notes="test", human_actor_id="human")
    from math_hub.models import CertificationError
    with pytest.raises(CertificationError):
        svc.mark_problem_solved(problem_id=pid, claim_id=cid, human_actor_id="human")
    with db.write_tx() as conn:
        conn.execute("UPDATE verification_evidence SET policy_version=0")
        conn.execute("PRAGMA user_version=0")
    moved = ResearchHubService(HubDatabase(db.db_path), verifier_secret=b"test")
    state = moved.read_state(pid)
    assert state["claims"][0]["formal_status"] == "REVERIFY_REQUIRED"
    assert state["problem"]["solved_claim_id"] is None
    assert moved.read_artifact(aid)["content"].startswith("theorem")
    assert moved.read_verification(job_id=job["job_id"])["evidence"][0]["effective_verdict"] == "INVALID_SIGNATURE"
    with pytest.raises(PermissionBoundaryError):
        moved.authenticate_actor("gpt", "local-gpt")
