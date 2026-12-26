"""Synthetic ambiguous writes through the authenticated MCP dispatcher."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import time

import pytest

from math_hub import mcp_server, uploads, v4_migration
from math_hub.models import ConflictError, LeaseError, PermissionBoundaryError
from test_team_audit import h


@pytest.fixture
def live(h):
    v4_migration.migrate(h[0].db)
    return h


def envelope(actor, op, key):
    original = dict(worker_id=actor, operation=op, idempotency_key=key)
    if op == "begin_artifact_upload":
        original["sent_at_unix"] = int(time.time())
    return original


WRITES = [
    ("propose_claim", dict(title="A", statement="A"), "claims", "claim_id"),
    ("commit_result", dict(title="B", kind="note", content="数学"), "artifacts", "artifact_id"),
    ("begin_artifact_upload", {}, "artifact_uploads", "upload_id"),
]


@pytest.mark.parametrize("op,body,table,field", WRITES)
@pytest.mark.parametrize("first", ["lost_reply", "not_delivered", "race"])
def test_one_effect_even_when_original_arrives_late(live, op, body, table, field, first):
    svc, ids, work, pid = live
    key = "private-write-key"
    args = dict(body, problem_id=pid, idempotency_key=key)
    saved = envelope(ids[0], op, key)

    def send(recovery):
        if first == "race":
            barrier.wait(timeout=10)
        return work(0, op, **args, **({"recover_write": saved} if recovery else {}))

    if first == "race":
        barrier = Barrier(3)
        with ThreadPoolExecutor(3) as pool:
            normal, one, two = pool.map(send, [False, True, True])
        statuses = [r.pop("recovery_status") for r in (one, two)]
        assert statuses.count("CREATED") <= 1 and "EXISTING" in statuses
        assert normal == one == two
    else:
        if first == "lost_reply":
            normal = send(False)
        recovered = send(True)
        assert recovered.pop("recovery_status") == ("EXISTING" if first == "lost_reply" else "CREATED")
        if first == "not_delivered":
            normal = send(False)
        assert normal == recovered
        assert send(True) == dict(normal, recovery_status="EXISTING")
    assert key not in str(normal)
    with svc.db.read_tx() as db:
        assert [r[0] for r in db.execute(f"SELECT {field} FROM {table}")] == [normal[field]]
    if op != "begin_artifact_upload":
        receipt = work(0, "get_research_identity", write_receipt_key=key)["write_receipt"]
        assert receipt["operation"] == op and receipt["result"][field] == normal[field]
        assert work(2, "get_research_identity", write_receipt_key=key)["write_receipt"]["status"] == "UNKNOWN"


@pytest.mark.parametrize("worker", [0, 1], ids=["gpt", "neon"])
def test_commit_requires_a_saved_key_before_writing(live, worker, monkeypatch):
    svc, ids, work, pid = live
    op = "commit_result"
    body = dict(problem_id=pid, kind="note", title="test", content="same text")
    with monkeypatch.context() as m:
        m.setattr(svc, op, lambda **kw: pytest.fail("unkeyed commit reached the service"))
        for invalid in ({}, *({"idempotency_key": key} for key in (None, False, "", " \t\n", "\u3000", "x"*129))):
            with pytest.raises(ValueError, match="idempotency_key"):
                work(worker, op, **body, **invalid)
        with pytest.raises(ValueError, match="idempotency_key"):
            work(worker, op, **body, idempotency_key=" ", recover_write=envelope(ids[worker], op, " "))

    key = "first-commit"
    result = work(worker, op, **body, idempotency_key=key)
    assert work(worker, op, **body, idempotency_key=key) == result
    receipt = work(worker, "get_research_identity", write_receipt_key=key)["write_receipt"]
    assert receipt["result"]["artifact_id"] == result["artifact_id"]
    with pytest.raises(ConflictError):
        work(worker, op, **dict(body, content="other"), idempotency_key=key)
    # An independently titled note may legitimately quote the same text.
    other = work(worker, op, **dict(body, title="another note"), idempotency_key="second-commit")
    assert other["artifact_id"] != result["artifact_id"]
    with svc.db.read_tx() as db:
        assert db.execute("SELECT count(*) FROM artifacts").fetchone()[0] == 2


def test_envelope_is_not_authority(live):
    svc, ids, work, pid = live
    op = "commit_result"
    saved = envelope(ids[0], op, "original")
    args = dict(problem_id=pid, kind="note", title="t", content="x", idempotency_key="original")
    for i in (1, 2):
        with pytest.raises(PermissionBoundaryError):
            work(i, op, **args, recover_write=saved)
    for bad in (None, False, {}, dict(saved, operation="propose_claim"), dict(saved, idempotency_key="other"),
                dict(saved, override=True)):
        with pytest.raises(PermissionBoundaryError):
            work(0, op, **args, recover_write=bad)
    with pytest.raises(PermissionBoundaryError):
        work(0, op, **dict(args, idempotency_key=None), recover_write=saved)
    with pytest.raises(PermissionBoundaryError):
        mcp_server.dispatch_tool(svc, op, dict(args, recover_write=saved), actor_id="gpt",
                                 auth_token="gpt", session_id="test")
    with pytest.raises(TypeError):
        work(0, op, **args, _recover=True)
    with pytest.raises(TypeError):
        work(0, "next_research_problem", recover_write=saved)
    with svc.db.read_tx() as db:
        assert db.execute("SELECT count(*) FROM artifacts").fetchone()[0] == 0


def test_recovery_uses_original_fingerprint_and_live_gates(live, monkeypatch):
    svc, ids, work, pid = live
    claim, commit = "propose_claim", "commit_result"
    p = dict(problem_id=pid, title="t", statement="s", idempotency_key="p")
    with monkeypatch.context() as m:
        m.setenv("MATH_HUB_REQUIRE_NOVELTY", "1")
        with pytest.raises(ConflictError, match="preflight"):
            work(0, claim, **p, recover_write=envelope(ids[0], claim, "p"))
    cid = work(0, claim, **p)["claim_id"]
    with pytest.raises(ConflictError):
        work(0, claim, **dict(p, statement="changed"), recover_write=envelope(ids[0], claim, "p"))
    with pytest.raises(ConflictError, match="unpinned"):
        work(0, claim, **dict(p, dependencies=[cid], idempotency_key="new"),
             recover_write=envelope(ids[0], claim, "new"))
    a = dict(problem_id=pid, title="t", content="text", kind="note", claim_id=cid,
             expected_claim_version=1, idempotency_key="a",
             attachments=[dict(filename="f.txt", kind="SOURCE", encoding="utf8", content="data")])
    saved = envelope(ids[0], commit, "a")
    with pytest.raises(ConflictError):
        work(0, commit, **dict(a, expected_claim_version=2), recover_write=saved)
    with pytest.raises(LeaseError):
        work(0, commit, **a, lease_id="missing", fencing_token=1, recover_write=saved)
    normal = work(0, commit, **a)
    for changes in (dict(content="edited"), dict(attachments=[]), dict(metadata={"x":1}),
                    dict(expected_claim_version=2), dict(trial_ref={})):
        with pytest.raises(ConflictError):
            work(0, commit, **dict(a, **changes), recover_write=saved)
    assert work(0, commit, **a, recover_write=saved) == dict(normal, recovery_status="EXISTING")
    with pytest.raises(ConflictError):
        work(0, claim, **dict(p, idempotency_key="a"), recover_write=envelope(ids[0], claim, "a"))


def test_upload_expiry_and_key_reuse(live):
    svc, ids, work, pid = live
    op = "begin_artifact_upload"
    args = dict(problem_id=pid, idempotency_key="u")
    saved = envelope(ids[0], op, "u")
    now = saved["sent_at_unix"]
    for bad in (None, True, "1", now + 1000, now - uploads.TTL):
        with pytest.raises((ConflictError, ValueError)):
            work(0, op, **args, recover_write=dict(saved, sent_at_unix=bad))
    fixed = dict(args, expected_bytes=5, expected_sha256="a"*64)
    uid = work(0, op, **fixed)["upload_id"]
    for wrong in (args, dict(fixed, expected_sha256="b"*64), dict(fixed, expected_bytes=4)):
        with pytest.raises(ValueError, match="conflict"):
            work(0, op, **wrong, recover_write=saved)
    with pytest.raises(ConflictError):
        work(0, "commit_result", **args, title="a", content="x", kind="note",
             recover_write=envelope(ids[0], "commit_result", "u"))
    work(0, "propose_claim", problem_id=pid, title="t", statement="s", idempotency_key="p")
    with pytest.raises(ConflictError):
        work(0, op, problem_id=pid, idempotency_key="p", recover_write=envelope(ids[0], op, "p"))
    with svc.db.write_tx() as db:
        db.execute("UPDATE artifact_uploads SET expires_at=1 WHERE upload_id=?", (uid,))
    with pytest.raises(ConflictError):
        work(0, op, **fixed, recover_write=saved)
    with svc.db.read_tx() as db:
        assert [r[0] for r in db.execute("SELECT upload_id FROM artifact_uploads")] == [uid]
    assert work(0, op, **fixed)["upload_id"] != uid  # Ordinary begin retains legacy semantics.
    with pytest.raises(ConflictError):
        work(0, op, **fixed, recover_write=saved)


def test_catalog_scope_and_legacy_rejection(h):
    _, ids, work, pid = h
    for migrated in (False, True):
        catalog = mcp_server.tool_catalog(migrated)
        schema = next(t["inputSchema"] for t in catalog if t["name"] == "commit_result")
        assert ("idempotency_key" in schema["required"]) is migrated
        if migrated:
            assert schema["properties"]["idempotency_key"]["pattern"] == r"\S"
        else:
            assert schema["properties"]["idempotency_key"] == {
                "type": "string", "minLength": 1, "maxLength": 128,
            }
        exposed = {t["name"] for t in catalog
                   if "recover_write" in t["inputSchema"]["properties"]}
        assert exposed == ({row[0] for row in WRITES} if migrated else set())
    with pytest.raises(TypeError):
        work(0, "begin_artifact_upload", problem_id=pid, idempotency_key="key",
             recover_write=envelope(ids[0], "begin_artifact_upload", "key"))


def test_recovery_rollback_keeps_the_original_upload(live, monkeypatch):
    svc, ids, work, pid = live
    uid = work(0, "begin_artifact_upload", problem_id=pid, idempotency_key="bytes")["upload_id"]
    work(0, "append_artifact_chunk", upload_id=uid, offset=0, content="π")
    sealed = work(0, "seal_artifact_upload", upload_id=uid, expected_offset=2)
    args = dict(problem_id=pid, kind="note", content="", title="pi", upload_id=uid,
                idempotency_key="result", recover_write=envelope(ids[0], "commit_result", "result"))
    calls = []
    consume = uploads.consume

    def fail_after_consumption(*a):
        calls.append(1)
        consume(*a)
        raise RuntimeError("injected failure before commit")

    with monkeypatch.context() as m:
        m.setattr(uploads, "consume", fail_after_consumption)
        with pytest.raises(RuntimeError, match="injected"):
            work(0, "commit_result", **args)
    assert len(calls) == 1
    assert work(0, "read_artifact_upload", upload_id=uid) == sealed
    assert work(0, "get_research_identity", write_receipt_key="result")["write_receipt"]["status"] == "UNKNOWN"
    with svc.db.read_tx() as db:
        assert db.execute("SELECT count(*) FROM artifacts").fetchone()[0] == 0
    # A confirmed rollback permits a new explicit resolution, never a retry loop.
    result = work(0, "commit_result", **args)
    assert result["recovery_status"] == "CREATED"
    assert work(0, "commit_result", **args) == dict(result, recovery_status="EXISTING")
    assert work(0, "read_artifact", artifact_id=result["artifact_id"])["content"] == "π"
