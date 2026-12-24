"""Comparison with the published listing, explicit migration and read-only diagnostics."""
import json
from pathlib import Path
import random
import runpy
import sqlite3

import pytest
from math_hub import v4_migration as migration, v4_search
from test_v38_scheduling import IDS, as_, hub

report = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools" / "submission_report.py"))
OLD = """SELECT artifact_id, problem_id, claim_id, claim_version, branch_id, kind,
                title, content_hash, actor_id, created_at FROM artifacts
         WHERE problem_id=? ORDER BY created_at, artifact_id LIMIT ? OFFSET ?"""


def problem(svc, key):
    return svc.register_problem(title=key, original_statement="True", source_ref="test",
                                idempotency_key=key, **as_(0))["problem_id"]


def test_listing_exact_page_and_only_public_columns(hub):
    p, q = problem(hub, "first"), problem(hub, "second")
    order = list(range(843))
    random.Random(511).shuffle(order)
    with hub.db.write_tx() as db:
        db.executemany("INSERT INTO artifacts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (
            (f"art_{i:010x}", p if i % 9 else q, None, None, None, "note", "日本語",
             "private payload" * 400, str(i), "{}", IDS[0], "private session", f"d{i // 13:03}")
            for i in order))
    with hub.db.read_tx() as db:
        for pid in (p, q, "absent"):
            for size in (-2, 1, 17, 100, 200, 300):
                for pos in (-3, 0, 12, 13, 567, 749, 843, 2**63-1):
                    expected = [dict(r) for r in db.execute(OLD, (pid, max(1, min(size, 200)), max(0, pos)))]
                    got = hub.list_artifacts(pid, limit=size, offset=pos)
                    assert got == expected
                    if got:
                        assert list(got[0]) == list(expected[0])


def test_index_upgrade_requires_valid_schema_and_is_atomic(hub, monkeypatch):
    migration.migrate(hub.db)
    idx = "idx_v4_trial_recent_block"
    p = problem(hub, "idle")
    art = hub.commit_result(problem_id=p, title="t", content="body", kind="note", **as_(0))
    with hub.db.write_tx() as db:
        assert db.execute("SELECT count(*) FROM sqlite_master WHERE name=?", (idx,)).fetchone()[0] == 1
        db.execute("DROP INDEX idx_v4_trial_recent_block")
    with pytest.raises(RuntimeError, match="metadata"):
        migration.migrate(hub.db)
    with hub.db.write_tx() as db:
        db.execute("UPDATE v4_meta SET source_digest=? WHERE component='core'", (migration.schema_fingerprint(db),))
        before = migration.migration_state(db)
        assert v4_search.indexes_present(db, all_required=True)
        db.execute("""INSERT INTO lean_prechecks
            (precheck_id,actor_id,artifact_id,artifact_hash,target_declaration,formal_statement,state,created_at)
            VALUES ('check',?,?,'hash','decl','True','RUNNING',0)""", (IDS[0], art["artifact_id"]))
    with pytest.raises(RuntimeError, match="idle"):
        migration.migrate(hub.db)
    with hub.db.write_tx() as db:
        assert migration.migration_state(db) == before
        db.execute("DELETE FROM lean_prechecks WHERE precheck_id='check'")
    with monkeypatch.context() as m:
        original = migration.validate
        def fail_after_install(c, **kw):
            if c.execute("SELECT 1 FROM sqlite_master WHERE name=?", (idx,)).fetchone():
                raise RuntimeError("simulated final validation failure")
            return original(c, **kw)
        m.setattr(migration, "validate", fail_after_install)
        with pytest.raises(RuntimeError, match="simulated"):
            migration.migrate(hub.db)
    with hub.db.read_tx() as db:
        assert migration.migration_state(db) == before
    for mode in ("READ_ONLY", "ORDER_ONLY"):
        migration.set_mode(hub.db, mode)
        with hub.db.read_tx() as db:
            blocked = migration.migration_state(db)
        with pytest.raises(RuntimeError, match="ACTIVE"):
            migration.migrate(hub.db)
        with hub.db.read_tx() as db:
            assert migration.migration_state(db) == blocked
    migration.set_mode(hub.db, "ACTIVE")
    with hub.db.read_tx() as db:
        before = migration.migration_state(db)
    result = migration.migrate(hub.db)
    assert result["status"] == "INDEXES_UPDATED" and result["generation"] == before["generation"] + 1
    assert migration.migrate(hub.db)["status"] == "ALREADY_MIGRATED"


def test_unlinked_is_same_worker_version_and_read_only(hub, tmp_path):
    p = problem(hub, "one")
    cid = hub.propose_claim(problem_id=p, title="t", statement="True",
        math_result_kind="PROOF_CANDIDATE", **as_(0))["claim_id"]
    def scan():
        return report["unlinked"](hub.db.db_path, 0, 4102444800000)
    assert scan() == [dict(claim_id=cid, version=1)]
    hub.commit_result(problem_id=p, claim_id=cid, title="t", content="body", kind="note", **as_(1))
    assert scan() == [dict(claim_id=cid, version=1)]
    hub.commit_result(problem_id=p, claim_id=cid, title="t", content="body", kind="note", **as_(0))
    assert not scan()
    with hub.db.write_tx() as db:
        db.execute("UPDATE claims SET version=version+1 WHERE claim_id=?", (cid,))
    assert scan() == [dict(claim_id=cid, version=2)]
    with hub.db.write_tx() as db:
        db.execute("UPDATE claims SET created_at='1970-01-01T00:00:01+00:00' WHERE claim_id=?", (cid,))
    assert report["unlinked"](hub.db.db_path, 1000, 1001) == scan()
    assert not report["unlinked"](hub.db.db_path, 0, 1000)
    with pytest.raises(FileNotFoundError):
        report["unlinked"](tmp_path / "missing.db", 0, 1)
    assert not (tmp_path / "missing.db").exists()


def test_lost_reply_is_not_a_receipt(tmp_path):
    gateway = tmp_path / "g"
    tx = tmp_path / "t"
    gateway.mkdir()
    tx.mkdir()
    assert report["correlate"]([gateway], tx, 10, 20)["observed"]["empty_log_sources"] == 2
    def event(i, stage, op="commit_result", t=10):
        return json.dumps(dict(at_ms=t, call_ref=f"12345678:{i}", stage=stage, op=op,
                               transaction="TX_COMMITTED", content="DO NOT EXPORT")) + "\n"
    (gateway / "another-gpt-local.0.jsonl").write_text(
        "".join(event(i, "backend_outcome_unknown") for i in range(1, 5)) +
        event(1, "backend_send_started") + event(1, "backend_send_started") +
        event(7, "backend_outcome_unknown", t=20) + "truncated", encoding="utf8")
    (tx / "dispatch-1.jsonl").write_text(
        event(1, "write_boundary") + event(2, "dispatch_returned") + event(2, "reply_flushed", "stdio") +
        event(3, "dispatch_raised", "unknown-raw") + event(4, "dispatch_enter") +
        event(4, "identity_bound", "other"), encoding="utf8")
    out = report["correlate"]([gateway], tx, 10, 20)
    assert out["unknown_by_core_terminal"] == dict(terminal_unobserved=1, returned_and_flushed=1,
                                                  raised=1, ambiguous=1)
    assert out["observed"]["send_observed"] == 1 and out["observed"]["unreadable"] == 1
    for forbidden in ("TX_COMMITTED", "DO NOT EXPORT", "unknown-raw", "12345678"):
        assert forbidden not in json.dumps(out)


def test_correlation_uses_tool_clock_and_rejects_cross_worker(tmp_path):
    gateway = tmp_path / "another-neon-local.1.jsonl"
    tx = tmp_path / "dispatch-20260102.jsonl"
    ref = "abcdef12:5"
    def row(t, stage, **kw):
        return json.dumps(dict(at_ms=t, call_ref=ref, stage=stage, **kw)) + "\n"
    gateway.write_text(row(11, "tool_admitted", tool="commit_result", elapsed_ms=0) +
                       row(23, "backend_send_started", tool="commit_result", elapsed_ms=12) +
                       row(77, "backend_outcome_unknown", tool="commit_result", elapsed_ms=66))
    data = (row(25, "dispatch_enter", op="commit_result") +
            row(30, "identity_bound", op="commit_result", researcher="worker-one") +
            row(44, "write_boundary", op="commit_result", begin_wait_ms=6, write_hold_ms=8) +
            row(49, "dispatch_returned", op="commit_result") +
            row(51, "reply_flushed", op="stdio", write_flush_ms=2))
    tx.write_text(data)
    result = report["correlate"]([tmp_path], tmp_path, 0, 100)
    assert {k: x["max_ms"] for k,x in result["unknown_timings"].items()} == {
        "tool_admission_to_send_ms": 12, "begin_wait_ms": 6, "write_hold_ms": 8,
        "dispatch_to_identity_ms": 5, "write_flush_ms": 2}
    assert "worker-one" not in json.dumps(result)
    tx.write_text(data.replace(row(49, "dispatch_returned", op="commit_result"),
                              row(49, "dispatch_returned", op="commit_result", researcher="worker-two")))
    result = report["correlate"]([tmp_path], tmp_path, 0, 100)
    assert result["unknown_by_core_terminal"] == {"ambiguous": 1}
    assert not result["unknown_timings"]
    tx.write_text(data + row(55, "identity_bound", op="commit_result", researcher="worker-two"))
    result = report["correlate"]([tmp_path], tmp_path, 0, 100)
    assert result["unknown_by_core_terminal"] == {"ambiguous": 1}
    assert not result["unknown_timings"]
