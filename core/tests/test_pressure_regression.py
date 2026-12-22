"""Regression cases for bounded read reuse, resource admission and diagnostics."""
import json
import sqlite3
import subprocess

import pytest

from math_hub import (db, io_pressure, memory_budget, snapshot_reads,
                      tx_observe, verifier, v4_migration)
from math_hub.mcp_catalog import WRITES


def test_reverse_scan_uses_payload_free_index(tmp_path):
    hub = db.HubDatabase(tmp_path / 'test.db')
    with hub.read_tx() as conn:
        plan = conn.execute("EXPLAIN QUERY PLAN SELECT claim_id, dependencies_json "
                            "FROM claims WHERE dependencies_json != '[]'").fetchall()
        assert any('COVERING INDEX idx_nonempty_dependencies' in r[3] for r in plan)


def test_rows_never_cross_snapshot_or_hide_corruption(tmp_path):
    hub = db.HubDatabase(tmp_path / 'test.db')
    v4_migration.migrate(hub)
    query = 'SELECT mode FROM v4_meta WHERE component=?'
    with hub.read_tx() as conn:
        conn.execute("PRAGMA query_only=ON")
        with snapshot_reads.read_scope(conn):
            assert v4_migration.migration_state(conn)['migrated']
            before = snapshot_reads.row(conn, query, ('core',))
            assert before is snapshot_reads.row(conn, query, ('core',))
            with hub.write_tx() as writer:
                writer.execute("UPDATE v4_meta SET source_digest='corrupt'")
            assert v4_migration.migration_state(conn)['migrated']
    assert snapshot_reads.next_rows.get() is None
    with hub.read_tx() as conn:
        conn.execute("PRAGMA query_only=ON")
        with snapshot_reads.read_scope(conn), pytest.raises(v4_migration.ConflictError):
            v4_migration.migration_state(conn)


def test_domain_write_is_distinct_from_authentication(tmp_path, monkeypatch):
    from math_hub import tx_observe as tx
    monkeypatch.setattr(tx, "_ROOT", tmp_path)
    monkeypatch.setattr(tx, "_LOG", tmp_path / "logs")
    target = tmp_path / "data" / "research_hub.db"
    for n, name in enumerate(sorted(WRITES), 1):
        with tx.trace_dispatch({"another/call_ref":f"abcdef01:{n}"}, name, target):
            conn = sqlite3.connect(":memory:", factory=tx.Timed)
            conn._begin()
            conn._site, conn._op = "authenticate", name
            conn.execute("BEGIN IMMEDIATE")
            conn.commit()
            assert tx._activity.get()["transaction"] == "UNKNOWN"
            conn._site = name
            conn.execute("BEGIN IMMEDIATE")
            conn.rollback()
            assert tx._activity.get()["transaction"] == "ROLLED_BACK"
            conn.execute("BEGIN IMMEDIATE")
            conn.commit()
            assert tx._activity.get()["transaction"] == "TX_COMMITTED"
            conn.close()
    assert tx._activity.get() is None


def test_busy_lane_does_not_claim_success(tmp_path, monkeypatch):
    tx = tx_observe
    monkeypatch.setattr(tx, "_ROOT", tmp_path)
    monkeypatch.setattr(tx, "_LOG", tmp_path / "logs")
    f = tmp_path / "q.db"
    holder = sqlite3.connect(f)
    contender = sqlite3.connect(f, timeout=0.01, factory=tx.Timed)
    contender._begin()
    contender._site = contender._op = "record_lane_review"
    holder.execute("BEGIN IMMEDIATE")
    try:
        with pytest.raises(sqlite3.OperationalError) as err:
            with tx.trace_dispatch({"another/call_ref":"abcdef01:77"},
                                   "record_lane_review", tmp_path / "data/research_hub.db"):
                contender.execute("BEGIN IMMEDIATE")
        assert err.value.hub_transaction == "NOT_STARTED"
    finally:
        holder.rollback()
        holder.close()
        contender.close()


@pytest.mark.parametrize("free,waits,eligible", [
    (None, 15, False), (15359, 10, False), (15360, 8, True),
    (16621, 7, False), (18943, 8, True), (18944, 8, False)])
def test_retry_floor(free, waits, eligible):
    check = memory_budget.stream_retry
    assert check(12288, free, waits, 1) == eligible
    assert not check(12288, free, waits, 2)
    assert not check(16384, free, waits, 1)


@pytest.mark.parametrize("second,launch", [(15500, True), (13000, False), (None, False)])
def test_constrained_retry_resamples_host(monkeypatch, second, launch):
    samples = iter([15500, second])
    monkeypatch.setenv("MATH_HUB_WSL_CACHE_ADVICE", "1")
    monkeypatch.setenv("MATH_HUB_VERIFIER_PARALLEL", "1")
    monkeypatch.setattr(verifier, "_detect_backend", lambda:"wsl")
    monkeypatch.setattr(verifier, "windows_available_mb", lambda:next(samples, second))
    monkeypatch.setattr(verifier, "_wsl_cache_advice", lambda *a, **k: pytest.fail("duplicate cache pass"))
    monkeypatch.setattr(io_pressure, "defer_heavy", lambda **k:None)
    monkeypatch.setattr(io_pressure, "defer_distant_retry", lambda:None)
    seen = []

    def run(cmd, **kw):
        seen.append(json.loads(kw["input"]))
        return subprocess.CompletedProcess(cmd, 0, json.dumps(dict(
            exit_code=0, stdout="", stderr="", toolchain_version="fixture")), "")

    monkeypatch.setattr(verifier.subprocess, "run", run)
    result = verifier._lean_runner_once("theorem t : True := trivial", "t",
        formal_statement="theorem t : True", memory_mb=12288, prior_waits=8)
    assert bool(seen) == launch
    if launch:
        assert seen[0]["stream_retry"] and seen[0]["discard_profile_cache"]
        assert seen[0]["max_parallel"] == 1 and "advice_mb" not in seen[0]
    else:
        assert result.resource_kind == "ADMISSION_WAIT"


def test_commit_failure_cannot_report_success(tmp_path, monkeypatch):
    tx = tx_observe
    monkeypatch.setattr(tx, "_ROOT", tmp_path)
    monkeypatch.setattr(tx, "_LOG", tmp_path / "logs")
    with tx.trace_dispatch({"another/call_ref":"abcdef01:78"},
                           "submit_formalization", tmp_path / "data/research_hub.db"):
        conn = sqlite3.connect(":memory:", factory=tx.Timed)
        conn._begin()
        conn._site = conn._op = "submit_formalization"
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("CREATE TABLE parent(id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE child(pid REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)")
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("INSERT INTO child VALUES(1)")
        with pytest.raises(sqlite3.IntegrityError):
            conn.commit()
        assert tx._activity.get()["transaction"] == "UNKNOWN"
        conn.rollback()
        assert tx._activity.get()["transaction"] == "ROLLED_BACK"
        conn.close()
