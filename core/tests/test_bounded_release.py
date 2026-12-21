"""Bounded page evaluation, read cancellation and serial cache advice."""
import sqlite3
import time
from types import SimpleNamespace
from contextlib import contextmanager
import pytest
from math_hub import research_cycle as rc, snapshot_reads, literal_index, memory_budget as mb
from math_hub.models import ConflictError


def test_page_before_target_load(monkeypatch):
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    con.executescript("""
    CREATE TABLE lane_queue(target_hash TEXT, problem_id TEXT, claim_id TEXT,
      artifact_id TEXT, created_at INTEGER);
    CREATE TABLE research_archives(target_hash TEXT, archive_id TEXT);
    INSERT INTO research_archives VALUES ('03','arch');
    """)
    con.executemany("INSERT INTO lane_queue VALUES (?,?,?,?,?)",
                    [(f"{i:02}", str(i%2), str(i), 'art', 1) for i in reversed(range(20))])
    con.commit()
    @contextmanager
    def tx():
        con.execute("BEGIN")
        try:
            yield con
        finally:
            con.rollback()
    svc = SimpleNamespace(db=SimpleNamespace(read_tx=tx))
    seen = []
    def target(svc, db, claim, *args, **kwargs):
        seen.append(claim)
        return {}, "obsolete"
    monkeypatch.setattr(rc, "_target", target)
    rows = rc.list_lane_queue(svc, "1", 3, 1)
    assert [(r["target_hash"], r["status"]) for r in rows] == [
        ("03", "ARCHIVED"), ("05", "STALE"), ("07", "STALE")]
    assert seen == ["5", "7"]
    assert not rc.list_lane_queue(svc, None, 2, 10**30)
    assert [r["target_hash"] for r in rc.list_lane_queue(svc, None, 2, -1)] == ["00","01"]
    con.close()


def test_cancel_and_clear(monkeypatch):
    con = sqlite3.connect(":memory:")
    clock = iter([0, 2, 2])
    sql = "WITH RECURSIVE t(n) AS (VALUES(0) UNION ALL SELECT n+1 FROM t WHERE n<5000) SELECT sum(n) FROM t"
    with monkeypatch.context() as patch:
        patch.setattr(snapshot_reads, "time", SimpleNamespace(monotonic=lambda: next(clock, 2)))
        with pytest.raises(ConflictError, match="NEXT_PREPARE_BUDGET"):
            with snapshot_reads.read_budget(con, 1):
                con.execute(sql).fetchone()
        assert con.execute(sql).fetchone()[0] == 12502500
        clock = iter([0, 2])
        with pytest.raises(ConflictError, match="NEXT_PREPARE_BUDGET"):
            with snapshot_reads.read_budget(con, 1):
                snapshot_reads.row(con, "SELECT 1", ())
        snapshot_reads.check_budget()
    con.close()


def test_expired_plan_preserves_exact_fallback(tmp_path):
    con = sqlite3.connect(":memory:")
    (tmp_path / ("a"*64+".sqlite")).write_bytes(b"invalid")
    sql = "SELECT title,content,created_at,artifact_id FROM artifacts"
    with literal_index.planning_until(time.monotonic()-1):
        assert literal_index.candidates(con, sql, (), "needle", tmp_path) == (sql, ())
    assert not literal_index._expired()
    con.close()


def test_large_retry_cooldown_releases_early_and_expires(monkeypatch):
    from math_hub import io_pressure as io
    clock = [100.]
    ram = [5000]
    monkeypatch.setattr(io, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    monkeypatch.setattr(io, "_large_retry_after", 0)
    monkeypatch.setattr(io, "_heavy_after", 0)
    monkeypatch.setattr(mb, "windows_available_mb", lambda: ram[0])
    io.defer_distant_retry()
    assert io.serial_tier_ceiling() == 8192
    ram[0] = 13312
    assert io.serial_tier_ceiling() is None
    ram[0] = 3000
    clock[0] = 400
    assert io.serial_tier_ceiling() is None


def test_reclaim_is_bounded_and_does_not_authorize(monkeypatch):
    from math_hub import verifier as v, io_pressure
    assert mb.retry_reclaim_mb(12288, 13311, 4) is None
    assert mb.retry_reclaim_mb(12288, 13312, 4) == 6144
    for n in [0, 1, 3, 5]:
        assert mb.retry_reclaim_mb(8192, 6000, n) is None
    assert mb.retry_reclaim_mb(8192, 6000, 8) == 4752
    assert mb.retry_reclaim_mb(16384, 18000, 8) is None
    monkeypatch.setenv("MATH_HUB_WSL_CACHE_ADVICE", "1")
    monkeypatch.setenv("MATH_HUB_VERIFIER_PARALLEL", "1")
    monkeypatch.setattr(v, "_detect_backend", lambda: "wsl")
    monkeypatch.setattr(v, "windows_available_mb", lambda: 13500)
    monkeypatch.setattr(io_pressure, "defer_heavy", lambda **kw: None)
    monkeypatch.setattr(v.subprocess, "run", lambda *a, **kw: pytest.fail("unsafe launch"))
    monkeypatch.setattr(v, "_wsl_cache_advice", lambda *a, **kw: {"host_available_after_mb":32000})
    result = v._lean_runner_once("theorem t : True := trivial", "t", formal_statement="theorem t : True",
                                memory_mb=12288, prior_waits=4)
    assert result.resource_kind == "ADMISSION_WAIT"
    assert result.diagnostics[-1]["required_mb"] == 18944
