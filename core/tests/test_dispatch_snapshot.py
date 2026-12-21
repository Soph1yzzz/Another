"""Concurrent read preparation, worker fencing and advisory cache scope."""
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from math_hub import archive_cache, finalization, research_cycle as cycle, verifier
from test_exclusive_resources import candidate, run
from test_io3_scheduling import submit
from test_v38_scheduling import hub, archive, as_


def test_read_scope_is_bounded_to_a_single_snapshot(hub):
    q = candidate(hub, 12)
    sql = "SELECT version,content_hash,dependencies_json,problem_id FROM claims WHERE claim_id=?"
    for _ in range(2):
        with hub.db.read_tx() as conn:
            conn.execute("PRAGMA query_only=ON")
            log = []
            conn.set_trace_callback(log.append)
            with cycle._read_scope(conn):
                for _ in range(3):
                    hub._dependency_snapshot(conn, q["claim_id"], q["problem_id"])
            assert sum(x.startswith(sql[:-1]) for x in log) == 1
            assert cycle._next_rows.get() is None
    with hub.db.write_tx() as conn:
        with cycle._read_scope(conn):
            assert cycle._next_rows.get() is None


def test_listing_order_and_no_cross_page_staleness(hub):
    p, a, _ = archive(hub, 50)
    _, b, _ = archive(hub, 51, audit=False)
    all_rows = finalization.list_finalization_queue(hub)
    assert [row["archive_id"] for row in all_rows] == [b, a]
    assert finalization.list_finalization_queue(hub, p) == [row for row in all_rows if row["problem_id"] == p]
    assert finalization.list_finalization_queue(hub, "missing") == []
    assert finalization.list_finalization_queue(hub, limit=1, offset=1) == all_rows[1:]
    with hub.db.write_tx() as conn:
        conn.execute("UPDATE problems SET original_statement='revised' WHERE problem_id=?", (p,))
    updated = finalization.list_finalization_queue(hub, p)
    assert updated and all(row["status"] == "BLOCKED_OR_STALE" for row in updated)


def test_archive_listing_never_materializes_snapshot_json(hub):
    import sqlite3
    _, aid, _ = archive(hub, 52)
    with hub.db.read_tx() as conn:
        def reject_body(action, table, column, *rest):
            if action == sqlite3.SQLITE_READ and table == "research_archives" and column == "snapshot_json":
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        conn.set_authorizer(reject_body)
        assert finalization._archive_status(hub, conn, aid)["status"] == "FORMALIZATION_QUEUE"
        page = finalization._queue_page(hub, conn, None, 10, 0)
        assert len(page) == 1 and page[0]["archive_id"] == aid


def test_mixed_next_while_large_job_waits_and_medium_runs(hub, monkeypatch):
    large = hub.request_verification(**submit(hub, 31))["job_id"]
    started, release = threading.Event(), threading.Event()
    calls = []

    def execute(*a, **kw):
        calls.append(kw["memory_mb"])
        if len(calls) == 1:
            return run("MEMORY_LIMIT")
        if len(calls) == 2:
            return run("ADMISSION_WAIT")
        started.set()
        assert release.wait(20)
        return run()

    monkeypatch.setattr(verifier, "_lean_runner_once", execute)
    worker = verifier.TrustedLeanVerifier(hub.db, secret=b"test")
    worker.process_next_job()
    assert worker.process_next_job()["reason"] == "RESOURCE_ADMISSION"
    medium = hub.request_verification(**submit(hub, 32))["job_id"]
    q = candidate(hub, 33)
    target = {k: q[k] for k in ("claim_id", "artifact_id")}
    h = cycle.get_lane_target(hub, **target)["target_hash"]
    cycle.request_lane_review(hub, **target, expected_target_hash=h,
                              disposition="PROOF_CANDIDATE", **as_(0))
    monkeypatch.setenv("MATH_HUB_TEAM_MODE", "1")
    monkeypatch.setattr(archive_cache, "advisory_scan", lambda *a, **k: pytest.fail("redundant scan"))
    with ThreadPoolExecutor(max_workers=2) as pool:
        job = pool.submit(worker.process_next_job, tier_ceiling=8192)
        try:
            assert started.wait(10)
            review = pool.submit(cycle.next_research_problem, hub, **as_(1)).result(timeout=10)
            assert (review["action"], review["target_hash"]) == ("REVIEW", h)
            assert not hub.read_verification(job_id=large)["evidence"]
            assert not hub.read_verification(job_id=medium)["evidence"]
        finally:
            release.set()
        assert job.result()["job_id"] == medium
    assert calls == [8192, 12288, 8192]
