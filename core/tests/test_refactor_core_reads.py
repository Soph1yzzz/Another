"""Synthetic regression coverage for graph traversal and snapshot-local reads."""
import sqlite3
from contextlib import closing

import pytest

from math_hub import finalization, research_cycle, snapshot_reads
from math_hub.models import ConflictError
from math_hub.service import ResearchHubService


def test_snapshot_scope_is_bounded_nested_and_connection_local():
    with closing(sqlite3.connect(":memory:")) as a, closing(sqlite3.connect(":memory:")) as b:
        for conn in (a, b):
            conn.execute("BEGIN")
            conn.execute("PRAGMA query_only=ON")
        calls = []
        a.create_function("probe", 0, lambda: calls.append(1) or len(calls))
        b.create_function("probe", 0, lambda: 99)
        sql = "SELECT probe()"
        assert research_cycle._next_rows is snapshot_reads.next_rows
        with research_cycle._read_scope(a):
            assert research_cycle._row(a, sql, ())[0] == 1
            assert snapshot_reads.row(a, sql, ())[0] == 1
            assert research_cycle._row(b, sql, ())[0] == 99
            with pytest.raises(RuntimeError):
                with snapshot_reads.read_scope(a):
                    assert snapshot_reads.row(a, sql, ())[0] == 2
                    raise RuntimeError
            assert snapshot_reads.row(a, sql, ())[0] == 1
        assert snapshot_reads.row(a, sql, ())[0] == 3
        a.execute("PRAGMA query_only=OFF")
        with snapshot_reads.read_scope(a):
            assert snapshot_reads.row(a, sql, ())[0] == 4
            assert snapshot_reads.row(a, sql, ())[0] == 5


def test_shared_descendant_still_charges_edges_and_checks_longest_path():
    svc = ResearchHubService(None, verifier_secret=b"synthetic")
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE claims(claim_id,version,content_hash,dependencies_json,problem_id)")
        conn.executemany("INSERT INTO claims VALUES (?,1,?,?,?)", [
            ("root", "hr", '["leaf@1","mid@1"]', "p"),
            ("mid", "hm", '["leaf@1"]', "p"),
            ("leaf", "hl", "[]", "p"),
        ])
        conn.execute("CREATE TABLE claim_revisions AS SELECT * FROM claims")
        conn.execute("PRAGMA query_only=ON")
        revisions = {}
        with research_cycle._read_scope(conn):
            for _ in range(2):
                stats = {}
                work = finalization._Evaluation()
                before = work.remaining
                result = svc._dependency_snapshot(
                    conn, "root", "p", budget=work, revision_cache=revisions, stats=stats,
                )
                assert result == {"leaf": {"version": 1, "hash": "hl"},
                                  "mid": {"version": 1, "hash": "hm"}}
                assert before - work.remaining == 4
                assert stats["edges"] == 3
                assert stats["longest_path"] == ["mid@1", "leaf@1"]
                assert stats["depth"] == 2
            work = finalization._Evaluation()
            work.max_depth = 1
            with pytest.raises(ConflictError, match="Dependency depth limit 1"):
                svc._dependency_snapshot(conn, "root", "p", budget=work, revision_cache=revisions)


def test_lane_review_precedence_and_exclusions():
    row = {"status": "QUEUED", "target_hash": "h", "reviews": [{"reviewer_actor_id": "prior"}]}
    entries = [(row, {"author"})]
    assert research_cycle._pending_review(entries, "author") is None
    assert research_cycle._pending_review(entries, "prior") is None
    assert research_cycle._pending_review(entries, "new")["action"] == "REVIEW"
    assert research_cycle._pending_review(entries, "new", True, {"peer"}) is None
    assert research_cycle._pending_review(entries, "new", True, {"author", "prior"})["action"] == "REVIEW"
