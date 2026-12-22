"""Literal search under stale coverage and bounded execution."""
import hashlib
import sqlite3

import pytest
from math_hub import another, literal_index
from math_hub.models import ConflictError
from test_v38_scheduling import hub


def test_native_exclusions_are_exact_across_updates(tmp_path, monkeypatch):
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE artifacts(artifact_id TEXT PRIMARY KEY, title, content, created_at, content_hash)")
    conn.execute("CREATE INDEX idx_search_artifact_meta ON artifacts(title,artifact_id,content_hash)")

    def save(aid, title, content):
        sha = hashlib.sha256(content.encode()).hexdigest()
        conn.execute("INSERT OR REPLACE INTO artifacts VALUES(?,?,?,0,?)", (aid, title, content, sha))

    for i in range(12):
        save(str(i), "ordinary", "old")
    save('unicode-"\\' + chr(955), "needle", "title only")
    save("hit", "body", "needle")
    save("changed", "body", "old")
    save("nul", "body", "prefix\x00needle")
    raw = tmp_path / "building"
    raw.rename(tmp_path / (literal_index.build(conn, raw) + ".sqlite"))
    save("changed", "body", "nEEdLE")
    save("new", "body", "needle")
    save("hit", "body", "gone")
    sql = ("WITH knowledge AS (SELECT title,content,created_at,artifact_id FROM artifacts) "
           "SELECT * FROM knowledge WHERE instr(lower(title),?) OR instr(lower(content),?) "
           "ORDER BY artifact_id LIMIT ? OFFSET ?")
    # Exhaust just the metadata phase after the index lookup was successful.
    original = literal_index._coverage
    def expire_after_coverage(*args):
        coverage = original(*args)
        monkeypatch.setattr(literal_index, "_expired", lambda: True)
        return coverage
    monkeypatch.setattr(literal_index, "_coverage", expire_after_coverage)
    for offset in (0, 1, 3, 10):
        monkeypatch.setattr(literal_index, "_expired", lambda: False)
        args = ("needle", "needle", 3, offset)
        fast, values = literal_index.candidates(conn, sql, args, "needle", tmp_path)
        assert "json_array" in fast
        assert conn.execute(fast, values).fetchall() == conn.execute(sql, args).fetchall()
    conn.close()


def test_expiry_is_structured_and_not_an_empty_search(hub, monkeypatch):
    import time
    original = time.monotonic

    def expire(conn, sql, params, query):
        patch.setattr(time, "monotonic", lambda: original() + 30)
        return sql, params

    with monkeypatch.context() as patch:
        patch.setattr(literal_index, "candidates", expire)
        with pytest.raises(ConflictError) as err:
            another.search_research_knowledge(hub, query="needle")
        assert err.value.reason_code == "SEARCH_BUDGET_EXCEEDED"
        assert "needle" not in str(err.value)
    assert another.search_research_knowledge(hub, query="needle")["results"] == []
