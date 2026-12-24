"""A completed transaction, a lost reply and a missing receipt are distinct."""
import sqlite3
import pytest

from math_hub import mcp_server
from test_team_audit import h


def test_submission_contention_rollback_and_lost_reply(h, monkeypatch):
    svc, _, work, problem = h
    monkeypatch.setattr(mcp_server, "_mode", lambda svc: True)

    def submit(key):
        return work(0, "commit_result", problem_id=problem, kind="note", title="trial",
                    content="synthetic note", idempotency_key=key)

    def lookup(key, worker=0):
        return work(worker, "get_research_identity", write_receipt_key=key)["write_receipt"]

    def artifacts():
        with svc.db.read_tx() as db:
            return [r[0] for r in db.execute("SELECT artifact_id FROM artifacts WHERE problem_id=?", (problem,))]

    assert lookup("blocked")["status"] == "UNKNOWN"
    assert not artifacts()
    real_connect = svc.db._connect
    calls = []
    real_commit = svc.commit_result
    def observe(*args, **kwargs):
        calls.append("entered")
        return real_commit(*args, **kwargs)
    monkeypatch.setattr(svc, "commit_result", observe)

    def fast_timeout():
        db = real_connect()
        db.execute("PRAGMA busy_timeout=50")
        return db

    with monkeypatch.context() as m:
        m.setattr(svc.db, "_connect", fast_timeout)
        with svc.db.write_tx():
            with pytest.raises(sqlite3.OperationalError) as error:
                submit("blocked")
        assert error.value.sqlite_errorcode == sqlite3.SQLITE_BUSY
    assert len(calls) == 1
    assert lookup("blocked")["status"] == "UNKNOWN" and not artifacts()

    original = svc._save_idempotency
    def abort(*args, **kwargs):
        original(*args, **kwargs)
        raise RuntimeError("before commit")

    with monkeypatch.context() as m:
        m.setattr(svc, "_save_idempotency", abort)
        with pytest.raises(RuntimeError, match="before commit"):
            submit("rolled-back")
    assert lookup("rolled-back")["status"] == "UNKNOWN" and not artifacts()

    # Discard the response before it reaches the caller. Only the owner queries.
    submit("lost-reply")
    assert lookup("lost-reply", 2)["status"] == "UNKNOWN"
    receipt = lookup("lost-reply")
    assert receipt["status"] == "COMMITTED"
    assert artifacts() == [receipt["result"]["artifact_id"]]
    assert len(calls) == 3
