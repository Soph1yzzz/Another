"""Synthetic verification retry and bounded placement regression tests."""
import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from math_hub import exclusive_resources as er
from math_hub import lean_placement as placement
from math_hub import prechecks
from math_hub import verifier as v
from test_exclusive_resources import candidate, pre, run
from test_v38_scheduling import hub


TRANSIENT = "unshare: sigprocmask unblock failed: Invalid argument"


class FixedClock(datetime):
    @classmethod
    def now(cls, tz=None):
        return cls(2030, 1, 1, tzinfo=timezone.utc).astimezone(tz)


def retry_row(db, job_id):
    with db.read_tx() as conn:
        row = conn.execute(
            "SELECT next_attempt,ready_at,diagnostics_json "
            "FROM verification_retry_state WHERE job_id=?", (job_id,)
        ).fetchone()
    return row[0], datetime.fromisoformat(row[1]), json.loads(row[2])


def release(db, job_id):
    with db.write_tx() as conn:
        conn.execute(
            "UPDATE verification_retry_state SET ready_at=? WHERE job_id=?",
            ("2000-01-01T00:00:00+00:00", job_id),
        )


def test_memory_and_infrastructure_share_one_attempt(hub, monkeypatch):
    job_id = hub.request_verification(**candidate(hub, 100))["job_id"]
    calls = []
    observed = []

    def runner(*args, **kwargs):
        calls.append((args[2], kwargs))
        return v.LeanRunResult(
            127, "", TRANSIENT, "test", unavailable=True,
            resource_kind="MEMORY_LIMIT" if len(calls) == 1 else None,
        )

    def observe(*args):
        observed.append((args[-1], args[-2].diagnostics[-1]["stage"]))

    monkeypatch.setattr(v, "_lean_runner_once", runner)
    monkeypatch.setattr(v, "_observe_attempt", observe)
    monkeypatch.setattr(v, "datetime", FixedClock)
    worker = v.TrustedLeanVerifier(hub.db, secret=b"synthetic")
    result = worker.process_next_job()
    assert result["reason"] == "MEMORY_LIMIT"
    assert result["next_memory_mb"] == 8192
    index, ready, history = retry_row(hub.db, job_id)
    assert index == 0
    assert ready == FixedClock.now(timezone.utc) + timedelta(seconds=5)
    assert len(history) == 1
    assert history[0]["infra_retry"] is True
    assert history[0]["next_memory_mb"] == 8192
    assert observed == [("memory", "placement")]
    assert not hub.read_verification(job_id=job_id)["evidence"]
    release(hub.db, job_id)
    assert worker.process_next_job()["verdict"] == "UNVERIFIABLE"
    assert calls == [(120, {}), (120, {"memory_mb": 8192})]
    assert observed[-1] == (None, "placement")


def test_wait_compression_and_total_limit(hub, monkeypatch):
    job_id = hub.request_verification(**candidate(hub, 101))["job_id"]
    reasons = iter(["ADMISSION_WAIT", "ADMISSION_WAIT", "MEMORY_LIMIT",
                    "ADMISSION_WAIT", "ADMISSION_WAIT"])
    monkeypatch.setattr(v, "_lean_runner_once", lambda *a, **kw: run(next(reasons)))
    monkeypatch.setattr(v, "MAX_ADMISSION_WAITS", 4)
    monkeypatch.setattr(v, "ADMISSION_DELAY_SECONDS", 17)
    monkeypatch.setattr(v, "datetime", FixedClock)
    worker = v.TrustedLeanVerifier(hub.db, secret=b"synthetic")
    for expected in ("RESOURCE_ADMISSION", "RESOURCE_ADMISSION",
                     "MEMORY_LIMIT", "RESOURCE_ADMISSION"):
        assert worker.process_next_job()["reason"] == expected
        index, ready, history = retry_row(hub.db, job_id)
        assert index == 0
        delay = 0 if expected == "MEMORY_LIMIT" else 17
        assert ready == FixedClock.now(timezone.utc) + timedelta(seconds=delay)
        release(hub.db, job_id)
    assert [x.get("admission_waits", 0) for x in history] == [2, 0, 1]
    assert worker.process_next_job()["verdict"] == "UNVERIFIABLE"


@pytest.mark.parametrize("exclusive,expected", [
    (None, ("memory", 0, 8192)),
    (8192, ("timeout", 1, 8192)),
])
def test_memory_precedes_timeout_without_exclusive_promotion(exclusive, expected):
    result = v.LeanRunResult(124, "", "", "test", timed_out=True,
                             resource_kind="MEMORY_LIMIT")
    memory = exclusive or 4096
    history = [{}]
    decision = v.verification_retry.classify(
        {"exclusive_mb": exclusive}, result, history, False, memory, 0, [120, 300],
        next_memory_tier=v.next_memory_tier, max_admission_waits=v.MAX_ADMISSION_WAITS,
    )
    plan = decision.prepare(history, history[-1], 0, memory, delay_seconds=30)
    assert (decision.observation, plan.next_index, plan.next_memory) == expected


def test_superseded_retry_does_not_write_state(hub, monkeypatch):
    job_id = hub.request_verification(**candidate(hub, 102))["job_id"]

    def runner(*args, **kwargs):
        with hub.db.write_tx() as conn:
            conn.execute(
                "UPDATE verification_jobs SET started_at=? WHERE job_id=?",
                ("2035-01-01T00:00:00+00:00", job_id),
            )
        return run("MEMORY_LIMIT")

    monkeypatch.setattr(v, "_lean_runner_once", runner)
    worker = v.TrustedLeanVerifier(hub.db, secret=b"synthetic")
    assert worker.process_next_job() == {
        "job_id": job_id, "verdict": "STALE", "reason": "Job superseded"
    }
    with hub.db.read_tx() as conn:
        assert conn.execute("SELECT count(*) FROM verification_retry_state").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM verification_evidence").fetchone()[0] == 0


def test_precheck_uses_its_own_clock_and_wait_policy(hub, monkeypatch):
    q = candidate(hub, 103)
    prechecks.request_lean_precheck(hub, **pre(q))
    monkeypatch.setattr(prechecks, "ADMISSION_DELAY_SECONDS", 13)
    monkeypatch.setattr(prechecks, "MAX_ADMISSION_WAITS", 2)
    monkeypatch.setattr(prechecks.time, "time", lambda: 2000000000.0)
    result = prechecks.process_next(hub.db, lambda *a, **kw: run("ADMISSION_WAIT"))
    assert result["retry_at"] == 2000000013.0
    assert result["certification"] is False
    assert result["reason"] == "ADMISSION_WAIT"


@pytest.mark.parametrize("source,expected", [
    ("import Mathlib\n", 8192),
    ("import Mathlib.Data.Nat.Basic\n", 4096),
    ("-- import Mathlib\nimport Lean\n", 4096),
    ("/- outer /- inner -/ -/\nimport Lean Mathlib\n", 8192),
    ("theorem t : True := trivial\nimport Mathlib\n", 4096),
    ("/- incomplete\nimport Mathlib\n", 4096),
    (" " * 8178 + "import Mathlib\nextra", 4096),
])
def test_bounded_hint_matches_selection(source, expected):
    assert v._first_memory_tier(source, "light") == expected
    assert placement.initial_memory_tier(source, None) == expected
    conn = sqlite3.connect(":memory:")
    try:
        for install in (placement.install_tier_hint, v._install_tier_hint):
            install(conn)
            row = conn.execute(
                "SELECT lean_initial_mb(substr(?,1,8193)),lean_initial_mb(NULL)",
                (source,),
            ).fetchone()
            assert row == (expected, 8192)
    finally:
        conn.close()
    assert er.selection_filter is placement.selection_filter


def test_verifier_sql_hint_resolves_patched_classifier(monkeypatch):
    conn = sqlite3.connect(":memory:")
    try:
        v._install_tier_hint(conn)
        monkeypatch.setattr(v, "_first_memory_tier", lambda source, lane: 12288)
        assert conn.execute("SELECT lean_initial_mb('import Lean')").fetchone()[0] == 12288
    finally:
        conn.close()
