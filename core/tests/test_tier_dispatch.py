"""Synthetic admission, recovery and mixed dispatch tests. No production state."""
import pytest
from math_hub import another, exclusive_resources as er, io_pressure
from math_hub import memory_budget as budget, prechecks, verifier
from test_exclusive_resources import candidate, pre, run
from test_io3_scheduling import submit
from test_v38_scheduling import hub


@pytest.mark.parametrize("tier,available,expected", [
    (12288, None, 4096), (12288, 10239, 4096), (12288, 10240, 8192),
    (12288, 18943, 8192), (12288, 18944, None), (16384, 18944, 12288),
    (16384, 23040, None), (8192, 10239, 4096), (8192, 10240, None),
])
def test_pause_only_excludes_unavailable_tiers(monkeypatch, tier, available, expected):
    for name in ("_paused_mb", "_paused_floor", "_heavy_after"):
        monkeypatch.setattr(io_pressure, name, getattr(io_pressure, name))
    monkeypatch.setattr(budget, "windows_available_mb", lambda: available)
    io_pressure.defer_heavy(memory_mb=tier, minimum_mb=budget.serial_host_floor_mb(tier))
    assert io_pressure.serial_tier_ceiling() == expected
    io_pressure.defer_heavy(seconds=0, memory_mb=tier)
    assert io_pressure.serial_tier_ceiling() is None


def test_backoff_and_reclaim_boundaries():
    assert [budget.admission_delay(n) for n in (1, 3, 4, 8, 9, 119)] == [30, 30, 60, 60, 120, 120]
    assert budget.admission_delay(12, 0) == 0
    assert budget.post_run_reclaim_mb(2048, 1) == 1536
    assert budget.post_run_reclaim_mb(3071, 1) == 513
    for free in (None, 2047, 3072, 20000):
        assert budget.post_run_reclaim_mb(free, 1) is None
    assert budget.post_run_reclaim_mb(2500, 2) is None


def test_serial_bypass_preserves_retry_and_recovery(hub, monkeypatch):
    large = hub.request_verification(**submit(hub, 1))["job_id"]
    calls = []

    def runner(*args, **kw):
        calls.append(kw["memory_mb"])
        return run({1: "MEMORY_LIMIT", 2: "ADMISSION_WAIT"}.get(len(calls)))

    monkeypatch.setattr(verifier, "_lean_runner_once", runner)
    worker = verifier.TrustedLeanVerifier(hub.db, secret=b"test")
    assert worker.process_next_job()["next_memory_mb"] == 12288
    assert worker.process_next_job()["reason"] == "RESOURCE_ADMISSION"
    waits = another.get_research_health(hub)["verification_queue"]["resource_waits"]
    assert waits["verify_12288"]["max_waits"] == 1
    assert waits["verify_12288"]["serial_host_floor_mb"] == 18944
    with hub.db.write_tx() as conn:
        conn.execute("UPDATE verification_retry_state SET ready_at='2000-01-01T00:00:00+00:00'")
    with hub.db.read_tx() as watch:
        before = watch.execute("PRAGMA data_version").fetchone()[0]
        for _ in range(3):
            assert not er.lane_pending(hub.db, "verify", "normal", 8192)
            assert not er.lane_pending(hub.db, "precheck", "normal", 8192)
        assert watch.execute("PRAGMA data_version").fetchone()[0] == before
    medium = hub.request_verification(**submit(hub, 2))["job_id"]
    assert er.lane_pending(hub.db, "verify", "normal", 8192)
    assert not er.lane_pending(hub.db, "verify", "light", None)
    result = worker.process_next_job(resource_filter="normal", tier_ceiling=8192)
    assert result["job_id"] == medium
    assert not hub.read_verification(job_id=large)["evidence"]
    assert er.lane_pending(hub.db, "verify", "normal", None)
    assert worker.process_next_job()["job_id"] == large
    assert calls == [8192, 12288, 8192, 12288]


@pytest.mark.parametrize("kind", ["precheck", "verify"])
def test_exclusive_tiers_are_never_downgraded(hub, kind, monkeypatch):
    calls = []

    def runner(*args, **kw):
        calls.append(kw)
        return run()

    monkeypatch.setattr(verifier, "_lean_runner_once", runner)
    worker = verifier.TrustedLeanVerifier(hub.db, secret=b"test")
    for i, tier in enumerate((16384, 8192)):
        q = candidate(hub, i, i)
        opts = dict(resource_mode="exclusive", requested_memory_mb=tier, resource_reason="fixture")
        if kind == "precheck":
            prechecks.request_lean_precheck(hub, **pre(q), **opts)
        else:
            hub.request_verification(**q, **opts)
    assert not er.lane_pending(hub.db, kind, "normal", None)
    assert not er.lane_pending(hub.db, kind, "exclusive", 4096)
    for ceiling in (8192, None):
        assert er.lane_pending(hub.db, kind, "exclusive", ceiling)
        args = dict(resource_filter="exclusive", tier_ceiling=ceiling)
        if kind == "precheck":
            assert prechecks.process_next(hub.db, **args)["state"] == "CHECK_COMPLETED"
        else:
            assert worker.process_next_job(**args)["verdict"] == "FORMAL_VERIFIED"
    assert calls == [dict(memory_mb=tier, exclusive=True) for tier in (8192, 16384)]


@pytest.mark.parametrize("quiet", [False, True])
def test_full_hash_across_batch_boundaries(tmp_path, monkeypatch, quiet):
    """Every entry, including short final batches, must still be checked."""
    import hashlib
    import json
    from pathlib import Path

    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "src/math_hub"))
    import isolated_lean as lean

    name = ".elan/toolchains/" + lean.VERSION
    root = tmp_path / name
    root.mkdir(parents=True)
    spec = {}
    for i in range(259):
        data = bytes([i % 251]) * (300000 if i == 16 else i)
        path = root / f"{i:03d}"
        path.write_bytes(data)
        spec[path.name] = ["file", len(data), hashlib.sha256(data).hexdigest()]
    raw = json.dumps(dict(lean_version=lean.LEAN_VERSION, lean_commit=lean.LEAN_COMMIT,
                          mathlib_commit=lean.MATHLIB_COMMIT, roots={name: spec})).encode()
    (tmp_path / "trusted_environment.json").write_bytes(raw)
    monkeypatch.setattr(lean, "__file__", str(tmp_path / "isolated_lean.py"))
    monkeypatch.setattr(lean, "PROFILE_SHA256", hashlib.sha256(raw).hexdigest())
    assert lean.verify_profile(tmp_path, quiet=quiet)[0] == root
    target = root / "258"
    data = target.read_bytes()
    target.write_bytes(b"x" + data[1:])
    with pytest.raises(RuntimeError, match="file mismatch"):
        lean.verify_profile(tmp_path, quiet=quiet)


def test_precheck_wait_report_and_no_evidence(hub, monkeypatch):
    job = submit(hub, 92)
    prechecks.request_lean_precheck(hub, **pre(job))
    monkeypatch.setattr(verifier, "_lean_runner_once", lambda *a, **kw: run("ADMISSION_WAIT"))
    result = prechecks.process_next(hub.db)
    assert result["state"] == "QUEUED"
    queue = another.get_research_health(hub)["verification_queue"]
    assert queue["resource_waits"]["precheck_8192"]["jobs"] == 1
    assert queue["resource_waits"]["precheck_8192"]["serial_host_floor_mb"] == 10240
    assert not er.lane_pending(hub.db, "precheck", "normal", None)
    with hub.db.read_tx() as conn:
        assert conn.execute("SELECT count(*) FROM verification_evidence").fetchone()[0] == 0


@pytest.mark.parametrize("post_hash", [False, True])
def test_expensive_wait_yields_to_another_ready_job_only_after_hash(hub, monkeypatch, post_hash):
    from datetime import datetime, timedelta, timezone
    import json

    first, peer = [hub.request_verification(**submit(hub, n))["job_id"] for n in (91, 92)]
    small = hub.request_verification(**candidate(hub, 93))["job_id"]
    now = datetime.now(timezone.utc)
    with hub.db.write_tx() as conn:
        for job, age in ((first, 120), (peer, 60), (small, 30)):
            conn.execute("UPDATE verification_jobs SET created_at=? WHERE job_id=?",
                         ((now-timedelta(minutes=age)).isoformat(), job))

    calls = []
    def runner(*args, **kw):
        calls.append(kw.get("memory_mb", 4096))
        if len(calls) != 1:
            return run()
        result = run("ADMISSION_WAIT")
        result.diagnostics = [dict(stage="post_hash_host" if post_hash else "host_admission",
                                   host_available_mb=9000, required_mb=10240)]
        return result

    monkeypatch.setattr(verifier, "_lean_runner_once", runner)
    worker = verifier.TrustedLeanVerifier(hub.db, secret=b"test")
    assert worker.process_next_job()["reason"] == "RESOURCE_ADMISSION"
    assert worker.process_next_job(tier_ceiling=4096)["job_id"] == small
    assert not hub.read_verification(job_id=first)["evidence"]
    with hub.db.write_tx() as conn:
        state = conn.execute("SELECT * FROM verification_retry_state WHERE job_id=?", (first,)).fetchone()
        assert state["next_attempt"] == 0
        assert json.loads(state["diagnostics_json"])[-1]["admission_waits"] == 1
        conn.execute("UPDATE verification_retry_state SET ready_at=? WHERE job_id=?",
                     ((now-timedelta(seconds=1)).isoformat(), first))
    order = [worker.process_next_job()["job_id"] for _ in range(2)]
    assert order == ([peer, first] if post_hash else [first, peer])
    assert calls == [8192, 4096, 8192, 8192]
