"""Synthetic processes and temporary local transactions only."""
import json
from pathlib import Path
from math_hub.db import HubDatabase
import subprocess

import pytest
from test_v38_scheduling import hub
from math_hub import io_pressure as io, tx_observe as tx


@pytest.mark.parametrize("value", [None, "00000033", "invalid"])
def test_unavailable_guard_cannot_run_or_reject_a_proof(monkeypatch, value):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "src/math_hub"))
    import isolated_lean as lean
    class Mask:
        def write_text(self, data, **kw):
            assert data == "0\n"
            if value is None:
                raise PermissionError
        def read_text(self, **kw):
            return value
    monkeypatch.setattr(lean, "Path", lambda path: Mask())
    monkeypatch.setattr(lean, "isolate", lambda *a: pytest.fail("sandbox entered"))
    with pytest.raises(SystemExit) as err:
        lean.child(None, Path.cwd(), "candidate", 120, [])
    assert err.value.code == 125
    result = subprocess.CompletedProcess([], err.value.code, "", "")
    metric = dict(cpu_seconds=0, wall_seconds=0, cpu_limit_seconds=240, wall_limit_seconds=120)
    assert lean.resource_kind(result, metric) == "SANDBOX_UNAVAILABLE"


def test_recovery_after_stall(monkeypatch):
    tick = [100.]
    monkeypatch.setattr(io.time, "monotonic", lambda: tick[0])
    for key in ("_latest", "_pause_until", "_next_probe", "_stable_samples", "_next_stall_probe"):
        monkeypatch.setattr(io, key, {} if key == "_latest" else 0)
    for t, read, busy in [(0,3074,True),(29,181,True),(32,17,True),
                          (35,1,True),(38,1,False),(42,250,True)]:
        tick[0] = 100 + t
        io._record(dict(queue=0, read_ms=read))
        assert io.disk_busy() is busy


@pytest.mark.parametrize("backend,code,kind,defer", [
    ("wsl", -11, "MEMORY_LIMIT", True),
    ("wsl", 139, "SANDBOX_UNAVAILABLE", True),
    ("wsl", -9, "MEMORY_LIMIT", True),
    ("wsl", 137, "MEMORY_LIMIT", True),
    ("wsl", -9, "CPU_OR_WALL_LIMIT", False),
    ("wsl", 137, "CPU_OR_WALL_LIMIT", False),
    ("wsl", -9, "SANDBOX_UNAVAILABLE", False),
    ("wsl", 137, "OUTPUT_LIMIT", False),
    ("wsl", -9, None, False),
    ("wsl", 1, "MEMORY_LIMIT", False),
    ("wsl", 1, None, False),
    ("wsl", 0, None, False),
    ("linux", -9, "MEMORY_LIMIT", False),
    ("linux", 137, "MEMORY_LIMIT", False),
])
def test_recovery_never_changes_verdict(monkeypatch, backend, code, kind, defer):
    from math_hub import verifier as v
    monkeypatch.setenv("MATH_HUB_VERIFIER_PARALLEL", "1")
    monkeypatch.delenv("MATH_HUB_WSL_CACHE_ADVICE", raising=False)
    monkeypatch.setattr(v, "_detect_backend", lambda: backend)
    monkeypatch.setattr(v, "windows_available_mb", lambda: 16000)
    events = []
    monkeypatch.setattr(io, "defer_after_stall", lambda: events.append(1))
    unavailable = kind in ("MEMORY_LIMIT", "SANDBOX_UNAVAILABLE", "OUTPUT_LIMIT")
    timed_out = kind == "CPU_OR_WALL_LIMIT"
    def run(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 0, json.dumps(dict(
            exit_code=code, stdout="", stderr="", toolchain_version="fixture",
            resource_kind=kind, unavailable=unavailable, timed_out=timed_out)), "")
    monkeypatch.setattr(v, "_run_lean", run)
    result = v._lean_runner_once("theorem t : True := trivial", "t",
                                 formal_statement="theorem t : True", memory_mb=8192)
    assert len(events) == int(defer)
    assert result.exit_code == code and result.resource_kind == kind
    assert result.unavailable is unavailable and result.timed_out is timed_out


def test_retry_uses_existing_conservative_cache_plan(monkeypatch):
    from math_hub import verifier as v, memory_budget as mb
    monkeypatch.setenv("MATH_HUB_VERIFIER_PARALLEL", "1")
    monkeypatch.setenv("MATH_HUB_WSL_CACHE_ADVICE", "1")
    monkeypatch.setattr(v, "_detect_backend", lambda: "wsl")
    monkeypatch.setattr(v, "windows_available_mb", lambda: 16000)
    sent = []
    def run(cmd, **kw):
        request = json.loads(kw["input"])
        sent.append((kw["guarded_mb"], request["quiet_hash"], request["advice_mb"]))
        return subprocess.CompletedProcess(cmd, 0, json.dumps(dict(
            exit_code=0, stdout="", stderr="", toolchain_version="fixture")), "")
    monkeypatch.setattr(v, "_run_lean", run)
    for waits in (0, 1):
        v._lean_runner_once("theorem t : True := trivial", "t", memory_mb=8192,
                            formal_statement="theorem t : True", prior_waits=waits)
    assert sent == [(8192, True, mb.steady_advice_mb(8192, 16000, with_modules=flag))
                    for flag in (False, True)]
    assert sent[1][-1] > sent[0][-1]


def test_no_sample_is_not_a_recovery(monkeypatch):
    tick = [100.]
    monkeypatch.setattr(io.time, "monotonic", lambda: tick[0])
    for key in ("_latest", "_pause_until", "_next_probe", "_stable_samples", "_next_stall_probe"):
        monkeypatch.setattr(io, key, {} if key == "_latest" else 0)
    io.defer_after_stall()
    tick[0] += 45
    for _ in range(4):
        io._record({})
    assert io.disk_busy()
    tick[0] += 45
    assert not io.disk_busy()
    for elapsed, busy in [(104, False), (105, True), (194, True), (195, False), (210, True)]:
        tick[0] = 100 + elapsed
        assert io.disk_busy() is busy
    for _ in range(3):
        io._record({"queue": 0})
    assert not io.disk_busy()


@pytest.mark.parametrize("intervening", [None, {}, {"queue": 9}])
def test_recurrent_severe_stall_gets_own_hold(monkeypatch, intervening):
    tick = [100.]
    monkeypatch.setattr(io.time, "monotonic", lambda: tick[0])
    for key in ("_latest", "_pause_until", "_next_probe", "_stable_samples", "_next_stall_probe"):
        monkeypatch.setattr(io, key, {} if key == "_latest" else 0)
    for start in (100, 187):
        if start != 100 and intervening is not None:
            tick[0] = start - 3
            io._record(intervening)
        tick[0] = start
        io._record({"read_ms": 3000})
        for elapsed in (3, 6, 9, 29):
            tick[0] = start + elapsed
            io._record({"queue": 0})
            assert io.disk_busy()
        tick[0] = start + 30
        assert not io.disk_busy()


def test_read_marker_before_close_no_query_or_args(monkeypatch, tmp_path):
    monkeypatch.setattr(tx, "_ROOT", tmp_path)
    monkeypatch.setattr(tx, "_LOG", tmp_path)
    hub = HubDatabase(tmp_path / "data" / "research_hub.db")
    monkeypatch.setattr(tx, "_origin", lambda: ("list_artifacts", "list_artifacts"))
    with tx.trace_dispatch({"another/call_ref": "12345678:1"}, "list_artifacts",
                           tx._ROOT / "data" / "research_hub.db"):
        with hub.read_tx() as db:
            for _ in range(3):
                assert db.execute("SELECT ? AS private_sql", ("secret",)).fetchone()[0] == "secret"
            text = next(tmp_path.glob("dispatch-*.jsonl")).read_text()
            rows = [json.loads(line) for line in text.splitlines()]
            assert [r["stage"] for r in rows] == ["dispatch_enter", "read_query_enter"]
            assert "private_sql" not in text and "secret" not in text


def test_formal_worker_passes_each_admission_wait(monkeypatch, hub):
    from math_hub import verifier
    from test_exclusive_resources import run
    from test_io3_scheduling import submit
    hub.request_verification(**submit(hub, 1))
    observed = []

    def runner(*args, **kw):
        observed.append(kw.get("prior_waits", 0))
        return run("ADMISSION_WAIT")

    monkeypatch.setattr(verifier, "_lean_runner_once", runner)
    worker = verifier.TrustedLeanVerifier(hub.db, secret=b"test")
    for _ in range(5):
        assert worker.process_next_job()["reason"] == "RESOURCE_ADMISSION"
        with hub.db.write_tx() as conn:
            conn.execute("UPDATE verification_retry_state SET ready_at='2000-01-01T00:00:00+00:00'")
    assert observed == [0, 1, 2, 3, 4]


def test_monitor_collection_failure_breaks_streak(monkeypatch, tmp_path):
    from types import SimpleNamespace
    for key in ("_latest", "_pause_until", "_next_probe", "_stable_samples", "_next_stall_probe"):
        monkeypatch.setattr(io, key, {} if key == "_latest" else 0)
    io.defer_after_stall()
    for _ in range(2):
        io._record({"queue": 0})
    assert io._stable_samples == 2
    pdh = SimpleNamespace(PdhOpenQueryW=lambda *a: 0, PdhAddEnglishCounterW=lambda *a: 1,
                          PdhCollectQueryData=lambda q: 1, PdhCloseQuery=lambda q: None)
    monkeypatch.setattr(io.ct, "WinDLL", lambda name: pdh, raising=False)
    stop = iter([False, True])
    io._monitor(SimpleNamespace(wait=lambda delay: next(stop)), tmp_path)
    io._record({"queue": 0})
    assert io._stable_samples == 1
