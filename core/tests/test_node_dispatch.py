"""Isolated dispatch contract, no network, research data, live Lean or secrets."""
import json
from pathlib import Path
import subprocess
from threading import Event

import pytest


@pytest.fixture
def d(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "tools"))
    import node_dispatch
    return node_dispatch


def batch(tmp_path, d, count=8):
    p = tmp_path / "jobs"
    p.write_text(json.dumps((list(d.inputs()) * count)[:count]))
    return p


def journal(p):
    return [json.loads(line) for line in p.with_name(p.name + ".journal").read_text().splitlines()]


def probe(d):
    return dict(ready=d.ENVIRONMENT, guard=2, catalog=d.client.CATALOG)


def result(job):
    return dict(job=job, temp=42, peak_c=48, fans=[2000, 2000], memory=9000, turbo=False)


def test_first_local_remote_in_parallel_ledger_and_status(d, tmp_path):
    p = batch(tmp_path, d, 12)
    started, free = Event(), Event()
    def local(digest):
        assert digest in d.inputs()
        started.set()
        assert free.wait(3)
        return True
    def send(job):
        if "probe" in job:
            assert job == {"probe": 2}
            return probe(d)
        assert started.wait(2)
        assert set(job) == {"env", "sha256", "job", "attempt", "expires"}
        assert job["sha256"] in d.inputs()
        free.set()
        return dict(result(job), hidden="never export this")
    summary = d.dispatch(p, local, send, status=tmp_path)
    assert summary["remote"] and summary["local"]
    assert summary["local"] + summary["remote"] == 12
    rows = journal(p)
    assert rows[1]["slot"] == "local"
    starts = [row["job"] for row in rows if row["event"] == "start"]
    finishes = [row["job"] for row in rows if row["event"] == "finish" and row["ok"]]
    assert len(set(starts)) == 12 and sorted(starts) == sorted(finishes)
    data = (tmp_path/"trial-status.json").read_text()
    assert 'never export' not in data and 'never export' not in json.dumps(rows)
    assert all(k not in data for k in starts + list(d.inputs()))
    assert json.loads(data)["completed_5m"] == summary["remote"]
    with pytest.raises(FileExistsError):
        d.dispatch(p, lambda _: pytest.fail("repeat"), send)


def test_local_only_and_short_backlog(d, tmp_path):
    p = batch(tmp_path, d, 2)
    assert d.dispatch(p, lambda _: True, lambda _: pytest.fail("probe"))["local"] == 2


@pytest.mark.parametrize("extra", ["0"*64, {"payload":"by exact"}, "../other", True, None, 3.5])
def test_validate_all_inputs_before_any_dispatch(d, tmp_path, extra):
    p = batch(tmp_path, d)
    p.write_text(json.dumps([d.client.DIGEST, extra]))
    with pytest.raises(ValueError):
        d.dispatch(p, lambda _: pytest.fail("work"), lambda _: pytest.fail("probe"))
    assert not (tmp_path/"jobs.journal").exists()


@pytest.mark.parametrize("change", [{"guard": True}, {"guard": 1}, {"guard": 2.0},
                                    {"catalog": "unknown"}, {"ready": "wrong"}])
def test_wrong_peer_never_gets_a_job(d, tmp_path, change):
    p = batch(tmp_path, d)
    calls = []
    def send(msg):
        calls.append(msg)
        return probe(d) | change
    out = d.dispatch(p, lambda _: True, send, min_backlog=2)
    assert out["local"] == 8 and out["state"] == "stopped"
    assert calls == [{"probe": 2}]


@pytest.mark.parametrize("failure", ["identity", "late", "tick", "stale", "hold", "stop", "env", "expiry", "digest"])
def test_failed_remote_not_accepted_or_rearmed(d, tmp_path, failure):
    p = batch(tmp_path, d)
    release = Event()
    calls = []
    t, mono = [100.0], [0.0]
    def local(_):
        assert release.wait(2)
        return True
    def send(msg):
        if "probe" in msg:
            return probe(d)
        calls.append(msg)
        release.set()
        if failure == "hold":
            raise d.SafetyHold
        if failure == "stop":
            raise d.StopUnconfirmed
        if failure == "late":
            t[0] += 31
        if failure == "tick":
            mono[0] += 31
        if failure == "identity":
            msg["job"] = "e"*32
        if failure == "stale":
            msg["attempt"] += 1
        if failure == "env":
            msg["env"] = "other"
        if failure == "expiry":
            msg["expires"] -= 1
        if failure == "digest":
            msg["sha256"] = next(k for k in d.inputs() if k != msg["sha256"])
        return result(msg)
    out = d.dispatch(p, local, send, min_backlog=2, wall=lambda: t[0], tick=lambda: mono[0],
                     status=tmp_path)
    assert out["state"] == {"hold": "safety_hold", "stop": "stop_unconfirmed"}.get(failure, "stopped")
    assert len(calls) == 1
    assert (out["local"], out["remote"], out["unconfirmed"]) == (7, 0, 1)
    assert json.loads((tmp_path/"trial-status.json").read_text())["running"] is None


@pytest.mark.parametrize("confirmed", [True, False])
def test_disconnected_mac_does_not_block_local_or_duplicate_live_job(d, tmp_path, confirmed):
    t = [100.0]
    gate = Event()
    p = batch(tmp_path, d)
    local_times = []
    def local(_):
        assert gate.wait(2)
        local_times.append(t[0])
        return True
    def send(msg):
        if "after" in msg:
            assert t[0] >= msg["after"]
            if not confirmed:
                raise ConnectionError
            return probe(d) | {"idle_after": msg["after"]}
        if "probe" in msg:
            return probe(d)
        gate.set()
        raise ConnectionError
    out = d.dispatch(p, local, send, min_backlog=2, tick=lambda:t[0], wall=lambda:t[0],
                     sleep=lambda seconds:t.__setitem__(0, t[0]+seconds))
    assert local_times[:7] == [100]*7
    if not confirmed:
        assert len(local_times) == 7 and out["unconfirmed"] == 1
        assert out["state"] == "stop_unconfirmed"
        return
    assert out["disconnects"] == 1 and out["local"] == 8
    starts = [row for row in journal(p) if row["event"] == "start"]
    assert starts[-1]["job"] == starts[1]["job"]
    assert starts[-1]["attempt"] == 2 and local_times[-1] >= starts[1]["expires"]


def test_local_failure_is_visible(d, tmp_path):
    p = batch(tmp_path, d, 1)
    def fail(key):
        raise subprocess.TimeoutExpired("lean", timeout=1)
    out = d.dispatch(p, fail)
    assert out["failed"] == 1 and not out["local"]


def test_orphan_launcher_still_stops_its_unit(d, monkeypatch):
    import node_trial
    from unittest.mock import Mock
    launcher = Mock()
    launcher.poll.return_value = 1
    check = Mock(side_effect=[ValueError(), None])
    stop = Mock()
    monkeypatch.setattr(node_trial, "check_idle", check)
    monkeypatch.setattr(node_trial.subprocess, "run", stop)
    node_trial.finish_unit(launcher)
    assert check.call_count == 2
    assert stop.call_args.args[0][-2:] == ["stop", node_trial.UNIT]


def test_catalog_tamper_and_rpm(d, monkeypatch):
    import node_trial
    good = dict(temp=55, ac=1, fans=[2200, 2100], minimum=[2100, 2000], throttle=100, memory=8192)
    assert not node_trial.safe(good | {"fans":[21000, 2100]}, good)
    d.inputs.cache_clear()
    with monkeypatch.context() as mp:
        mp.setattr(node_trial, "CATALOG", "f"*64)
        with pytest.raises(ValueError):
            d.inputs()
    assert len(d.inputs()) >= 2


def test_monitor_consumes_exactly_one_packet(d, monkeypatch, capsys, tmp_path):
    import node_trial
    import sys
    from io import BytesIO
    from types import SimpleNamespace
    from unittest.mock import Mock
    packet = [dict(job="sample"), dict(temp=50)]
    watch = Mock(return_value={"ok": True})
    monkeypatch.setattr(node_trial, "_watch", watch)
    monkeypatch.setattr(node_trial.signal, "signal", lambda *args: None)
    monkeypatch.setattr(node_trial.signal, "SIGHUP", 1, raising=False)
    monkeypatch.setattr(sys, "argv", ["trial", "--monitor", str(tmp_path)])
    data = (json.dumps(packet) + "\n").encode()
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=BytesIO(data)))
    assert node_trial.main() == 0
    watch.assert_called_once_with(packet[0], tmp_path, packet[1])
    assert json.loads(capsys.readouterr().out) == {"ok": True}


def test_confirmation_does_not_unlock_exhausted_remote(d, tmp_path, monkeypatch):
    import time
    p = batch(tmp_path, d, 16)
    calls = []
    t = [100.0]
    monkeypatch.setattr(d.client, "BACKOFF", ())
    def run(_):
        time.sleep(.015)
        t[0] += 40
        return True
    def send(msg):
        if "after" in msg:
            return probe(d) | {"idle_after": msg["after"]}
        if "probe" in msg:
            return probe(d)
        calls.append(msg)
        raise ConnectionError
    summary = d.dispatch(p, run, send, min_backlog=2, tick=lambda:t[0], wall=lambda:t[0])
    assert len(calls) == 1 and summary["state"] == "stopped"
    assert summary["local"] == 16 and summary["unconfirmed"] == 0


def test_no_stale_temperature_after_hold(d, tmp_path):
    import time
    p = batch(tmp_path, d, 14)
    count = 0
    def send(msg):
        nonlocal count
        if "probe" in msg:
            return probe(d)
        count += 1
        if count > 1:
            raise d.SafetyHold
        return result(msg)
    def local(_):
        time.sleep(.015)
        return True
    out = d.dispatch(p, local, send, min_backlog=2, status=tmp_path)
    assert count == 2 and out["state"] == "safety_hold"
    row = json.loads((tmp_path/"trial-status.json").read_text())
    assert row["cpu_temp_c"] is None and row["thermal_throttled"] is None


def test_monitor_checks_after_sensor_work_before_start(d, monkeypatch, tmp_path):
    import node_trial
    from unittest.mock import Mock
    job = dict(job="a"*32, attempt=1, sha256=d.client.DIGEST, env=d.ENVIRONMENT, expires=102)
    sample = dict(temp=45, ac=1, fans=[2200, 2100], minimum=[2100, 2000], throttle=100, memory=8192)
    clock = [100]
    def sensors():
        clock[0] += 3
        return sample
    start = Mock()
    monkeypatch.setattr(node_trial, "sensors", sensors)
    monkeypatch.setattr(node_trial.time, "time", lambda: clock[0])
    monkeypatch.setattr(node_trial.subprocess, "Popen", start)
    with pytest.raises(ValueError):
        node_trial._watch(job, tmp_path, sample)
    start.assert_not_called()


def test_reject_truncated_request(d, monkeypatch, tmp_path):
    import node_trial
    import sys
    from io import BytesIO
    from types import SimpleNamespace
    from unittest.mock import Mock
    start = Mock()
    monkeypatch.setattr(node_trial, "ready", start)
    monkeypatch.setattr(node_trial.signal, "signal", lambda *args: None)
    monkeypatch.setattr(node_trial.signal, "SIGHUP", 1, raising=False)
    monkeypatch.setattr(sys, "argv", ["trial", str(tmp_path), str(tmp_path/"unused")])
    packet = b'{"probe":2}'.ljust(1025) + b"data\n"
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=BytesIO(packet)))
    assert node_trial.main() == 1
    start.assert_not_called()


def test_smoke_rejects_elapsed_deadline_even_after_wall_clock_steps_back(d, tmp_path, monkeypatch):
    ticks = [0]
    monkeypatch.setattr(d.client.time, "monotonic", lambda: ticks[0])
    def late(message):
        if "probe" in message:
            return {"ready": d.ENVIRONMENT, "guard": 1}
        ticks[0] += d.MAX_SECONDS
        return result(message)
    assert d.client.run(late, tmp_path, clock=lambda: 100) is None
    assert json.loads((tmp_path / "trial-status.json").read_text())["state"] == "stopped"


def test_prelaunch_peak_is_retained(d, monkeypatch, tmp_path):
    import time
    import node_trial
    from unittest.mock import MagicMock
    job = dict(job="a"*32, attempt=1, sha256=d.client.DIGEST, env=d.ENVIRONMENT,
               expires=int(time.time())+d.MAX_SECONDS)
    sample = dict(temp=45, ac=1, fans=[2200, 2100], minimum=[2100, 2000], throttle=100,
                  turbo=True, memory=8000)
    readings = iter([sample | {"temp": 80}, sample | {"temp": 50}])
    monkeypatch.setattr(node_trial, "sensors", lambda: next(readings))
    popen = MagicMock()
    child = popen.return_value.__enter__.return_value
    child.poll.return_value = child.returncode = 0
    monkeypatch.setattr(node_trial.subprocess, "Popen", popen)
    assert node_trial._watch(job, tmp_path, sample)["peak_c"] == 80


def test_backlog_drains_during_readiness(d, tmp_path):
    path = batch(tmp_path, d, 4)
    second_started = Event()
    calls, probes = [], []
    def local(key):
        calls.append(key)
        if len(calls) == 2:
            second_started.set()
        return True
    def send(message):
        probes.append(message)
        assert second_started.wait(3)
        return probe(d)
    report = d.dispatch(path, local, send, min_backlog=3)
    assert probes == [{"probe": 2}]
    assert report["state"] == "idle" and report["local"] == 4 and report["remote"] == 0
    assert not report["unconfirmed"] and not report["failed"]


def test_retry_is_windows_only_even_with_a_busy_local_slot(d, tmp_path, monkeypatch):
    path = batch(tmp_path, d, 16)
    clock = [100.0]
    release, confirmed = Event(), Event()
    # Isolate slot ownership; the separate backoff test advances through reconnect delays.
    monkeypatch.setattr(d.client, "BACKOFF", (0,))
    jobs = []
    def local(_):
        assert release.wait(3)
        return True
    def send(msg):
        if "after" in msg:
            clock[0] += 20
            confirmed.set()
            return probe(d) | {"idle_after": msg["after"]}
        if "probe" in msg:
            return probe(d)
        jobs.append(msg)
        if len(jobs) == 1:
            clock[0] += 40
            raise ConnectionError
        return result(msg)
    original = d.wait
    def wait_until_reserved(pending, **kwargs):
        # Keep the first local check busy through confirmation and any new probe.
        if confirmed.is_set() and len(pending) == 1 and next(iter(pending.values()))[0] == "local":
            release.set()
        return original(pending, **kwargs)
    monkeypatch.setattr(d, "wait", wait_until_reserved)
    out = d.dispatch(path, local, send, min_backlog=2, wall=lambda: clock[0], tick=lambda: clock[0])
    assert confirmed.is_set() and out["local"] + out["remote"] == 16
    assert all(job["attempt"] == 1 for job in jobs)
    attempts = [x for x in journal(path) if x["event"] == "start" and x["job"] == jobs[0]["job"]]
    assert [(a["slot"], a["attempt"]) for a in attempts] == [("remote", 1), ("local", 2)]


def test_status_cannot_replace_batch(d, tmp_path):
    path = batch(tmp_path, d, 2).rename(tmp_path / "trial-status.json")
    data = path.read_bytes()
    with pytest.raises(ValueError):
        d.dispatch(path, lambda _: True, status=tmp_path)
    assert path.read_bytes() == data
    assert not (tmp_path / "trial-status.json.journal").exists()


def test_single_request_rejects_appended_lines(d, monkeypatch):
    import node_trial
    import sys
    from io import BytesIO
    from types import SimpleNamespace
    single = b'{"probe":2}\n'
    for tail in (single, b"\n", b"extra", b" " * 1024):
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=BytesIO(single + tail)))
        with pytest.raises(ValueError):
            node_trial._read_packet(1024)


@pytest.mark.parametrize("memory", [0, -1, True, 2**30+1])
def test_bad_memory_never_passes_preflight(d, memory):
    import node_trial
    sample = dict(temp=50, ac=1, fans=[2200, 2100], minimum=[2100, 2000],
                  throttle=100, memory=4096)
    assert not node_trial.safe(sample | {"memory": memory}, sample)


def test_smoke_profile_never_overwritten_by_status(d, tmp_path, monkeypatch):
    import runpy
    import sys
    from unittest.mock import Mock
    path = tmp_path / "trial-status.json"
    path.write_text("private profile placeholder")
    start = Mock(side_effect=OSError("no transport in unit tests"))
    monkeypatch.setattr(subprocess, "Popen", start)
    monkeypatch.setattr(sys, "argv", ["node_client", "--runner-config", str(path),
                                     "--status-dir", str(tmp_path)])
    with pytest.raises(SystemExit) as failure:
        runpy.run_path(d.client.__file__, run_name="__main__")
    assert path.read_text() == "private profile placeholder"
    assert failure.value.code == 2
    start.assert_not_called()


def test_remote_deadline_includes_submission_time(d, tmp_path, monkeypatch):
    path = batch(tmp_path, d)
    clock, release = [0], Event()
    class SlowSubmit(d.ThreadPoolExecutor):
        def submit(self, fn, packet):
            if isinstance(packet, dict) and "job" in packet:
                clock[0] += d.MAX_SECONDS + 1
            return super().submit(fn, packet)
    def local(_):
        assert release.wait(3)
        return True
    def send(msg):
        if "probe" in msg:
            return probe(d)
        release.set()
        return result(msg)
    monkeypatch.setattr(d, "ThreadPoolExecutor", SlowSubmit)
    report = d.dispatch(path, local, send, min_backlog=2, wall=lambda: 100, tick=lambda: clock[0])
    assert report["remote"] == 0 and report["unconfirmed"] == 1 and report["state"] == "stopped"


def test_confirmation_respects_later_transport_backoff(d, tmp_path, monkeypatch):
    import time
    path = batch(tmp_path, d, 16)
    now, requests = [100.0], []
    monkeypatch.setattr(d.client, "BACKOFF", (0, 0, 60))
    def send(msg):
        requests.append((now[0], msg))
        if "after" in msg:
            return probe(d) | {"idle_after": msg["after"]}
        if len(requests) <= 2 or "job" in msg:
            raise ConnectionError
        return probe(d)
    def local(_):
        time.sleep(.015)
        return True
    report = d.dispatch(path, local, send, min_backlog=2, wall=lambda: now[0], tick=lambda: now[0],
                        sleep=lambda delay: now.__setitem__(0, now[0]+delay))
    assert report["local"] == 16 and report["disconnects"] == 3
    assert "job" in requests[-2][1] and "after" in requests[-1][1]
    assert requests[-1][0] - requests[-2][0] >= 60
