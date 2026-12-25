"""No remote hosts, hub data, credentials, or active system services."""
import json
from pathlib import Path

import pytest


@pytest.fixture
def client(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "tools"))
    import node_client
    return node_client


def reply(job):
    return dict(job=job, peak_c=50, temp=47, fans=[2200, 2000], turbo=True, memory=8192,
                private="not for status")


def test_one_slot_and_public_input_only(client):
    import node_trial as trial
    job = dict(job="a"*32, attempt=1, env=trial.ENVIRONMENT, sha256=trial.DIGEST, expires=99)
    assert trial.valid(job, 80)
    for diff in ({"job": "../x"}, {"attempt": True}, {"expires": 121}, {"payload": "x"},
                 {"cmd": "x"}, {"env": "other"}, {"attempt": 2}, {"sha256": "other"}):
        with pytest.raises(ValueError):
            client.accept(reply(job | diff), job, 80)
    with pytest.raises(ValueError):
        client.accept(reply(job), job, 99)
    for diff in ({"fans": [0, 0]}, {"temp": float("nan")}, {"peak_c": 90}, {"memory": True}):
        with pytest.raises(ValueError):
            client.accept(reply(job) | diff, job, 80)
    sample = dict(temp=52, fans=[2150, 1990], minimum=[2160, 2000], ac=1, throttle=100, memory=4096)
    assert trial.safe(sample, sample)
    for diff in ({"temp": 85}, {"temp": 90}, {"fans": [1500, 1990]}, {"ac": 0},
                 {"throttle": 101}, {"temp": 0}, {"fans": []}):
        assert not trial.safe(sample | diff, sample)
    del sample["ac"]
    with pytest.raises(KeyError):
        trial.safe(sample, sample)


def test_offline_then_expired_attempt_and_atomic_snapshot(client, tmp_path):
    now = 100
    naps, jobs = [], []
    path = tmp_path / "trial-status.json"
    def sleep(seconds):
        nonlocal now
        naps.append(seconds)
        now += seconds
        assert json.loads(path.read_text())["state"] in ("waiting", "offline")
    def send(message):
        if "probe" in message:
            if len(naps) < 5:
                raise ConnectionError
            return {"ready": client.ENVIRONMENT, "guard": 1}
        jobs.append(message)
        if len(jobs) == 1:
            raise ConnectionError
        assert now >= jobs[0]["expires"]
        return reply(message)
    result = client.run(send, tmp_path, lambda: now, sleep)
    assert result["temp"] == 47
    assert naps == [15, 30, 60, 120, 240, 300]
    assert jobs[0]["job"] == jobs[1]["job"] and [j["attempt"] for j in jobs] == [1, 2]
    snapshot = json.loads(path.read_text())
    assert snapshot["state"] == "complete" and snapshot["slot_limit"] == 1
    assert list(tmp_path.iterdir()) == [path]
    for value in ("private", "not for status", jobs[0]["job"], client.DIGEST):
        assert value not in path.read_text()


def test_short_disconnect_preserves_deadline_and_rejects_late_reply(client, tmp_path):
    t = [0]
    attempts = []
    def send(message):
        if "probe" in message:
            return {"ready": client.ENVIRONMENT, "guard": 1}
        attempts.append((t[0], message))
        if len(attempts) == 1:
            raise ConnectionError
        return reply(attempts[0][1])
    assert client.run(send, tmp_path, lambda: t[0], lambda d: t.__setitem__(0, t[0]+d)) is None
    assert [n for n, job in attempts] == [0, client.MAX_SECONDS]
    assert json.loads((tmp_path / "trial-status.json").read_text())["state"] == "stopped"


def test_lost_final_reply_does_not_confirm_idle(client, tmp_path, monkeypatch):
    monkeypatch.setattr(client, "BACKOFF", ())
    def lost(message):
        if "probe" in message:
            return {"ready": client.ENVIRONMENT, "guard": 1}
        raise ConnectionError
    assert client.run(lost, tmp_path) is None
    status = json.loads((tmp_path / "trial-status.json").read_text())
    assert status["running"] is None


def test_failed_probe_stops_and_display_failure_is_nonfatal(client, tmp_path):
    messages = []
    def wrong(message):
        messages.append(message)
        return {"ready": "unknown"}
    assert client.run(wrong, tmp_path) is None and messages == [{"probe": 1}]
    def good(message):
        return {"ready": client.ENVIRONMENT, "guard": 1} if "probe" in message else reply(message)
    assert client.run(good, tmp_path / "absent")["peak_c"] == 50
    assert not (tmp_path / "absent").exists()


def test_transport_refuses_host_key_and_auth_failures(client, tmp_path):
    with pytest.raises(ConnectionError):
        client.check_exit(1, b"", timed_out=True)
    for error in (b"Host key verification failed.", b"Permission denied (publickey).",
                  b"unknown", b"WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!"):
        with pytest.raises(ValueError):
            client.check_exit(255, error)
    naps = []
    def offline(message):
        assert message == {"probe": 1}
        client.check_exit(255, b"ssh: connect to host trial port 22: Connection timed out\r\n")
    assert client.run(offline, tmp_path, sleep=naps.append) is None
    assert naps == list(client.BACKOFF)
    assert json.loads((tmp_path / "trial-status.json").read_text())["state"] == "stopped"


def test_stop_failure_and_environment_rejected_before_dispatch(client, monkeypatch, tmp_path):
    import node_trial as trial
    import subprocess
    from contextlib import nullcontext
    # Linux permit persistence and locking are exercised in test_trial_guard.
    monkeypatch.setattr(trial, "_permit", lambda path: nullcontext())
    def fail(*args, **kwargs):
        assert kwargs["check"] and kwargs["timeout"] > 0
        raise subprocess.CalledProcessError(1, args[0])
    monkeypatch.setattr(trial.subprocess, "run", fail)
    from unittest.mock import Mock
    process = Mock()
    process.poll.return_value = None
    with pytest.raises(trial.StopUnconfirmed):
        trial.finish_unit(process)
    process.kill.assert_called_once()
    monkeypatch.setattr(trial.subprocess, "check_output", lambda *a, **kw: b"active\n")
    process.poll.return_value = 1
    with pytest.raises(trial.StopUnconfirmed):
        trial.finish_unit(process)
    def unknown(message):
        client.check_exit(2, b"")
    assert client.run(unknown, tmp_path) is None
    state = json.loads((tmp_path / "trial-status.json").read_text())
    assert state["state"] == "stop_unconfirmed" and state["running"] is None
    with pytest.raises(ValueError, match="not idle"):
        trial.ready(tmp_path, tmp_path / "permit")
    monkeypatch.setattr(trial, "sensors", lambda: dict(
        temp=50, fans=[2100, 2000], minimum=[2160, 2000], ac=1, throttle=0, memory=4096))
    for v in (b"Lean (version 4.36.0, wrong)", b"Lean (version 4.37.0, " + trial.LEAN_COMMIT.encode()):
        from unittest.mock import MagicMock
        monkeypatch.setattr(trial.subprocess, "check_output", lambda *a, **kw: b"inactive\n")
        start = MagicMock()
        proc = start.return_value.__enter__.return_value
        proc.poll.return_value = proc.returncode = 0
        proc.communicate.return_value = (v, None)
        monkeypatch.setattr(trial.subprocess, "Popen", start)
        with pytest.raises(ValueError):
            trial.ready(tmp_path, tmp_path / "permit")


def test_controller_refuses_unguarded_runner(client, tmp_path):
    calls = []
    def legacy(request):
        calls.append(request)
        return {"ready": client.ENVIRONMENT}
    assert client.run(legacy, tmp_path) is None
    assert calls == [{"probe": 1}]


@pytest.mark.parametrize("lost", [False, True])
def test_safety_hold_wins_over_reconnect(client, tmp_path, lost):
    t, events = [0], []
    def send(message):
        if "probe" in message:
            events.append(("probe", t[0]))
            if t[0]:
                client.check_exit(3, b"", timed_out=True)
            return {"ready": client.ENVIRONMENT, "guard": 1}
        events.append(("job", t[0]))
        if lost:
            raise ConnectionError
        client.check_exit(3, b"")
    assert client.run(send, tmp_path, lambda: t[0], lambda dt: t.__setitem__(0, t[0]+dt)) is None
    assert events == [("probe", 0), ("job", 0)] + ([("probe", client.MAX_SECONDS)] if lost else [])
    status = json.loads((tmp_path / "trial-status.json").read_text())
    assert status["state"] == "safety_hold" and status["running"] is None
