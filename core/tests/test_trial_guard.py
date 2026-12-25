"""Exercise the real Linux permit across restarts. No SSH, hardware, systemd or hub."""
import json
import os
import signal
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))
import node_trial as trial
sys.path.pop(0)


@unittest.skipUnless(sys.platform == "linux", "Linux runner file locking")
class PermitTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.permit = self.folder / "permit"
        self.arm()
        self.job = dict(job="a"*32, attempt=1, sha256=trial.DIGEST, env=trial.ENVIRONMENT,
                        expires=int(time.time()) + trial.MAX_SECONDS)
        self.normal = dict(temp=48, ac=1, throttle=0, fans=[2150, 2000],
                           minimum=[2160, 2000], memory=4096, turbo=True)

    def arm(self):
        self.permit.write_bytes(trial.ARMED)
        self.permit.chmod(0o600)

    def check_held(self):
        with patch.object(trial, "sensors") as sensors, patch.object(trial, "check_idle"):
            with self.assertRaises(trial.SafetyHold):
                trial.ready(self.folder, self.permit)
            with self.assertRaises(trial.SafetyHold):
                trial.execute(self.job, self.folder, self.permit)
            sensors.assert_not_called()

    def test_request_without_eof_exits_before_taking_permit(self):
        # Exercise the standalone reader independently of the actual node's service.
        program = ("import sys; from pathlib import Path; sys.path.insert(0,sys.argv.pop(1)); "
                   "import node_trial as entry; entry.COOLING=Path(sys.argv[1]); "
                   "raise SystemExit(entry.main())")
        command = [sys.executable, "-I", "-B", "-c", program, str(TOOLS),
                   str(self.folder), str(self.permit)]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            try:
                proc.stdin.write(b'{"probe":')
                proc.stdin.flush()
                self.assertEqual(proc.wait(timeout=9), -signal.SIGALRM)
            finally:
                if proc.poll() is None:
                    proc.kill()
        self.assertEqual(self.permit.read_bytes(), trial.ARMED)

    def test_standalone_refuses_managed_node_before_reading_body(self):
        (self.folder/"demand").touch()
        with patch.object(trial, "COOLING", self.folder), patch.object(trial, "_read_packet") as read:
            with patch("builtins.print"):
                self.assertEqual(trial.main(), 3)
            read.assert_not_called()
        self.assertEqual(self.permit.read_bytes(), trial.ARMED)

    def test_admission_locks_without_spending_permit(self):
        with trial._permit(self.permit, inspect_only=True):
            self.assertEqual(self.permit.read_bytes(), trial.ARMED)
            with self.assertRaises(trial.PermitBusy):
                with trial._permit(self.permit):
                    self.fail("simultaneous permit")
        self.assertEqual(self.permit.read_bytes(), trial.ARMED)

    def test_stalled_body_returns_permit_to_other_entries(self):
        program = ("import sys; sys.path.insert(0,sys.argv[1]); import node_capacity as c; "
                   "import node_trial as t\n"
                   "with t._permit(sys.argv[2]): assert c.receive_body('fixture',1) is None")
        command = [sys.executable, "-I", "-B", "-c", program, str(TOOLS), str(self.permit)]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            self.assertEqual(proc.wait(timeout=6),0)
            self.assertEqual(json.loads(proc.stdout.read()), {"accept":"fixture"})
        self.assertEqual(self.permit.read_bytes(), trial.ARMED)

    def test_missing_invalid_or_redirected_file(self):
        self.permit.unlink()
        self.check_held()
        self.assertFalse(self.permit.exists())
        self.arm()
        self.permit.chmod(0o644)
        self.check_held()
        self.arm()
        self.permit.write_bytes(trial.ARMED + b"extra")
        self.check_held()
        self.arm()
        original = self.permit.rename(self.folder / "other")
        self.permit.symlink_to(original)
        self.check_held()
        self.assertEqual(original.read_bytes(), trial.ARMED)

    def test_exclusive_and_persistent_on_abrupt_exit(self):
        import fcntl
        # A competing process must fail even though the marker is still valid.
        with self.permit.open("r+b") as holder:
            fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
            probe = ("import sys;sys.path.insert(0,sys.argv[1]);import node_trial as t\n"
                     "try:\n with t._permit(sys.argv[2]): sys.exit(1)\n"
                     "except t.SafetyHold: sys.exit(0)")
            subprocess.run([sys.executable, "-I", "-B", "-c", probe, str(TOOLS), str(self.permit)],
                           check=True, timeout=5)
            self.assertEqual(self.permit.read_bytes(), trial.ARMED)
        with trial._permit(self.permit):
            self.assertEqual(self.permit.read_bytes(), b"")
            self.check_held()
        self.assertEqual(self.permit.read_bytes(), trial.ARMED)
        program = ("import os,sys;sys.path.insert(0,sys.argv[1]);import node_trial as t\n"
                   "with t._permit(sys.argv[2]): os._exit(17)")
        proc = subprocess.run([sys.executable, "-I", "-B", "-c", program, str(TOOLS), str(self.permit)],
                              timeout=5)
        self.assertEqual(proc.returncode, 17)
        self.check_held()

    def test_sensor_faults_and_unconfirmed_stop(self):
        for fault in ({"ac": 0}, {"temp": 85}, {"fans": [800, 1900]}, {"throttle": 1}, {"memory": -1}, OSError()):
            with self.subTest(fault=fault):
                self.arm()
                bad = fault if isinstance(fault, OSError) else self.normal | fault
                with patch.object(trial, "sensors", side_effect=[self.normal, bad]), \
                     patch.object(trial, "check_idle"), patch.object(trial.subprocess, "Popen") as popen, \
                     patch.object(trial, "finish_unit") as stop:
                    child = popen.return_value.__enter__.return_value
                    child.communicate.side_effect = lambda *a, **kw: trial._watch(self.job, self.folder, self.normal)
                    with self.assertRaises(trial.SafetyHold):
                        trial.execute(self.job, self.folder, self.permit)
                    stop.assert_called_once()
                self.check_held()
        self.arm()
        with patch.object(trial, "sensors", return_value=self.normal), \
             patch.object(trial, "check_idle"), patch.object(trial.subprocess, "Popen") as popen, \
             patch.object(trial, "finish_unit", side_effect=trial.StopUnconfirmed):
            child = popen.return_value.__enter__.return_value
            child.returncode = 0
            child.communicate.return_value = (json.dumps(dict(job=self.job, fans=[2100, 2000], peak_c=50, temp=48, turbo=True, memory=4096)).encode(), None)
            with self.assertRaises(trial.StopUnconfirmed):
                trial.execute(self.job, self.folder, self.permit)
        self.check_held()

    def test_active_fault_kills_child_and_leaves_permit_spent(self):
        for change in ({"ac": 0}, {"temp": 85}, {"fans": [1000, 2000]}, {"throttle": 1}, {"memory": -1}, OSError()):
            with self.subTest(fault=change):
                self.arm()
                bad = change if isinstance(change, OSError) else self.normal | change
                launcher, child = MagicMock(), MagicMock()
                launcher.__enter__.return_value = launcher
                child.__enter__.return_value = child
                child.poll.return_value = None
                launcher.communicate.side_effect = lambda *a, **kw: trial._watch(
                    self.job, self.folder, self.normal)
                with patch.object(trial, "sensors", side_effect=[self.normal, self.normal, bad]), \
                     patch.object(trial, "check_idle"), patch.object(trial, "finish_unit") as stop, \
                     patch.object(trial.subprocess, "Popen", side_effect=[launcher, child]) as popen:
                    with self.assertRaises(trial.SafetyHold):
                        trial.execute(self.job, self.folder, self.permit)
                    self.assertEqual(popen.call_count, 2)
                    child.kill.assert_called_once_with()
                    stop.assert_called_once_with(launcher)
                self.check_held()

    def test_partial_monitor_response_never_rearms(self):
        with patch.object(trial, "sensors", return_value=self.normal), \
             patch.object(trial, "check_idle"), patch.object(trial.subprocess, "Popen") as start, \
             patch.object(trial, "finish_unit") as stop:
            launcher = start.return_value.__enter__.return_value
            launcher.returncode = 0
            launcher.communicate.return_value = (json.dumps({"job": self.job}).encode(), None)
            with self.assertRaises(trial.SafetyHold):
                trial.execute(self.job, self.folder, self.permit)
            stop.assert_called_once_with(launcher)
        self.check_held()

    def test_fault_during_probe_stops_unit_and_leaves_permit_spent(self):
        with patch.object(trial, "sensors", side_effect=[self.normal, self.normal | {"ac": 0}, self.normal]), \
             patch.object(trial, "check_idle", side_effect=[None, ValueError, None]) as idle, \
             patch.object(trial.subprocess, "Popen") as start, \
             patch.object(trial.subprocess, "run") as stop:
            proc = start.return_value.__enter__.return_value
            proc.communicate.side_effect = [subprocess.TimeoutExpired("probe", .2),
                                            (trial.LEAN_BUILD.encode(), None)]
            proc.poll.return_value = None
            with self.assertRaises(trial.StopUnconfirmed):
                trial.ready(self.folder, self.permit)
            proc.kill.assert_called_once()
            self.assertEqual(idle.call_count, 3)
            self.assertEqual(stop.call_args.args[0], ["/usr/bin/systemctl", "--user", "stop", trial.UNIT])
        self.check_held()

    def test_probe_timeout_without_safe_completion(self):
        with patch.object(trial, "sensors", return_value=self.normal), patch.object(trial, "check_idle"), \
             patch.object(trial.time, "monotonic", side_effect=[0, 6]), \
             patch.object(trial.subprocess, "Popen") as start:
            proc = start.return_value.__enter__.return_value
            proc.communicate.side_effect = subprocess.TimeoutExpired("probe", .2)
            proc.poll.return_value = None
            with self.assertRaises(trial.StopUnconfirmed):
                trial.ready(self.folder, self.permit)
            proc.kill.assert_called_once()
        self.check_held()

    def test_sync_failure_after_rearming_revokes_permission(self):
        sync = os.fsync
        writes = []
        def fail_second(fd):
            writes.append(self.permit.read_bytes())
            if len(writes) == 2:
                raise OSError("injected restore failure")
            sync(fd)
        with patch.object(trial.os, "fsync", side_effect=fail_second):
            with self.assertRaises(trial.SafetyHold):
                with trial._permit(self.permit):
                    pass
        self.assertEqual(writes[:2], [b"", trial.ARMED])
        self.assertEqual(self.permit.read_bytes(), b"")
        self.check_held()

    def test_short_deadline_rejects_without_arming_a_hold(self):
        expires = self.job["expires"]
        with patch.object(trial, "check_idle"), patch.object(trial, "sensors", return_value=self.normal), \
             patch.object(trial.subprocess, "Popen") as start:
            for before in (1, 4):
                with patch.object(trial.time, "time", side_effect=[expires-before, expires-1]):
                    with self.assertRaises(ValueError):
                        trial.execute(self.job, self.folder, self.permit)
                self.assertEqual(self.permit.read_bytes(), trial.ARMED)
            start.assert_not_called()
        self.permit.write_bytes(b"")
        self.check_held()

    def test_io_failure_and_safe_recovery(self):
        with patch.object(trial.os, "fsync", side_effect=OSError()), \
             patch.object(trial, "sensors") as sensors:
            with self.assertRaises(trial.SafetyHold):
                trial.execute(self.job, self.folder, self.permit)
            sensors.assert_not_called()
        self.check_held()
        self.arm()
        with patch.object(trial, "check_idle"), patch.object(trial, "sensors", return_value=self.normal), \
             patch.object(trial.subprocess, "Popen") as check:
            probe = check.return_value.__enter__.return_value
            probe.poll.return_value = probe.returncode = 0
            probe.communicate.return_value = (trial.LEAN_BUILD.encode(), None)
            trial.ready(self.folder, self.permit)
            with patch.object(trial.subprocess, "Popen") as proc:
                child = proc.return_value.__enter__.return_value
                child.poll.return_value = child.returncode = 0
                child.communicate.return_value = (json.dumps(dict(job=self.job, fans=[2100, 2000], peak_c=50, temp=48, turbo=True, memory=4096)).encode(), None)
                result = trial.execute(self.job, self.folder, self.permit)
                self.assertEqual(result["job"], self.job)
            trial.ready(self.folder, self.permit)
        self.assertEqual(self.permit.read_bytes(), trial.ARMED)


if __name__ == "__main__":
    unittest.main()
