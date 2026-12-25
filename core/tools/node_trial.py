"""Isolated operator-approved public Lean checks with a local, operator-provisioned safety permit."""
from contextlib import contextmanager
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time

SOURCE = b"example : (2 : Nat) + 3 = 5 := by rfl\n"
DIGEST = hashlib.sha256(SOURCE).hexdigest()
LEAN_VERSION = "4.36.0"
LEAN_COMMIT = "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9"
LEAN_BUILD = f"Lean (version {LEAN_VERSION}, x86_64-unknown-linux-gnu, commit {LEAN_COMMIT}, Release)"
ENVIRONMENT = f"lean-{LEAN_VERSION}-{LEAN_COMMIT}-init"
MAX_SECONDS = 30
UNIT = "another-public-lean-trial.service"
ARMED = b"armed\n"


CATALOG = "5182089508e17a409352042ae0a667c02c6d4818dbdcfbdb7a71659c090f295f"


@lru_cache(maxsize=1)
def inputs():
    """Pinned reviewed bytes next to this program. Never take Lean source from a request."""
    raw = Path(__file__).with_name("node_public.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != CATALOG:
        raise ValueError("Public catalog mismatch")
    items = json.loads(raw)
    if type(items) is not list or not all(type(s) is str and 0 < len(s.encode()) <= 65536
                                          for s in items):
        raise ValueError("Invalid public catalog")
    table = {hashlib.sha256(s.encode()).hexdigest(): s.encode() for s in items}
    if len(table) != len(items) or DIGEST not in table:
        raise ValueError("Missing smoke test or duplicate")
    return table


def valid(job, now):
    return (type(job) is dict and set(job) == {"job", "attempt", "sha256", "env", "expires"}
            and isinstance(job["job"], str) and re.fullmatch("[a-f0-9]{32}", job["job"]) is not None
            and type(job["attempt"]) is int and 0 < job["attempt"] < 2**31
            and type(job["sha256"]) is str and job["sha256"] in inputs() and job["env"] == ENVIRONMENT
            and type(job["expires"]) is int and now < job["expires"] <= now + MAX_SECONDS + 5)


def accept(reply, expected, now):
    if (type(reply) is not dict or not valid(reply.get("job"), now)
            or reply["job"] != expected or type(reply.get("fans")) is not list
            or len(reply["fans"]) != 2 or not all(type(x) is int and 0 < x <= 20000
                                                for x in reply["fans"])
            or type(reply.get("turbo")) is not bool
            or type(reply.get("memory")) is not int or not 0 < reply["memory"] <= 2**30
            or any(type(reply.get(k)) not in (int, float) for k in ("temp", "peak_c"))
            or not 0 < reply["temp"] <= reply["peak_c"] < 85):
        raise ValueError("Unusable trial result")
    return {k: reply[k] for k in ("temp", "peak_c", "fans", "turbo", "memory")}


def tracking(chip, fans):
    for i,rpm in enumerate(fans,1):
        target=int((chip/f"fan{i}_target").read_text())
        low=int((chip/f"fan{i}_min").read_text())
        high=int((chip/f"fan{i}_max").read_text())
        if not (0 < low <= target <= high <= 20000 and .9*target <= rpm <= 1.08*high):
            return False
    return len(fans)==2


def sensors():
    def number(path):
        return int(path.read_text().strip())

    devices = {p.read_text().strip(): p.parent
               for p in Path("/sys/class/hwmon").glob("*/name")}
    chip = devices["coretemp"]
    smc = devices["macsmc_hwmon"]
    package = next(p for p in chip.glob("temp*_label") if p.read_text().strip() == "Package id 0")
    cpu = Path("/sys/devices/system/cpu")
    fans=[number(smc / f"fan{n}_input") for n in (1, 2)]
    switch=Path("/sys/module/macsmc_hwmon/parameters/fan_control").read_text().strip()
    if switch not in ("Y","N") or (switch=="N" and not tracking(smc,fans)):
        raise ValueError("Unconfirmed automatic fan speed")
    mode = number(cpu / "intel_pstate/no_turbo")
    if mode not in (0, 1):
        raise ValueError
    return {
        "temp": number(package.with_name(package.name.replace("_label", "_input"))) / 1000,
        "fans": fans,
        "minimum": [number(smc / ("fan%d_min" % n)) for n in (1, 2)],
        "ac": number(Path("/sys/class/power_supply/macsmc-ac/online")),
        "throttle": number(cpu / "cpu0/thermal_throttle/package_throttle_count"),
        "turbo": mode == 0,
        "memory": int(next(s for s in Path("/proc/meminfo").read_text().splitlines()
                           if s.startswith("MemAvailable:")).split()[1]) // 1024,
    }


PENDING = Path("/var/lib/another-cooling-pending")
COOLING = Path("/run/another-cooling-trial")


def cooling_blocked():
    try:
        PENDING.lstat()
    except FileNotFoundError:
        return (COOLING/"hold").exists()
    except OSError:
        return True
    return (COOLING/"hold").exists() or not (COOLING/"guarded").is_file()


def normal_slowdown(sample, initial):
    # An automatic controller may lower its target as the package cools.
    # Never excuse a falling RPM on a hot/rising sample or in manual mode.
    if sample["temp"] > initial["temp"] or sample["temp"] >= 65:
        return False
    switch=Path("/sys/module/macsmc_hwmon/parameters/fan_control")
    if switch.read_text().strip()!="N":
        return False
    chip, = (p.parent for p in Path("/sys/class/hwmon").glob("*/name")
             if p.read_text().strip()=="macsmc_hwmon")
    targets=[int((chip/f"fan{i}_target").read_text()) for i in (1,2)]
    return all(0 < low <= target <= 20000 and rpm >= .9*target
               for low,target,rpm in zip(sample["minimum"],targets,sample["fans"],strict=True))


def safe(sample, initial):
    # One slot has no lower concurrency setting. Stop early even at 85 C.
    return (0 < sample["temp"] < 85 and sample["ac"] == 1
            and type(sample["memory"]) is int and 0 < sample["memory"] <= 2**30
            and sample["throttle"] == initial["throttle"] >= 0
            and len(sample["fans"]) == 2
            and all(20000 >= rpm >= .9*low and 0 < low <= 20000
                    for rpm,low in zip(sample["fans"],sample["minimum"],strict=True))
            and (all(rpm>=.9*start for rpm,start in zip(sample["fans"],initial["fans"],strict=True))
                 or normal_slowdown(sample, initial)))


class StopUnconfirmed(Exception):
    """Do not dispatch a new trial until the unit has been checked."""


class SafetyHold(Exception):
    """The operator must inspect the node before allowing another attempt."""


class PermitBusy(SafetyHold):
    """Another authorized invocation owns the lock. No attempt was started."""


def transient_cooling(root):
    """Only a recent, marked transition can explain a short gap in the guard."""
    try:
        ramp = root / "ramping"
        status = root / "status"
        return (ramp.is_file() and not (root/"hold").exists()
                and status.read_text() in ("ARMING", "RESTORING")
                and 0 <= time.time() - status.stat().st_mtime < 35)
    except OSError:
        return False


@contextmanager
def _permit(path, *, inspect_only=False):
    """Consume before checking sensors. Restore only after clean, confirmed completion."""
    import fcntl
    # A root-owned stop hook also records faults between compilation units.
    # A stale heartbeat never authorizes further jobs after shutdown.
    if cooling_blocked():
        if transient_cooling(COOLING):
            raise PermitBusy
        raise SafetyHold

    def open_existing(name, flags):
        return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

    try:
        # The fixed command supplies one persistent file for the entire node.
        # Never create, replace or re-arm a missing or previously consumed permit.
        with open(path, "r+b", buffering=0, opener=open_existing) as file:
            fd = file.fileno()
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
                raise SafetyHold
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise PermitBusy from exc
            if file.read(len(ARMED) + 1) != ARMED:
                raise SafetyHold
            if inspect_only:
                yield
                return
            file.seek(0)
            file.truncate()
            os.fsync(fd)
            yield
            # No finally here. Faults and killed supervisors leave an empty file.
            try:
                if file.write(ARMED) != len(ARMED):
                    raise OSError("Incomplete permit write")
                os.fsync(fd)
            except OSError:
                # A failed sync can leave a readable marker in the page cache.
                file.truncate(0)
                os.fsync(fd)
                raise
    except (OSError, KeyError, ValueError, StopIteration, subprocess.SubprocessError) as exc:
        raise SafetyHold from exc


def check_idle():
    state = subprocess.check_output(
        ["/usr/bin/systemctl", "--user", "show", "-p", "ActiveState", "--value", UNIT],
        timeout=3, stderr=subprocess.DEVNULL)
    if state.strip() != b"inactive":
        raise ValueError("Trial unit not idle")


def finish_unit(process):
    # The local launcher may exit before the transient unit has stopped.
    try:
        interrupted = process is not None and process.poll() is None
        if interrupted:
            process.kill()
            process.wait(timeout=3)
        try:
            check_idle()
        except (ValueError, OSError, subprocess.SubprocessError):
            subprocess.run(["/usr/bin/systemctl", "--user", "stop", UNIT], check=True,
                           timeout=3, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        check_idle()
        # If a launch timed out, a delayed start cannot be ruled out. Leave the permit spent.
        if interrupted:
            raise StopUnconfirmed
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        raise StopUnconfirmed from exc


def _unit(seconds, *, quota=50, gib=4, tasks=128):
    return ["/usr/bin/systemd-run", "--user", "--quiet", "--pipe", "--wait", "--collect",
            "--unit=" + UNIT, "-p", f"CPUQuota={quota}%", "-p", "CPUQuotaPeriodSec=10ms",
            "-p", f"MemoryMax={gib}G", "-p", f"TasksMax={tasks}", "-p", "KillMode=control-group",
            "-p", "RuntimeMaxSec=" + str(int(seconds)), "-p", "TimeoutStopSec=1"]


def _sandbox(lean):
    return ["/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib64", "/lib64", "--dev", "/dev", "--proc", "/proc",
            "--tmpfs", "/tmp", "--ro-bind", str(lean), "/lean", "--clearenv"]


def ready(lean, permit):
    with _permit(permit):
        check_idle()
        sample = sensors()
        if not safe(sample, sample):
            raise ValueError
        inputs()
        command = _unit(3) + _sandbox(lean) + ["/lean/bin/lean", "--version"]
        deadline = time.monotonic() + 5
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as process:
            try:
                while True:
                    try:
                        version, _ = process.communicate(timeout=0.2)
                        break
                    except subprocess.TimeoutExpired:
                        if not safe(sensors(), sample) or time.monotonic() >= deadline:
                            raise ValueError
                if (process.returncode or version.strip() != LEAN_BUILD.encode()
                        or not safe(sensors(), sample) or time.monotonic() >= deadline):
                    raise ValueError
            finally:
                finish_unit(process)


def execute(job, lean, permit):
    # A fixed service account and cgroup. No request values become commands or paths.
    now = time.time()
    if not valid(job, now) or job["expires"] - now < 2:
        raise ValueError
    with _permit(permit):
        initial = sensors()
        if not safe(initial, initial):
            raise ValueError
        check_idle()
        limit = min(job["expires"] - time.time(), MAX_SECONDS)
        if limit >= 2:
            return _run_lean(job, lean, initial, limit)
    # Preflight was healthy, but no work started. Leave the permit usable.
    raise ValueError("Insufficient time to start")


def _watch(job, lean, initial):
    # The monitor is the unit's main process. Its death stops the entire cgroup.
    limit = min(job["expires"] - time.time(), MAX_SECONDS)
    if limit < 1 or not valid(job, time.time()):
        raise ValueError
    peak = initial["temp"]
    deadline = time.monotonic() + limit
    args = _sandbox(lean) + [
        "/bin/sh", "-ec",
        '[ "$(/lean/bin/lean --version)" = "$1" ] && exec /lean/bin/lean -j1 --stdin',
        "check-lean", LEAN_BUILD]
    with tempfile.TemporaryFile() as stream:
        stream.write(inputs()[job["sha256"]])
        stream.seek(0)
        preflight = sensors()
        peak = max(peak, preflight["temp"])
        if (not safe(preflight, initial) or time.monotonic() >= deadline
                or time.time() >= job["expires"]):
            raise ValueError
        with subprocess.Popen(args, stdin=stream, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as child:
            try:
                while True:
                    sample = sensors()
                    peak = max(peak, sample["temp"])
                    if (not safe(sample, initial) or time.monotonic() >= deadline
                            or time.time() >= job["expires"]):
                        raise ValueError
                    if child.poll() is not None:
                        if child.returncode:
                            raise ValueError
                        return {"job": job, "peak_c": peak, "temp": sample["temp"],
                                "fans": sample["fans"], "turbo": sample["turbo"],
                                "memory": sample["memory"]}
                    time.sleep(0.2)
            finally:
                if child.poll() is None:
                    child.kill()


def _run_lean(job, lean, initial, limit):
    cmd = _unit(limit) + ["/usr/bin/python3", "-I", "-B", str(Path(__file__).resolve()),
                          "--monitor", str(lean)]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process:
        try:
            packet = json.dumps([job, initial]).encode() + b"\n"
            raw, _ = process.communicate(packet, timeout=limit + 2)
            if process.returncode or time.time() >= job["expires"]:
                raise ValueError
            answer = json.loads(raw)
            accept(answer, job, time.time())
            return answer
        finally:
            finish_unit(process)


def _read_packet(limit, *, timeout=5):
    # The fixed SSH client and systemd launcher both close stdin after a single packet.
    # The Linux entry point reads before taking the permit. A stalled sender
    # must not leave an unbounded SSH process waiting for EOF.
    if hasattr(signal, "alarm"):
        signal.alarm(timeout)
    try:
        raw = sys.stdin.buffer.read(limit + 1)
    finally:
        if hasattr(signal, "alarm"):
            signal.alarm(0)
    if len(raw) > limit or not raw.endswith(b"\n") or raw.count(b"\n") != 1:
        raise ValueError("Incomplete or oversized request")
    return json.loads(raw)


def main():
    try:
        # Continue supervising the bounded job if sshd loses the client.
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        # The original standalone tool is not a managed runner.
        if (COOLING/"demand").exists():
            raise SafetyHold
        if len(sys.argv) != 3:
            raise ValueError
        if sys.argv[1] == "--monitor":
            job, initial = _read_packet(2048)
            print(json.dumps(_watch(job, Path(sys.argv[2]), initial)))
            return 0
        job = _read_packet(1024)
        lean = Path(sys.argv[1]).resolve(strict=True)
        permit = Path(sys.argv[2])
        if type(job) is dict and "probe" in job:
            if type(job["probe"]) is not int or job["probe"] not in (1, 2):
                raise ValueError
            if set(job) != {"probe"}:
                if (set(job) != {"probe", "after"} or job["probe"] != 2
                        or type(job["after"]) is not int or not 0 < job["after"] <= time.time()):
                    raise ValueError
            ready(lean, permit)
            status = {"ready": ENVIRONMENT, "guard": job["probe"]}
            if job["probe"] == 2:
                status["catalog"] = CATALOG
                if "after" in job:
                    status["idle_after"] = job["after"]
            print(json.dumps(status))
            return 0
        result = execute(job, lean, permit)
        print(json.dumps(result))
    except SafetyHold:
        print('{"state":"safety_hold"}')
        return 3
    except StopUnconfirmed:
        print('{"state":"stop_unconfirmed"}')
        return 2
    except (ValueError, OSError, KeyError, StopIteration, subprocess.SubprocessError):
        print('{"state":"rejected"}')
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
