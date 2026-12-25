"""Guarded batch endpoint. No hub, worker credentials or certification authority."""
import concurrent.futures as futures
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import signal
import subprocess as sp
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import node_precheck as single
import node_trial as guard
ssd = None
if (HERE/"ssd-policy.json").exists():
    import dual_ssd as ssd
sys.path.pop(0)

LIMIT = 16
RESERVE = 2560
RAMP = Path("/run/another-cooling-trial/ramping")
MAX_PACKET = LIMIT * (single.MAX_BYTES * 4 // 3 + 1024)
PROFILE = single.PROFILE


def cooled(sample):
    # No speed increase based on a Windows setting or a fan target alone.
    switch = Path("/sys/module/macsmc_hwmon/parameters/fan_control")
    mode = switch.read_text().strip()
    if mode not in ("N","Y"):
        raise guard.SafetyHold
    smc = next(p.parent for p in Path("/sys/class/hwmon").glob("*/name")
               if p.read_text().strip() == "macsmc_hwmon")
    for i, rpm in enumerate(sample["fans"], 1):
        maximum = int((smc / f"fan{i}_max").read_text())
        if not 0 < sample["minimum"][i-1] < maximum <= 20000 or rpm > 1.08 * maximum:
            raise guard.SafetyHold
        if mode == "N":
            continue
        target = int((smc / f"fan{i}_target").read_text())
        if maximum != target or rpm < max(.94 * maximum, 4500):
            raise guard.SafetyHold
    if mode == "N":
        return False
    # A failed restoration may leave manual full fans and Turbo off. Only the
    # independent root controller can keep this short-lived local lease alive.
    active = RAMP.parent / "active"
    try:
        meta = active.stat()
        if (meta.st_uid != 0 or meta.st_mode & 0o022 or not 0 <= time.time()-meta.st_mtime < 3
                or int(active.read_text()) != sample["throttle"]):
            raise guard.SafetyHold
    except (OSError, ValueError) as error:
        raise guard.SafetyHold from error
    return not sample["turbo"]


@contextmanager
def cooling_lease(fast):
    if not fast:
        yield
        return
    import fcntl
    active = RAMP.parent / "active"
    with active.open("rb") as file:
        fcntl.flock(file, fcntl.LOCK_SH | fcntl.LOCK_NB)
        if not os.path.samestat(active.stat(), os.fstat(file.fileno())):
            raise guard.SafetyHold
        yield


def capacity(sample, boost):
    if not guard.safe(sample, sample) or sample["memory"] <= RESERVE:
        return 0
    if not boost:
        return int(sample["temp"] < 65)
    if sample["temp"] >= 81:
        return 0
    cpus = min(LIMIT, len(os.sched_getaffinity(0)))
    return min(cpus, 2 if sample["temp"] >= 79 else cpus,
               (sample["memory"] - RESERVE) // 512)


def healthy(sample, initial, fast):
    return (guard.safe(sample, initial) and sample["memory"] > RESERVE
            and cooled(sample) == fast and sample["turbo"] == initial["turbo"])


# Private mode is confined to the fixed batch SSH entry point. The boot
# marker is provisioned out of band after administrator ingress checks.
BOOT_FILE = Path("/run/another-advisory/boot")
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
SWAPS = Path("/proc/swaps")


def require_private(boot):
    import stat
    if type(boot) is not str or not re.fullmatch(
            "[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}", boot):
        raise ValueError("Invalid boot")
    if ssd:
        ssd.qualify(boot)
        return
    for path, expected in ((BOOT_FILE.parent, stat.S_ISDIR), (BOOT_FILE, stat.S_ISREG)):
        meta = path.lstat()
        if meta.st_uid or meta.st_mode & 0o022 or not expected(meta.st_mode):
            raise guard.SafetyHold
    if (BOOT_FILE.read_text("ascii").strip() != boot
            or BOOT_ID.read_text("ascii").strip() != boot
            or SWAPS.read_text("ascii").split() != ["Filename", "Type", "Size", "Used", "Priority"]):
        raise guard.SafetyHold


def dispatch(data, lean, libraries, permit, allowed):
    if "private_boot" not in data:
        return managed(data, lean, libraries, permit, allowed)
    boot = data.pop("private_boot")
    require_private(boot)
    if ssd:
        ssd.qualify(boot, data["probe"], launching=True)
    if "probe" not in data:
        raise ValueError("Expected private preflight")
    hashes, _ = probe(data, data["probe"])
    result = managed(data, lean, libraries, permit, hashes)
    result["private_boot"] = boot
    return result


@contextmanager
def admission(permit):
    # The earlier probe grants no lease. A normal idle gap is not a sensor fault.
    sys.path.insert(0, str(HERE))
    try:
        import node_demand as demand
    finally:
        sys.path.pop(0)
    with demand.hold(0) as ready:
        if not ready:
            # During normal teardown the ramp marker precedes RESTORING.
            # Do not override a hold or an orphaned persistent fault.
            ramp = RAMP.exists()
            mode = (demand.ROOT / "status").read_text()
            if guard.cooling_blocked():
                if guard.transient_cooling(demand.ROOT):
                    raise guard.PermitBusy
                # Teardown may have removed the pending marker and ramp
                # between the two reads. A clean return to idle can only
                # defer the request, never admit it.
                if ((demand.ROOT/"status").read_text() == "IDLE"
                        and not (demand.ROOT/"hold").exists()
                        and not guard.cooling_blocked()):
                    raise guard.PermitBusy
                raise guard.SafetyHold
            if (demand.ROOT / "hold").exists():
                raise guard.SafetyHold
            if mode in ("IDLE", "ARMING", "RESTORING") or (mode == "FULL" and ramp):
                raise guard.PermitBusy
            raise guard.SafetyHold
        with guard._permit(permit):
            yield


def check_isolated(boot):
    if ssd:
        ssd.qualify(boot, launching=True)
        return
    sys.path.insert(0, str(HERE))
    try:
        from dual_scope import require_private_host
        require_private_host(boot)
    finally:
        sys.path.pop(0)


def receive_body(boot, timeout=16):
    # No job exists yet. A transport stall must unwind the admission lock
    # normally, unlike a fault in the sensor or compiler supervisor.
    def expired(*_):
        raise TimeoutError
    previous = signal.signal(signal.SIGALRM, expired)
    try:
        check_isolated(boot)
        ack = {"accept":boot,"isolated":True}
        print(json.dumps(ack), flush=True)
        return guard._read_packet(MAX_PACKET + 2048, timeout=timeout)
    except (TimeoutError, ConnectionError, ValueError):
        return None
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def receive(lean, libraries, permit, allowed):
    # Both sides use this very same SSH child through the complete transfer.
    # One bounded header, no private source before the local admission response.
    signal.alarm(9)
    try:
        line = sys.stdin.buffer.readline(MAX_PACKET + 2049)
        if len(line) > MAX_PACKET + 2048 or not line.endswith(b"\n"):
            raise ValueError
        data = json.loads(line)
        if type(data) is not dict:
            raise ValueError
        isolated = data.pop("isolated", False)
        if type(isolated) is not bool:
            raise ValueError
        if ssd and not isolated:
            raise ValueError("Pilot is private only")
        if not isolated and ("begin" in data or "private_boot" in data):
            raise ValueError("Unqualified private protocol")
        if isolated and "begin" not in data:
            if "probe" not in data or "private_boot" not in data:
                raise ValueError
            check_isolated(data["private_boot"])
            if sys.stdin.buffer.read(1):
                raise ValueError
            signal.alarm(0)
            reply = dispatch(data, lean, libraries, permit, allowed)
            if "ready" in reply:
                reply["isolated"] = True
            return reply
        if "begin" not in data:
            if sys.stdin.buffer.read(1):
                raise ValueError
            signal.alarm(0)
            return dispatch(data, lean, libraries, permit, allowed)
        if set(data) != {"begin", "hashes"} or not data["hashes"]:
            raise ValueError
        signal.alarm(0)
        boot = data["begin"]
        hashes, _ = probe(dict(batch=PROFILE, probe=data["hashes"]),data["hashes"])
        if ssd:
            ssd.qualify(boot, hashes, launching=True)
        allowed = PrivateBatch(boot, hashes)
        with admission(permit):
            guard.check_idle()
            sample = guard.sensors()
            qualified(sample)
            if (RAMP.exists() or not cooled(sample) or not guard.safe(sample, sample)
                    or guard.cooling_blocked()):
                raise guard.SafetyHold
            require_private(boot)
            data = receive_body(boot)
            if data is None:
                # This path has not called managed or launched a compiler.
                guard.check_idle()
                # Low available memory prevents a launch. No compiler ran here.
                end = guard.sensors()
                if not guard.safe(end, sample) or not cooled(end) or guard.cooling_blocked():
                    raise guard.SafetyHold
                return {"busy":True}
            if data == {"cancel":True} and data["cancel"] is True:
                return {"cancelled":True}
            require_private(boot)
            check_isolated(boot)
        if (type(data) is not dict or "jobs" not in data or
                [j["packet"]["request"]["sha256"] for j in data["jobs"]] != hashes):
            raise ValueError("Changed private batch")
    finally:
        signal.alarm(0)
    return managed(data, lean, libraries, permit, allowed)


class PrivateBatch(frozenset):
    def __new__(cls, boot, hashes):
        require_private(boot)
        if ssd:
            ssd.qualify(boot, hashes)
        obj = super().__new__(cls, hashes)
        obj.boot = boot
        return obj


def probe(data, allowed):
    hashes = data.get("probe")
    stamp = data.get("after", 0)
    if (data.get("batch") != PROFILE or set(data)-{"batch", "probe", "after"}
            or type(hashes) is not list or len(hashes) > LIMIT
            or any(type(h) is not str or not re.fullmatch("[a-f0-9]{64}", h)
                   for h in hashes)
            or type(stamp) is not int or not 0 <= stamp <= time.time()):
        raise ValueError
    return [h for h in hashes if h in allowed], stamp


class TooLate(ValueError):
    """Decline a valid packet before launching any compiler."""


def qualified(sample):
    # Installed locally after inspection. Never learn a fresh counter from
    # a request or a Windows restart. Reboot requires operator requalification.
    path=HERE/"thermal.baseline"
    boot,count=path.read_text("ascii").split()
    if (boot!=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            or count!=str(sample["throttle"])):
        raise guard.SafetyHold


def parse(data, allowed):
    if (type(data) is not dict or set(data) != {"batch", "jobs", "throttle"}
            or type(data["throttle"]) is not int or data["throttle"] < 0 or data["batch"] != PROFILE):
        raise ValueError
    jobs = data["jobs"]
    if type(jobs) is not list or not 1 <= len(jobs) <= LIMIT:
        raise ValueError
    ids = set()
    for job in jobs:
        if (type(job) is not dict or set(job) != {"attempt","packet"}
                or type(job["attempt"]) is not int or job["attempt"] != 1):
            raise ValueError
        req, _ = single.unpack(job["packet"], allowed)
        if req["job"] in ids:
            raise ValueError
        if req["expires"] - time.time() < 62:
            raise TooLate
        ids.add(req["job"])
    if ssd and len(jobs)>1:
        raise ValueError("Heavy trial is serial per peer")
    return jobs


def compile_one(job, initial, lean, libraries, boot=None):
    packet = job["packet"]
    mode = "--watch" if boot is None else "--watch-batch"
    envelope = [initial, packet] if boot is None else [initial, packet, boot]
    cp = sp.run([sys.executable, "-I", "-B", str(HERE / "node_precheck.py"), mode,
                 lean, libraries], input=json.dumps(envelope).encode()+b"\n",
                stdout=sp.PIPE, stderr=sp.DEVNULL, timeout=63)
    if cp.returncode == 4 and not cp.stdout:
        return {"attempt": job["attempt"], "timeout": packet["request"]}
    if cp.returncode or len(cp.stdout) > 1024:
        raise ValueError
    reply = json.loads(cp.stdout)
    if reply["request"] != packet["request"]:
        raise ValueError
    return {"attempt": job["attempt"], "result": reply}


def run_unit(envelope, allowed, lean, libraries):
    initial, data, fast = envelope
    try:
        jobs = parse(data, allowed)
    except TooLate:
        return {"busy": True}
    sample = guard.sensors()
    if not healthy(sample, initial, fast):
        raise ValueError
    if ssd and sample["memory"] < RESERVE + single.HEAVY_MIB:
        return {"busy": True}
    if len(jobs) > min(capacity(initial, fast), idle_slots(capacity(sample, fast))):
        # No child was started. Thermal or memory headroom changed at launch.
        return {"busy": True}
    group = Path("/sys/fs/cgroup") / Path("/proc/self/cgroup").read_text().strip().split("::/")[1]
    if group.name != guard.UNIT:
        raise ValueError
    for key, limit in [("memory.max", (10 if fast else 4)*1024**3),
                       ("memory.swap.max", 0), ("pids.max", 384 if fast else 128)]:
        if int((group / key).read_text()) > limit:
            raise ValueError
    quota, period = map(int, (group / "cpu.max").read_text().split())
    if quota > period * (len(jobs) if fast else .5):
        raise ValueError
    peak = initial["temp"]
    pool = futures.ThreadPoolExecutor(max_workers=len(jobs))
    try:
        boot = getattr(allowed, "boot", None)
        work = [pool.submit(compile_one, job, initial, lean, libraries, boot) for job in jobs]
        pending = set(work)
        while pending:
            done, pending = futures.wait(pending, timeout=.1, return_when=futures.FIRST_EXCEPTION)
            sample = guard.sensors()
            peak = max(peak, sample["temp"])
            if not healthy(sample, initial, fast) or any(w.exception() for w in done):
                raise ValueError
        results = [w.result() for w in work]
        sample["temp"] = max([peak]+[r["result"]["peak"] for r in results if "result" in r])
        return dict(results=results, sample=sample,
                    mib=(int((group/"memory.peak").read_text())+1048575)//1048576,
                    tasks=int((group/"pids.peak").read_text()))
    except BaseException:
        # No executor shutdown wait on faults. systemd kills the entire cgroup.
        os._exit(1)
    finally:
        pool.shutdown(wait=True)


def serve(data, lean, libraries, permit, allowed):
    # Cover both the probe and the gap before launching a cgroup. A normal
    # closing ramp refuses new work while an already admitted unit drains.
    active = RAMP.parent / "active"
    with cooling_lease(active.exists() and not RAMP.exists()):
        return _serve(data, lean, libraries, permit, allowed)


def idle_slots(slots):
    if slots <= 0:
        return 0
    allowed = {f"cpu{i}" for i in os.sched_getaffinity(0)}
    def sample():
        result = {}
        with open("/proc/stat", "r", encoding="ascii") as f:
            for line in f:
                fields = line.split()
                if fields and fields[0] in allowed:
                    ticks = list(map(int, fields[1:9]))
                    result[fields[0]] = sum(ticks), ticks[3]
        return result
    start = sample()
    time.sleep(.08)
    end = sample()
    free = 0.
    for cpu in allowed & start.keys() & end.keys():
        total, idle = (b-a for a,b in zip(start[cpu],end[cpu]))
        if total>0 and 0<=idle<=total:
            free += idle/total
    return min(slots, int(free))


def _serve(data, lean, libraries, permit, allowed):
    if "probe" in data:
        hashes, stamp = probe(data, allowed)
        if not any((p / "Mathlib.olean").is_file() for p in libraries.iterdir()):
            raise ValueError
        with guard._permit(permit):
            guard.check_idle()
            s = guard.sensors()
            qualified(s)
            if not guard.safe(s,s):
                raise guard.SafetyHold
            return dict(ready=PROFILE, hashes=hashes, after=stamp, sample=s,
                        slots=0 if RAMP.exists() else idle_slots(capacity(s, cooled(s))))
    try:
        jobs = parse(data, allowed)
    except TooLate:
        return {"busy": True}
    with guard._permit(permit):
        guard.check_idle()
        initial = guard.sensors()
        if not guard.safe(initial,initial) or initial["throttle"] != data["throttle"]:
            raise guard.SafetyHold
        qualified(initial)
        if RAMP.exists():
            return {"busy": True}
        fast = cooled(initial)
        if not fast:
            raise guard.SafetyHold
        if (ssd and initial["memory"] < RESERVE + single.HEAVY_MIB) or len(jobs) > capacity(initial,fast):
            return {"busy": True}
        unit = guard._unit(68, quota=len(jobs)*100, gib=10, tasks=384)
        args = unit + ["-p","MemorySwapMax=0","-p","LimitCORE=0","-p","NoNewPrivileges=yes",
                       sys.executable,"-I","-B",str(Path(__file__).resolve()),
                       "--group",str(lean),str(libraries)]
        with cooling_lease(fast), sp.Popen(args, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.DEVNULL) as proc:
            try:
                envelope = [initial, data, fast]
                if isinstance(allowed, PrivateBatch):
                    require_private(allowed.boot)
                    envelope.extend([allowed.boot, sorted(allowed)])
                buf = json.dumps(envelope).encode()+b"\n"
                response, _ = proc.communicate(buf,timeout=71)
                if (proc.returncode or len(response)>16384
                        or not healthy(guard.sensors(),initial,fast)):
                    raise ValueError
                return json.loads(response)
            finally:
                guard.finish_unit(proc)


def managed(data,lean,libraries,permit,allowed):
    # Only authorized hashes create demand. An empty probe, a reconnect or
    # a denial may report health, but cannot start the fans or get a slot.
    if "probe" in data:
        hashes,stamp=probe(data,allowed)
        if not hashes:
            return standby(lean,libraries,permit,hashes,stamp)
    else:
        try:
            parse(data,allowed)
        except TooLate:
            return {"busy":True}
    # Imported only by the Linux endpoint. The Windows pool also imports us.
    sys.path.insert(0,str(HERE))
    try:
        import node_demand
    finally:
        sys.path.pop(0)
    # Refuse an already spent permit or stale qualification before requesting fans.
    with guard._permit(permit):
        guard.check_idle()
        initial=guard.sensors()
        qualified(initial)
        if not guard.safe(initial,initial):
            raise guard.SafetyHold
        # The local boot, counter and sensors passed. A stale client sample
        # alone must not spend the shared permit or start a cooling cycle.
        # A real change after this gate still trips the launch-time check.
        if "jobs" in data and data["throttle"] != initial["throttle"]:
            return {"busy":True}
    with node_demand.hold(2 if "probe" in data else 1) as ready:
        if not ready:
            if "probe" in data:
                return standby(lean,libraries,permit,hashes,stamp)
            return {"busy":True}
        return serve(data,lean,libraries,permit,allowed)


def standby(lean,libraries,permit,hashes,stamp):
    if not any((p/"Mathlib.olean").is_file() for p in libraries.iterdir()):
        raise ValueError
    with guard._permit(permit):
        guard.check_idle()
        sample=guard.sensors()
        qualified(sample)
        if not guard.safe(sample,sample):
            raise guard.SafetyHold
        return dict(ready=PROFILE,hashes=hashes,after=stamp,sample=sample,slots=0)


def main():
    import resource
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    signal.signal(signal.SIGHUP,signal.SIG_IGN)
    allowed = single.approved_hashes()
    if ssd and sys.argv[1] != "--group":
        cfg = ssd.qualify(BOOT_ID.read_text().strip(), launching=True)
        if os.environ.get("SSH_ORIGINAL_COMMAND") == "retire":
            (HERE/"retire").touch()
            return {"retired": True}
        hello = dict(pilot=cfg["nonce"], boot=cfg["boot"], until=cfg["expires"])
        if cfg.get("scope")=="inline":
            hello["scope"]="inline"
        print(json.dumps(hello),flush=True)
    if sys.argv[1]=="--group":
        data = guard._read_packet(MAX_PACKET + 2048)
        if data[2] is not True:
            raise guard.SafetyHold
        if len(data) == 5:
            allowed = PrivateBatch(data[3], data[4])
            data = data[:3]
        with cooling_lease(data[2]):
            return run_unit(data, allowed, *sys.argv[2:])
    import fcntl
    with Path("/sys/module/macsmc_hwmon/parameters/fan_control").open("rb") as gate:
        fcntl.flock(gate,fcntl.LOCK_SH | fcntl.LOCK_NB)
        return receive(*map(Path,sys.argv[1:]), allowed)


if __name__=="__main__":
    try:
        print(json.dumps(main()))
    except guard.StopUnconfirmed:
        sys.exit(2)
    except guard.PermitBusy:
        print(json.dumps({"busy": True}))
    except guard.SafetyHold:
        sys.exit(3)
    except Exception:
        sys.exit(1)
