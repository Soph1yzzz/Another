"""Operator-only compiler for approved source digests. No verifier or DB access."""
import base64
import hashlib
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
import node_trial as guard
ssd = None
if (HERE/"ssd-policy.json").exists():
    import dual_ssd as ssd
sys.path.pop(0)

MAX_BYTES = 256 * 1024
PROFILE = "advisory-v2:32db3ee7fcd0eb2895e1c8f8bd2a5427d05bf73a0471c7f62cd4227d25382a1a"
MAX_TIME = 75
HEAVY_MIB = 8192


def approved_hashes():
    if ssd:
        return frozenset()
    # A no-swap compiler cgroup alone cannot protect the SSH receiver.
    # Require swap-free ingress for private work. Public declarations are
    # local operator policy, never provided by the Windows job packet.
    approved = frozenset((HERE / "approved.sha256").read_text("ascii").splitlines())
    public = set(guard.inputs())
    try:
        public.update((HERE / "public.sha256").read_text("ascii").splitlines())
    except FileNotFoundError:
        pass
    return approved.intersection(public)


def header(req, now, approved):
    if not (type(req) is dict and set(req) == {"job", "sha256", "expires", "profile"}
            and type(req["job"]) is str and re.fullmatch("[0-9a-f]{32}", req["job"])
            and req["profile"] == PROFILE and type(req["sha256"]) is str
            and re.fullmatch("[0-9a-f]{64}", req["sha256"]) and req["sha256"] in approved
            and type(req["expires"]) is int and now < req["expires"] <= now + MAX_TIME + 5):
        raise ValueError("invalid request")


def unpack(packet, approved):
    if type(packet) is not dict or set(packet) != {"request", "source"}:
        raise ValueError
    req = packet["request"]
    header(req, time.time(), approved)
    raw = base64.b64decode(packet["source"], validate=True)
    if not 0 < len(raw) <= MAX_BYTES or hashlib.sha256(raw).hexdigest() != req["sha256"]:
        raise ValueError
    raw.decode("utf-8")
    return req, raw


def command(lean, libraries):
    # No user-controlled options, mount points, module names or output files.
    # Packages are numbered in the order of the staged Lean search path.
    count = len(list(libraries.iterdir()))
    if not count or any(not (libraries / str(i)).is_dir() or (libraries / str(i)).is_symlink()
                        for i in range(count)):
        raise ValueError("Invalid library layout")
    paths = ":".join("/packages/" + str(i) for i in range(count))
    limit = HEAVY_MIB if ssd else 3600
    return guard._sandbox(lean) + [
        "--ro-bind", str(libraries), "/packages", "--chdir", "/tmp",
        "--setenv", "LEAN_PATH", paths + ":/lean/lib/lean",
        "--setenv", "LEAN_SYSROOT", "/lean", "--setenv", "HOME", "/tmp",
        "--setenv", "LANG", "C.UTF-8", "/bin/sh", "-ec",
        '[ "$(/lean/bin/lean --version)" = "$1" ] || exit 70; '
        f'exec /lean/bin/lean --trust=0 -j1 --memory={limit} -DmaxHeartbeats=200000 --stdin',
        "check", guard.LEAN_BUILD]


class CompileTimeout(Exception):
    """Only a locally terminated, bounded compiler exceeded its own budget."""


def watch(lean, libraries, initial, req, source):
    import resource
    sample = guard.sensors()
    remaining = min(60, req["expires"] - time.time() - 2)
    if remaining < 1 or not guard.safe(sample, initial):
        raise ValueError
    start = time.monotonic()
    peak = max(sample["temp"], initial["temp"])
    # No raw diagnostics cross the boundary, even if a candidate prints arbitrary data.
    # A delayed stdin reader must not block sensor sampling or leave a partial pipe.
    def scratch(label):
        return ssd.scratch() if ssd else os.fdopen(os.memfd_create(label), "w+b")
    with scratch("input") as draft, scratch("diagnostic") as log:
        draft.write(source)
        draft.seek(0)
        resource.setrlimit(resource.RLIMIT_FSIZE, (65536, 65536))
        with sp.Popen(command(lean, libraries), stdin=draft, stdout=log,
                      stderr=sp.STDOUT) as proc:
            try:
                while True:
                    try:
                        proc.wait(timeout=.2)
                    except sp.TimeoutExpired:
                        pass
                    sample = guard.sensors()
                    peak = max(peak, sample["temp"])
                    if not guard.safe(sample, initial):
                        raise ValueError
                    if time.monotonic() - start >= remaining or time.time() >= req["expires"]:
                        raise CompileTimeout
                    if proc.returncode is not None:
                        break
            finally:
                if proc.poll() is None:
                    proc.kill()
        # Truncated or unlocatable diagnostics do not prove a source error.
        # A fully stopped job with these diagnostics is for Windows only.
        size = log.seek(0, os.SEEK_END)
        if proc.returncode == -signal.SIGXFSZ and size >= 65536:
            return dict(request=req, compiled=False, line=None, peak=peak)
        if proc.returncode not in (0, 1):
            raise ValueError
        log.seek(0)
        match = re.search(rb"(?m)^[^:\n]*:(\d{1,7}):(\d{1,7}): error", log.read(65536))
        if proc.returncode and not size:
            raise ValueError
        line = int(match[1]) if proc.returncode and match else 0
        if size >= 65536 or (proc.returncode and not 1 <= line <= source.count(b"\n")+1):
            return dict(request=req, compiled=False, line=None, peak=peak)
        return dict(request=req, compiled=proc.returncode == 0, line=line, peak=peak)


def serve(lean, libraries, permit, req, raw):
    with guard._permit(permit):
        guard.check_idle()
        initial = guard.sensors()
        if not guard.safe(initial, initial):
            raise ValueError
        args = guard._unit(68) + ["-p", "MemorySwapMax=0", "-p", "LimitCORE=0",
            "/usr/bin/python3", "-I", "-B", str(Path(__file__).resolve()),
            "--watch", str(lean), str(libraries)]
        with sp.Popen(args, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.DEVNULL) as proc:
            try:
                envelope = [initial, {"request": req, "source": base64.b64encode(raw).decode()}]
                result, _ = proc.communicate(json.dumps(envelope).encode() + b"\n", timeout=71)
                if proc.returncode or len(result) > 1024 or time.time() >= req["expires"]:
                    raise ValueError
                reply = json.loads(result)
                if reply["request"] != req or not guard.safe(guard.sensors(), initial):
                    raise ValueError
                return reply
            finally:
                guard.finish_unit(proc)


def ready(data, approved, libraries, permit):
    if (set(data) != {"probe", "sha256"} or data["probe"] != PROFILE
            or type(data["sha256"]) is not str or data["sha256"] not in approved):
        raise ValueError
    if not any((p / "Mathlib.olean").is_file() for p in libraries.iterdir()):
        raise ValueError
    # The same persistent permit as the public runner. Failed safety checks latch.
    with guard._permit(permit):
        guard.check_idle()
        sample = guard.sensors()
        if not guard.safe(sample, sample):
            raise guard.SafetyHold
    if sample["temp"] >= 70:
        raise ValueError
    return {"ready": PROFILE, "sha256": data["sha256"]}


def main():
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    approved = approved_hashes()
    data = guard._read_packet(2 * MAX_BYTES)
    if sys.argv[1] in ("--watch", "--watch-batch"):
        if sys.argv[1] == "--watch-batch":
            # Only the internal, resource-limited group launches this mode.
            sys.path.insert(0, str(HERE))
            from node_capacity import require_private
            sys.path.pop(0)
            initial, packet, boot = data
            require_private(boot)
            approved = {packet["request"]["sha256"]}
            if ssd:
                ssd.qualify(boot, approved)
        else:
            initial, packet = data
        req, raw = unpack(packet, approved)
        return watch(Path(sys.argv[2]), Path(sys.argv[3]), initial, req, raw)
    if (guard.COOLING / "demand").exists():
        raise guard.SafetyHold
    lean, libraries, permit = map(Path, sys.argv[1:])
    if type(data) is dict and "probe" in data:
        return ready(data, approved, libraries, permit)
    req, raw = unpack(data, approved)
    if req["expires"] - time.time() < 65:
        raise ValueError
    return serve(lean, libraries, permit, req, raw)


if __name__ == "__main__":
    try:
        print(json.dumps(main()))
    except CompileTimeout:
        sys.exit(4)
    except guard.SafetyHold:
        sys.exit(3)
    except guard.StopUnconfirmed:
        sys.exit(2)
    except Exception:
        sys.exit(1)
