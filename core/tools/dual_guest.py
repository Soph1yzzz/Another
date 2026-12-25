"""Non-authoritative WSL compile service, stdin/stdout only. No verifier results."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import select
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src/math_hub"))
import isolated_lean as sandbox


MAX_BYTES = 256 * 1024
TIERS = sandbox.validate_memory_tier(4096), sandbox.validate_memory_tier(8192)
# Same two reservation slots as the authoritative runner. Never take both by force.
WIDTH = 2


def compile_one(source, profile, tier):
    slot = sandbox.reserve(Path.home(), tier, 1 if tier>TIERS[0] else WIDTH)
    if slot is None:
        return {"state": "busy"}
    try:
        if not sandbox.linux_admission(tier, sandbox.linux_available_mb()):
            return {"state": "busy"}
        lean, libs = profile
        with tempfile.TemporaryDirectory(prefix="advice-", dir="/dev/shm") as folder:
            work = Path(folder)
            (work/"Candidate.lean").write_bytes(source.encode())
            # Same namespaces, Landlock, watchdog and output limits as a candidate.
            cmd = ["/usr/bin/timeout", "--kill-after=2", "60", "/usr/bin/unshare",
                   "--user", "--map-root-user", "--net", "--pid", "--fork",
                   "--kill-child", "--mount-proc", sys.executable, "-B",
                   str(Path(sandbox.__file__).resolve()), "--child", str(lean),
                   folder, "candidate", "60", json.dumps(list(map(str, libs))),
                   "Candidate", str(tier), str(slot)]
            result, sample = sandbox.run_with_rss_guard(cmd, work, tier, slot)
            state, line = "unknown", None
            if result.returncode == 0:
                state = "compiled"
            elif result.returncode == 1:
                hit = re.search(r"(?m)^(?:[^\n]*/)?Candidate\.lean:(\d{1,7}):\d+: error",
                                result.stdout + "\n" + result.stderr)
                if hit and 1 <= int(hit[1]) <= source.count("\n")+1:
                    state, line = "diagnostic", int(hit[1])
            return dict(state=state,line=line,rss=sample["peak_tree_rss_kib"],
                        limit="memory" if sample["rss_limit_exceeded"] else
                        "timeout" if result.returncode in (124,137) else "other")
    finally:
        os.close(slot)


def cache_advice(host, guest):
    # No change to hashing, job admission or reservations. Only retain pages
    # that fit above the existing Windows and WSL heavy-lane margins.
    import memory_budget as mb
    tier = TIERS[-1]
    if type(host) is not int or type(guest) is not int:
        return None
    spare = min(host-mb.serial_host_floor_mb(tier), guest-tier-1024) - mb.CACHE_HEADROOM_MB
    if spare <= 0:
        return None
    # The pinned manifest is checked again in verify_profile. Never use
    # this sizing estimate as input to the security decision.
    raw = Path(sandbox.__file__).with_name("trusted_environment.json").read_bytes()
    if hashlib.sha256(raw).hexdigest()!=sandbox.PROFILE_SHA256:
        return None
    page = os.sysconf("SC_PAGE_SIZE")
    pages = sum((v[1]+page-1)//page for d in json.loads(raw)["roots"].values()
                for v in d.values() if v[0]=="file")
    target = max(1,(pages*page+1048575)//1048576-spare,mb.steady_advice_mb(tier,host) or 0)
    return target if target<=16384 else None


def serve():
    if os.getuid() == 0 or not sys.flags.isolated:
        raise RuntimeError("Run as an unprivileged isolated interpreter")
    os.umask(0o077)
    os.nice(8)
    tempfile.tempdir = "/dev/shm"
    if not any(r.split()[1:3] == ["/dev/shm", "tmpfs"]
               for r in Path("/proc/mounts").read_text().splitlines()):
        raise RuntimeError("Missing RAM workspace")
    sandbox.require_full_hash_profile()
    lock = sandbox.reserve(Path.home(), TIERS[0], 1)
    if lock is None:
        raise RuntimeError("Busy")
    try:
        start = time.monotonic()
        host = int(sys.argv[1]) if len(sys.argv)==2 else None
        advice = cache_advice(host,sandbox.linux_available_mb())
        profile = sandbox.verify_profile(discard_cache=True, quiet=True, advice_mb=advice)
    finally:
        os.close(lock)
    # Limited warm session for diagnostics only. Never shared with certification.
    print(json.dumps(dict(ready=sandbox.PROFILE_SHA256, seconds=time.monotonic()-start)), flush=True)
    end = time.monotonic()+1800
    with ThreadPoolExecutor(WIDTH) as executor:
        for _ in range(4096):
            if not select.select([sys.stdin],[],[],max(0,end-time.monotonic()))[0]:
                return
            line = sys.stdin.buffer.readline(WIDTH * (6*MAX_BYTES+128))
            if not line:
                return
            tier, batch = json.loads(line)
            if (not line.endswith(b"\n") or type(batch) is not list or not 1 <= len(batch) <= WIDTH
                    or any(type(s) is not str or not 0 < len(s.encode()) <= MAX_BYTES for s in batch)):
                return
            if type(tier) is not int or tier not in TIERS or (tier>TIERS[0] and len(batch)!=1):
                return
            futures = [executor.submit(compile_one, source, profile, tier) for source in batch]
            print(json.dumps([dict(f.result(), digest=hashlib.sha256(s.encode()).hexdigest())
                              for s, f in zip(batch, futures, strict=True)]), flush=True)


if __name__ == "__main__":
    serve()
