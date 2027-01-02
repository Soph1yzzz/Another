"""Trusted resource admission policy (not part of mathematical evidence)."""
from __future__ import annotations
import os
from contextvars import ContextVar
from contextlib import contextmanager

_PARALLEL_OVERRIDE = ContextVar("verifier_parallel_override", default=None)

@contextmanager
def stage_parallelism(value):
    if value not in (1,2): raise ValueError("Invalid stage parallelism")
    token = _PARALLEL_OVERRIDE.set(value)
    try: yield
    finally: _PARALLEL_OVERRIDE.reset(token)

def configured_parallelism():
    value = _PARALLEL_OVERRIDE.get()
    return int(os.environ.get("MATH_HUB_VERIFIER_PARALLEL","1")) if value is None else value

MEMORY_TIERS=(4096,8192,12288)
EXCLUSIVE_MEMORY_TIERS=(8192,12288,16384)
CACHE_ADVICE_COOLDOWN_SECONDS=60
ADMISSION_DELAY_SECONDS=30
# Bound the number of resource probes separately from actual proof attempts.
MAX_ADMISSION_WAITS=120


def admission_delay(waits, base=ADMISSION_DELAY_SECONDS):
    """Spread repeated resource probes, retaining a bounded recovery delay."""
    return base * (1 if waits <= 3 else 2 if waits <= 8 else 4)


HOST_CACHE_PRESSURE_MB=3072
GUEST_CACHE_MIN_MB=1024


def linux_cache_mb():
    """Approximate reclaimable file cache, excluding shared memory."""
    from pathlib import Path
    try:
        values={}
        for line in Path('/proc/meminfo').read_text().splitlines():
            key,_,value=line.partition(':')
            if key in ('Cached','Buffers','SReclaimable','Shmem'):
                values[key]=int(value.split()[0])
        if len(values)!=4 or min(values.values())<0: return None
        return max(0,(values['Cached']+values['Buffers']+values['SReclaimable']-values['Shmem'])//1024)
    except (OSError,ValueError,KeyError,IndexError):
        return None


def cache_pressure(memory_mb,available_mb,parallel=1):
    """Request best-effort cleanup only under measured host pressure."""
    validate_memory_tier(memory_mb)
    if available_mb is None: return False
    return (available_mb<HOST_CACHE_PRESSURE_MB or not windows_admission(memory_mb,available_mb)
            or (parallel==2 and available_mb<2048+2*(memory_mb+512)))

def next_memory_tier(memory_mb):
    return next((n for n in MEMORY_TIERS if n>memory_mb),None)

def validate_memory_tier(memory_mb):
    if type(memory_mb) is not int or memory_mb not in (*MEMORY_TIERS,16384):
        raise ValueError("Unapproved Lean memory tier")
    return memory_mb

def windows_available_mb():
    if os.name!="nt": return None
    import ctypes
    class Status(ctypes.Structure):
        _fields_=[("length",ctypes.c_ulong),("load",ctypes.c_ulong)]+[(n,ctypes.c_ulonglong) for n in (
            "total_phys","avail_phys","total_page","avail_page","total_virtual","avail_virtual","avail_extended")]
    s=Status()
    s.length=ctypes.sizeof(s)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s)):
        return None
    return s.avail_phys//(1024**2)

def windows_floor_mb(memory_mb):
    validate_memory_tier(memory_mb)
    return 2048+max(0,memory_mb-MEMORY_TIERS[0])


def windows_admission(memory_mb,available_mb):
    """Conservative host reserve: never double-count guest reclaimable RAM."""
    validate_memory_tier(memory_mb)
    if available_mb is None: return False
    # WSL's own guest admission checks the entire budget. On the host retain
    # 2 GiB and require the extra allocation above the baseline tier.
    return available_mb>=windows_floor_mb(memory_mb)

def linux_available_mb():
    from pathlib import Path
    try:
        values={}
        for line in Path("/proc/meminfo").read_text().splitlines():
            key,_,value=line.partition(":")
            if key in ("MemAvailable","MemTotal"): values[key]=int(value.split()[0])//1024
        available=values["MemAvailable"]
        groups=Path("/proc/self/cgroup").read_text().splitlines()
    except (OSError,ValueError,KeyError,IndexError):
        return None
    # WSL normally has no cgroup v2 limit; on Linux respect a finite cgroup
    # memory ceiling too (never consider swap as spare physical memory).
    group=next((line.split(":",2)[2] for line in groups if line.startswith("0::")),None)
    if group is not None:
        root=Path("/sys/fs/cgroup")
        path=root/group.lstrip("/")
        while path==root or root in path.parents:
            try:
                maximum=(path/"memory.max").read_text().strip()
            except FileNotFoundError:
                maximum="max"
            except (OSError,ValueError):
                return None
            if maximum!="max":
                try:
                    current=int((path/"memory.current").read_text())
                    ceiling=int(maximum)
                    if current<0 or ceiling<0: return None
                    available=min(available,max(0,(ceiling-current)//(1024**2)))
                except (OSError,ValueError):
                    return None
            if path==root: break
            path=path.parent
    return available

def linux_admission(memory_mb,available_mb):
    validate_memory_tier(memory_mb)
    return available_mb is not None and available_mb>=memory_mb+1024


# Production serial 8 GiB lane only. 512 MiB covers the observed 99th
# percentile of three-second drops (about 471 MiB), not a RAM guarantee.
CACHE_HEADROOM_MB = 512


def selective_advice_mb(memory_mb, available_mb, parallel=1):
    """None retains legacy behaviour. This function does NOT admit jobs."""
    validate_memory_tier(memory_mb)
    if (parallel != 1 or memory_mb != 8192 or type(available_mb) is not int
            or available_mb < HOST_CACHE_PRESSURE_MB
            or windows_admission(memory_mb, available_mb)):
        return None
    return windows_floor_mb(memory_mb) + CACHE_HEADROOM_MB - available_mb


def cache_page_plan(roots, target_mb, page_size):
    """Minimize nominal pages, then touched files, for a fixed release target.

    The trusted manifest supplies capacities. For any k files the k largest
    hold at least as many pages as any other k. Truncate the final extent.
    A request to the kernel does not imply a resident or reclaimed page.
    """
    if type(target_mb) is not int or not 1 <= target_mb <= 16384:
        raise ValueError("Invalid cache target")
    if type(page_size) is not int or page_size < 1:
        raise ValueError("Invalid page size")
    left = (target_mb * 1048576 + page_size - 1) // page_size
    capacities = [
        ((entry[1]+page_size-1)//page_size, name, rel)
        for name,entries in roots.items() for rel,entry in entries.items()
        if entry[0] == "file" and entry[1] > 0
    ]
    capacities.sort(key=lambda item:-item[0])
    plan = {}
    for pages,name,rel in capacities:
        take = min(pages, left)
        plan[(name,rel)] = take * page_size
        left -= take
        if not left:
            break
    return plan

# Calibrated conservative linear envelope for the serial 8 GiB lane.
# See CACHE-PLAN.md for observed points and assumptions.
# This is a bound on advice, not a promise of reclaimed physical memory.
WARM_FLOOR_MB = 3328
COLD_GROWTH_MB = 14 * 1024


def post_hash_floor_mb(memory_mb, *, with_modules=False):
    """Cached libraries cannot be counted as free RAM for Lean allocations."""
    validate_memory_tier(memory_mb)
    if memory_mb < 8192:
        return windows_floor_mb(memory_mb)
    # Even a candidate with no declared Hub modules can import Mathlib.
    return memory_mb + 2048


def steady_advice_mb(memory_mb, available_mb, parallel=1, *, with_modules=False):
    """Keep a repeatable range cold rather than expelling every page."""
    validate_memory_tier(memory_mb)
    if (parallel != 1 or memory_mb != 8192 or type(available_mb) is not int
            or not windows_admission(memory_mb,available_mb)):
        return None
    # A cold pass on a constrained machine can displace the entire warm
    # floor. Narrow advice as headroom returns. Never use this projection
    # to authorize a run: both hosts measure again after the full pass.
    margin = max(0, available_mb - serial_host_floor_mb(memory_mb) - HOST_CACHE_PRESSURE_MB)
    projected = max(min(WARM_FLOOR_MB, margin), available_mb-COLD_GROWTH_MB)
    # Near admission, ask for more file-cache release during the first
    # scan too. Taper to the plain plan as measured host headroom grows.
    # This is only a hint. Both admission checks still use fresh samples.
    floor = serial_host_floor_mb(memory_mb)
    target = post_hash_floor_mb(memory_mb)
    if not with_modules:
        spare = available_mb - floor
        extra = max(0, HOST_CACHE_PRESSURE_MB - spare) if spare >= 0 else 0
        target = min(target, memory_mb + extra)
    return max(0, target + CACHE_HEADROOM_MB - projected) or None


def serial_host_floor_mb(memory_mb):
    """Host gate in addition to the guest budget and the original minimum.

    Reserve 2 GiB for Windows and up to 4.5 GiB for cold profile growth
    on the largest lanes. This is an admission rule, not a runtime RAM cap.
    """
    validate_memory_tier(memory_mb)
    extra = 4608 if memory_mb >= 12288 else 0
    return max(windows_floor_mb(memory_mb), memory_mb + 2048 + extra)


def post_run_reclaim_mb(available_mb, parallel):
    """Aim for the host pressure threshold plus headroom, never grant RAM."""
    if (parallel == 1 and type(available_mb) is int
            and windows_floor_mb(4096) <= available_mb < HOST_CACHE_PRESSURE_MB):
        return HOST_CACHE_PRESSURE_MB + CACHE_HEADROOM_MB - available_mb
    return None


MAX_RETRY_GAP_MB = 5632


def retry_reclaim_mb(memory_mb, available_mb, waits):
    """One targeted attempt on every fourth miss, keeping at least 3.25 GiB warm.

    A cold host with no guest cache must still wait. Never use this estimate
    to grant admission. The helper checks guest capacity before giving advice.
    """
    if memory_mb not in (8192, 12288) or not available_mb or waits < 4 or waits % 4:
        return None
    gap = serial_host_floor_mb(memory_mb) - available_mb
    if 0 < gap <= MAX_RETRY_GAP_MB:
        return gap + CACHE_HEADROOM_MB
    return None


def bounded_reclaim_mb(memory_mb, available_mb):
    """Never flush a profile for a speculative large-lane probe."""
    if available_mb is None:
        return None
    gap = serial_host_floor_mb(memory_mb) - available_mb
    if gap <= 0 or gap > WARM_FLOOR_MB - CACHE_HEADROOM_MB:
        return None
    return gap + CACHE_HEADROOM_MB


# After repeated measured failures only. Full discard on the serial pass
# avoids deliberately retaining the extra cold file cache. Admission still
# requires a separate Windows reserve and an independent guest check.
STREAM_FLOOR_MB = 12288 + 2048 + 1024


def stream_retry(memory_mb, available, waits, parallel):
    return (memory_mb == 12288 and parallel == 1 and waits >= 8
            and type(available) is int
            and STREAM_FLOOR_MB <= available < serial_host_floor_mb(memory_mb))
