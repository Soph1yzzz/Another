"""Read-only pressure hints. No authority over proof validity or RAM limits."""
import ctypes as ct
import json
import os
from pathlib import Path
import threading
import time
from contextlib import contextmanager
from ctypes import wintypes as wt

_latest={}
_pause_until=0
_next_probe=0
_next_stall_probe=0
_stable_samples=0
_STALL_CYCLE=105
_STALL_PROBE_WINDOW=15
_recovery_lock=threading.RLock()
_heavy_after=0


_paused_mb=8192


_paused_floor = 0
_large_retry_after = 0


def defer_distant_retry():
    # Independent of the 8 GiB cooldown. Avoid spending the entire retry
    # count while the host cannot even enter the bounded reclaim range.
    global _large_retry_after
    _large_retry_after = time.monotonic() + 300

# A lower-tier host probe must not erase an outstanding guest hold
# on a more expensive tier. There are only three heavy tiers.
_tier_holds = {}


def defer_heavy(seconds=30, *, memory_mb=8192, minimum_mb=0):
    global _heavy_after, _paused_mb, _paused_floor, _tier_holds
    now = time.monotonic()
    with _recovery_lock:
        holds = {tier: item for tier, item in _tier_holds.items()
                 if _heavy_after > now and item[0] > now and seconds > 0}
        if seconds > 0:
            holds[memory_mb] = (now + seconds, minimum_mb)
        _tier_holds = holds
        _paused_mb, _paused_floor = memory_mb, minimum_mb
        _heavy_after = max((end for end, _ in holds.values()), default=0)


def serial_tier_ceiling():
    """A short-lived selection hint, never permission to launch a job."""
    now = time.monotonic()
    with _recovery_lock:
        if now >= max(_heavy_after, _large_retry_after):
            return None
        holds = _tier_holds if now < _heavy_after else {}
    from .memory_budget import (windows_admission, windows_available_mb,
                                serial_host_floor_mb, MAX_RETRY_GAP_MB)
    available = windows_available_mb()
    distant = (now < _large_retry_after and available is not None and
               available < serial_host_floor_mb(12288) - MAX_RETRY_GAP_MB)
    # None means that a Windows sample cannot release a guest-side hold.
    blocked = [mb for mb, (end, floor) in holds.items() if now < end and
               (floor is None or not windows_admission(mb, available) or available < floor)]
    if not blocked:
        return 8192 if distant else None
    for tier in (12288, 8192):
        if tier < min(blocked) and available is not None and available >= serial_host_floor_mb(tier):
            return tier
    return 4096


def heavy_paused():
    return serial_tier_ceiling() is not None


def recent_io_pressure():
    return (_latest.get("queue",0)>=8 or
            max(_latest.get("read_ms",0),_latest.get("write_ms",0))>=100)


def disk_busy():
    with _recovery_lock:
        now = time.monotonic()
        if now < _pause_until:
            return True
        if not _next_stall_probe or _stable_samples >= 3:
            return False
        # Repeat the bounded probe even if sampling stops entirely.
        return (now - _next_stall_probe) % _STALL_CYCLE >= _STALL_PROBE_WINDOW


def defer_after_stall():
    """Wait at least 30s and for three good samples, with a probe at 90s."""
    global _stable_samples, _pause_until, _next_probe, _next_stall_probe
    with _recovery_lock:
        now = time.monotonic()
        _stable_samples = 0
        _pause_until = now + 30
        _next_probe = _next_stall_probe = now + _STALL_CYCLE - _STALL_PROBE_WINDOW


def _record(row):
    with _recovery_lock:
        _record_sample(row)


def _record_sample(row):
    global _latest, _pause_until, _next_probe, _stable_samples, _next_stall_probe
    now=time.monotonic()
    def busy(x):
        return x.get("queue",0)>=8 or max(x.get("read_ms",0),x.get("write_ms",0))>=100
    # After a severe stall, require three sampling intervals of recovery.
    # Bound the extension to keep a probe window even on a busy host.
    # Ordinary pressure needs two samples and allows a probe every 15s.
    # A single second-scale stall can hide subsequent samples. Back off
    # new stages, without interrupting any job or changing its proof verdict.
    severe = (row.get("queue", 0) >= 32 or
              max(row.get("read_ms", 0), row.get("write_ms", 0)) >= 1000)
    # Once recovered, even an intervening missing or busy sample must not
    # attach the next severe event to the previous probe deadline.
    recovered = bool(_next_stall_probe and _stable_samples >= 3 and now >= _pause_until)
    if recovered:
        _next_stall_probe = _next_probe = 0
    if _next_stall_probe:
        sampled = "queue" in row and (row["queue"] == 0 or "read_ms" in row or "write_ms" in row)
        _stable_samples = min(3, _stable_samples + 1) if sampled and not busy(row) else 0
    elif severe:
        defer_after_stall()
    elif busy(row) and (recovered or busy(_latest)) and now>=_next_probe:
        _pause_until=now+6
        _next_probe=now+15
    _latest=row


def _monitor(stop,folder):
    from .memory_budget import windows_available_mb
    pdh=ct.WinDLL("pdh")
    query=ct.c_void_p()
    if pdh.PdhOpenQueryW(None,0,ct.byref(query)):return
    class Val(ct.Structure):
        _fields_=[("status",wt.DWORD),("value",ct.c_double)]
    try:
        fields={}
        for key,path in (("queue",r"\LogicalDisk(C:)\Current Disk Queue Length"),
                         ("read_ms",r"\LogicalDisk(C:)\Avg. Disk sec/Read"),
                         ("write_ms",r"\LogicalDisk(C:)\Avg. Disk sec/Write"),
                         ("read_B_s",r"\LogicalDisk(C:)\Disk Read Bytes/sec"),
                         ("write_B_s",r"\LogicalDisk(C:)\Disk Write Bytes/sec"),
                         ("pages_in_s",r"\Memory\Pages Input/sec"),
                         ("pages_out_s",r"\Memory\Pages Output/sec"),
                         ("page_reads_s",r"\Memory\Page Reads/sec"),
                         ("cpu_pct",r"\Processor(_Total)\% Processor Time"),
                         ("wsl_mb",r"\Process(vmmemWSL)\Working Set")):
            ptr=ct.c_void_p()
            if not pdh.PdhAddEnglishCounterW(query,path,0,ct.byref(ptr)):
                fields[key]=ptr
        pdh.PdhCollectQueryData(query)
        while not stop.wait(3):
            if pdh.PdhCollectQueryData(query):
                _record({})  # Interrupted samples break a healthy streak.
                continue
            row={"at_ms":time.time_ns()//1000000,"available_mb":windows_available_mb()}
            for key,ptr in fields.items():
                v=Val()
                if not pdh.PdhGetFormattedCounterValue(ptr,0x200,None,ct.byref(v)) and v.status in (0,1):
                    scale=1000 if key.endswith("_ms") else 1/1048576 if key=="wsl_mb" else 1
                    row[key]=round(v.value*scale,3)
            row.setdefault("wsl_mb",None)  # absent counter is not a zero sample
            # Counterfactual samples only. Neither field grants admission.
            if type(row.get("available_mb")) is int:
                from .memory_budget import serial_host_floor_mb, STREAM_FLOOR_MB
                row["host_gap_12_mb"]=serial_host_floor_mb(12288)-row["available_mb"]
                row["host_gap_stream_mb"]=STREAM_FLOOR_MB-row["available_mb"]
            _record(row)
            ceiling = serial_tier_ceiling()
            row.update(disk_defer=disk_busy(), heavy_defer=ceiling is not None,
                       serial_ceiling_mb=ceiling)
            try:
                from . import observe
                if folder == observe.ROOT/"resources":
                    observe.submit("resources",row)
                    continue
                folder.mkdir(parents=True,exist_ok=True)
                dest=folder/time.strftime("resources-%Y%m%d.jsonl")
                if not dest.exists() or dest.stat().st_size<16*1024**2:
                    with dest.open("a",encoding="ascii") as f:
                        f.write(json.dumps(row,separators=(",",":"))+"\n")
            except Exception:
                pass
    finally:
        pdh.PdhCloseQuery(query)


def _extra(stop,path):
    from . import observe, queue_observe, host_observe
    host=host_observe.Sampler()
    step=0
    while not stop.is_set():
        if step%2==0:
            try:
                observe.trace("host",**host.sample())
            except Exception:
                observe.trace("host_missed")
        queue_observe.sample(path)
        step+=1
        stop.wait(6)


@contextmanager
def monitor(db):
    stop=threading.Event()
    thread=None
    extra=None
    if os.name=="nt":
        folder=Path(db.db_path).parent/"diagnostics"/"resources"
        thread=threading.Thread(target=_monitor,args=(stop,folder),daemon=True)
        thread.start()
        try:
            from . import observe
            if observe.active(db):
                extra=threading.Thread(target=_extra,args=(stop,db.db_path),daemon=True)
                extra.start()
        except Exception:
            extra=None
    try:
        yield
    finally:
        stop.set()
        if thread:thread.join(4)
        if extra:extra.join(.4)
