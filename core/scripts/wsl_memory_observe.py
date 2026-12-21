"""Manual, bounded WSL telemetry and offline shadow analysis; never launches jobs."""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"src"))
from math_hub import wsl_memory_shadow as shadow

MIB = 1024**2


def windows_sample():
    if os.name!="nt":
        raise RuntimeError("Host capture requires Windows")
    from ctypes import wintypes
    class Stats(ctypes.Structure):
        _fields_=[("cb",wintypes.DWORD)]+[(key,ctypes.c_size_t) for key in (
            "CommitTotal","CommitLimit","CommitPeak","PhysicalTotal","PhysicalAvailable",
            "SystemCache","KernelTotal","KernelPaged","KernelNonpaged","PageSize")]+[
                (key,wintypes.DWORD) for key in ("HandleCount","ProcessCount","ThreadCount")]
    psapi=ctypes.WinDLL("psapi",use_last_error=True)
    get=psapi.GetPerformanceInfo
    get.argtypes=[ctypes.POINTER(Stats),wintypes.DWORD]
    get.restype=wintypes.BOOL
    stat=Stats()
    stat.cb=ctypes.sizeof(stat)
    if not get(ctypes.byref(stat),stat.cb):
        raise OSError(ctypes.get_last_error(),"GetPerformanceInfo failed")
    if not stat.PageSize or stat.CommitLimit<stat.CommitTotal or stat.PhysicalAvailable>stat.PhysicalTotal:
        raise RuntimeError("Inconsistent Windows memory counters")
    mib=lambda pages: pages*stat.PageSize//MIB
    return dict(physical_available_mib=mib(stat.PhysicalAvailable),
                physical_total_mib=mib(stat.PhysicalTotal),
                commit_available_mib=mib(stat.CommitLimit-stat.CommitTotal),
                commit_total_mib=mib(stat.CommitTotal),commit_limit_mib=mib(stat.CommitLimit),
                resident_attribution="not_measured")


def pairs(path, keys):
    found={}
    try:
        for line in path.read_text().splitlines():
            cols=line.replace(":","",1).split()
            if len(cols)>1 and cols[0] in keys:
                n=int(cols[1])
                if n<0:raise ValueError("Negative kernel memory counter")
                found[cols[0]]=n
    except (OSError, ValueError):
        return {}
    return found


def _demangle(path):
    return re.sub(r"\\([0-7]{3})",lambda m:chr(int(m[1],8)),path)


def cgroup_view():
    """Read own cgroup v2 ancestors. Do not infer a missing limit is unlimited."""
    unknown=dict(cgroup_state="unknown", cgroup_fingerprint=None,
                 cgroup_available_mib=None,cgroup_headroom_mib={})
    try:
        proc=Path("/proc/self")
        row=next(r for r in (proc/"cgroup").read_text().splitlines() if r.startswith("0::"))
        cgpath=Path(row[3:])
        if not cgpath.is_absolute() or ".." in cgpath.parts:return unknown
        # Pinned full hierarchy only. A subtree mount cannot prove ancestors
        # outside its visible mount; multiple candidates also stay unknown.
        mounts=[]
        for line in (proc/"mountinfo").read_text().splitlines():
            left, right=line.split(" - ",1)
            fields=left.split()
            if right.split()[0]=="cgroup2" and fields[3]=="/":
                mounts.append((_demangle(fields[4]),fields[2]))
        if len(mounts)!=1:return unknown
        root=Path(mounts[0][0])
        own=root.joinpath(*cgpath.parts[1:])
        if own.resolve()!=own or not own.is_relative_to(root):return unknown
        identity=[mounts[0],cgpath.as_posix(),os.readlink(proc/"ns/cgroup")]
        finite={}
        for path in (own,*own.parents):
            if not path.is_relative_to(root):break
            # Root has no configurable memory.max on ordinary cgroup v2.
            if path==root:
                if cgpath==Path("/"):
                    # A delegated namespace can hide a finite ancestor. Do
                    # not claim it unlimited just because root has no file.
                    return unknown
                break
            limit=(path/"memory.max").read_text().strip()
            inode=path.stat()
            identity.append((path.relative_to(root).as_posix(),inode.st_dev,inode.st_ino,limit))
            if limit=="max":continue
            n,m=int(limit),int((path/"memory.current").read_text().strip())
            if min(n,m)<0:return unknown
            key=hashlib.sha256(str(identity[-1][:3]).encode()).hexdigest()
            finite[key]=max(0,(n-m)//MIB)
        fingerprint=hashlib.sha256(json.dumps(identity,separators=(",",":")).encode()).hexdigest()
        return dict(cgroup_state="finite" if finite else "unlimited",cgroup_fingerprint=fingerprint,
                    cgroup_available_mib=min(finite.values()) if finite else None,
                    cgroup_headroom_mib=finite,
                    cgroup_events=pairs(own/"memory.events",{"high","max","oom","oom_kill"}),
                    cgroup_swap_current_mib=_optional_bytes(own/"memory.swap.current"))
    except (OSError,ValueError,IndexError,StopIteration):
        return unknown


def _optional_bytes(path):
    try:
        value=int(path.read_text().strip())
        return value//MIB if value>=0 else None
    except (OSError,ValueError):
        return None


def guest_sample():
    if sys.platform!="linux":
        raise RuntimeError("Guest capture requires Linux")
    proc=Path("/proc")
    keys=("MemTotal","MemAvailable","Cached","Buffers","SReclaimable","Shmem",
          "AnonPages","Slab","Dirty","Writeback","SwapTotal","SwapFree")
    info=pairs(proc/"meminfo",set(keys))
    if any(k not in info for k in keys[:2]) or info["MemAvailable"]>info["MemTotal"]:
        raise RuntimeError("Guest memory counters incomplete")
    vm=pairs(proc/"vmstat",{"pswpin","pswpout","pgmajfault","oom_kill"})
    psi={}
    try:
        for line in (proc/"pressure/memory").read_text().splitlines():
            kind,*items=line.split()
            psi[kind]={k:(int(v) if k=="total" else float(v))
                        for k,v in (item.split("=",1) for item in items)}
    except (ValueError,OSError):
        psi={}
    boot=str(uuid.UUID((proc/"sys/kernel/random/boot_id").read_text().strip()))
    return dict(boot_id=boot,available_mib=info["MemAvailable"]//1024,
                guest_meminfo_mib={k:info[k]//1024 for k in keys if k in info},
                vmstat=vm,psi=psi,**cgroup_view())


def capture(args):
    if not .5<=args.interval<=5 or not 1<=args.seconds<=120:
        raise ValueError("Capture bounds: 1–120 seconds, intervals .5–5 seconds")
    collect=windows_sample if args.side=="host" else guest_sample
    deadline=time.monotonic()+args.seconds
    first=time.monotonic()
    collector=uuid.uuid4().hex
    with args.out.open("x",encoding="utf-8",newline="\n") as stream:
        seq=0
        while True:
            started=time.monotonic()
            # Keep the midpoint and collection latency: these are samples,
            # not claims of simultaneous guest and Windows observation.
            before=time.time()
            values=collect()
            after=time.time()
            stop=time.monotonic()
            row=dict(schema="wsl-memory-observe/v1",side=args.side,seq=seq,
                     collector=collector,epoch=(before+after)/2,monotonic_s=(started+stop)/2-first,
                     collection_s=stop-started,**values)
            stream.write(json.dumps(row,allow_nan=False,separators=(",",":"))+"\n")
            stream.flush()
            seq+=1
            delay=min(args.interval,deadline-time.monotonic())
            if delay<=0:break
            time.sleep(delay)
            if time.monotonic()>=deadline:break
    return dict(status="OBSERVED_NOT_QUALIFIED",side=args.side,samples=seq)


def ndjson(path):
    if path.stat().st_size>32*MIB:raise ValueError("Trace exceeds offline analysis limit")
    return [json.loads(line) for line in path.read_text(encoding="utf-8-sig").splitlines() if line.strip()]


def load(path):
    if path.stat().st_size>8*MIB:raise ValueError("Evidence document exceeds analysis limit")
    return json.loads(path.read_text(encoding="utf-8-sig"))


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    commands=ap.add_subparsers(dest="cmd",required=True)
    c=commands.add_parser("capture")
    c.add_argument("side",choices=("host","guest"))
    c.add_argument("--out",required=True,type=Path)
    c.add_argument("--seconds",type=float,default=45)
    c.add_argument("--interval",type=float,default=1)
    c=commands.add_parser("host-summary")
    c.add_argument("trace",type=Path)
    c=commands.add_parser("calibrate")
    for name in ("host","guest","windows"):c.add_argument(name,type=Path)
    c=commands.add_parser("shadow")
    c.add_argument("input",type=Path)
    args=ap.parse_args()
    if args.cmd=="capture":output=capture(args)
    elif args.cmd=="host-summary":output=shadow.historical_host_summary(ndjson(args.trace))
    elif args.cmd=="calibrate":output=shadow.calibrate(ndjson(args.host),ndjson(args.guest),load(args.windows))
    else:output=shadow.compare(**load(args.input))
    print(json.dumps(output,allow_nan=False,indent=2,sort_keys=True))


if __name__=="__main__":
    main()
