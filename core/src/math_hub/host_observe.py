"""Windows process counters. No argv, process paths or user-defined names."""
import ctypes as ct
from ctypes import wintypes as wt
import os
import time

U64 = ct.c_ulonglong
SIZE = ct.c_size_t


class Entry(ct.Structure):
    _fields_ = [(k,wt.DWORD) for k in ("size","usage","pid")] + [
        ("heap",SIZE),("module",wt.DWORD),("threads",wt.DWORD),("parent",wt.DWORD),
        ("priority",wt.LONG),("flags",wt.DWORD),("image",wt.WCHAR*260)]


class Memory(ct.Structure):
    _fields_ = [("size",wt.DWORD),("faults",wt.DWORD)] + [
        (k,SIZE) for k in ("peak","ws","pp","p","np","n","page","max_page")]


def _family(image):
    text=image.lower()
    if text.startswith("racenet"):
        return "racenet"
    return {"vmmemwsl":"wsl","vmmem":"wsl","python.exe":"python",
            "pythonw.exe":"python","node.exe":"node","system":"system",
            "msmpeng.exe":"defender","wslhost.exe":"wslhost"}.get(text,"other")


def processes():
    kernel=ct.WinDLL("kernel32")
    ps=ct.WinDLL("psapi")
    kernel.CreateToolhelp32Snapshot.restype=wt.HANDLE
    kernel.OpenProcess.restype=wt.HANDLE
    h=kernel.CreateToolhelp32Snapshot(2,0)
    if not h or h==ct.c_void_p(-1).value:
        raise OSError("Process snapshot unavailable")
    try:
        ent=Entry()
        ent.size=ct.sizeof(ent)
        ok=kernel.Process32FirstW(wt.HANDLE(h),ct.byref(ent))
        if not ok:
            raise OSError("Cannot enumerate processes")
        while ok:
            pid=ent.pid
            proc=kernel.OpenProcess(0x1000,False,pid)
            if proc:
                handle=wt.HANDLE(proc)
                try:
                    stamp,b,c,u=U64(),U64(),U64(),U64()
                    mem=Memory()
                    mem.size=ct.sizeof(mem)
                    counts=(U64*6)()
                    if (kernel.GetProcessTimes(handle,ct.byref(stamp),ct.byref(b),ct.byref(c),ct.byref(u))
                        and kernel.GetProcessIoCounters(handle,ct.byref(counts))
                        and ps.GetProcessMemoryInfo(handle,ct.byref(mem),mem.size)):
                        yield ((pid,stamp.value),(_family(ent.image),mem.ws,mem.faults,
                            counts[3],counts[4],(c.value+u.value)//10000))
                    else:
                        yield None
                finally:
                    kernel.CloseHandle(handle)
            else:
                yield None
            ok=kernel.Process32NextW(wt.HANDLE(h),ct.byref(ent))
    finally:
        kernel.CloseHandle(wt.HANDLE(h))


class Sampler:
    def __init__(self):
        self.previous={}
        self.last=None

    def sample(self):
        start=time.perf_counter()
        cpu=time.thread_time_ns()
        current={}
        inaccessible=0
        for item in processes():
            if item is None:
                inaccessible+=1
            else:
                current[item[0]]=item[1]
        rows=[]
        for key,stats in current.items():
            pid=key[0]
            previous=self.previous.get(key)
            deltas=[max(0,a-b) for a,b in zip(stats[2:],previous[2:])] if previous else [None]*4
            rows.append(dict(pid=pid,group=stats[0],ws_kib=stats[1]//1024,
                faults=deltas[0],read_bytes=deltas[1],write_bytes=deltas[2],cpu_ms=deltas[3]))
        picks={}
        for field,n in (("read_bytes",6),("write_bytes",6),("ws_kib",5),("faults",4)):
            for r in sorted(rows,key=lambda r:r[field] or 0,reverse=True)[:n]:
                if r[field]:
                    picks[r["pid"]]=r
        for r in rows:
            if r["pid"]==os.getpid() or r["group"] in ("wsl","racenet"):
                picks[r["pid"]]=r
        elapsed=round((start-self.last)*1000) if self.last else None
        self.last=start
        self.previous=current
        return dict(interval_ms=elapsed,processes=len(current),denied=inaccessible,
            top=list(picks.values())[:32],truncated=max(len(picks)-32,0),
            sample_cpu_us=(time.thread_time_ns()-cpu)//1000,
            sample_us=round((time.perf_counter()-start)*1000000))
