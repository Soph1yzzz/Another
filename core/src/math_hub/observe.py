"""Best effort production telemetry. No decisions or user-supplied strings."""
from __future__ import annotations

import atexit
import hashlib
import json
import os
from pathlib import Path
import queue
import threading
import time
from contextlib import contextmanager

ROOT = Path(__file__).resolve().parents[2] / "data" / "diagnostics"
ENABLED = os.environ.get("ANOTHER_OBSERVE", "1") != "0"
# The original streams keep their locations. New traces share one bounded stream.
STREAMS = {"dispatch": ("tx", 32), "timing": ("tx", 48), "attempts": ("lean", 12),
           "wal": ("wal", 8), "resources": ("resources", 24), "trace": ("telemetry", 96)}
MIB = 1024**2
MAX_TOTAL = 2048 * MIB
LIMIT = 16384
_LOCK = threading.Lock()
_sink = None


def token(value):
    return hashlib.sha256(value.encode()).hexdigest()[:24]


@contextmanager
def _lease(root, channel="writer"):
    # Only the optional writer thread waits. Never hold a Hub DB transaction.
    with (root/(channel+".lock")).open("a+b") as f:
        if os.name == "nt":
            import msvcrt
            f.seek(0)
            for _ in range(100):
                try:
                    msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
                    break
                except OSError:
                    time.sleep(.005)
            else:
                raise OSError("diagnostic writer busy")
        yield


class Sink:
    def __init__(self,root):
        self.root=root
        self.session=f"{os.getpid()}-{time.time_ns()}"
        self.q=queue.Queue(512)
        # A stalled disk must not turn a burst of samples into a missing
        # dispatch result. This reserve is bounded and never blocks an RPC.
        self.terminals=queue.Queue(32)
        self.last_error = None
        self.failed_stream = None
        self.n=self.loss=self.errors=self.full=self.written=self.byte_count=0
        self.cpu_ns=self.queue_ns=self.max_delay_ms=0
        self.stop=threading.Event()
        self.thread=threading.Thread(target=self._run,name="another-observer",daemon=True)
        self.next_check=0
        self.remaining=0
        self.last_report=0
        self.metrics_dir=root/"telemetry"

    def submit(self,stream,row):
        start=time.perf_counter_ns()
        self.n+=1
        try:
            self.q.put_nowait((stream,dict(row),start))
        except queue.Full:
            if stream=="dispatch" and row.get("stage") in ("dispatch_returned","dispatch_raised"):
                try:
                    self.terminals.put_nowait((stream,dict(row),start))
                except queue.Full:
                    self.loss+=1
            else:
                self.loss+=1
        self.queue_ns+=time.perf_counter_ns()-start

    def _append(self,stream,row,tick):
        delay=(time.perf_counter_ns()-tick)//1000000
        self.max_delay_ms=max(delay,self.max_delay_ms)
        folder,cap=STREAMS[stream]
        base=self.root/folder
        base.mkdir(exist_ok=True)
        file=base/time.strftime(stream+"-%Y%m%d.jsonl")
        data=dict(row,obs_session=self.session,obs_seq=self.written+1,
                  obs_dropped=self.loss+self.errors+self.full,obs_lag_ms=delay)
        raw=(json.dumps(data,ensure_ascii=True,allow_nan=False,separators=(",",":"))+"\n").encode("ascii")
        if len(raw)>LIMIT:
            self.loss+=1
            return
        if time.monotonic()>=self.next_check:
            size=sum(p.stat().st_size for name in {v[0] for v in STREAMS.values()}
                     for p in (self.root/name).glob("*.jsonl"))
            self.remaining=max(0,MAX_TOTAL-size)
            self.next_check=time.monotonic()+30
        if len(raw)>self.remaining or (file.exists() and file.stat().st_size+len(raw)>cap*MIB):
            self.full+=1
            return
        with file.open("ab",buffering=0) as f:
            if f.write(raw)!=len(raw):
                raise OSError("incomplete diagnostic")
        self.remaining-=len(raw)
        self.written+=1
        self.byte_count+=len(raw)

    def _report(self):
        # Independent health snapshot can still report capped data streams.
        health=dict(session=self.session,at_ms=time.time_ns()//1000000,
                    attempted=self.n,written=self.written,bytes=self.byte_count,
                    queue_depth=self.q.qsize()+self.terminals.qsize(),lost=self.loss,errors=self.errors,
                    last_error=self.last_error,failed_stream=self.failed_stream,
                    capped=self.full,writer_cpu_ms=self.cpu_ns//1000000,
                    submit_us=self.queue_ns//1000,max_delay_ms=self.max_delay_ms)
        name=self.metrics_dir/("health-"+str(os.getpid()%256)+".json")
        # A bounded set of advisory slots, not audit evidence. Session disambiguates PID reuse.
        tmp=name.with_suffix(".tmp")
        tmp.write_text(json.dumps(health),encoding="ascii")
        os.replace(tmp,name)
        self.last_report=time.monotonic()

    def _run(self):
        while not self.stop.is_set() or not self.q.empty() or not self.terminals.empty():
            source = self.q if self.terminals.empty() else self.terminals
            try:
                item=source.get(timeout=.4)
            except queue.Empty:
                if time.monotonic()-self.last_report<30:
                    continue
                item=None
            started=time.thread_time_ns()
            channel = "health"
            try:
                self.metrics_dir.mkdir(parents=True,exist_ok=True)
                if item is not None:
                    channel = item[0]
                    if channel not in STREAMS:
                        raise ValueError("unknown stream")
                    with _lease(self.metrics_dir, channel):
                        self._append(*item)
                if time.monotonic()-self.last_report>=30:
                    channel = "health"
                    with _lease(self.metrics_dir):
                        self._report()
            except Exception as exc:
                self.errors+=1
                self.failed_stream = channel if channel in STREAMS else "health"
                self.last_error = ("busy" if isinstance(exc, OSError) and exc.args == ("diagnostic writer busy",)
                                   else "filesystem" if isinstance(exc, OSError) else "encoding")
            finally:
                self.cpu_ns+=time.thread_time_ns()-started
                if item is not None:
                    source.task_done()
        try:
            with _lease(self.metrics_dir):
                self._report()
        except Exception:
            pass

    def close(self):
        self.stop.set()
        self.thread.join(.8)


def submit(stream,row):
    global _sink
    if not ENABLED:
        return
    try:
        if _sink is None:
            with _LOCK:
                if _sink is None:
                    instance=Sink(ROOT)
                    instance.thread.start()
                    atexit.register(instance.close)
                    _sink=instance
        _sink.submit(stream,row)
    except Exception:
        pass


def active(db):
    return ENABLED and db.db_path.absolute()==ROOT.parent/"research_hub.db"


def trace(event,**values):
    submit("trace",dict(event=event,at_ms=time.time_ns()//1000000,pid=os.getpid(),**values))
