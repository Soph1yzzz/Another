"""A low-load Another-Test-only watchdog pilot. Cannot launch Lean or mount."""
import argparse
import json
import os
from pathlib import Path
import queue
import re
import selectors
import subprocess
import sys
import tempfile
import threading
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
from wsl_memory_observe import guest_sample, windows_sample

INSTALLED = "/opt/another-test-phase1/core/scripts/another_test_guard_pilot.py"
MODES = ("observe","request-stop","missed-heartbeat")


def emit(event, **fields):
    print(json.dumps({"event":event,"epoch":time.time(),**fields},allow_nan=False),flush=True)


def stop_command(line, token):
    if line == "":return "transport_closed"
    if line in (f"STOP {token}\n",f"STOP {token}\r\n"):return "parent_stop"
    raise RuntimeError("Unrecognized pilot control command")


def guest(mode, token):
    if (sys.platform!="linux" or os.getuid()!=1000 or os.environ.get("WSL_DISTRO_NAME")!="Another-Test"
        or str(Path(__file__).resolve())!=INSTALLED or not re.fullmatch(r"[a-f0-9]{32}",token)):
        raise RuntimeError("Pilot must be the exact isolated Another-Test UID 1000 script")
    original=time.monotonic()
    path=None
    reason=None
    clean=False
    with selectors.DefaultSelector() as reader:
        reader.register(sys.stdin,selectors.EVENT_READ)
        with tempfile.TemporaryDirectory(prefix="another-test-watchdog-") as temp:
            path=Path(temp)
            (path/"pilot.owned").write_text(token)
            pages=bytearray(8*1024**2)
            for i in range(0,len(pages),4096):pages[i]=1
            n=0
            while time.monotonic()-original < 12:
                if mode!="missed-heartbeat" or n==0:
                    emit("guest",token=token,seq=n,monotonic_s=time.monotonic()-original,
                         test_owned_path=str(path),**guest_sample())
                    n+=1
                if reader.select(1):
                    reason=stop_command(sys.stdin.readline(),token)
                    break
            else:reason="natural_end"
        clean=bool(path is not None and not path.exists())
    emit("exit",token=token,reason=reason,cleanup=clean)
    if not clean:raise RuntimeError("Scratch cleanup not confirmed")


def safety(h):
    if h["physical_available_mib"]<4096 or h["commit_available_mib"]<4096:
        return "HOST_LOW_MEMORY"
    return None


def decision(mode, *, elapsed, since_heartbeat, guest_seen, host):
    low=safety(host)
    if low:return low
    if since_heartbeat>=3.5:return "GUEST_TELEMETRY_LOST"
    if mode=="request-stop" and guest_seen and elapsed>=2:return "DRILL_STOP"
    return None


def _pump(stream, messages):
    try:
        for line in stream:
            if len(line)>32768:
                messages.put(None)
                return
            messages.put(json.loads(line))
    except (OSError,ValueError):
        messages.put(None)


def host(mode, output):
    if os.name!="nt":
        raise RuntimeError("Pilot host must be Windows")
    initial=windows_sample()
    if min(initial["physical_available_mib"],initial["commit_available_mib"])<12288:
        raise RuntimeError("Initial host headroom below 12 GiB for the small pilot")
    token=uuid.uuid4().hex
    exe=Path(os.environ["SystemRoot"])/"System32"/"wsl.exe"
    cmd=[str(exe),"--distribution","Another-Test","--user","anotherprobe","--cd","/","--exec",
         "/usr/bin/timeout","--kill-after=2s","22s","/usr/bin/python3","-I","-B",
         INSTALLED,"guest",mode,token]
    with output.open("x",encoding="utf-8",newline="\n") as out:
        def record(event, **fields):
            out.write(json.dumps({"event":event,"epoch":time.time(),**fields},allow_nan=False)+"\n")
            out.flush()
        record("pilot_start",mode=mode,capture_only=True,**initial)
        child=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                               text=True,encoding="utf-8",bufsize=1)
        child.stdin.reconfigure(newline="\n")
        queue_=queue.Queue()
        threading.Thread(target=_pump,args=(child.stdout,queue_),daemon=True).start()
        start=time.monotonic()
        last=start
        seen=False
        reason=None
        exit_record=None
        try:
            while True:
                now=time.monotonic()
                if now-start>27:raise RuntimeError("Guest deadline exceeded")
                try:
                    msg=queue_.get(timeout=.25)
                except queue.Empty:
                    msg=False
                if msg is not False:
                    if (not isinstance(msg,dict) or msg.get("token")!=token
                        or msg.get("event") not in ("guest","exit")):
                        raise RuntimeError("Malformed guest telemetry")
                    record("guest_message",message=msg)
                    if msg["event"]=="exit":
                        exit_record=msg
                        break
                    seen=True;last=time.monotonic()
                if reason is None:
                    host_sample=windows_sample()
                    now=time.monotonic()
                    record("host_sample",**host_sample)
                    reason=decision(mode,elapsed=now-start,since_heartbeat=now-last,
                                    guest_seen=seen,host=host_sample)
                    if reason:
                        record("host_stop",reason=reason)
                        child.stdin.write(f"STOP {token}\n");child.stdin.flush()
                if child.poll() is not None:
                    # A queued exit record may be waiting after the last read.
                    try:
                        msg=queue_.get(timeout=.5)
                    except queue.Empty:
                        raise RuntimeError("Child exited without a cleanup acknowledgement") from None
                    if not isinstance(msg,dict) or msg.get("token")!=token or msg.get("event")!="exit":
                        raise RuntimeError("Child exit acknowledgement unverified")
                    exit_record=msg
                    record("guest_message",message=msg)
                    break
            code=child.wait(timeout=3)
            want_reason={"observe":None,"request-stop":"DRILL_STOP",
                         "missed-heartbeat":"GUEST_TELEMETRY_LOST"}[mode]
            wanted_exit="natural_end" if want_reason is None else "parent_stop"
            good=(code==0 and seen and reason==want_reason and exit_record.get("cleanup") is True
                  and exit_record.get("reason")==wanted_exit)
            record("pilot_end",status="PASS_PILOT_ONLY" if good else "INCOMPLETE",
                   os_exit=code,expected_stop=want_reason,actual_stop=reason,guest_cleanup=exit_record.get("cleanup"))
            if not good:raise RuntimeError("Pilot did not meet exact expected stop/cleanup state")
        finally:
            if child.poll() is None:
                # This closes only our private pipe; the named guest process
                # is also bounded by its own timeout. No distro-wide stop.
                try:child.stdin.close()
                except OSError:pass
                try:child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.terminate()
                    child.wait(timeout=3)
                    record("wrapper_terminated",guest_cleanup_verified=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="where",required=True)
    h=sub.add_parser("host");h.add_argument("mode",choices=MODES);h.add_argument("output",type=Path)
    g=sub.add_parser("guest");g.add_argument("mode",choices=MODES);g.add_argument("token")
    a=p.parse_args()
    if a.where=="host":host(a.mode,a.output)
    else:guest(a.mode,a.token)


if __name__=="__main__":
    main()
