"""Local demand-controlled cooling for the qualified T2 node. No network interface."""
import fcntl
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import node_thermal_trial as hw
sys.path.pop(0)

ROOT = hw.ROOT
ACTIVE = ROOT / "active"
STATUS = ROOT / "status"
HOLD = ROOT / "hold"
PENDING = hw.PENDING
GUARD = ROOT / "guarded"
stopping = False


def request_stop(*_):
    global stopping
    stopping=True


def restrict(path):
    path.chmod(0o400)
    subprocess.run(["/usr/bin/setfacl","-m","u:another:r--,u:another-runner:r--",str(path)],
                   check=True,timeout=3)


# Require a continuous run of good feedback before publishing a lease.
# Once published, even a single below-limit reading aborts the cycle.
STABLE_SECONDS = 2.0
GRACE = 6.0
RAMP_LIMIT = 30.0


def notify(message):
    address = os.environ.get("NOTIFY_SOCKET")
    if address:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(message.encode("ascii"), address)


def publish(state):
    tmp = ROOT / "status.new"
    tmp.write_text(state)
    tmp.chmod(0o644)
    tmp.replace(STATUS)


def idle(fd):
    try:
        fcntl.flock(fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    fcntl.flock(fd,fcntl.LOCK_UN)
    return True


def check(temp, count, pair, *, full):
    if (hw.read(hw.AC)!=1 or hw.read(hw.COUNTER)!=count or
            not 0 < hw.read(temp)<85000 or hw.read(hw.TURBO)!=1 or
            hw.SWITCH.read_text().strip()!="Y"):
        raise RuntimeError("Unsafe power or thermal state")
    ready=True
    feedback=[]
    for target,rpm,high,low in pair:
        speed=hw.read(rpm)
        requested=hw.read(target)
        if not (0<=requested<=high and .9*low<=speed<=1.08*high):
            raise RuntimeError(f"Invalid fan feedback: target={requested}, rpm={speed}, max={high}")
        # SMC reads may still reflect the previous target during acceleration.
        # No active lease exists until both feedback channels have converged.
        feedback.append((requested,speed,high))
        ready &= requested==high and speed>=.94*high
    if full and not ready:
        raise RuntimeError(f"Cooling fell below limit (target,rpm,max): {feedback}")
    return ready


def reserve():
    PENDING.mkdir(mode=0o700)
    hw.sync_parent()
    GUARD.touch(mode=0o600,exist_ok=False)


def release():
    GUARD.unlink()
    PENDING.rmdir()
    hw.sync_parent()


def fault():
    HOLD.touch(mode=0o600,exist_ok=True)
    publish("HOLD")
    if not PENDING.exists():
        PENDING.mkdir(mode=0o700)
        hw.sync_parent()


def automatic():
    if (hw.SWITCH.read_text().strip()!="N" or hw.read(hw.TURBO)!=0
            or not hw.released(hw.fans())):
        raise RuntimeError("Check fan control and original Turbo setting")


def cycle(demand, count):
    pair=hw.fans()
    if len(pair)!=2 or any(not 0<low<high<=20000 for _,_,high,low in pair):
        raise RuntimeError("Unexpected fan configuration")
    chip=hw.device("coretemp")
    label,=[p for p in chip.glob("temp*_label") if p.read_text().strip()=="Package id 0"]
    temp=label.with_name(label.name.replace("_label","_input"))
    automatic()
    if (hw.read(hw.AC)!=1 or hw.read(hw.COUNTER)!=count or not 0<hw.read(temp)<85000
            or any(not .9*low<=hw.read(rpm)<=1.08*high for _,rpm,high,low in pair)):
        raise RuntimeError("Preflight refused")
    publish("ARMING")
    hw.RAMP.touch(exist_ok=False)
    reserve()
    clean=False
    try:
        hw.TURBO.write_text("1")
        hw.SWITCH.write_text("Y")
        for target,_,high,_ in pair:
            target.write_text(str(high))
        start=last=time.monotonic()
        full=False
        stable_since=None
        while True:
            notify("WATCHDOG=1")
            now=time.monotonic()
            if not full and now-start>RAMP_LIMIT:
                raise RuntimeError("Fan ramp timeout")
            ready = check(temp,count,pair,full=full)
            if not ready:
                stable_since=None
            elif stable_since is None:
                stable_since=time.monotonic()
            if ready and (full or now-stable_since>=STABLE_SECONDS):
                if not full:
                    with ACTIVE.open("x") as f:
                        f.write(str(count))
                    restrict(ACTIVE)
                    hw.RAMP.unlink()
                    publish("FULL")
                    full=True
                    last=now
                os.utime(ACTIVE)
                if not idle(demand):
                    last=now
                elif stopping or now-last>=GRACE:
                    hw.RAMP.touch(exist_ok=False)
                    if not idle(demand) or not hw.idle_for_stop(ACTIVE):
                        hw.RAMP.unlink()
                        last=now
                    else:
                        clean=True
                        break
            if stopping:
                if not full and idle(demand):
                    clean=True
                    break
                raise RuntimeError("Shutdown with work still pending")
            time.sleep(.2)
    finally:
        if not clean:
            fault()
        else:
            publish("RESTORING")
        hw.restore()
    release()
    hw.RAMP.unlink()
    publish("IDLE")


def run():
    if PENDING.exists() or HOLD.exists() or GUARD.exists():
        raise RuntimeError("Inspect prior shutdown before rearming")
    automatic()
    count=hw.read(hw.COUNTER)
    if count<0:
        raise ValueError
    request=ROOT/"demand"
    request.touch(mode=0o400,exist_ok=False)
    restrict(request)
    publish("IDLE")
    notify("READY=1")
    with request.open("rb") as file:
        while not stopping:
            notify("WATCHDOG=1")
            if idle(file):
                time.sleep(.35)
                continue
            try:
                cycle(file,count)
            except BaseException:
                fault()
                raise


def reset():
    # Called independently by systemd, including on abnormal process death.
    if GUARD.exists() or ACTIVE.exists() or (ROOT/"draining").exists():
        try:
            hw.restore()
        finally:
            fault()


if __name__=="__main__":
    if not sys.flags.isolated or sys.flags.optimize or os.geteuid()!=0:
        raise PermissionError
    if sys.argv[1:]==["reset"]:
        reset()
    elif sys.argv[1:]==["run"]:
        signal.signal(signal.SIGTERM,request_stop)
        run()
    else:
        raise ValueError
