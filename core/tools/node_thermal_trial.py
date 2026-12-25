"""Bounded, administrator-started cooling trial. Never invoked from a research job.

Run once from a verified local package with Python -I -B. No installation,
system configuration edits, network listener, shell commands or stored secrets.
"""
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time

ROOT = Path("/run/another-cooling-trial")
PENDING = Path("/var/lib/another-cooling-pending")
CONTROL = ROOT / "request"
RAMP = ROOT / "ramping"
UNIT = "another-cooling-trial"
SWITCH = Path("/sys/module/macsmc_hwmon/parameters/fan_control")
TURBO = Path("/sys/devices/system/cpu/intel_pstate/no_turbo")
COUNTER = Path("/sys/devices/system/cpu/cpu0/thermal_throttle/package_throttle_count")
AC = Path("/sys/class/power_supply/macsmc-ac/online")


def read(path):
    return int(path.read_text().strip())


def device(name):
    (item,) = [p.parent for p in Path("/sys/class/hwmon").glob("*/name")
               if p.read_text().strip() == name]
    return item


def fans():
    chip = device("macsmc_hwmon")
    return [(chip/f"fan{i}_target",chip/f"fan{i}_input",
             read(chip/f"fan{i}_max"),read(chip/f"fan{i}_min")) for i in (1,2)]


def withdraw():
    # Revoke new starts, then wait for both the cgroup and its launcher. On
    # timeout retain manual cooling. The stop hook can inspect the same inode.
    active, draining = ROOT/"active", ROOT/"draining"
    if active.exists():
        active.replace(draining)
    if not draining.exists():
        return
    import fcntl
    deadline = time.monotonic() + 5
    with draining.open("rb") as file:
        while True:
            try:
                fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise RuntimeError("Compute stop unconfirmed")
                time.sleep(.1)
    draining.unlink()


def released(pair):
    # The module's control switch gates writes, not the SMC's actual state.
    # A target still pinned at maximum is ambiguous, so require inspection.
    for target,rpm,high,low in pair:
        requested=read(target)
        if not (0 < low <= requested < high <= 20000
                and .9*requested <= read(rpm) <= 1.08*high):
            return False
    return len(pair)==2


def emergency(pair):
    # Use the saved limits if available. A failed sensor on one channel
    # must not prevent an independent request on the other channel.
    if pair:
        channels=[(target,maximum) for target,_,maximum,_ in pair]
    else:
        chip=device("macsmc_hwmon")
        channels=[(chip/f"fan{i}_target",chip/f"fan{i}_max") for i in (1,2)]
    for target,limit in channels:
        try:
            maximum=limit if type(limit) is int else read(limit)
            if 0 < maximum <= 20000:
                target.write_text(str(maximum))
        except (OSError,ValueError):
            continue


def restore():
    # Restore while Turbo is still disabled. If automatic control cannot be
    # confirmed, retain maximum cooling and leave Turbo disabled.
    pair=None
    try:
        withdraw()
        TURBO.write_text("1")
        # N only gates writes. Even after an unexpected switch reset,
        # explicitly release both targets before restoring Turbo.
        if SWITCH.read_text().strip()!="Y":
            SWITCH.write_text("Y")
        if SWITCH.read_text().strip()!="Y" or read(TURBO)!=1:
            raise RuntimeError("Cannot release fans safely")
        pair=fans()
        if len(pair)!=2:
            raise RuntimeError("Require two fans")
        for target,_,_,_ in pair:
            target.write_text("0")
        for _ in range(20):
            if released(pair):
                break
            time.sleep(.1)
        else:
            raise RuntimeError("Fan release readback failed")
        SWITCH.write_text("N")
        if SWITCH.read_text().strip() != "N" or not released(pair):
            raise RuntimeError("Automatic cooling not confirmed")
        TURBO.write_text("0")
        if read(TURBO)!=0 or SWITCH.read_text().strip()!="N" or not released(pair):
            raise RuntimeError("Inspect hardware locally")
    except BaseException:
        # A stuck launcher must not suppress either emergency action.
        try:
            TURBO.write_text("1")
        except OSError:
            pass
        try:
            SWITCH.write_text("Y")
        except OSError:
            pass
        emergency(pair)
        raise


def idle_for_stop(active):
    # Only a clean operator stop may wait. Faults always revoke immediately.
    import fcntl
    with active.open("rb") as lease:
        try:
            fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return True


def run():
    chip = device("coretemp")
    (label,) = [p for p in chip.glob("temp*_label") if p.read_text().strip()=="Package id 0"]
    temp = label.with_name(label.name.replace("_label","_input"))
    start = time.monotonic()
    before = read(COUNTER)
    mode = None
    stamp = start
    closing = None
    with CONTROL.open("rb",buffering=0) as file:
        while time.monotonic()-start<4100:
            now = time.monotonic()
            ac, count, temperature = read(AC), read(COUNTER), read(temp)
            if ac != 1 or count != before or not 0 < temperature < 85000:
                print("Safety stop", ac, count-before, temperature, file=sys.stderr, flush=True)
                return False
            # Only the authenticated operator may request the two preset states.
            data = os.pread(file.fileno(),32,0)
            age = time.time() - os.fstat(file.fileno()).st_mtime
            ended=False
            if data==b"end" or closing is not None:
                if mode is None:
                    return True
                if closing is None:
                    if RAMP.exists():
                        return False
                    closing=now
                    RAMP.touch(mode=0o400,exist_ok=False)
                if now-closing>=72:
                    return False
                ended=idle_for_stop(active)
            elif data in (b"off",b"on") and 0 <= age < 45:
                stamp = now - age
                if mode is None:
                    if not RAMP.exists():
                        raise RuntimeError("Missing initial admission barrier")
                    TURBO.write_text("1")
                    SWITCH.write_text("Y")
                    for target,_,maximum,minimum in fans():
                        if not 0 < minimum < maximum <= 20000:
                            raise ValueError
                        target.write_text(str(maximum))
                    ramp = now
                if mode != data:
                    if mode is not None:
                        RAMP.touch(mode=0o400,exist_ok=True)
                        withdraw()
                    if data==b"on" and any(read(rpm)<.94*maximum for _,rpm,maximum,_ in fans()):
                        return False
                    TURBO.write_text("0" if data==b"on" else "1")
                    mode = data
            elif now-stamp > (50 if mode else 600):
                print("Controller timeout",file=sys.stderr,flush=True)
                return False
            if mode and (read(TURBO)!=int(mode==b"off") or SWITCH.read_text().strip()!="Y"
                    or any(read(rpm)>1.08*maximum or ((closing is not None or not RAMP.exists() or now-ramp>30)
                           and (read(target)!=maximum or read(rpm)<.94*maximum))
                           for target,rpm,maximum,_ in fans())):
                print("Cooling mismatch",read(TURBO),SWITCH.read_text().strip(),
                      [(read(t),read(r),m) for t,r,m,_ in fans()],file=sys.stderr,flush=True)
                return False
            if ended:
                return True
            if mode and closing is None and RAMP.exists() and all(read(rpm)>=.94*maximum and read(target)==maximum
                                              for target,rpm,maximum,_ in fans()):
                active = ROOT / "active"
                with active.open("x") as lease:
                    lease.write(str(before))
                active.chmod(0o644)
                RAMP.unlink()
            if mode and (closing is not None or not RAMP.exists()):
                os.utime(active)
            time.sleep(.2)


def supervised():
    # A clean completion is the only route that removes the safety latch.
    # It is created before touching the hardware, so even SIGKILL leaves it.
    ramp=ROOT/"ramping"
    ramp.touch(mode=0o600,exist_ok=False)
    latch=ROOT/"guarded"
    latch.touch(mode=0o600,exist_ok=False)
    clean=False
    try:
        restore()
        clean=run()
    finally:
        if not ramp.exists():
            ramp.touch(mode=0o600,exist_ok=False)
        if not clean:
            latch.replace(ROOT/"hold")
        restore()
    if clean:
        latch.replace(ROOT/"clean")


def sync_parent():
    fd=os.open(PENDING.parent,os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def finish():
    if (ROOT/"hold").exists() or not (ROOT/"clean").exists():
        return
    (ROOT/"clean").unlink()
    ROOT.rmdir()
    PENDING.rmdir()
    sync_parent()


def start(source, uid):
    if (uid<=0 or ROOT.exists() or SWITCH.read_text().strip()!="N" or read(TURBO)!=0 or read(AC)!=1):
        raise RuntimeError("Require automatic fans, AC and original Turbo setting")
    # Do not touch hardware before systemd installs the stop hook.
    # An interrupted trial must still block automatic work after /run is lost.
    # Only the stop hook removes this directory after a verified clean exit.
    import fcntl
    with SWITCH.open("rb") as gate:
        # The endpoint holds a shared lock for the entire attempt, including
        # preflight and cgroup teardown. Refuse to change mode if it is busy.
        fcntl.flock(gate,fcntl.LOCK_EX | fcntl.LOCK_NB)
        PENDING.mkdir(mode=0o700)
        sync_parent()
    ROOT.mkdir(mode=0o711)
    ROOT.chmod(0o711)
    script=ROOT/"guard.py"
    with script.open("xb") as f:
        f.write(source)
    script.chmod(0o500)
    CONTROL.touch(mode=0o600,exist_ok=False)
    os.chown(CONTROL,uid,-1)
    subprocess.run(["/usr/bin/systemd-run","--collect","--service-type=exec","--unit="+UNIT,
                    "-p","RuntimeMaxSec=4200","-p","TimeoutStopSec=10",
                    "-p","ExecStopPost=/usr/bin/python3 -I -B "+str(script)+" reset",
                    "/usr/bin/python3","-I","-B",str(script),"guard"],check=True)


def main():
    if os.geteuid()!=0 or not sys.flags.isolated or sys.flags.optimize:
        raise PermissionError
    if sys.argv[1]=="start":
        source=Path(__file__).read_bytes()
        if os.stat(__file__).st_uid!=0 or stat.S_IMODE(os.stat(__file__).st_mode)&0o022:
            raise PermissionError
        start(source,int(os.environ["SUDO_UID"]))
    elif sys.argv[1]=="guard":
        signal.signal(signal.SIGTERM,lambda *_:sys.exit(1))
        supervised()
    elif sys.argv[1]=="reset":
        if (ROOT/"guarded").exists():
            (ROOT/"guarded").replace(ROOT/"hold")
        try:
            restore()
        except BaseException:
            (ROOT/"hold").touch(mode=0o400,exist_ok=True)
            raise
        RAMP.unlink(missing_ok=True)
        CONTROL.unlink()
        (ROOT/"guard.py").unlink()
        finish()
    else:
        raise ValueError


if __name__=="__main__":
    main()
