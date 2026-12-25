"""No privileged operations. Hold a shared read lock while a local job is pending."""
from contextlib import contextmanager
from pathlib import Path
import fcntl
import os
import stat
import time

ROOT = Path("/run/another-cooling-trial")
SWITCH = Path("/sys/module/macsmc_hwmon/parameters/fan_control")
TURBO = Path("/sys/devices/system/cpu/intel_pstate/no_turbo")


def current():
    try:
        p=ROOT/"active"
        s=p.lstat()
        return (s.st_uid==0 and stat.S_ISREG(s.st_mode) and not s.st_mode & 0o022
                and 0<=time.time()-s.st_mtime<3 and not (ROOT/"hold").exists()
                and SWITCH.read_text().strip()=="Y" and TURBO.read_text().strip()=="1")
    except OSError:
        return False


def available():
    try:
        meta=ROOT.stat()
        if meta.st_uid!=0 or meta.st_mode & 0o022:
            raise PermissionError
        state=(ROOT/"status").read_text().strip()
        return (state in {"IDLE","FULL","ARMING"} and not (ROOT/"hold").exists()
                and (ROOT/"demand").is_file())
    except FileNotFoundError:
        return False


@contextmanager
def hold(seconds):
    try:
        request=(ROOT/"demand").open("rb") if available() else None
    except FileNotFoundError:
        request=None
    if request is None:
        yield False
        return
    with request:
        if os.fstat(request.fileno()).st_uid!=0:
            raise PermissionError
        fcntl.flock(request,fcntl.LOCK_SH)
        end=time.monotonic()+seconds
        while True:
            if (ROOT/"hold").exists():
                raise RuntimeError("Local inspection required")
            if current() and not (ROOT/"ramping").exists():
                try:
                    lease=(ROOT/"active").open("rb")
                except FileNotFoundError:
                    continue
                with lease:
                    try:
                        fcntl.flock(lease,fcntl.LOCK_SH|fcntl.LOCK_NB)
                        good=os.path.samestat((ROOT/"active").stat(),os.fstat(lease.fileno()))
                    except (FileNotFoundError,BlockingIOError):
                        good=False
                    if good and current() and not (ROOT/"ramping").exists():
                        yield True
                        return
            if time.monotonic()>=end:
                yield False
                return
            time.sleep(.15)
