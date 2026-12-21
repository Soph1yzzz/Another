"""Linux host-local RAM reservations; flock lifetime follows the sandbox."""
import os
import stat
import time
from pathlib import Path
from memory_budget import validate_memory_tier, linux_available_mb, CACHE_ADVICE_COOLDOWN_SECONDS


def _open(path):
    fd=os.open(path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1:
            raise OSError('Unsafe verifier reservation file')
        os.fchmod(fd,0o600)
        return fd
    except BaseException:
        os.close(fd); raise


def _acquire_coordinator(fd):
    import fcntl
    deadline=time.monotonic()+1.0
    while True:
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            remaining=deadline-time.monotonic()
            if remaining<=0: return False
            time.sleep(min(0.01,remaining))


def reserve_maintenance(home):
    """Exclusive lightweight maintenance: both slots, no Lean RAM reservation."""
    import fcntl
    home=Path(home)
    coord=_open(home/'.another-verifier-reservation-coordinator.lock')
    leases=[]
    success=False
    try:
        if not _acquire_coordinator(coord): return None
        for index in range(2):
            fd=_open(home/('.another-verifier-reservation-%d.lock'%index))
            leases.append(fd)
            try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError: return None
        success=True
        return leases
    finally:
        if not success:
            for fd in leases: os.close(fd)
        os.close(coord)


def begin_cache_advice(home,seconds=CACHE_ADVICE_COOLDOWN_SECONDS):
    """Call only while holding both maintenance slots. Shared across processes."""
    fd=_open(Path(home)/'.another-verifier-cache-advice-cooldown')
    try:
        now=time.monotonic()
        raw=os.read(fd,100)
        try: last=float(raw) if raw else None
        except ValueError: last=None
        # The monotonic clock resets across reboot; a future stamp is expired.
        if last is not None and 0<=now-last<seconds: return False
        payload=str(now).encode('ascii')
        os.lseek(fd,0,os.SEEK_SET)
        os.ftruncate(fd,0)
        if os.write(fd,payload)!=len(payload): raise OSError('Short cache cooldown write')
        return True
    finally: os.close(fd)


def reserve(home,memory_mb,max_parallel=1,available_fn=linux_available_mb):
    import fcntl
    validate_memory_tier(memory_mb)
    if type(max_parallel) is not int or max_parallel not in (1,2): raise ValueError('Parallel limit must be 1 or 2')
    if memory_mb==16384: max_parallel=1
    # One coordinator serializes measurement and publication across databases.
    # Each live lease is owned by its separate flock, inherited by timeout.
    home=Path(home)
    coord=_open(home/'.another-verifier-reservation-coordinator.lock')
    free=[]; active=[]; selected=None
    try:
        if not _acquire_coordinator(coord): return None
        for index in range(2):
            fd=_open(home/('.another-verifier-reservation-%d.lock'%index))
            try:
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:
                try:
                    tier,exclusive=map(int,os.read(fd,100).decode('ascii').split())
                    validate_memory_tier(tier)
                    if exclusive not in (0,1): return None
                    active.append((tier,exclusive))
                except (ValueError,UnicodeError): return None
                finally: os.close(fd)
            except BaseException:
                os.close(fd); raise
            else: free.append(fd)
        if not free or len(active)>=max_parallel or any(exclusive for _,exclusive in active): return None
        available=available_fn()
        # Conservatively count even already materialized RSS again. Never rely
        # on swap or speculative future reclamation. Include watchdog tolerance.
        required=1024+memory_mb+512+sum(tier+512 for tier,_ in active)
        if available is None or available<required: return None
        fd=free[0]
        payload=f'{memory_mb} {int(max_parallel==1)}'.encode('ascii')
        os.ftruncate(fd,0); os.lseek(fd,0,os.SEEK_SET)
        if os.write(fd,payload)!=len(payload): raise OSError('Short reservation write')
        selected=fd
        return selected
    finally:
        for fd in free:
            if fd!=selected: os.close(fd)
        os.close(coord)
