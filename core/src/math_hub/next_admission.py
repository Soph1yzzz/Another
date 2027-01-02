"""One heavy Next per local database. All participants use the same managed directory."""
from contextlib import contextmanager
import errno
import os
import sqlite3
import stat
import time

from .models import ConflictError


class NeedSlot(Exception):
    """Unwind a speculative read before waiting for admission."""


def _check(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise OSError("Invalid Next lock")


def _try_lock(fd):
    if os.name == "nt":
        import msvcrt
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def version_hint(idle):
    # Optional early yield only. Never replace the writer's own fence.
    if idle is not None:
        try:
            return idle.execute("PRAGMA data_version").fetchone()[0]
        except sqlite3.OperationalError:
            return None


@contextmanager
def slot(db, deadline):
    # Never unlink, truncate, steal by age or inherit the descriptor.
    fd = None
    idle = None
    try:
        try:
            path = db.db_path.resolve(strict=True)
            _check(path.stat())
            lock = path.with_name(path.name + ".next.lock")
            try:
                _check(lock.lstat())
            except FileNotFoundError:
                pass
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
            fd = os.open(lock, flags, 0o600)
            _check(os.fstat(fd))
            # Keep WAL open across the short, independently fenced page writes.
            # No transaction, no pinned snapshot and no maintenance thread.
            from .tx_observe import next_progress
            try:
                idle = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True,
                                       isolation_level=None, timeout=0)
                idle.execute("PRAGMA data_version").fetchall()
                next_progress(idle=True)
            except sqlite3.OperationalError:
                # Optional only. Actual reads, writes and checks still run as usual.
                next_progress(idle=False)
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise ConflictError("NEXT_ADMISSION_BUDGET: no new assignment")
                try:
                    _try_lock(fd)
                    break
                except OSError as exc:
                    if exc.errno not in (errno.EACCES, errno.EAGAIN):
                        raise
                    time.sleep(min(0.02, left))
            current = lock.lstat()
            _check(current)
            if not os.path.samestat(current, os.fstat(fd)):
                raise OSError("Next lock replaced")
        except OSError as exc:
            raise ConflictError("NEXT_ADMISSION_UNAVAILABLE: no new assignment") from exc
        yield idle
    finally:
        try:
            if fd is not None:
                os.close(fd)
        finally:
            if idle is not None:
                idle.close()
