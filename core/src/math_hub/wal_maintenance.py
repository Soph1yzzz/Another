"""Keep a transaction-free WAL connection for the serial verifier lifetime."""
from contextlib import contextmanager
import json
from pathlib import Path
import sqlite3
import threading
import time


def _record(path, event):
    try:
        directory = path.parent / "diagnostics" / "wal"
        from . import observe
        if directory == observe.ROOT/"wal":
            observe.submit("wal",event)
            return
        directory.mkdir(exist_ok=True, parents=True)
        output = directory / time.strftime("wal-%Y%m%d.jsonl")
        if not output.exists() or output.stat().st_size < 8 * 1024**2:
            with output.open("a", encoding="ascii") as stream:
                stream.write(json.dumps(event, separators=(",", ":")) + "\n")
    except Exception:
        pass


def _size(path):
    try:
        return Path(str(path) + "-wal").stat().st_size
    except OSError:
        return 0


def _checkpoint(conn, path):
    start = time.perf_counter()
    event = dict(at_ms=time.time_ns() // 1000000, operation="passive", wal_bytes=_size(path))
    try:
        busy, frames, copied = conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
        event.update(busy=busy, frames=frames, copied=copied, outstanding=max(0,frames-copied))
        return busy == 0 and frames == copied
    except sqlite3.Error as exc:
        event["error"] = type(exc).__name__
        return False
    finally:
        event["elapsed_ms"] = round(1000 * (time.perf_counter() - start), 3)
        _record(path, event)


def _maintain(conn, path, stop, interval, running=None):
    from .io_pressure import disk_busy, recent_io_pressure
    seen = None
    recycled_size = None
    deferred = 0
    while not stop.wait(interval):
        try:
            version = conn.execute("PRAGMA data_version").fetchone()[0]
            # PASSIVE does not shrink the file. A previously drained high
            # water mark is not a count of live frames. Defer only for a
            # bounded interval. New growth or an incomplete pass takes priority.
            size = _size(path)
            if (version != seen and ((running is not None and running.is_set()) or disk_busy())
                    and deferred < (18 if recent_io_pressure() else 12)
                    and (size < 4 * 1024**2 or size == recycled_size)):
                deferred += 1
                continue
            deferred = 0
            if version != seen:
                recycled_size = None
                if _checkpoint(conn, path):
                    seen = version
                    recycled_size = size
        except sqlite3.Error as exc:
            _record(path, dict(at_ms=time.time_ns() // 1000000, error=type(exc).__name__))


class _IdleWindow:
    """Wake the maintenance thread between substantive verifier stages."""

    def __init__(self, stop):
        self.running = threading.Event()
        self.wake = threading.Event()
        self.stop = stop
        self.started = 0.0

    def set(self):
        self.running.set()
        self.started = time.monotonic()

    def is_set(self):
        return self.running.is_set()

    def clear(self):
        self.running.clear()
        if time.monotonic() - self.started >= 5:
            self.wake.set()

    def wait(self, seconds):
        self.wake.wait(seconds)
        self.wake.clear()
        return self.stop.is_set()


@contextmanager
def keep_wal(db, interval=5.0):
    # No persistent read snapshot. Preserve SQLite auto-checkpoint and sync policy.
    path = Path(db.db_path).resolve()
    conn = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=0,
                           isolation_level=None, check_same_thread=False)
    stop = threading.Event()
    running = _IdleWindow(stop)
    thread = None
    try:
        if conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal":
            conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
            worker = threading.Thread(target=_maintain, args=(conn,path,running,interval,running),
                                      name="another-passive-checkpoint", daemon=True)
            worker.start()
            thread = worker
        yield running
    finally:
        stop.set()
        running.wake.set()
        if thread is not None:
            thread.join()
        started = time.perf_counter()
        conn.close()
        _record(path, dict(at_ms=time.time_ns() // 1000000, operation="keeper_closed",
                           elapsed_ms=round(1000*(time.perf_counter()-started),3)))
