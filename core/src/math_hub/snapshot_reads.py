"""Bounded raw SQLite row reuse within one query-only transaction."""
from contextlib import contextmanager
from contextvars import ContextVar
import sqlite3
import time

from .models import ConflictError


_deadline = ContextVar("queue_read_deadline", default=None)


class _Expired(Exception):
    pass


def check_budget():
    deadline = _deadline.get()
    if deadline is not None and time.monotonic() >= deadline:
        raise _Expired()


@contextmanager
def read_budget(conn, deadline=None):
    """Bound speculative work only. Remove the handler before a write or rollback."""
    if deadline is None:
        deadline = time.monotonic() + 35
        message = "QUEUE_READ_BUDGET: request a smaller page"
    else:
        message = "NEXT_PREPARE_BUDGET: no new assignment"

    def expired():
        return time.monotonic() >= deadline

    if expired():
        raise ConflictError(message)
    conn.set_progress_handler(expired, 2000)
    token = _deadline.set(deadline)
    try:
        yield
        if expired():
            raise ConflictError(message)
    except _Expired as exc:
        raise ConflictError(message) from exc
    except sqlite3.OperationalError as exc:
        if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT and expired():
            raise ConflictError(message) from exc
        raise
    finally:
        _deadline.reset(token)
        conn.set_progress_handler(None, 0)


# Only raw SQLite rows from a single read-only preparation or listing.
# Never cache trust decisions or carry rows into a retry or write transaction.
next_rows = ContextVar("next_rows", default=None)


@contextmanager
def read_scope(conn):
    token = next_rows.set((conn, {}, {}) if conn.in_transaction and
                           conn.execute("PRAGMA query_only").fetchone()[0] else None)
    try:
        yield
    finally:
        next_rows.reset(token)


def row(conn, sql, args):
    check_budget()
    scope = next_rows.get()
    if scope is None or scope[0] is not conn:
        return conn.execute(sql, args).fetchone()
    # Narrow repeated dependency reads have their own bounded cache so that
    # scanning many distinct artifacts cannot evict the shared graph.
    narrow = sql.startswith("SELECT version,content_hash,dependencies_json")
    rows = scope[2 if narrow else 1]
    key = (sql, args)
    if key not in rows:
        row = conn.execute(sql, args).fetchone()
        if row is not None and len(rows) < (2048 if narrow else 512) and sum(
            len(v) for v in row if isinstance(v, (str, bytes))
        ) <= (2048 if narrow else 16384):
            rows[key] = row
        return row
    return rows[key]


def tune_page_cache(conn):
    """Increase only the default connection-local SQLite cache."""
    if conn.execute("PRAGMA cache_size").fetchone()[0] == -2000:
        conn.execute("PRAGMA cache_size=-16384")
