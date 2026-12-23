"""Bounded raw SQLite row reuse within one query-only transaction."""
from contextlib import contextmanager
from contextvars import ContextVar
import sqlite3
import sys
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
    token = next_rows.set((conn, {}, {}, [0]) if conn.in_transaction and
                           conn.execute("PRAGMA query_only").fetchone()[0] else None)
    try:
        yield
    finally:
        next_rows.reset(token)


def _remember(scope, rows, key, result):
    # Bound both dictionary growth and retained payload (including large
    # Unicode strings). Misses are scoped to this query-only snapshot too.
    if len(rows) >= 16384:
        return
    size = sum(map(sys.getsizeof, key[1])) + 256
    if result is not None:
        size += sum(map(sys.getsizeof, result))
    # Keep room for repeated narrow provenance lookups late in large scans.
    limit = (20 if size > 4096 else 24) * 1024 ** 2
    if size <= 65536 and scope[3][0] + size <= limit:
        scope[3][0] += size
        rows[key] = result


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
        _remember(scope, rows, key, row)
        return row
    return rows[key]


def rows(conn, sql, args):
    """Reuse raw, complete row sets only during a pinned query-only read."""
    check_budget()
    scope = next_rows.get()
    if scope is None or scope[0] is not conn:
        return conn.execute(sql,args).fetchall()
    key = ("many",sql,args)
    cache = scope[1]
    if key in cache:
        return cache[key]
    result = tuple(conn.execute(sql,args))
    if len(result)<=64 and len(cache)<16384:
        size = 320 + sum(map(sys.getsizeof,args))
        size += sum(128 + sum(map(sys.getsizeof,r)) for r in result)
        if size<=32768 and scope[3][0]+size <= (20 if size>4096 else 24)*1024**2:
            scope[3][0]+=size
            cache[key]=result
    return result


def tune_page_cache(conn):
    """Increase only the default connection-local SQLite cache."""
    if conn.execute("PRAGMA cache_size").fetchone()[0] == -2000:
        conn.execute("PRAGMA cache_size=-16384")


def metadata(conn, sql):
    """Raw schema rows only. Recheck all schema predicates on each use."""
    check_budget()
    scope = next_rows.get()
    if scope is None or scope[0] is not conn:
        return conn.execute(sql).fetchall()
    key = (sql, None)
    rows = scope[1]
    if key not in rows:
        result = tuple(conn.execute(sql))
        size = sum(128 + sum(map(sys.getsizeof, entry)) for entry in result)
        if len(result) <= 512 and size <= 262144 and scope[3][0] + size <= 24 * 1024 ** 2:
            scope[3][0] += size
            rows[key] = result
        return result
    return rows[key]
