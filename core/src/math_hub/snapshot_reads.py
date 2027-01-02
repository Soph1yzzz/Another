"""Bounded raw SQLite row reuse within one query-only transaction."""
from contextlib import contextmanager
from contextvars import ContextVar
import sqlite3
import sys
import time

from .models import ConflictError


_deadline = ContextVar("queue_read_deadline", default=None)


class BudgetExpired(ConflictError):
    """Only the local read deadline elapsed."""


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
        from .next_window import Window
        deadline = Window(time.monotonic()).deadline
        message = "QUEUE_READ_BUDGET: request a smaller page"
    else:
        message = "NEXT_PREPARE_BUDGET: no new assignment"

    def expired():
        return time.monotonic() >= deadline

    if expired():
        raise BudgetExpired(message)
    conn.set_progress_handler(expired, 2000)
    token = _deadline.set(deadline)
    try:
        yield
        if expired():
            raise BudgetExpired(message)
    except _Expired as exc:
        raise BudgetExpired(message) from exc
    except sqlite3.OperationalError as exc:
        if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT and expired():
            raise BudgetExpired(message) from exc
        raise
    finally:
        _deadline.reset(token)
        conn.set_progress_handler(None, 0)


# Bounded inputs and pure parsing products for one query-only snapshot.
# Never cache trust decisions or carry rows into a retry or write transaction.
next_rows = ContextVar("next_rows", default=None)


class ParseMemo:
    """Exact strings only. No rows, connections or trust evaluations."""
    def __init__(self):
        self.proofs = {}
        self.proof_bytes = 0


_parser = ContextVar('next_lexical_memo', default=None)


@contextmanager
def parse_scope():
    # Same synchronous Next only. No query, policy outcome, or identity.
    token = _parser.set(ParseMemo())
    try:
        yield
    finally:
        _parser.reset(token)


class _ReadCache:
    def __init__(self, advisory):
        self.parser = _parser.get() or ParseMemo()
        self.facts = {}
        self.fact_bytes = 0
        self.advisory = advisory


@contextmanager
def read_scope(conn, *, advisory=None):
    token = next_rows.set((conn, {}, {}, [0], _ReadCache(advisory)) if conn.in_transaction and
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


# Only these exact single-PK lookups are eligible. Never synthesize
# absence, a review list, a dependency verdict or a dispatch decision.
ARTIFACT = "SELECT * FROM artifacts WHERE artifact_id=?"
SOURCE = """SELECT archive_id,status,problem_id,claim_id,artifact_id,target_hash,review_id
        FROM research_archives INDEXED BY idx_archive_source_refs WHERE archive_id=?"""
REVIEW = "SELECT * FROM lane_reviews WHERE review_id=?"


def _warm(conn, sql, ids):
    scope = next_rows.get()
    if scope is None or scope[0] is not conn:
        return
    cache = scope[1]
    if len(cache) >= 16384 or scope[3][0] >= 20 * 1024 ** 2:
        return
    field = {ARTIFACT: "artifact_id", SOURCE: "archive_id", REVIEW: "review_id"}[sql]
    keys = dict.fromkeys(i for i in ids if isinstance(i, str) and (sql, (i,)) not in cache)
    if not 2 <= len(keys) <= 64:
        return
    check_budget()
    query = sql.removesuffix("=?") + " IN (" + ",".join("?" * len(keys)) + ")"
    # Oversized content still follows the ordinary point lookup.
    if sql == ARTIFACT:
        query += " AND length(CAST(content AS BLOB))<=32768"
    for hit in conn.execute(query, tuple(keys)):
        check_budget()
        if hit[field] in keys:
            _remember(scope, cache, (sql, (hit[field],)), hit)


def lane_rows(conn, rows):
    from itertools import islice
    scope = next_rows.get()
    if scope is None or scope[0] is not conn:
        yield from rows
        return
    iterator = iter(rows)
    while page := list(islice(iterator, 64)):
        # Even pages producing no eligible Lane entries can be expensive.
        changed = getattr(scope[4].advisory, "changed", None)
        if changed is not None and changed():
            from .next_preparation import Invalidated
            raise Invalidated()
        _warm(conn, ARTIFACT, (q["artifact_id"] for q in page if not q["joined_archive"]))
        yield from page


def warm_sources(conn, ids):
    scope = next_rows.get()
    if scope is None or scope[0] is not conn:
        return
    keys = tuple(ids)
    _warm(conn, SOURCE, keys)
    refs = [scope[1].get((SOURCE, (key,))) for key in keys]
    _warm(conn, ARTIFACT, (r["artifact_id"] for r in refs if r is not None))
    _warm(conn, REVIEW, (r["review_id"] for r in refs if r is not None))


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


def recurring(conn, sql, args):
    """Cache a complete short query, or stream everything on overflow."""
    check_budget()
    scope = next_rows.get()
    if scope is None or scope[0] is not conn:
        yield from conn.execute(sql, args)
        return
    key = ("recurring", sql, args)
    cache = scope[1]
    if key in cache:
        yield from cache[key]
        return
    buf = []
    size = 512
    for item in conn.execute(sql, args):
        yield item
        if buf is not None:
            size += 128 + sum(map(sys.getsizeof, item))
            if size > 256 * 1024 or len(buf) >= 256:
                buf = None
            else:
                buf.append(item)
    if buf is not None and len(cache) < 16384 and scope[3][0] + size <= 24 * 1024**2:
        cache[key] = tuple(buf)
        scope[3][0] += size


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
