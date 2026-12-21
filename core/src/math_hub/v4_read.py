"""Optimistic, bounded advisory read snapshot; no long SQLite read transaction.

Each statement is consumed and closed before caller-side hashing/signature work.
The same query-only connection checks SQLite data_version before and after the
read. Concurrent commits (including old non-event writes) invalidate the result.
Never used by the authoritative verification/write path.
"""
from contextlib import contextmanager
import time
from .models import ConflictError

class _Rows:
    def __init__(self,cur):
        self.cur=cur
    def fetchone(self):
        try:return self.cur.fetchone()
        finally:self.cur.close()
    def fetchall(self):
        try:
            rows=self.cur.fetchmany(66)
            if len(rows)>65:raise TimeoutError('CANDIDATE_BUDGET_EXCEEDED')
            return rows
        finally:self.cur.close()
    def __iter__(self):
        return iter(self.fetchall())

class _Reader:
    def __init__(self,conn):
        self.conn=conn
    def execute(self,sql,args=()):
        return _Rows(self.conn.execute(sql,args))
    def set_progress_handler(self,handler,n):
        self.conn.set_progress_handler(handler,n)

@contextmanager
def advisory_snapshot(db,seconds=2.0):
    conn=db._connect()
    try:
        conn.execute('PRAGMA query_only=ON')
        conn.execute('PRAGMA busy_timeout=250')
        initial=conn.execute('PRAGMA data_version').fetchone()[0]
        deadline=time.monotonic()+seconds
        conn.set_progress_handler(lambda:int(time.monotonic()>deadline),1000)
        yield _Reader(conn)
        conn.set_progress_handler(None,0)
        if conn.execute('PRAGMA data_version').fetchone()[0]!=initial:
            raise ConflictError('Advisory snapshot changed; re-query')
    finally:
        conn.close()

@contextmanager
def search_snapshot(db,seconds=2.0):
    """Search-only coherent WAL snapshot, never a writer reservation.

    Unlike optimistic multi-statement proof/graph reads, literal search needs
    a single source cut for postings, delta, exact text and objection checks.
    Concurrent commits are outside that cut, not reasons to discard it.
    No signature verification, Lean, network I/O or worker fence here.
    """
    conn=db._connect()
    try:
        conn.execute('PRAGMA query_only=ON')
        conn.execute('PRAGMA busy_timeout=50')
        if conn.execute('PRAGMA journal_mode').fetchone()[0].lower()!='wal':
            raise ConflictError('Search requires WAL for a nonblocking snapshot')
        deadline=time.monotonic()+seconds
        conn.set_progress_handler(lambda:int(time.monotonic()>deadline),1000)
        conn.execute('BEGIN')
        reader=_Reader(conn)
        reader.deadline=deadline
        yield reader
    finally:
        conn.set_progress_handler(None,0)
        if conn.in_transaction:conn.rollback()
        conn.close()
