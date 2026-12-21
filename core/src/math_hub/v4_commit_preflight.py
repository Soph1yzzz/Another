"""Request-local advisory preflight, not a persisted cache or authority."""
from contextlib import contextmanager
from contextvars import ContextVar
import sqlite3
import time
from .db import sha256_text
from .models import ConflictError, NotFoundError
from .v4_read import _Reader, _Rows

_CURRENT=ContextVar("v4_commit_preflight",default=None)
_FIELDS=("problem_id","claim_id","kind","content","upload_id","composition_check","actor_id")

def identity(args):
    return tuple(args.get(k) for k in _FIELDS)

def _key(db):
    from .verifier import public_key_path
    try:
        p=public_key_path(db)
        if p.stat().st_size>4096:return None
        return p.read_bytes()
    except OSError:return None

# Read dependencies are the actual SELECT predicates and consumed results, not
# a hand-maintained list of IDs. In particular, ordered candidate queries cover
# inserts, removals, and changes to competing evidence (phantom protection).
# The event watermark is response metadata, not a composition dependency.
_EVENT_HIGHWATER="SELECT COALESCE(max(event_id),0) FROM events"
_MAX_READ_QUERIES=512
_MAX_RECORDED_BYTES=20*1024*1024

class _ObservedRows:
    def __init__(self,owner,sql,args,rows):
        self.owner,self.sql,self.args,self.rows=owner,sql,args,rows

    def fetchone(self):
        row=self.rows.fetchone()
        self.owner.observe(self.sql,self.args,True,() if row is None else (row,))
        return row

    def fetchall(self):
        rows=self.rows.fetchall()
        self.owner.observe(self.sql,self.args,False,rows)
        return rows

    def __iter__(self):
        return iter(self.fetchall())

class _ReadSet(_Reader):
    def __init__(self,conn):
        super().__init__(conn)
        self.observed={}
        self.bytes=0

    def execute(self,sql,args=()):
        if not sql.lstrip().upper().startswith("SELECT "):
            raise ValueError("Unsupported composition read predicate")
        rows=super().execute(sql,args)
        return _ObservedRows(self,sql,tuple(args),rows)

    def observe(self,sql,args,one,rows):
        if sql.strip()==_EVENT_HIGHWATER:
            return
        key=(sql,args,one)
        values=tuple(tuple(row) for row in rows)
        if key in self.observed:
            if self.observed[key]!=values:
                raise ConflictError("Composition input changed during observation")
            return
        if len(self.observed)>=_MAX_READ_QUERIES:
            raise TimeoutError("READ_SET_QUERY_BUDGET")
        self.bytes+=sum(len(v.encode("utf-8")) if isinstance(v,str) else len(v) if isinstance(v,bytes) else 8 for row in values for v in row)
        if self.bytes>_MAX_RECORDED_BYTES:
            raise TimeoutError("READ_SET_BYTE_BUDGET")
        self.observed[key]=values

    def recheck(self,conn,deadline):
        # Replay bounded SELECTs only, never parsing Lean, hashing sources or
        # verifying signatures under the writer lock. Compare exact values,
        # including body bytes, rather than trusting stored hashes alone.
        conn.set_progress_handler(lambda:int(time.monotonic()>deadline),1000)
        try:
            for (sql,args,one),expected in self.observed.items():
                if time.monotonic()>deadline:raise TimeoutError("RECHECK_TIME_BUDGET")
                cur=conn.execute(sql,args)
                try:
                    if one:
                        row=cur.fetchone()
                        actual=() if row is None else (tuple(row),)
                    else:
                        actual=tuple(tuple(row) for row in cur.fetchmany(len(expected)+1))
                    if actual!=expected:return False
                finally:cur.close()
            if time.monotonic()>deadline:raise TimeoutError("RECHECK_TIME_BUDGET")
            return True
        finally:conn.set_progress_handler(None,0)

class Prepared:
    def __init__(self,svc,args):
        self.svc=svc
        self.identity=identity(args)
        self.conn=None
        self.result=None
        self.read_set=None
        self.state=None
        self.deadline=None
        self.body_hash=None
        self.claim_version=None
        self.key=None
        self.stable=False

    def run(self,args):
        from . import v4_composition as comp, v4_trials, uploads
        conn=self.svc.db._connect()
        self.conn=conn
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA busy_timeout=250")
        self.key=_key(self.svc.db)
        deadline=self.deadline=time.monotonic()+2.0
        conn.set_progress_handler(lambda:int(time.monotonic()>deadline),1000)
        reader=_Reader(conn)
        try:
            self.state=v4_trials.state_info(reader)
            if not self.state["migrated"] or self.state["mode"] not in ("ACTIVE","READ_ONLY"):
                return
            body=args.get("content")
            if args.get("upload_id") is not None:
                body=uploads.resolve(reader,upload_id=args["upload_id"],actor_id=args["actor_id"],problem_id=args["problem_id"])
            if not isinstance(body,str) or len(body.encode("utf-8"))>20*1024*1024:
                return
            self.body_hash=sha256_text(body)
            self.read_set=reader=_ReadSet(conn)
            cl=reader.execute("SELECT version FROM claims WHERE claim_id=? AND problem_id=?",(args.get("claim_id"),args["problem_id"])).fetchone()
            self.claim_version=cl[0] if cl else None
            self.result=comp.verify_commit_composition(self.svc,reader,problem_id=args["problem_id"],claim_id=args.get("claim_id"),claim_version=self.claim_version,artifact_id="",kind=args.get("kind"),content=body,content_hash=self.body_hash,composition_check=args["composition_check"],budget_override=comp._CompositionBudget(public_key_bytes=self.key))
            self.stable=(time.monotonic()<=deadline)
        except (TimeoutError,sqlite3.OperationalError,ConflictError,NotFoundError,ValueError,KeyError):
            # Normal commit still validates syntax, claim, upload and authority.
            self.result=None
        finally:
            conn.set_progress_handler(None,0)

    def finalize(self,conn,*,claim_version,content_hash,check):
        from .v4_composition import validate_commit_check
        from . import v4_trials
        validate_commit_check(check)
        high=conn.execute("SELECT COALESCE(max(event_id),0) FROM events").fetchone()[0]
        base={"advisory_only":True,"lean_typecheck_performed":False,"checked_at_event_id":high,"plan_digest_submitted":check["plan_digest"]}
        if self.result is None or not self.stable:
            return dict(base,status="NOT_CHECKED",diagnostics=["PREFLIGHT_UNAVAILABLE_OR_BUDGET"])
        # The authoritative transaction prevents concurrent SQLite writes.
        # The upload itself has already been checked by the existing commit
        # path; only the exact committed body must match this diagnosis.
        if (self.body_hash!=content_hash or self.claim_version!=claim_version
            or _key(self.svc.db)!=self.key
            or v4_trials.state_info(conn)!=self.state):
            return dict(base,status="STALE_PLAN",diagnostics=["PREFLIGHT_INPUT_CHANGED"])
        try:
            if not self.read_set.recheck(conn,min(self.deadline,time.monotonic()+0.25)):
                return dict(base,status="STALE_PLAN",diagnostics=["PREFLIGHT_READ_SET_CHANGED"])
        except TimeoutError:
            return dict(base,status="NOT_CHECKED",diagnostics=["RECHECK_TIME_BUDGET"])
        except sqlite3.OperationalError as exc:
            if "interrupt" not in str(exc).lower():raise
            return dict(base,status="NOT_CHECKED",diagnostics=["RECHECK_SQL_BUDGET"])
        if _key(self.svc.db)!=self.key:
            return dict(base,status="STALE_PLAN",diagnostics=["PREFLIGHT_KEY_CHANGED"])
        return dict(self.result,checked_at_event_id=high)

    def close(self):
        if self.conn is not None:self.conn.close()

@contextmanager
def prepare(svc,args):
    if args.get("composition_check") is None:
        yield None
        return
    p=Prepared(svc,args)
    try:
        p.run(args)
        yield p
    finally:p.close()

@contextmanager
def for_mcp(svc,args):
    with prepare(svc,args) as p:
        token=_CURRENT.set(p)
        try:yield
        finally:_CURRENT.reset(token)

@contextmanager
def for_service(svc,args):
    p=_CURRENT.get()
    if p is not None and p.svc is svc and p.identity==identity(args):
        yield p
    else:
        with prepare(svc,args) as p:yield p
