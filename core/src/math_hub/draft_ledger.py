"""One protected directory per opt-in hub. This sidecar never writes to the hub."""
from contextlib import closing, contextmanager
from dataclasses import dataclass
import hashlib
import os
import time
import sqlite3
from pathlib import Path


@dataclass(frozen=True)
class Grant:
    actor: str
    artifact: str
    digest: str
    expires: float

    @classmethod
    def issue(cls, actors, actor, request, receipt):
        # Only inline bytes of the successful authenticated operation qualify.
        # No replay from a DB flag, an upload reference or a precheck request.
        body = request.get("content")
        if (actor not in actors or actor != receipt.get("actor_id") or request.get("upload_id")
                or request.get("kind") != "lean_proof" or type(body) is not str
                or not 0 < len(body.encode()) <= 256*1024
                or type(receipt.get("artifact_id")) is not str or not receipt["artifact_id"]):
            return None
        digest = hashlib.sha256(body.encode()).hexdigest()
        if receipt.get("content_hash") != digest:
            return None
        return cls(actor, receipt["artifact_id"], digest, time.monotonic()+90)

    def covers(self, actor, artifact, body):
        return (self.actor == actor and self.artifact == artifact and time.monotonic()<self.expires
                and hashlib.sha256(body.encode()).hexdigest()==self.digest)


class DispatchLog:
    """Separate operator-owned journal. Loss of a receipt never permits a retry."""
    def __init__(self, folder):
        folder = Path(folder).resolve(strict=True)
        self.path = folder/"diagnostic-dispatch.sqlite"
        if self.path.with_suffix(".owner").exists() and not self.path.is_file():
            raise OSError("Missing dispatch ledger")
        if self.path.is_symlink():
            raise ValueError("Invalid dispatch ledger")
        try:
            self.path.touch(mode=0o600,exist_ok=False)
        except FileExistsError:
            with self.open():
                pass
        else:
            with closing(sqlite3.connect(self.path,timeout=.25)) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(self.SCHEMA)
                db.execute("CREATE INDEX outstanding ON deliveries(id) WHERE active=1")
                db.execute("CREATE INDEX malformed ON deliveries(id) WHERE "+self.INVALID)
                db.execute("PRAGMA application_id=1146242644")
                db.commit()

    SCHEMA = ("CREATE TABLE deliveries (id BLOB PRIMARY KEY CHECK(typeof(id)='blob' AND length(id)=32), "
              "active INTEGER NOT NULL CHECK(active IN (0,1))) WITHOUT ROWID")
    INVALID = "typeof(id)!='blob' OR length(id)!=32 OR active IS NULL OR active NOT IN (0,1)"

    @staticmethod
    def ident(key):
        return hashlib.sha256(b"draft-v1\0"+key[0].encode()+b"\0"+key[1].encode()).digest()

    @contextmanager
    def open(self, timeout=.1):
        with closing(sqlite3.connect(self.path.as_uri()+"?mode=rw", uri=True, timeout=timeout)) as db:
            if (db.execute("PRAGMA application_id").fetchone()!=(1146242644,)
                    or db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='deliveries'").fetchone()!=(self.SCHEMA,)):
                raise sqlite3.DatabaseError("Invalid dispatch ledger")
            if db.execute("SELECT 1 FROM deliveries WHERE "+self.INVALID+" LIMIT 1").fetchone():
                raise sqlite3.DatabaseError("Invalid delivery record")
            yield db

    def seen(self,key):
        with self.open() as db:
            return db.execute("SELECT 1 FROM deliveries WHERE id=?",(self.ident(key),)).fetchone() is not None

    def snapshot(self, candidates=None):
        # Local checks wait only for in-flight work. Remote selectors look up
        # all receipts for their bounded candidate set, including completions.
        with self.open() as db:
            if candidates is None:
                ids = {r[0] for r in db.execute("SELECT id FROM deliveries WHERE active=1")}
            else:
                ids = {k for k in map(self.ident,candidates) if
                       db.execute("SELECT 1 FROM deliveries WHERE id=?",(k,)).fetchone()}
        return lambda actor,aid: self.ident((actor,aid)) in ids

    def reserve(self,*keys):
        with self.open() as db:
            db.execute("PRAGMA synchronous=FULL")
            try:
                with db:
                    db.executemany("INSERT INTO deliveries VALUES (?,?)",
                                   [(self.ident(k),1) for k in keys])
                return True
            except sqlite3.IntegrityError:
                return False

    def finish(self,key,state,*,defer=None):
        if state=="unconfirmed":
            return
        with self.open() as db, db:
            # Only the trusted local runner may report busy before executing.
            sql = ("DELETE FROM deliveries WHERE id=?" if state in ("busy","not_sent") else
                   "UPDATE deliveries SET active=0 WHERE id=?")
            changed = db.execute(sql,(self.ident(key),)).rowcount
            if (state=="not_sent" and defer is not None and changed==1
                    and (defer.actor, defer.artifact)==key):
                # Atomically return only an unexpired member of the same
                # unsent batch. The original digest and deadline never change.
                db.execute("""UPDATE hints SET state='pending'
                            WHERE actor=? AND aid=? AND state='taken'
                              AND digest=? AND expires=? AND expires>?
                              AND (SELECT count(*) FROM hints WHERE state='pending') < 32
                              AND (SELECT count(*) FROM hints WHERE actor=? AND state='pending') < 2""",
                           (*key,defer.digest,defer.expires,time.monotonic(),key[0]))

    @classmethod
    def paired(cls, db):
        source = getattr(db, "db_path", None)
        if source is None:
            return None
        ledger = cls.for_path(source)
        return ledger.snapshot if ledger else None

    @staticmethod
    def operator_dir(source):
        identity = os.path.normcase(str(Path(source).resolve())).encode()
        return Path.home()/".ssh"/"AnotherPrecheck"/("inline-"+hashlib.sha256(identity).hexdigest()[:24])

    @classmethod
    def for_path(cls, source):
        folder = cls.operator_dir(source)
        if not folder.is_dir():
            folder = Path(source).resolve().parent
        path = folder/"diagnostic-dispatch.sqlite"
        try:
            path.lstat()
        except FileNotFoundError:
            if path.with_suffix(".owner").exists():
                raise OSError("Missing dispatch ledger")
            return None
        if not path.is_file() or path.is_symlink():
            raise OSError("Untrusted sidecar")
        journal = cls.__new__(cls)
        journal.path = path
        return journal

    @classmethod
    def exclusions(cls, conn, rows):
        source = next(r[2] for r in conn.execute("PRAGMA database_list") if r[1]=="main")
        ledger = cls.for_path(source) if source else None
        return ledger.snapshot([(r[2],r[3]) for r in rows]) if ledger else lambda actor,aid: False

    @classmethod
    def legacy_claim(cls,conn,keys):
        # Existing ADVISORY_RUNNING rows fence the local check. Persist a
        # separate no-resend receipt before handing the old worker any work.
        source = next(r[2] for r in conn.execute("PRAGMA database_list") if r[1]=="main")
        ledger = cls.for_path(source) if source else None
        if ledger:
            with ledger.open() as db, db:
                db.executemany("INSERT OR IGNORE INTO deliveries VALUES (?,0)",
                               [(cls.ident(k),) for k in keys])

    @contextmanager
    def owner(self):
        # SQLite releases the separate writer lock on process exit. Reads of
        # the dispatch table remain independent of the lifetime of this lock.
        lock = self.path.with_suffix(".owner")
        if lock.is_symlink():
            raise ValueError("Invalid owner lock")
        with closing(sqlite3.connect(lock,timeout=0)) as lease:
            try:
                lease.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError as exc:
                raise ValueError("Already attached") from exc
            yield

    def reconcile(self, stopped):
        # Offline only. No timeout or transport response can enable re-delivery.
        with self.owner():
            with self.open() as db:
                if not db.execute("SELECT 1 FROM deliveries WHERE active=1 LIMIT 1").fetchone():
                    return 0
            if stopped() is not True:
                raise RuntimeError("Stop unconfirmed")
            with self.open() as db, db:
                return db.execute("UPDATE deliveries SET active=0 WHERE active=1").rowcount

class InlineHints:
    """Short-lived grant and hint in the same operator ledger. Never store source."""
    def __init__(self, ledger, actors):
        self.ledger, self.actors = ledger, frozenset(actors)
        self.switch = ledger.path.parent/"inline.json"

    @classmethod
    def connect(cls, source):
        folder = DispatchLog.operator_dir(source)
        if (folder/"inline.json").is_file():
            import json
            policy = json.loads((folder/"policy.json").read_bytes())
            ledger = DispatchLog.for_path(source)
            if ledger and ledger.path.parent == folder:
                return cls(ledger, policy["actors"])

    def reset(self):
        # Owner lock held. Monotonic grants must never cross a reboot.
        with self.ledger.open() as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS hints (
                actor TEXT, aid TEXT, digest TEXT, expires REAL, state TEXT, line INTEGER,
                PRIMARY KEY(actor,aid)) WITHOUT ROWID""")
            db.execute("DELETE FROM hints")
            db.execute("""CREATE TABLE IF NOT EXISTS totals (
                host TEXT, state TEXT, n INTEGER, PRIMARY KEY(host,state)) WITHOUT ROWID""")

            db.execute("""CREATE TABLE IF NOT EXISTS delay_reasons (
                reason TEXT PRIMARY KEY, n INTEGER NOT NULL) WITHOUT ROWID""")

    def count(self, results):
        # This is the background operator only. Tolerate a short overlapping
        # hint read. The MCP observation path below still never waits.
        with self.ledger.open(timeout=.25) as db, db:
            db.executemany("INSERT INTO totals VALUES (?,?,1) "
                           "ON CONFLICT(host,state) DO UPDATE SET n=n+1",
                           [(r.host,r.state) for r in results])
            db.executemany("INSERT INTO delay_reasons VALUES (?,1) "
                           "ON CONFLICT(reason) DO UPDATE SET n=n+1",
                           [(r.reason,) for r in results if getattr(r,"reason",None)])

    def observe(self, actor, method, args, result):
        if (method not in ("commit_result","read_artifact","read_lean_precheck")
                or actor not in self.actors or type(result) is not dict
                or actor != result.get("actor_id") or not self.switch.is_file()):
            return result
        aid = result.get("artifact_id") or args.get("artifact_id")
        if type(aid) is not str or not 0 < len(aid) <= 128:
            return result
        now = time.monotonic()
        if method == "commit_result":
            grant = Grant.issue(self.actors,actor,args,result)
            if not grant or args.get("resource_mode") or args.get("advisory_ok") or result.get("resource_request"):
                return result
            # No lock waits on the MCP path. Stale/duplicate grants cannot extend a lease.
            with self.ledger.open(timeout=0) as db, db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("DELETE FROM hints WHERE expires <= ?", (now,))
                db.execute("""INSERT OR IGNORE INTO hints
                    SELECT ?,?,?,?,'pending',NULL
                    WHERE NOT EXISTS (SELECT 1 FROM deliveries WHERE id=?)
                    AND (SELECT count(*) FROM hints WHERE state='pending') < 32
                    AND (SELECT count(*) FROM hints WHERE actor=? AND state='pending') < 2""",
                    (actor,aid,grant.digest,grant.expires,self.ledger.ident((actor,aid)),actor))
        else:
            digest = result.get("content_hash") or result.get("artifact_hash")
            with self.ledger.open(timeout=0) as db:
                row = db.execute("SELECT state,line FROM hints WHERE actor=? AND aid=? "
                                 "AND digest=? AND expires>?", (actor,aid,digest,now)).fetchone()
            if row and row[0] in ("compiled","diagnostic","unknown","unconfirmed"):
                return dict(result,compile_hint=dict(state=row[0],error_line=row[1],
                            advisory=True,certification=False,target_checked=False))
        return result

    def take(self):
        with self.ledger.open() as db, db:
            if not db.execute("SELECT 1 FROM hints WHERE state='pending' LIMIT 1").fetchone():
                return {}
            rows = db.execute("UPDATE hints SET state='taken' WHERE state='pending' "
                              "RETURNING actor,aid,digest,expires").fetchall()
        now = time.monotonic()
        return {(a,i):(now,Grant(a,i,h,e)) for a,i,h,e in rows
                if a in self.actors and now < e <= now+90}

    def publish(self, key, digest, hint):
        with self.ledger.open() as db, db:
            db.execute("UPDATE hints SET state=?,line=?,expires=? WHERE actor=? AND aid=? "
                       "AND digest=? AND state='taken'",
                       (hint["state"],hint["error_line"],time.monotonic()+600,*key,digest))
