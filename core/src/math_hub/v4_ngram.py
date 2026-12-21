"""RA1-R2. Disposable literal-search accelerator. No authority over source records."""
from __future__ import annotations

from bisect import bisect_right
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import shutil
import time
import uuid
import zlib

# Operational ceiling for all derived generations and sidecars combined.
# This is not a limit on the original research database or its audit events.
DISK_BUDGET_BYTES = 5 * 1024**3
# Reserve 10% of the envelope for durable source notifications and their
# original DB/index overhead. Those records are never discarded by search.
NOTIFICATION_RESERVE_FRACTION = 10
DISK_RESERVE_BYTES = 1024**3
DISK_OVERHEAD_BYTES = 4 * 1024**2

BLOCK = 1024
FORMAT = "sqlite-lower-positional-v1"
VIEWS = ("evidence", "composition")
DDL = """
CREATE TABLE search_document(
 block INTEGER, slot INTEGER, view TEXT, source_id TEXT, created TEXT, problem TEXT,
 actor TEXT, digest BLOB, PRIMARY KEY(block,slot), UNIQUE(view,source_id)
) WITHOUT ROWID;
CREATE TABLE search_posting(
 view TEXT, gram TEXT, block INTEGER, bits BLOB,
 PRIMARY KEY(view,gram,block)
) WITHOUT ROWID;
CREATE TABLE search_meta(name TEXT PRIMARY KEY, value TEXT) WITHOUT ROWID;
"""
SOURCES = {
    "evidence": ("strategy_outcomes", "outcome_id",
        "s.strategy,s.findings,s.limitations", "", "1"),
    "composition": ("artifacts", "artifact_id",
        "s.title,c.title,c.formal_statement", " CROSS JOIN claims c ON c.claim_id=s.claim_id",
        "s.kind='lean_proof'"),
}


class Unavailable(Exception):
    pass


def triggers():
    for table, key, columns in (
        ("strategy_outcomes", "outcome_id", "strategy,findings,limitations,created_at,actor_id,problem_id"),
        ("artifacts", "artifact_id", "title,claim_id,kind,created_at,actor_id,problem_id"),
        ("claims", "claim_id", "title,formal_statement"),
    ):
        for op in ("INSERT", "DELETE", "UPDATE"):
            name = f"r2_{table}_{op}"
            action = op if op != "UPDATE" else f"UPDATE OF {key},{columns}"
            refs = ["OLD"] if op == "DELETE" else ["NEW"]
            if op == "UPDATE":
                refs.append("OLD")
            body = ""
            for ref in refs:
                guard = f" AND OLD.{key}<>NEW.{key}" if ref == "OLD" and op == "UPDATE" else ""
                if op=="UPDATE" and ref=="NEW":
                    # SQLite UPDATE OF fires even if assigned bytes are unchanged.
                    # Preserve both key-change notifications and all real source
                    # changes, including NULL transitions, without dirtying on no-op.
                    guard += " AND ("+" OR ".join(
                        f"OLD.{col} IS NOT NEW.{col}" for col in (key,*columns.split(",")))+")"
                # Only composition-source artifacts affect this index.
                # For a same-key lean->note transition, NEW still identifies
                # the removed old document; for a key change notify OLD
                # separately iff it actually belonged to the index.
                if table == "artifacts":
                    if op == "UPDATE" and ref == "NEW":
                        guard += f" AND (NEW.kind='lean_proof' OR (OLD.kind='lean_proof' AND OLD.{key}=NEW.{key}))"
                    else:
                        guard += f" AND {ref}.kind='lean_proof'"
                body += f"""
 UPDATE v4_meta SET generation=generation+1 WHERE component='search_r2'{guard};
 INSERT INTO events(entity_type,entity_id,event_type,payload_json,actor_id,session_id,created_at)
 SELECT '{table}',{ref}.{key},'R2_DIRTY',json_object('seq',generation,'epoch',source_digest),
        'system','search_r2',strftime('%Y-%m-%dT%H:%M:%fZ','now')
 FROM v4_meta WHERE component='search_r2'{guard};"""
            yield name, f"CREATE TRIGGER {name} AFTER {action} ON {table} BEGIN{body}\nEND"


def install(c, *, remove=False):
    """Explicit maintenance only. Caller holds a source write transaction."""
    if not c.in_transaction:
        raise ValueError("transaction required")
    for name, sql in triggers():
        c.execute("DROP TRIGGER IF EXISTS " + name)
        if not remove:
            c.execute(sql)
    if remove:
        c.execute("DROP INDEX IF EXISTS idx_r2_dirty")
    else:
        c.execute("CREATE INDEX IF NOT EXISTS idx_r2_dirty ON events(event_id) WHERE event_type='R2_DIRTY'")
    c.execute("DELETE FROM v4_meta WHERE component='search_r2'")
    if not remove:
        cookie = c.execute("PRAGMA schema_version").fetchone()[0]
        c.execute("""INSERT INTO v4_meta VALUES('search_r2',1,'ACTIVE',0,?,?,CURRENT_TIMESTAMP)""",
                  (str(cookie), uuid.uuid4().hex))


def stamp(c):
    row = c.execute("SELECT source_digest,generation,cursor,(SELECT coalesce(max(event_id),0) FROM events) FROM v4_meta WHERE component='search_r2'").fetchone()
    if row is None:
        return None
    if (str(c.execute("PRAGMA schema_version").fetchone()[0]) != row[2] or
            dict((r[0], r[1]) for r in c.execute(
                "SELECT name,sql FROM sqlite_master WHERE type='trigger' AND name GLOB 'r2_*'")) != dict(triggers())):
        raise Unavailable("NOTIFICATION_SCHEMA_CHANGED")
    return [row[0], row[1], row[3]]


def changes(c, old, new, cap, only=None):
    if not new or old[0] != new[0] or new[1] < old[1] or new[2] < old[2]:
        raise Unavailable("SOURCE_GENERATION_CHANGED")
    out = {v: set() for v in VIEWS}
    seq = old[1]
    if new[1] - seq > cap:
        raise Unavailable("DELTA_LIMIT")
    if seq == new[1]:
        return out
    sql = """SELECT entity_type,entity_id,payload_json FROM events WHERE event_id>? AND event_id<=?
             AND event_type='R2_DIRTY' ORDER BY event_id LIMIT ?"""
    for table, key, payload in c.execute(sql, (old[2], new[2], cap + 1)):
        seq += 1
        if json.loads(payload) != {"seq": seq, "epoch": old[0]}:
            raise Unavailable("NOTIFICATION_GAP")
        if table == "claims":
            if only != "evidence":
                out["composition"].update(r[0] for r in c.execute(
                    "SELECT artifact_id FROM artifacts INDEXED BY idx_artifacts_claim WHERE claim_id=? AND kind='lean_proof' LIMIT ?",
                    (key, cap + 1)))
        elif table in ("artifacts", "strategy_outcomes"):
            out["composition" if table == "artifacts" else "evidence"].add(key)
        else:
            raise Unavailable("INVALID_NOTIFICATION")
        if len(out["composition"]) > cap:
            raise Unavailable("DELTA_LIMIT")
    if seq != new[1]:
        raise Unavailable("NOTIFICATION_GAP")
    return out


def source_sql(view, *, keys_only=False, scan=False):
    table, key, fields, join, where = SOURCES[view]
    extra = "" if keys_only else "," + ",".join(f"lower({x})" for x in fields.split(","))
    hint = " NOT INDEXED" if scan else ""
    return f"SELECT s.rowid,s.{key},s.created_at,s.problem_id,s.actor_id{extra} FROM {table} s{hint}{join} WHERE {where}"


def point(c, view, key, *, keys_only=False):
    return c.execute(source_sql(view, keys_only=keys_only) + " AND s." + SOURCES[view][1] + "=?", (key,)).fetchone()


def order(rows):
    rows.sort(key=lambda r: r[1])
    rows.sort(key=lambda r: r[2], reverse=True)


def encode(groups):
    # Each distinct triple has a disjoint position range. Leave a gap between
    # fields. A repeated gram takes one posting with all its occurrence bits.
    start = 0
    directory = []
    grams = {}
    for fields, mask in groups.items():
        directory.append((start, mask))
        for field in fields:
            field = field or ""
            for n in (1, 2, 3):
                for i in range(len(field) - n + 1):
                    grams.setdefault(field[i:i+n], []).append(start+i)
            start += len(field)+1
    yield "", zlib.compress(json.dumps(directory, separators=(",", ":")).encode(), 1)
    for gram, positions in grams.items():
        # Sparse grams need not allocate a position bitmap up to the last bit.
        if len(positions) * 32 < positions[-1]:
            import struct
            yield gram, b"S" + struct.pack("<%dI" % len(positions), *positions)
        else:
            raw = bytearray(1 + (positions[-1] >> 3))
            for i in positions:
                raw[i >> 3] |= 1 << (i & 7)
            yield gram, b"Z" + zlib.compress(raw, 1)


def add_block(d, view, block, rows):
    order(rows)
    groups = {}
    docs = []
    hashes = {}
    for slot, row in enumerate(rows):
        fields = tuple(row[5:])
        if fields not in hashes:
            hashes[fields] = hashlib.sha256(json.dumps(fields, ensure_ascii=False).encode()).digest()
        groups[fields] = groups.get(fields, 0) | (1 << slot)
        docs.append((block, slot, view, *row[1:5], hashes[fields]))
    d.executemany("INSERT INTO search_document VALUES(?,?,?,?,?,?,?,?)", docs)
    d.executemany("INSERT INTO search_posting VALUES(?,?,?,?)",
                  ((view, gram, block, blob) for gram, blob in encode(groups)))
    d.execute("INSERT INTO search_meta VALUES(?,?)", (view+str(block),
              json.dumps([block, rows[0][2], rows[0][1], rows[-1][2], rows[-1][1]])))


def add(d, view, block, rows):
    batch = []
    size = 0
    for row in rows:
        batch.append(row)
        size += sum(len(f or "") for f in row[5:])
        if size >= 131072 or len(batch) == BLOCK:
            add_block(d, view, block, batch)
            block += 1
            batch = []
            size = 0
    if batch:
        add_block(d, view, block, batch)
        block += 1
    return block


def path(c):
    return Path(c.execute("PRAGMA database_list").fetchone()[2] + ".r2")


def identity(file):
    st = file.stat()
    return [st.st_size, st.st_mtime_ns]


def published(base):
    generation, expected = json.loads(base.read_text("utf8"))
    file = base.with_name(base.name + "." + uuid.UUID(generation).hex)
    if identity(file) != expected:
        raise Unavailable("INDEX_FILE_CHANGED")
    return file, generation


def state(d, generation):
    s = json.loads(d.execute("SELECT value FROM search_meta WHERE name='state'").fetchone()[0])
    if s[:2] != [FORMAT, generation]:
        raise Unavailable("INDEX_GENERATION_CHANGED")
    return s[2:]


def replay(c, d, generation, old, block, prepare=None):
    # Capture a coherent delta. Close source read before generating postings.
    if c.in_transaction:
        raise ValueError("use an independent autocommit connection")
    c.execute("BEGIN")
    try:
        new = stamp(c)
        dirty = changes(c, old, new, 4096)
        rows = {v: [r for k in keys if (r := point(c, v, k))] for v, keys in dirty.items()}
    finally:
        c.rollback()
    if prepare is not None:
        # Durable intent must precede *any* write to a published DB.
        prepare(new)
    for view, keys in dirty.items():
        d.executemany("DELETE FROM search_document WHERE view=? AND source_id=?", ((view, k) for k in keys))
        block = add(d, view, block, rows[view])
    d.execute("INSERT OR REPLACE INTO search_meta VALUES('state',?)",
              (json.dumps([FORMAT, generation, new, block]),))
    return new


@contextmanager
def maintenance(base):
    # Process-safe single publisher, released by the OS after a crash.
    with closing(sqlite3.connect(str(base)+".lock", timeout=0)) as lock:
        lock.execute("BEGIN EXCLUSIVE")
        yield


def storage_usage(base):
    """Account for active, inactive, interrupted generations and sidecars."""
    files={}
    for f in base.parent.glob(base.name+"*"):
        if f.is_file():
            try:files[f.name]=f.stat().st_size
            except FileNotFoundError:pass
    reserve=DISK_BUDGET_BYTES//NOTIFICATION_RESERVE_FRACTION
    return {"bytes":sum(files.values()),"budget_bytes":DISK_BUDGET_BYTES,
            "derived_budget_bytes":DISK_BUDGET_BYTES-reserve,
            "notification_reserve_bytes":reserve,
            "free_bytes":shutil.disk_usage(base.parent).free,"files":files}


def storage_report(c):
    """Explicit operator status; not part of a request or startup scan."""
    result=storage_usage(path(c))
    # This scans only the notification subset through its partial index.
    # The size is logical UTF-8 bytes, not physical SQLite page overhead.
    if c.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_r2_dirty'").fetchone():
        columns=("entity_type","entity_id","event_type","payload_json","actor_id","session_id","created_at")
        expr="+".join("coalesce(length(cast("+x+" as blob)),0)" for x in columns)
        count,size=c.execute("SELECT count(*),coalesce(sum("+expr+"),0) FROM events INDEXED BY idx_r2_dirty WHERE event_type='R2_DIRTY'").fetchone()
        result.update(notification_count=count,notification_logical_bytes=size,
                      notification_reserve_exceeded=size>result["notification_reserve_bytes"])
    result["source_db_bytes"]=int(c.execute("PRAGMA page_count").fetchone()[0])*int(c.execute("PRAGMA page_size").fetchone()[0])
    return result


def limit_storage(d,base,file):
    """Bound main DB and allow conservative space for rollback journal.

    The single maintenance publisher holds the lock. SQLite's page ceiling
    stops growth before commit, not after publishing an oversized generation.
    A third of remaining capacity is usable DB space; the other two thirds
    cover journal records and transaction overhead. Never prune original data
    or unlink a prior generation to make room.
    """
    usage=storage_usage(base)
    current=usage["files"].get(file.name,0)
    remaining=min(usage["derived_budget_bytes"]-(usage["bytes"]-current),
                  current+max(0,usage["free_bytes"]-DISK_RESERVE_BYTES))
    allowance=(remaining-DISK_OVERHEAD_BYTES)//3
    page_size=d.execute("PRAGMA page_size").fetchone()[0]
    pages=allowance//page_size
    if pages<1 or pages<d.execute("PRAGMA page_count").fetchone()[0]:
        raise Unavailable("INDEX_DISK_BUDGET")
    if d.execute("PRAGMA journal_mode").fetchone()[0].lower()!="delete":
        raise Unavailable("INDEX_JOURNAL_MODE")
    if d.execute("PRAGMA max_page_count="+str(pages)).fetchone()[0]!=pages:
        raise Unavailable("INDEX_DISK_BUDGET")


def atomic_json(target, payload):
    tmp=target.with_name(target.name+".tmp")
    with tmp.open("w",encoding="utf8") as f:
        json.dump(payload,f,separators=(",",":"))
        f.flush()
        os.fsync(f.fileno())
    # Windows readers may briefly hold a non-delete-sharing handle.
    for attempt in range(12):
        try:
            os.replace(tmp,target)
            return
        except PermissionError:
            if attempt==11:raise
            time.sleep(.01)


def pending_path(base):
    return base.with_name(base.name+".pending")


def recover_pending(base):
    """Repair publication after SQLite's atomic commit or rollback.

    Only the sole maintenance publisher calls this, with the process-safe
    lock held. A durable intent identifies the exact previously valid
    generation and the two allowed transactional states. A changed file
    without intent is still rejected. Never bless a partial or unknown
    transaction; never rebuild or delete the original index to repair it.
    """
    pending=pending_path(base)
    if not pending.exists():return False
    try:
        intent=json.loads(pending.read_text("utf8"))
        if set(intent)!={"generation","identity","old","new"}:
            raise ValueError("invalid intent")
        generation=uuid.UUID(intent["generation"]).hex
        file=base.with_name(base.name+"."+generation)
        ptr_generation,ptr_identity=json.loads(base.read_text("utf8"))
        if uuid.UUID(ptr_generation).hex!=generation:
            raise ValueError("publication changed")
        if ptr_identity not in (intent["identity"],identity(file)):
            raise ValueError("publication identity changed")
        # RW open is necessary for SQLite to recover any hot rollback journal.
        with closing(sqlite3.connect(file.as_uri()+"?mode=rw",uri=True,timeout=1)) as d:
            d.execute("PRAGMA trusted_schema=OFF")
            actual=state(d,generation)
            if actual!=intent["old"] and not (
                    actual[0]==intent["new"] and type(actual[1]) is int and actual[1]>=intent["old"][1]):
                raise ValueError("unexpected transactional state")
            if d.execute("PRAGMA quick_check").fetchone()[0]!="ok":
                raise ValueError("index quick_check failed")
        atomic_json(base,[generation,identity(file)])
        pending.unlink()
        return True
    except (OSError,ValueError,TypeError,IndexError,KeyError) as exc:
        # SQLite locking errors remain distinct and can be retried by watch.
        raise Unavailable("INDEX_RECOVERY_REQUIRED") from exc


def refresh(c, *, rebuild=False):
    try:
        return _refresh(c,rebuild=rebuild)
    except sqlite3.OperationalError as exc:
        if getattr(exc,"sqlite_errorcode",None)==sqlite3.SQLITE_FULL:
            raise Unavailable("INDEX_DISK_BUDGET") from exc
        raise


def _refresh(c, *, rebuild=False):
    """Explicit offline build or asynchronous incremental worker. No source writes."""
    base=path(c)
    with maintenance(base):
        if pending_path(base).exists():
            if rebuild:
                # Preserve an interrupted active generation if recoverable.
                # Explicit rebuild is allowed to replace an irrecoverable
                # derived index, not any source data.
                try:recover_pending(base)
                except Unavailable:pass
            else:
                recover_pending(base)
        current=stamp(c)
        if not current:raise Unavailable("NOT_INSTALLED")
        if rebuild:
            generation=uuid.uuid4().hex
            file=base.with_name(base.name+"."+generation)
        else:
            file,generation=published(base)
        old_identity=identity(file) if not rebuild else None
        pending=pending_path(base)
        own_intent=False
        def prepare(new):
            nonlocal own_intent
            atomic_json(pending,{"generation":generation,"identity":old_identity,
                                 "old":[old,block],"new":new})
            own_intent=True
        try:
            with closing(sqlite3.connect(file,timeout=1)) as d:
                if not rebuild:
                    old,block=state(d,generation)
                    if old[:2]==current[:2]:return generation
                limit_storage(d,base,file)
                if rebuild:
                    d.executescript(DDL)
                    old,block=current,0
                    for view in VIEWS:
                        last=None
                        while True:
                            sql=source_sql(view,scan=True)
                            args=()
                            if last is not None:
                                sql+=" AND s.rowid>?"
                                args=(last,)
                            rows=c.execute(sql+" ORDER BY s.rowid LIMIT 1024",args).fetchall()
                            if not rows:break
                            last=rows[-1][0]
                            block=add(d,view,block,rows)
                            if block%32==0:d.commit()
                    d.commit()
                    if d.execute("PRAGMA quick_check").fetchone()[0]!="ok":
                        raise Unavailable("INDEX_CHECK_FAILED")
                d.execute("BEGIN IMMEDIATE")
                replay(c,d,generation,old,block,prepare=None if rebuild else prepare)
                d.commit()
            atomic_json(base,[generation,identity(file)])
            if pending.exists():pending.unlink()
            return generation
        except BaseException:
            # Closing SQLite above rolls back uncommitted writes. If this is
            # a normal exception, repair immediately; on process termination
            # the next publisher repairs using the same durable intent.
            if own_intent and pending.exists():
                try:recover_pending(base)
                except (Unavailable,sqlite3.Error,OSError):
                    pass # durable intent retained; never forge a clean pointer
            raise


def unpack(blob):
    if blob[:1] == b"S":
        import struct
        if len(blob)<5 or (len(blob)-1)%4:
            raise Unavailable("INVALID_POSTING")
        pos = struct.unpack("<%dI" % ((len(blob)-1)//4), blob[1:])
        raw = bytearray(1+(pos[-1] >> 3))
        for i in pos:
            raw[i >> 3] |= 1 << (i & 7)
    elif blob[:1] == b"Z":
        raw = zlib.decompress(blob[1:])
    else:
        raise Unavailable("INVALID_POSTING")
    return int.from_bytes(raw, "little")


def later(t, k, after):
    return after is None or t < after[0] or (t == after[0] and k > after[1])


def candidates(d, view, q, problem, actor, after, dirty, result, cap, budget):
    width = min(len(q), 3)
    terms = {}
    for i in range(len(q)-width+1):
        terms.setdefault(q[i:i+width], []).append(i)
    remaining = 200000
    size = 32 << 20
    def check(cost=1, count=0):
        nonlocal remaining, size
        remaining -= cost
        size -= count
        if remaining < 0 or size < 0:
            raise Unavailable("POSTING_LIMIT")
        budget.check_time()

    # Intersect block lists before reading any position payload.
    possible = None
    counts = {}
    for g in terms:
        ids = {r[0] for r in d.execute(
            "SELECT block FROM search_posting WHERE view=? AND gram=? LIMIT ?",
            (view, g, remaining+1))}
        check(len(ids))
        counts[g] = len(ids)
        possible = ids if possible is None else possible & ids
        if not possible:
            return
    by_frequency = sorted(terms, key=counts.get)
    blocks = []
    for b in possible:
        info = json.loads(d.execute("SELECT value FROM search_meta WHERE name=?", (view+str(b),)).fetchone()[0])
        if later(info[3], info[4], after):
            blocks.append(info)
    blocks.sort(key=lambda r: r[2])
    blocks.sort(key=lambda r: r[1], reverse=True)
    for block, t, k, _, _ in blocks:
        if len(result) >= cap and later(t, k, (result[-1][2], result[-1][1])):
            break
        def fetch(g):
            blob = d.execute("SELECT bits FROM search_posting WHERE view=? AND gram=? AND block=?",
                             (view, g, block)).fetchone()[0]
            check(1, len(blob))
            return blob
        matches = -1
        for gram in by_frequency:
            mask = unpack(fetch(gram))
            for shift in terms[gram]:
                matches &= mask >> shift
                if not matches:
                    break
            if not matches:
                break
        if not matches:
            continue
        directory = json.loads(zlib.decompress(fetch("")))
        starts = [r[0] for r in directory]
        slots = 0
        while matches:
            j = bisect_right(starts, matches.bit_length()-1)-1
            slots |= directory[j][1]
            matches &= (1 << starts[j])-1
        # Slots inside each block are already in legacy order.
        taken = 0
        while slots and taken < cap:
            batch = []
            while slots and len(batch) < cap:
                bit = slots & -slots
                slots ^= bit
                batch.append(bit.bit_length()-1)
            check(len(batch))
            sql = ("SELECT block,source_id,created,problem,actor FROM search_document "
                   "WHERE block=? AND slot IN (" + ",".join("?" for _ in batch) + ") ORDER BY slot")
            for row in d.execute(sql, (block,*batch)):
                if row[1] not in dirty and later(row[2],row[1],after) and (
                        problem is None or row[3] == problem) and (actor is None or row[4] == actor):
                    result.append(row)
                    taken += 1
                    if taken >= cap:
                        break
        order(result)
        del result[cap:]


def window(c, view, query, problem, actor, after, maximum, budget):
    """Called only after the original policy checks; return no derived text."""
    try:
        source = stamp(c)
        base = path(c)
        file, generation = published(base)
        with closing(sqlite3.connect(file.as_uri()+"?mode=ro", uri=True, timeout=.05)) as d:
            d.execute("PRAGMA trusted_schema=OFF")
            d.execute("BEGIN")
            d.set_progress_handler(lambda: int(time.monotonic() > budget.deadline), 1000)
            old, _ = state(d, generation)
            dirty = changes(c, old, source, 32, view)[view]
            result = []
            for key in dirty:
                row = point(c, view, key, keys_only=True)
                if row and later(row[2], row[1], after) and (problem is None or row[3] == problem) and (
                        actor is None or row[4] == actor):
                    result.append(row)
            order(result)
            q = c.execute("SELECT lower(?)", (query,)).fetchone()[0]
            candidates(d, view, q, problem, actor, after, dirty, result, maximum+1, budget)
            if published(base) != (file, generation):
                raise Unavailable("GENERATION_CHANGED")
            mode = "INDEXED_WITH_DELTA" if dirty else "INDEXED_EXACT"
            return [{"search_id":r[1],"created_at":r[2]} for r in result], generation, mode
    except Unavailable:
        raise
    except (sqlite3.Error, OSError, ValueError, TypeError, IndexError, KeyError, zlib.error, OverflowError) as exc:
        raise Unavailable("INDEX_UNAVAILABLE") from exc

