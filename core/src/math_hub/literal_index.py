"""Optional read-only, contentless candidate index. The hub remains authoritative."""
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
from contextlib import closing, contextmanager
from contextvars import ContextVar
from functools import lru_cache
import time


_plan_end = ContextVar("literal_plan_end", default=None)


@contextmanager
def planning_until(deadline):
    token = _plan_end.set(deadline)
    try:
        yield
    finally:
        _plan_end.reset(token)


def _expired():
    end = _plan_end.get()
    return end is not None and time.monotonic() >= end


def _check_time():
    if _expired():
        raise TimeoutError("Use direct search")


def _index_reader(path):
    index = sqlite3.connect(path.as_uri()+"?mode=ro&immutable=1", uri=True)
    index.set_progress_handler(_expired, 1000)
    return closing(index)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()


def build(source, destination):
    """Offline only. Use a new file, never migrate the source database."""
    destination=Path(destination)
    with destination.open("xb"):
        pass
    db=sqlite3.connect(destination)
    try:
        db.executescript("""
        CREATE TABLE covered(id INTEGER PRIMARY KEY,aid TEXT UNIQUE,sha TEXT);
        CREATE VIRTUAL TABLE grams USING fts5(body,content='',detail=none,
                     tokenize='trigram case_sensitive 1');
        """)
        for i,(aid,sha,body) in enumerate(source.execute(
                "SELECT artifact_id,content_hash,content FROM artifacts"),1):
            if not isinstance(body,str) or "\x00" in body or hashlib.sha256(body.encode()).hexdigest()!=sha:
                continue
            db.execute("INSERT INTO covered VALUES(?,?,?)",(i,aid,sha))
            db.execute("INSERT INTO grams(rowid,body) VALUES(?,lower(?))",(i,body))
        db.execute("INSERT INTO grams(grams) VALUES('optimize')")
        db.execute("INSERT INTO grams(grams) VALUES('integrity-check')")
        db.commit()
        if db.execute("PRAGMA quick_check").fetchone()[0]!="ok":
            raise ValueError("Index integrity")
    finally:
        db.close()
    return digest(destination)


@lru_cache(maxsize=4)
def _valid(path,identity):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            _check_time()
            chunk = stream.read(256 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest() == path.stem


def _identity(path):
    info = path.stat()
    return (info.st_ino, info.st_mtime_ns, info.st_ctime_ns, info.st_size)


@lru_cache(maxsize=1)
def _coverage(path, identity):
    # Bound derived memory. Missing rows, including those beyond this window,
    # are never excluded. The next query must see the same verified generation.
    with _index_reader(path) as index:
        return {aid: (rid, sha) for rid, aid, sha in index.execute(
            "SELECT id,aid,sha FROM covered ORDER BY id LIMIT 20000")}


def candidates(conn, sql, params, query, folder=None):
    # Only ASCII trigrams are necessary conditions. Post-filter all matches
    # with SQLite's original literal comparison, including title-only hits.
    pieces=list(dict.fromkeys(re.findall(r"(?=([A-Za-z0-9_]{3}))",query)))
    from .tx_observe import search_stage
    import time
    tick=time.perf_counter()
    if not pieces:
        return sql,params
    if folder is None:
        folder=Path(__file__).resolve().parents[2]/"data"/"diagnostics"/"literal"
    try:
        if not folder.is_dir() or folder.is_symlink():
            return sql,params
        files=[p for p in folder.glob("*.sqlite") if re.fullmatch("[0-9a-f]{64}",p.stem)]
        if not files:
            return sql,params
        path=max(files,key=lambda p:p.stat().st_mtime_ns)
        path = path.absolute()
        identity = _identity(path)
        if path.is_symlink() or not _valid(path, identity):
            return sql, params
        _check_time()
        search_stage("lookup",tick)
        tick=time.perf_counter()
        terms = " AND ".join('"'+s.lower()+'"' for s in pieces[:12])
        # Keep optional index handles separate from the caller's read transaction.
        # In particular DETACH inside BEGIN DEFERRED can fail with SQLITE_LOCKED.
        # Legacy pages can bind larger candidate sets as one JSON array.
        # Retain the original threshold for arbitrary SQL callers.
        cap = 2049 if sql.startswith("WITH knowledge AS (") else 256
        with _index_reader(path) as index:
            hits = {r[0] for r in index.execute(
                "SELECT rowid FROM grams WHERE grams MATCH ? LIMIT ?", (terms,cap))}
        search_stage("index",tick,count=len(hits))
        columns = "title,content,created_at,artifact_id"
        if len(hits) >= cap or sql.count(columns) != 1 or sql.count("FROM artifacts") != 1:
            return sql, params
        tick=time.perf_counter()
        coverage = _coverage(path, identity)
        search_stage("coverage",tick,count=len(coverage))
        # A broad posting list is more expensive than the ordered direct
        # page. This changes only the plan, never which rows are accepted.
        if cap > 256 and len(hits) >= 256 and 2 * len(hits) >= len(coverage):
            return sql, params
        tick=time.perf_counter()
        if _identity(path) != identity or path.is_symlink():
            return sql, params
        indexed = conn.execute(
            "SELECT 1 FROM main.sqlite_master WHERE type='index' AND name='idx_search_artifact_meta'"
        ).fetchone()
        source = "FROM artifacts" + (" INDEXED BY idx_search_artifact_meta" if indexed else "")
        # Compare metadata under the very same main DB snapshot used by the
        # actual search. A stale snapshot cannot hide changed or new content.
        possible = []
        for aid, sha in conn.execute("SELECT artifact_id,content_hash " + source):
            if _expired():
                # Do not discard the posting list and restart a cold body
                # scan just because the metadata pass ran out of time.
                if indexed and cap > 256:
                    search_stage("metadata", tick, count=len(possible))
                    return _exclude_known_misses(sql, params, query, source, columns,
                                                 coverage, hits)
                return sql, params
            covered = coverage.get(aid)
            if covered is None or covered[0] in hits or covered[1] != sha:
                possible.append(aid)
                if len(possible) > max(512,cap-1):
                    search_stage("metadata",tick,count=len(possible))
                    if indexed and cap > 256:
                        return _exclude_known_misses(sql, params, query, source, columns,
                                                     coverage, hits)
                    return sql, params
        search_stage("metadata",tick,count=len(possible))
        predicate = "artifact_id IN (" + ",".join("?" for _ in possible) + ")" if possible else "0"
        if len(possible) > 512:
            predicate = "artifact_id IN (SELECT value FROM json_each(?))"
            possible = [json.dumps(possible)]
        return _filtered(sql, params, query, source, indexed, columns, predicate, possible)
    except (OSError, sqlite3.Error):
        return sql, params


def _exclude_known_misses(sql, params, query, source, columns, coverage, hits):
    # Recheck every row in the main query's own snapshot. Only exclude a
    # verified (id, digest) pair that cannot match the body. New rows, stale
    # digests and title hits always pass. The main SQL deadline still applies.
    from .tx_observe import search_stage
    tick = time.perf_counter()
    excluded = [[aid, sha] for aid, (rid, sha) in coverage.items()
                if rid not in hits and isinstance(aid, str) and isinstance(sha, str)]
    encoded = json.dumps(excluded, ensure_ascii=False, separators=(",", ":"))
    search_stage("exclusions", tick, count=len(excluded))
    predicate = ("json_array(artifact_id,content_hash) NOT IN "
                 "(SELECT value FROM json_each(?))")
    return _filtered(sql, params, query, source, True, columns, predicate, [encoded])


def _filtered(sql, params, query, source, indexed, columns, predicate, possible):
    body = ("(SELECT src.content FROM main.artifacts src "
            "WHERE src.artifact_id=artifacts.artifact_id)" if indexed else "content")
    field = (f"CASE WHEN {predicate} OR instr(lower(title),lower(?))>0 "
             f"THEN {body} ELSE '' END AS content")
    fast = sql.replace("FROM artifacts", source, 1).replace(
        columns, "title,"+field+",created_at,artifact_id", 1)
    return fast, (*possible, query, *params)
