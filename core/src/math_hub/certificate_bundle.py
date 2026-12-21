"""Read-only integrity inspection for large collections of immutable note shards.

Never produces Lean evidence, checks mathematical coverage, or influences certification.
"""
import hashlib
import json
import re
import sqlite3
import time

from .models import ConflictError, NotFoundError
from .uploads import MAX_BYTES as MAX_SHARD_BYTES

MAX_BUNDLE_BYTES = 256 * 1024 * 1024
MAX_SHARDS = 256
MAX_MANIFEST_BYTES = 128 * 1024
READ_BYTES = 64 * 1024
READ_SECONDS = 5.0
HASH = re.compile(r"[0-9a-f]{64}\Z")
ID = re.compile(r"art_[0-9a-f]{10}\Z")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate manifest key")
        result[key] = value
    return result


def _digest(value):
    return isinstance(value, str) and HASH.fullmatch(value) is not None


def _manifest(raw):
    if not 1 <= len(raw) <= MAX_MANIFEST_BYTES:
        raise ValueError("Manifest byte limit exceeded")
    m = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    if not isinstance(m, dict) or set(m) != {"schema_version", "total_bytes", "sha256", "shards"}:
        raise ValueError("Invalid certificate manifest fields")
    if type(m["schema_version"]) is not int or m["schema_version"] != 1:
        raise ValueError("Invalid manifest version")
    if type(m["total_bytes"]) is not int or not 1 <= m["total_bytes"] <= MAX_BUNDLE_BYTES or not _digest(m["sha256"]):
        raise ValueError("Invalid bundle size or digest")
    shards = m["shards"]
    if not isinstance(shards, list) or not 1 <= len(shards) <= MAX_SHARDS:
        raise ValueError("Invalid shard count")
    seen = set()
    offset = 0
    for shard in shards:
        if not isinstance(shard, dict) or not {"artifact_id", "size_bytes", "sha256"} <= set(shard) or set(shard) - {"artifact_id", "offset", "size_bytes", "sha256"}:
            raise ValueError("Invalid shard fields")
        ident = shard["artifact_id"]
        if not isinstance(ident, str) or not ID.fullmatch(ident) or ident in seen:
            raise ValueError("Invalid or duplicate shard ID")
        if "offset" in shard and (type(shard["offset"]) is not int or shard["offset"] != offset):
            raise ValueError("Shard offsets must be contiguous in declared order")
        size = shard["size_bytes"]
        if type(size) is not int or not 1 <= size <= MAX_SHARD_BYTES or not _digest(shard["sha256"]):
            raise ValueError("Invalid shard size or digest")
        seen.add(ident)
        offset += size
        if offset > MAX_BUNDLE_BYTES:
            raise ValueError("Bundle byte limit exceeded")
    if offset != m["total_bytes"]:
        raise ValueError("Declared total size mismatch")
    return m


def _row(conn, ident):
    r = conn.execute(
        """SELECT rowid AS storage_rowid,artifact_id,problem_id,claim_id,claim_version,actor_id,kind,
                  content_hash,typeof(content) AS storage_type
           FROM artifacts WHERE artifact_id=?""", (ident,)
    ).fetchone()
    if r is None:
        raise NotFoundError("Certificate artifact not found")
    if r["kind"] != "note" or r["storage_type"] != "text":
        raise ConflictError("Certificate manifest and shards must be note artifacts")
    return r


def _check_time(deadline):
    if time.monotonic() >= deadline:
        raise TimeoutError("Certificate inspection time budget exhausted")


def _stream(conn, row, deadline, *, expected=None, maximum=MAX_SHARD_BYTES):
    with conn.blobopen("artifacts", "content", row["storage_rowid"], readonly=True) as blob:
        if not 1 <= len(blob) <= maximum or (expected is not None and len(blob) != expected):
            raise ConflictError("Artifact storage size mismatch")
        remaining = len(blob)
        while remaining:
            _check_time(deadline)
            b = blob.read(min(READ_BYTES, remaining))
            if not b:
                raise ConflictError("Incomplete artifact storage")
            remaining -= len(b)
            yield b


def inspect_bundle(svc, *, claim_id, artifact_id):
    """Hash one bounded snapshot, never accept an uploaded digest as proof."""
    if not isinstance(claim_id, str) or not claim_id or not isinstance(artifact_id, str) or not ID.fullmatch(artifact_id):
        raise ValueError("Exact claim and manifest artifact IDs required")
    deadline = time.monotonic() + READ_SECONDS
    result = {"claim_id": claim_id, "manifest_artifact_id": artifact_id,
              "advisory_only": True, "certification": False, "mathematical_coverage_checked": False,
              "lean_typecheck_performed": False}
    try:
        with svc.db.read_tx() as conn:
            conn.execute("PRAGMA busy_timeout=500")
            conn.execute("PRAGMA query_only=ON")
            conn.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
            checked_at_event_id=conn.execute("SELECT COALESCE(max(event_id),0) FROM events").fetchone()[0]
            if conn.execute("PRAGMA encoding").fetchone()[0].upper() != "UTF-8":
                raise ConflictError("Certificate storage requires UTF-8 database")
            c = conn.execute("SELECT problem_id,version,content_hash FROM claims WHERE claim_id=?", (claim_id,)).fetchone()
            if c is None:
                raise NotFoundError("Claim not found")
            a = _row(conn, artifact_id)
            if (a["claim_id"], a["claim_version"], a["problem_id"]) != (claim_id, c["version"], c["problem_id"]):
                raise ConflictError("Manifest must bind exact current claim revision")
            raw = b"".join(_stream(conn, a, deadline, maximum=MAX_MANIFEST_BYTES))
            if hashlib.sha256(raw).hexdigest() != a["content_hash"]:
                raise ConflictError("Manifest integrity mismatch")
            m = _manifest(raw)
            full = hashlib.sha256()
            total = 0
            scope = (a["problem_id"], claim_id, c["version"], a["actor_id"])
            for shard in m["shards"]:
                _check_time(deadline)
                if shard["artifact_id"] == artifact_id:
                    raise ConflictError("Self-referential manifest")
                r = _row(conn, shard["artifact_id"])
                if (r["problem_id"], r["claim_id"], r["claim_version"], r["actor_id"]) != scope:
                    raise ConflictError("Shard must match manifest problem, claim revision and author")
                if r["content_hash"] != shard["sha256"]:
                    raise ConflictError("Shard metadata binding mismatch")
                h = hashlib.sha256()
                for b in _stream(conn, r, deadline, expected=shard["size_bytes"]):
                    h.update(b)
                    full.update(b)
                    total += len(b)
                if h.hexdigest() != shard["sha256"]:
                    raise ConflictError("Shard integrity mismatch")
            if total != m["total_bytes"] or full.hexdigest() != m["sha256"]:
                raise ConflictError("Bundle integrity mismatch")
            _check_time(deadline)
            return {**result, "status": "STORAGE_INTEGRITY_OK", "problem_id": c["problem_id"],
                    "claim_version": c["version"], "claim_hash": c["content_hash"],
                    "checked_at_event_id": checked_at_event_id,
                    "manifest_sha256": a["content_hash"], "sha256": full.hexdigest(),
                    "shard_count": len(m["shards"]), "size_bytes": total,
                    "notice": "Only ordered bytes in the initial read snapshot checked, not subsequent updates. No theorem, coverage or certificate semantics verified."}
    except TimeoutError:
        pass
    except sqlite3.OperationalError as exc:
        if ((getattr(exc, "sqlite_errorcode", 0) or 0) & 255) not in (sqlite3.SQLITE_INTERRUPT, sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            raise
    return {**result, "status": "INCOMPLETE_RESOURCE_LIMIT",
            "notice": "Inspection did not finish; no integrity or proof conclusion."}
