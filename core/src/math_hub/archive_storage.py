"""Lossless, optional compression of immutable historical archives.

This is storage/presentation only. No certificate, author, review, target
hash or signed evidence is replaced by a live reference. Default writes remain
legacy until the operator enables the audited storage format.
"""
import hashlib
import json
import os
import zlib
from .db import canonical_json
from .models import ConflictError

MARKER="_archive_storage_v1"
MAX_RAW=64*1024*1024


def install(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS archive_snapshot_payloads (
        archive_id TEXT PRIMARY KEY REFERENCES research_archives(archive_id) ON DELETE CASCADE,
        sha256 TEXT NOT NULL, raw_bytes INTEGER NOT NULL CHECK(raw_bytes>0),
        compressed BLOB NOT NULL)""")


def enabled():
    return os.environ.get("MATH_HUB_ARCHIVE_COMPRESS")=="1"


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def decode_snapshot(conn,row,*,side_present=None):
    text=row["snapshot_json"]
    value=json.loads(text)
    if not isinstance(value,dict): raise ConflictError("Invalid archive snapshot")
    if MARKER not in value:
        # Legacy archives have no side payload. A lost envelope marker must
        # not silently turn a compact archive into an incomplete full read.
        if side_present is None:
            side_present=bool(conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='archive_snapshot_payloads'").fetchone() and conn.execute("SELECT 1 FROM archive_snapshot_payloads WHERE archive_id=?",(row["archive_id"],)).fetchone())
        if side_present: raise ConflictError("Archive payload exists without its storage reference")
        return text,value
    ref=value[MARKER]
    if (not isinstance(ref,dict) or set(ref)!={"codec","sha256","raw_bytes"}
        or ref["codec"]!="zlib" or type(ref["raw_bytes"]) is not int
        or not 0<ref["raw_bytes"]<=MAX_RAW):
        raise ConflictError("Invalid archive storage reference")
    meta=conn.execute("SELECT sha256,raw_bytes,typeof(compressed),length(compressed) FROM archive_snapshot_payloads WHERE archive_id=?",
                      (row["archive_id"],)).fetchone()
    if meta is None or meta[0]!=ref["sha256"] or meta[1]!=ref["raw_bytes"] or meta[2]!="blob" or not 0<meta[3]<=MAX_RAW:
        raise ConflictError("Archive payload missing or inconsistent")
    stored=conn.execute("SELECT sha256,raw_bytes,compressed FROM archive_snapshot_payloads WHERE archive_id=?",
                        (row["archive_id"],)).fetchone()
    if (stored is None or stored[0]!=ref["sha256"] or stored[1]!=ref["raw_bytes"]
        or not isinstance(stored[2],bytes) or len(stored[2])>MAX_RAW):
        raise ConflictError("Archive payload missing or inconsistent")
    try:
        decoder=zlib.decompressobj()
        raw=decoder.decompress(stored[2],ref["raw_bytes"]+1)
        if (len(raw)!=ref["raw_bytes"] or not decoder.eof or decoder.unused_data
            or decoder.unconsumed_tail or _digest(raw)!=ref["sha256"]):
            raise ValueError("invalid compressed payload")
        original=raw.decode("utf-8")
        snap=json.loads(original)
        if (not isinstance(snap,dict) or MARKER in snap
            or set(value)-{MARKER,"novelty"} or ("novelty" in value)!=("novelty" in snap)
            or canonical_json(value.get("novelty"))!=canonical_json(snap.get("novelty"))):
            raise ValueError("metadata mismatch")
        return original,snap
    except (ValueError,TypeError,UnicodeError,zlib.error) as exc:
        raise ConflictError("Archive payload integrity failure") from exc


def raw_snapshot(conn,row):
    return decode_snapshot(conn,row)[0]

def compact(conn,row):
    """Within caller transaction; no destructive migration or implicit VACUUM."""
    original=raw_snapshot(conn,row)
    snap=json.loads(original)
    if MARKER in json.loads(row["snapshot_json"]):
        return False
    raw=original.encode("utf-8")
    if not 0<len(raw)<=MAX_RAW: return False
    packed=zlib.compress(raw,6)
    ref={"codec":"zlib","sha256":_digest(raw),"raw_bytes":len(raw)}
    envelope={MARKER:ref}
    if "novelty" in snap: envelope["novelty"]=snap["novelty"]
    text=canonical_json(envelope)
    if len(packed)+len(text.encode("utf-8"))+512>=len(raw):
        return False
    conn.execute("INSERT INTO archive_snapshot_payloads VALUES (?,?,?,?)",
                 (row["archive_id"],ref["sha256"],len(raw),packed))
    conn.execute("UPDATE research_archives SET snapshot_json=? WHERE archive_id=?",(text,row["archive_id"]))
    changed=conn.execute("SELECT archive_id,snapshot_json FROM research_archives WHERE archive_id=?",(row["archive_id"],)).fetchone()
    if raw_snapshot(conn,changed)!=original:
        raise ConflictError("Archive compression round trip failed")
    return True


def restore(conn,row):
    if MARKER not in json.loads(row["snapshot_json"]): return False
    original=raw_snapshot(conn,row)
    conn.execute("UPDATE research_archives SET snapshot_json=? WHERE archive_id=?",(original,row["archive_id"]))
    conn.execute("DELETE FROM archive_snapshot_payloads WHERE archive_id=?",(row["archive_id"],))
    return True


def view(row,raw,mode="full",offset=None,limit=12000):
    result=dict(row); result.pop("snapshot_json",None)
    if mode not in ("full","manifest","page"):
        raise ValueError("view must be full, manifest or page")
    if mode!="page" and offset is not None:
        raise ValueError("offset requires view=page")
    snapshot=json.loads(raw)
    result["novelty_at_archive"]=snapshot.get("novelty",{"status":"UNASSESSED","classification":"UNCERTAIN","certified_novel":False})
    if mode=="full":
        result["snapshot"]=snapshot
        return result
    encoded=raw.encode("utf-8")
    result.update(snapshot_sha256=_digest(encoded),snapshot_total_chars=len(raw),
                  snapshot_total_bytes=len(encoded),snapshot_omitted=True,
                  instruction="Historical snapshot, not current certification. For review read every exact page with view=page, offset=0 then next_snapshot_offset until complete.")
    if mode=="page":
        if offset is None: offset=0
        if type(offset) is not int or not 0<=offset<=len(raw) or type(limit) is not int or not 1<=limit<=24000:
            raise ValueError("Invalid archive page")
        page=raw[offset:offset+limit]
        result.update(snapshot_json_page=page,snapshot_offset=offset,
                      next_snapshot_offset=offset+len(page) if offset+len(page)<len(raw) else None)
    return result
