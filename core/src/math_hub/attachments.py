"""Immutable evidence files; bytes are data only, never executed or written as paths."""
import base64
import hashlib
import re

from .models import ConflictError, NotFoundError

KINDS = ("SOURCE", "CERTIFICATE", "SOLVER_INPUT", "EXECUTION_LOG", "REPRODUCTION", "ENVIRONMENT", "OTHER")
KEY = "attachments_v1"
MAX_BYTES = 512 * 1024

def prepare(items):
    if not isinstance(items, list) or len(items) > 16:
        raise ValueError("attachments must be a list of at most 16 files")
    rows, seen, total = [], set(), 0
    for item in items:
        if not isinstance(item, dict) or set(item) != {"filename", "kind", "encoding", "content"}:
            raise ValueError("Attachment needs filename, kind, encoding and content")
        name, kind, encoding, content = (item[k] for k in ("filename", "kind", "encoding", "content"))
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}", name) or name.endswith(".") or name.lower() in seen:
            raise ValueError("Unique safe basename required; no paths")
        if kind not in KINDS or not isinstance(content, str):
            raise ValueError("Invalid attachment kind or content")
        if encoding == "utf8":
            data = content.encode("utf-8")
        elif encoding == "base64":
            data = base64.b64decode(content, validate=True)
        else:
            raise ValueError("encoding must be utf8 or base64")
        total += len(data)
        if not data or total > MAX_BYTES:
            raise ValueError("Nonempty attachments; combined decoded size at most 512 KiB")
        seen.add(name.lower())
        rows.append((name, kind, hashlib.sha256(data).hexdigest(), data))
    return rows

def manifest(rows):
    return [{"filename":name,"kind":kind,"sha256":digest,"size_bytes":len(data)} for name,kind,digest,data in rows]

def checked_rows(conn, artifact):
    import json
    meta = json.loads(artifact["metadata_json"])
    from .snapshot_reads import rows as read_rows
    rows = [tuple(r) for r in read_rows(conn,"SELECT filename,kind,sha256,data FROM artifact_attachments WHERE artifact_id=? ORDER BY filename",(artifact["artifact_id"],))]
    if any(hashlib.sha256(data).hexdigest()!=digest for _,_,digest,data in rows):
        raise ConflictError("Attachment hash mismatch")
    if sorted(meta.get(KEY, []),key=lambda x:x["filename"]) != manifest(rows):
        raise ConflictError("Attachment manifest mismatch")
    return rows

def snapshot(conn, artifact):
    rows=checked_rows(conn,artifact)
    return [{**m,"content_base64":base64.b64encode(row[3]).decode("ascii")} for m,row in zip(manifest(rows),rows)]

def read_artifact_attachment(svc, artifact_id, filename, offset=0, limit=32768):
    if not isinstance(offset,int) or not isinstance(limit,int) or offset<0 or not 1<=limit<=32768:
        raise ValueError("Invalid byte range (max 32768 bytes)")
    with svc.db.read_tx() as conn:
        a=conn.execute("SELECT * FROM artifacts WHERE artifact_id=?",(artifact_id,)).fetchone()
        if not a: raise NotFoundError("Artifact not found")
        for name,kind,digest,data in checked_rows(conn,a):
            if name==filename:
                chunk=data[offset:offset+limit]
                return {"artifact_id":artifact_id,"filename":name,"kind":kind,"sha256":digest,"size_bytes":len(data),"offset":offset,"next_offset":offset+len(chunk) if offset+len(chunk)<len(data) else None,"content_base64":base64.b64encode(chunk).decode("ascii")}
        raise NotFoundError("Attachment not found")

def checked_manifest(conn, artifact):
    """Scheduling hint only; certification and content reads still hash bytes."""
    import json
    rows=[dict(r) for r in conn.execute("SELECT filename,kind,sha256,length(data) AS size_bytes FROM artifact_attachments WHERE artifact_id=? ORDER BY filename",(artifact["artifact_id"],))]
    if sorted(json.loads(artifact["metadata_json"]).get(KEY,[]),key=lambda x:x["filename"])!=rows:
        raise ConflictError("Attachment manifest mismatch")
