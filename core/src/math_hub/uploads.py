"""Bounded, resumable transport; never creates verification evidence."""
import hashlib
import re
import time
import uuid

from .models import ConflictError, NotFoundError

MAX_BYTES = 2 * 1024 * 1024
MAX_CHUNK = 24 * 1024
TTL = 86400

# Only sealing and resolving need the full payload. SQLite length(BLOB)
# returns its byte count, including embedded NULs and multibyte characters.
_STATUS_FIELDS = "upload_id,problem_id,expected_bytes,expected_sha256,expires_at,artifact_id,length(data) AS size"


def _row(conn, upload_id, actor_id, *, payload=False):
    if not isinstance(upload_id, str) or not upload_id:
        raise ValueError("Unknown or expired upload")
    fields = _STATUS_FIELDS + (",data" if payload else "")
    row = conn.execute(f"SELECT {fields} FROM artifact_uploads WHERE upload_id=? AND actor_id=?",
                       (upload_id, actor_id)).fetchone()
    if row is None or row["expires_at"] <= time.time():
        raise ValueError("Unknown or expired upload")
    return row


def _status(row):
    return {"upload_id": row["upload_id"], "next_offset": row["expected_bytes"] if row["artifact_id"] else row["size"],
            "expected_bytes": row["expected_bytes"], "expected_sha256": row["expected_sha256"],
            "artifact_id": row["artifact_id"], "max_chunk_bytes": MAX_CHUNK}


def check_recovery_key(conn, actor_id, key, *, upload=False):
    # Before recovery, rule out reuse across the two historical key stores.
    # A retired upload key can also have a newer live incarnation.
    if not key:
        raise ConflictError("Missing original recovery key")
    if upload and conn.execute("SELECT 1 FROM idempotency_keys WHERE idempotency_key=?", (key,)).fetchone():
        raise ConflictError("Recovery key already used for another operation")
    if not upload and conn.execute("SELECT 1 FROM artifact_uploads WHERE actor_id=? AND idempotency_key=?",
                                   (actor_id, key)).fetchone():
        raise ConflictError("Recovery key already used for an upload")
    if conn.execute("""SELECT 1 FROM artifact_uploads WHERE actor_id=? AND idempotency_key GLOB 'expired:*'
                    AND idempotency_key='expired:'||upload_id||hex(zeroblob(48))||':'||?""",
                    (actor_id, key)).fetchone():
        raise ConflictError("Expired upload key cannot be recovered")


def begin_artifact_upload(svc, *, actor_id, session_id, problem_id, idempotency_key, expected_bytes=None, expected_sha256=None,
                          _recover_sent_at=None):
    open_mode=expected_bytes is None and expected_sha256 is None
    if open_mode:
        expected_bytes,expected_sha256=0,""
    if not open_mode and (type(expected_bytes) is not int or not 1 <= expected_bytes <= MAX_BYTES):
        raise ValueError("Invalid expected_bytes")
    if not open_mode and (not isinstance(expected_sha256, str) or not re.fullmatch("[0-9a-f]{64}", expected_sha256)):
        raise ValueError("Expected SHA-256 must be 64 lowercase hexadecimal digits")
    if not isinstance(problem_id, str) or not problem_id:
        raise ValueError("Invalid problem_id")
    if not isinstance(idempotency_key, str) or not 1 <= len(idempotency_key) <= 128:
        raise ValueError("Invalid idempotency key")
    with svc.db.write_tx() as conn:
        now = time.time()
        recovering = _recover_sent_at is not None
        if recovering:
            if type(_recover_sent_at) is not int or not now - TTL < _recover_sent_at <= now:
                raise ConflictError("Upload recovery requires the original send time within 24 hours")
            check_recovery_key(conn, actor_id, idempotency_key, upload=True)
        else:
            # Keep expired data and its original key for operator recovery.
            conn.execute("""UPDATE artifact_uploads
                         SET idempotency_key='expired:'||upload_id||hex(zeroblob(48))||':'||idempotency_key
                         WHERE actor_id=? AND idempotency_key=? AND expires_at<=?""",
                         (actor_id,idempotency_key,now))
        if not conn.execute("SELECT 1 FROM problems WHERE problem_id=?", (problem_id,)).fetchone():
            raise NotFoundError(f"Problem not found: {problem_id}")
        prior = conn.execute(f"SELECT {_STATUS_FIELDS} FROM artifact_uploads WHERE actor_id=? AND idempotency_key=?",
                             (actor_id,idempotency_key)).fetchone()
        if prior:
            if recovering and prior["expires_at"] <= now:
                raise ConflictError("Expired upload cannot be recovered")
            same_limits = (prior["expected_bytes"], prior["expected_sha256"]) == (expected_bytes, expected_sha256)
            if prior["problem_id"] != problem_id or ((recovering or not open_mode) and not same_limits):
                raise ValueError("Upload idempotency conflict")
            return dict(_status(prior), recovery_status="EXISTING") if recovering else _status(prior)
        if conn.execute("SELECT count(*) FROM artifact_uploads WHERE actor_id=? AND artifact_id IS NULL AND expires_at>?",(actor_id,now)).fetchone()[0] >= 8:
            raise ValueError("Actor upload quota exceeded")
        if conn.execute("SELECT count(*) FROM artifact_uploads WHERE artifact_id IS NULL AND expires_at>?",(now,)).fetchone()[0] >= 64:
            raise ValueError("Global upload quota exceeded")
        uid = "upload_" + uuid.uuid4().hex
        conn.execute("INSERT INTO artifact_uploads VALUES (?,?,?,?,?,?,?,?,NULL)",
                     (uid,actor_id,problem_id,idempotency_key,expected_bytes,expected_sha256,b"",time.time()+TTL))
        result = _status(_row(conn,uid,actor_id))
        return dict(result, recovery_status="CREATED") if recovering else result


def append_artifact_chunk(svc, *, actor_id, session_id, upload_id, offset, content):
    if type(offset) is not int or offset < 0 or not isinstance(content,str):
        raise ValueError("Invalid chunk")
    data = content.encode("utf-8")
    if not 1 <= len(data) <= MAX_CHUNK:
        raise ValueError("Chunk exceeds byte limit or is empty")
    if not isinstance(upload_id, str) or not upload_id:
        raise ValueError("Unknown or expired upload")

    def prepare(conn):
        # Fetch at most the replay range. Never decode an existing binary prefix.
        row = conn.execute(
            """SELECT upload_id,artifact_id,expected_bytes,expected_sha256,expires_at,
                      length(data) AS size,
                      CASE WHEN length(data)>? THEN substr(data,?,?) END AS prior
               FROM artifact_uploads WHERE upload_id=? AND actor_id=?""",
            (offset, min(offset, MAX_BYTES)+1, len(data), upload_id, actor_id),
        ).fetchone()
        if row is None or row["expires_at"] <= time.time():
            raise ValueError("Unknown or expired upload")
        if row["artifact_id"]:
            raise ValueError("Upload already committed")
        size = row["size"]
        if offset < size:
            if row["prior"] != data:
                raise ValueError("Chunk replay conflict")
        elif offset != size or offset+len(data) > (row["expected_bytes"] or MAX_BYTES):
            raise ValueError("Incorrect offset or upload would overflow")
        return row

    if offset > MAX_BYTES:
        raise ValueError("Incorrect offset or upload would overflow")
    plans = []
    with svc.db.prepared_write_tx(
        prepare, lambda _, plan: plans.append(plan), retries=2,
        require_prepared=True, conflict="UPLOAD_SNAPSHOT_CHANGED",
    ) as conn:
        row = plans[0]
        if row["expires_at"] <= time.time():
            raise ValueError("Unknown or expired upload")
        size = row["size"]
        if offset == size:
            conn.execute("UPDATE artifact_uploads SET data=CAST(data || ? AS BLOB) WHERE upload_id=? AND actor_id=?",
                         (data, upload_id, actor_id))
            size += len(data)
        if row["expires_at"] <= time.time():
            raise ValueError("Unknown or expired upload")
        return {"upload_id": upload_id, "next_offset": size,
                "expected_bytes": row["expected_bytes"], "expected_sha256": row["expected_sha256"],
                "artifact_id": None, "max_chunk_bytes": MAX_CHUNK}


def read_artifact_upload(svc, *, actor_id, upload_id):
    with svc.db.read_tx() as conn:
        return _status(_row(conn,upload_id,actor_id))


def seal_artifact_upload(svc, *, actor_id, session_id, upload_id, expected_offset):
    """Explicitly finish an open upload when the client cannot compute a hash."""
    if type(expected_offset) is not int or not 1<=expected_offset<=MAX_BYTES:
        raise ValueError("Invalid final offset")
    with svc.db.write_tx() as conn:
        row=_row(conn,upload_id,actor_id,payload=True)
        if row["artifact_id"]:
            raise ValueError("Upload already committed")
        data=row["data"]
        if len(data)!=expected_offset:
            raise ValueError("Final offset mismatch")
        digest=hashlib.sha256(data).hexdigest()
        if row["expected_bytes"] and (row["expected_bytes"]!=len(data) or row["expected_sha256"]!=digest):
            raise ValueError("Upload integrity mismatch")
        conn.execute("UPDATE artifact_uploads SET expected_bytes=?,expected_sha256=? WHERE upload_id=?",
                     (len(data),digest,upload_id))
        return _status(_row(conn,upload_id,actor_id))


def resolve(conn, *, upload_id, actor_id, problem_id):
    row = _row(conn,upload_id,actor_id,payload=True)
    if row["artifact_id"] or row["problem_id"] != problem_id:
        raise ValueError("Upload already committed or belongs to another problem")
    data = row["data"]
    if len(data) != row["expected_bytes"] or hashlib.sha256(data).hexdigest() != row["expected_sha256"]:
        raise ValueError("Upload incomplete or SHA-256 mismatch")
    return data.decode("utf-8")


def consume(conn, upload_id, artifact_id):
    conn.execute("UPDATE artifact_uploads SET data=?,artifact_id=? WHERE upload_id=?", (b"",artifact_id,upload_id))
