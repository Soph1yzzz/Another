"""Offline Saya04b. An authenticated private copy is never a receipt or a queue."""
from contextlib import closing
import hashlib
import hmac
import json
import os
import re
import sqlite3
import stat
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.exceptions import InvalidTag
from .db import canonical_json
from .copy_fence import legacy_input, wrapped
from .models import ConflictError

SAVE = "save_request_copy"
READ = "read_request_copy"
OPS = ("next_research_problem", "commit_result", "propose_claim", "record_research_preflight", "private_draft", "submit_novelty_report")
LIMIT = 256 * 1024
DOMAIN = b"Another/Saya04b/request-copy/v2"
SCHEMA = """CREATE TABLE copies (
    actor TEXT NOT NULL, op TEXT NOT NULL, seq INTEGER NOT NULL,
    tag BLOB NOT NULL, body BLOB NOT NULL, epoch INTEGER NOT NULL, proof BLOB NOT NULL,
    PRIMARY KEY(actor, op, seq), UNIQUE(actor, tag)
) WITHOUT ROWID"""
DENY = {"worker_handle", "existing_worker_handle", "invite_code", "auth_token", "token",
        "secret", "password", "authorization", "api_key", "access_token", "refresh_token",
        "math_hub_copy_seal", "recover_write", "session_id", "worker_id", "actor_id", "transport_id"}


# This operator-only random seal binds the configured store and its index.
# It cannot decrypt a worker's parameters. Never accept it as a tool argument.
SETTING = "MATH_HUB_COPY_SEAL"
META = "CREATE TABLE binding (id INTEGER PRIMARY KEY CHECK(id=1), stamp BLOB NOT NULL)"


def fail(code):
    err = ConflictError(code + ". Private copy only. Do not send or replay. Check this operation separately.")
    err.reason_code = code
    raise err


def reject():
    fail("COPY_INPUT_NOT_STORED")


def location(db):
    return Path(str(db.db_path.absolute()) + ".request-copies")


def checked(db, creating=False):
    p = location(db)
    if any(getattr(q.lstat(), "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
           or q.is_symlink() for q in (p.parents if creating else (p, *p.parents))):
        fail("COPY_STORE_UNAVAILABLE")
    if creating:
        if not db.db_path.is_file() or any(os.path.lexists(str(p)+s) for s in ("","-journal","-wal","-shm")):
            fail("COPY_STORE_UNAVAILABLE")
    elif not p.is_file() or p.stat().st_nlink != 1 or p.resolve(strict=True) != p:
        fail("COPY_STORE_UNAVAILABLE")
    return p.resolve(strict=not creating)


def seal_key():
    value = os.environ.get(SETTING, "")
    if not re.fullmatch("[0-9a-f]{64}", value):
        fail("COPY_STORE_DISABLED")
    return bytes.fromhex(value)


def stamp(key, p):
    return hmac.digest(key, DOMAIN + os.path.normcase(str(p)).encode("utf8"), "sha256")


RECOVERY = "CREATE TABLE recovery_v1 (version INTEGER)"

def validate_store(c, key, p):
    tables = dict(c.execute("SELECT name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
    if tables != {"copies":SCHEMA, "binding":META, "recovery_v1":RECOVERY}:
        fail("COPY_STORE_UNAVAILABLE")
    row = c.execute("SELECT stamp FROM binding WHERE id=1").fetchone()
    if not row or not hmac.compare_digest(row[0], stamp(key,p)):
        fail("COPY_STORE_UNAVAILABLE")


def provision_store(db):
    """Local setup only, never exported through MCP. Return once to the operator."""
    if os.environ.get(SETTING):
        fail("COPY_STORE_ALREADY_CONFIGURED")
    p = checked(db, creating=True)
    key = os.urandom(32)
    os.close(os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    p = checked(db)
    with closing(sqlite3.connect(p.as_uri()+"?mode=rw", uri=True)) as c:
        c.execute("BEGIN IMMEDIATE")
        c.execute(SCHEMA)
        c.execute(META)
        c.execute(RECOVERY)
        c.execute("INSERT INTO binding VALUES(1,?)",(stamp(key,p),))
        validate_store(c,key,p)
        c.commit()
    return key.hex()


def check_store(db, *, maintenance=False):
    """Explicit local maintenance allows normal SQLite rollback recovery. Never create."""
    key = seal_key()
    p = checked(db)
    with closing(sqlite3.connect(p.as_uri()+("?mode=rw" if maintenance else "?mode=ro"),
                                 uri=True, timeout=2 if maintenance else 0.1)) as c:
        c.execute("BEGIN IMMEDIATE" if maintenance else "BEGIN")
        validate_store(c,key,p)
        if maintenance and c.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            fail("COPY_STORE_UNAVAILABLE")


def ready(db):
    try:
        check_store(db)
        return True
    except (ConflictError, OSError, sqlite3.Error, ValueError, TypeError, RuntimeError):
        return False


def rotation(c, actor):
    row = c.execute("""SELECT max(event_id) FROM events WHERE entity_type='worker_identity'
        AND entity_id=? AND event_type='WORKER_CREDENTIAL_ROTATED'
        AND actor_id='local-operator' AND session_id='local-operator'""",(actor,)).fetchone()
    return row[0] or 0


def _scope(actor,p):
    return canonical_json([actor,os.path.normcase(str(p))]).encode("utf8")


def _aad(scope,op,n,tag,epoch):
    return scope + canonical_json([op,n,tag.hex(),epoch]).encode("ascii")


def verify_envelope(key,p,actor,op,row):
    """Check the existing store witness without decrypting a worker's request."""
    n,tag,blob,epoch,proof = row
    if (type(n) is not int or n < 1 or type(epoch) is not int or epoch < 0
            or not all(type(v) is bytes for v in (tag,blob,proof))):
        fail("COPY_INTEGRITY_HOLD")
    aad = _aad(_scope(actor,p),op,n,tag,epoch)
    if not hmac.compare_digest(proof,hmac.digest(key,b"record:" + aad + blob,"sha256")):
        fail("COPY_INTEGRITY_HOLD")
    return aad


def current_generation(db, actor, handle):
    # Read the trusted rotation event under the existing per-worker fence.
    # An unreadable record or a different key is never evidence of rotation.
    with db.read_tx() as c:
        generation = rotation(c, actor)
    if bool(generation) != (".r." in handle):
        fail("COPY_GENERATION_UNCONFIRMED")
    return generation


def inspect_tree(x, depth=0):
    if depth > 32:
        reject()
    if type(x) is dict:
        for k, v in x.items():
            if type(k) is not str or k.lower() in DENY:
                reject()
            inspect_tree(v, depth+1)
    elif type(x) is list:
        for v in x:
            inspect_tree(v, depth+1)
    elif x is not None and type(x) not in (str, int, float, bool):
        reject()


def pack(op, params, handle, tools, family_token):
    if op == "private_draft":
        # No callable tool, receipt key, trial, dispatch or research credit.
        schema = {"properties":{"text":{}}, "required":["text"]}
        if type(params) is not dict or type(params.get("text")) is not str or not params["text"].strip():
            reject()
    else:
        schema = next(t["inputSchema"] for t in tools if t["name"] == op)
    if type(params) is not dict or "copy_sequence" in params or set(params) - schema["properties"].keys():
        reject()
    if any(params.get(k) is None for k in schema["required"] if k != "worker_handle"):
        reject()
    if wrapped(op, params):
        reject()
    inspect_tree(params)
    text = json.dumps(params, allow_nan=False, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    body = text.encode("utf8")
    if len(body) > LIMIT:
        fail("COPY_TOO_LARGE")
    if handle in text or family_token in text or (os.environ.get(SETTING) and os.environ[SETTING] in text) or re.search(
            r"(?:gpt|neon)\.(?:[0-9a-f]{64}|r\.[0-9a-f]{32}\.[\w-]{43})", text):
        reject()
    if op == "private_draft":
        return body, b"draft:" + body
    # The preflight has no receipt key. Deduplicate its exact private copy only.
    if op == "record_research_preflight":
        return body, b"preflight:" + body
    if op == "submit_novelty_report":
        return body, b"report:" + body
    key = params.get("idempotency_key")
    if type(key) is not str or not key.strip() or len(key) > 128:
        reject()
    if op == "next_research_problem" and not re.fullmatch("[0-9a-f]{64}", key):
        reject()
    return body, b"key:" + key.encode("utf8")


def use(db, actor, handle, saving, args, tools, family_token):
    """Called inside the existing per-worker fence, after scoped authentication."""
    try:
        return _use(db, actor, handle, saving, args, tools, family_token)
    except InvalidTag:
        fail("COPY_INTEGRITY_HOLD")
    except sqlite3.Error as exc:
        if getattr(exc,"sqlite_errorcode",0) & 255 in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED):
            fail("COPY_BUSY_RECHECK")
        fail("COPY_STORE_UNAVAILABLE")
    except (OSError, ValueError, OverflowError, TypeError, RecursionError):
        fail("COPY_UNCONFIRMED")


def _use(db, actor, handle, saving, args, tools, family_token):
    key = seal_key()
    op = args.get("operation")
    if op not in OPS:
        reject()
    if saving:
        if set(args) != {"operation","previous","parameters"}:
            reject()
        seq = args["previous"]
        try:
            body, label = pack(op, args["parameters"], handle, tools, family_token)
        except (ValueError, OverflowError, TypeError, RecursionError):
            reject()
    else:
        if set(args) - {"operation","sequence"}:
            reject()
        seq = args.get("sequence", 0)
    if type(seq) is not int or not 0 <= seq < 2**53 or (not saving and not seq and "sequence" in args):
        reject()
    try:
        p = checked(db)
    except OSError:
        fail("COPY_STORE_UNAVAILABLE")
    from .connection_recovery import resolve, data_key
    scope = _scope(actor,p)
    generation, ring = resolve(db, actor, handle, scope)
    material = bytes.fromhex(ring[-1][1])
    cipher = AESGCM(material)

    def decode(row):
        n, tag, blob, epoch, proof = row
        aad = verify_envelope(key,p,actor,op,row)
        if epoch > generation:
            fail("COPY_INTEGRITY_HOLD")
        if epoch < generation:
            return None  # intact older envelope, never decrypt for the new credential
        return AESGCM(data_key(ring, op, n)).decrypt(blob[:12],blob[12:],aad)

    uri = p.as_uri() + ("?mode=rw" if saving else "?mode=ro")
    with closing(sqlite3.connect(uri, uri=True, timeout=2)) as c:
        if saving:
            c.execute("PRAGMA synchronous=FULL")
        else:
            c.execute("PRAGMA query_only=ON")
        c.execute("BEGIN IMMEDIATE" if saving else "BEGIN")
        validate_store(c,key,p)
        fields = "SELECT seq, tag, body, epoch, proof FROM copies WHERE actor=? AND op=? "
        last = c.execute(fields + "ORDER BY seq DESC LIMIT 1", (actor,op)).fetchone()
        head = last[0] if last else 0
        out = dict(operation=op,latest=head,is_receipt=False,authorizes_send=False)
        damage = None
        # Reads by explicit sequence and duplicate lookups always use strict decode.
        if last and ((saving and seq == head) or (not saving and not seq)):
            try:
                latest_body = decode(last)
            except (InvalidTag, ConflictError) as exc:
                if isinstance(exc, ConflictError) and getattr(exc, "reason_code", None) != "COPY_INTEGRITY_HOLD":
                    raise
                from .connection_recovery import damaged_head
                damage = damaged_head(db, actor, op, last)
                if not damage:
                    raise
                if not saving:
                    return dict(out, status=damage, sequence=head)
                if damage != "NEXT_COPY_ALLOWED":
                    fail("COPY_INTEGRITY_HOLD")
                latest_body = None
        if not saving:
            row = c.execute(fields+"AND seq=?", (actor,op,seq)).fetchone() if seq else last
            if row is None:
                return dict(out,status="NO_COPY_VISIBLE")
            raw = decode(row) if seq else latest_body
            if raw is None:
                return dict(out,status="SEALED_BY_PREVIOUS_CREDENTIAL",sequence=row[0])
            result = dict(out,status="COPY_ONLY",sequence=row[0],parameters=json.loads(raw))
            if row[0] == head and op != "private_draft":
                overlay = legacy_input(op, result["parameters"], row)
                if overlay:
                    result["legacy_input"] = overlay
            return result
        # Requests keep cross-generation deduplication. Text held by the author
        # may be saved afresh without opening or changing any sealed draft.
        if op == "private_draft" and generation:
            label = b"generation:" + str(generation).encode("ascii") + b":" + label
        if op == "submit_novelty_report":
            # Deduplicate the same save at the same predecessor. After a
            # different report, a fresh save must be able to become current.
            if damage:
                # Only detects the same payload immediately after damage if the index survived.
                prior_label = str(head-1).encode("ascii") + b":" + label
                if hmac.compare_digest(last[1], hmac.digest(key,b"index:" + scope + prior_label,"sha256")):
                    fail("COPY_KEY_CONFLICT")
            if seq == head and last and latest_body == body:
                return dict(out,status="ALREADY_STORED",sequence=head)
            label = str(seq).encode("ascii") + b":" + label
        tag = hmac.digest(key,b"index:" + scope + label,"sha256")
        old = c.execute("SELECT op,seq,tag,body,epoch,proof FROM copies WHERE actor=? AND tag=?", (actor,tag)).fetchone()
        if old:
            if old[0] != op or decode(old[1:]) != body:
                fail("COPY_KEY_CONFLICT")
            return dict(out,status="ALREADY_STORED",sequence=old[1])
        if seq != head:
            fail("COPY_PREVIOUS_CHANGED")
        n = head + 1
        nonce = os.urandom(12)
        aad = _aad(scope,op,n,tag,generation)
        if data_key(ring, op, n) != material:
            fail("COPY_SEQUENCE_ROLLBACK")
        blob = nonce + cipher.encrypt(nonce,body,aad)
        proof = hmac.digest(key,b"record:" + aad + blob,"sha256")
        c.execute("INSERT INTO copies VALUES(?,?,?,?,?,?,?)",
                  (actor,op,n,tag,blob,generation,proof))
        c.commit()
        return dict(out,status="STORED",sequence=n,latest=n)
