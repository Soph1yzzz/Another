"""Chat-scoped identities, independent of MCP transport reconnects."""
from __future__ import annotations

import hashlib
import re
import secrets
import os
import time
import sys
from contextlib import contextmanager
from datetime import datetime,timezone,timedelta

from .models import PermissionBoundaryError, ConflictError
from . import worker_vault


FAMILIES = frozenset({"gpt", "neon"})
_HANDLE = re.compile(r"(gpt|neon)\.([0-9a-f]{64})\Z")
_RECOVERY_HANDLE = re.compile(r"(gpt|neon)\.r\.([0-9a-f]{32})\.([A-Za-z0-9_-]{43})\Z")
_ACTOR = re.compile(r"(gpt|neon)-[0-9a-f]{32}\Z")
_vault_warning_at = {}


def auth_error(code, message, cls=PermissionBoundaryError):
    error = cls(message)
    error.reason_code = code
    return error


def validate_worker(svc, worker, handle, *, conn=None):
    try:
        return (svc.authenticate_actor(worker, handle) if conn is None
                else svc._authenticate_actor_on(conn, worker, handle))
    except PermissionBoundaryError:
        raise auth_error("WORKER_HANDLE_REJECTED", "Worker credential was rejected. Verify the current private handle with the operator; do not enroll again.") from None


def validate_family(svc, actor, token, *, conn=None):
    try:
        return (svc.authenticate_actor(actor, token) if conn is None
                else svc._authenticate_actor_on(conn, actor, token))
    except PermissionBoundaryError:
        raise auth_error("FAMILY_AUTH_REJECTED", "Transport family authentication failed. Check the connector configuration; do not rotate worker credentials.") from None


def family_of(actor_id: str) -> str | None:
    if actor_id in FAMILIES:
        return actor_id
    match = _ACTOR.fullmatch(actor_id)
    return match.group(1) if match else None


def _identity(handle: str, family: str) -> tuple[str, str]:
    # Operator-rotated credentials retain the original actor and session IDs.
    # The embedded ID is a locator only: authenticate_actor still verifies
    # the SHA-256 hash of the entire secret credential against the database.
    recovered = _RECOVERY_HANDLE.fullmatch(handle) if isinstance(handle, str) else None
    if recovered and recovered.group(1) == family:
        digest = recovered.group(2)
        return f"{family}-{digest}", f"worker-{digest}"
    match = _HANDLE.fullmatch(handle) if isinstance(handle, str) else None
    if not match or match.group(1) != family:
        # Do not echo the input, its length, any fragment or the expected actor.
        cause = ("family" if match or recovered else "format" if isinstance(handle,str) else "type")
        raise auth_error("WORKER_HANDLE_INVALID", f"Private handle {cause} mismatch before worker lookup. "
                         "Check the unchanged private original in this chat. Stop if uncertain. "
                         "Never guess, repair, share or rejoin.")
    digest = hashlib.sha256(handle.encode()).hexdigest()[:32]
    return f"{family}-{digest}", f"worker-{digest}"


def requires_invite():
    return worker_vault.required() or os.environ.get("MATH_HUB_TEAM_MODE")=="1" or os.environ.get("MATH_HUB_REQUIRE_INVITES")=="1"

def enrolled(conn,actor):
    return conn.execute("SELECT 1 FROM research_worker_invites WHERE redeemed_actor_id=? AND (credential_version>=4 OR activation_existing=1)",(actor,)).fetchone() is not None

def issue_invite(db,family,ttl_hours=72):
    """Local operator only: never expose issuance through MCP."""
    if family not in FAMILIES or not 1<=ttl_hours<=168: raise ValueError("Invalid invitation family or lifetime")
    from .db import utc_now
    code=family+"-invite-"+secrets.token_urlsafe(32)
    with db.write_tx() as c:
        c.execute("INSERT INTO research_worker_invites(code_hash,family,issued_at,expires_at) VALUES (?,?,?,?)",(hashlib.sha256(code.encode()).hexdigest(),family,utc_now(),(datetime.now(timezone.utc)+timedelta(hours=ttl_hours)).isoformat()))
    return code

@contextmanager
def worker_operation(db, actor_id, timeout=15.0):
    """Cross-process fence shared by credential rotation and MCP calls."""
    if not isinstance(actor_id, str) or not _ACTOR.fullmatch(actor_id):
        raise PermissionBoundaryError("Exact worker ID required")
    path = db.db_path.resolve()
    directory = path.parent / (path.name + ".worker-locks")
    directory.mkdir(exist_ok=True)
    with (directory / (actor_id + ".lock")).open("a+b") as lock:
        if os.name == "nt":
            import msvcrt
            def acquire():
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            def release():
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            def acquire():
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            def release():
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
        deadline = time.monotonic() + timeout
        while True:
            try:
                acquire()
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise auth_error("WORKER_BUSY", "Worker operation in progress; retry after it finishes. No credential change.", ConflictError) from None
                time.sleep(0.05)
        try:
            yield
        finally:
            release()


def rotate_worker_handle(db, actor_id):
    """Drain authenticated calls before invalidating the old credential."""
    with worker_operation(db, actor_id):
        with db.write_tx() as c:
            handle = _rotate_in_transaction(db, c, actor_id)
            if worker_vault.required():
                worker_vault.store(worker_vault.minimal_bundle(actor_id, handle))
            return handle


def _rotate_in_transaction(db, c, actor_id):
    """Local operator only, with the affected worker idle and old sessions stopped.

    Never invoke via MCP; never infer ownership from a family or transport.
    Rotating only the credential leaves every existing actor/lease/vote intact.
    """
    match = _ACTOR.fullmatch(actor_id) if isinstance(actor_id,str) else None
    if not match:
        raise PermissionBoundaryError("Exact enrolled worker ID required")
    family, digest = actor_id.split("-",1)
    handle = f"{family}.r.{digest}.{secrets.token_urlsafe(32)}"
    row = c.execute("SELECT role FROM actors WHERE actor_id=?",(actor_id,)).fetchone()
    if not row or row["role"] != "AI" or not enrolled(c,actor_id):
        raise PermissionBoundaryError("Only an existing securely enrolled AI worker may be recovered")
    c.execute("UPDATE actors SET token_hash=? WHERE actor_id=?",(hashlib.sha256(handle.encode()).hexdigest(),actor_id))
    db.record_event(c,problem_id=None,entity_type="worker_identity",entity_id=actor_id,event_type="WORKER_CREDENTIAL_ROTATED",payload={"family":family},actor_id="local-operator",session_id="local-operator")
    from .connection_recovery import fresh_epoch
    fresh_epoch(db, c, actor_id)
    return handle

def _join_invited(svc,family,label,code,existing,transport):
    from .db import utc_now
    if not isinstance(code,str) or not re.fullmatch(r"(gpt|neon)-invite-[A-Za-z0-9_-]{43}",code):
        raise PermissionBoundaryError("A private operator-issued invitation for this model family is required")
    digest=hashlib.sha256(code.encode()).hexdigest()
    # Random credential independent of invite. Retries require the original handle.
    handle=existing or family+"."+secrets.token_hex(32)
    worker,session=_identity(handle,family)
    if existing:validate_worker(svc,worker,handle)
    with svc.db.write_tx() as c:
        if existing:
            row = c.execute("SELECT token_hash FROM actors WHERE actor_id=?", (worker,)).fetchone()
            if not row or row["token_hash"] != worker_vault.digest(handle):
                raise auth_error("WORKER_HANDLE_REJECTED", "Worker credential changed. Verify the current private handle.")
        row=c.execute("SELECT * FROM research_worker_invites WHERE code_hash=? AND family=?",(digest,family)).fetchone()
        if not row or row["expires_at"]<=utc_now():raise PermissionBoundaryError("Invalid or expired invitation")
        if row["redeemed_actor_id"]:
            if not existing or row["redeemed_actor_id"]!=worker:
                raise PermissionBoundaryError("Invitation redeemed. Reuse original handle; lost handles require operator recovery.")
        else:
            if enrolled(c,worker):raise PermissionBoundaryError("Researcher already activated; reuse existing worker_handle")
            if existing and c.execute("SELECT 1 FROM research_worker_invites WHERE redeemed_actor_id=?",(worker,)).fetchone():
                raise PermissionBoundaryError("Legacy enrollment cannot be reactivated; enroll a fresh random handle with this invite")
            if not existing:
                c.execute("INSERT INTO actors(actor_id,display_name,role,token_hash,created_at) VALUES (?,?,?,?,?)",(worker,f"{family}:{label or worker}","AI",hashlib.sha256(handle.encode()).hexdigest(),utc_now()))
            c.execute("UPDATE research_worker_invites SET redeemed_actor_id=?,redeemed_at=?,activation_existing=?,credential_version=4 WHERE code_hash=?",(worker,utc_now(),int(bool(existing)),digest))
            if not existing:
                from .connection_recovery import fresh_epoch
                fresh_epoch(svc.db, c, worker)
        if transport is not None:
            c.execute("INSERT OR IGNORE INTO research_worker_connections VALUES (?,?,?,?)",(family,transport,worker,utc_now()))
        if worker_vault.required():
            worker_vault.store(worker_vault.minimal_bundle(worker, handle))
    return {"worker_id":worker,"model_family":family,"worker_handle":handle,"session_id":session,"instruction":"Keep the handle and invitation private. Reuse this handle after reconnecting. Do not enroll again."}

def join(svc, family: str, label: str = "", *, transport=None, invite_code=None, existing_worker_handle=None) -> dict:
    if family not in FAMILIES:
        raise PermissionBoundaryError("Only configured research model families may join.")
    if not isinstance(label, str) or len(label) > 80 or any(ord(c) < 32 for c in label):
        raise ValueError("label must be at most 80 printable characters")
    if requires_invite() or invite_code is not None or existing_worker_handle is not None:
        return _join_invited(svc,family,label,invite_code,existing_worker_handle,transport)
    handle = f"{family}.{secrets.token_hex(32)}"
    worker, session = _identity(handle, family)
    if transport is None:
        svc.register_actor(actor_id=worker, display_name=f"{family}:{label or worker}", role="AI", auth_token=handle)
    else:
        from .db import utc_now
        import os
        from datetime import datetime,timezone,timedelta
        with svc.db.write_tx() as c:
            if c.execute("SELECT 1 FROM worker_transports WHERE family=? AND transport_id=?", (family,transport)).fetchone():
                raise PermissionBoundaryError("This transport already has a worker. Reuse its handle or reconnect with the original handle.")
            recent=c.execute("SELECT count(*) FROM actors WHERE actor_id LIKE ? AND created_at>?",(family+"-%",(datetime.now(timezone.utc)-timedelta(minutes=30)).isoformat())).fetchone()[0]
            limit=max(3,min(16,int(os.environ.get("MATH_HUB_JOIN_LIMIT","3"))))
            if recent>=limit:raise PermissionBoundaryError("New identity issuance limit. Reuse an existing handle or wait 30 minutes.")
            c.execute("INSERT INTO actors(actor_id,display_name,role,token_hash,created_at) VALUES (?,?,?,?,?)",(worker,f"{family}:{label or worker}","AI",hashlib.sha256(handle.encode()).hexdigest(),utc_now()))
            c.execute("INSERT INTO worker_transports VALUES (?,?,?,?)",(family,transport,worker,utc_now()))
    return {"worker_id": worker, "model_family": family, "worker_handle": handle,
            "session_id": session, "instruction": "Keep this handle in this chat only; include worker_handle on every subsequent tool call. Reuse it after reconnects."}


def authenticate(svc, family: str, handle: str, *, transport=None, read_only=False) -> tuple[str, str]:
    worker, session = _identity(handle, family)
    with svc.db.read_tx() as c:
        validate_worker(svc, worker, handle, conn=c)
        qualified=enrolled(c,worker)
        bound=not read_only and transport is not None and c.execute("SELECT 1 FROM research_worker_connections WHERE family=? AND transport_id=? AND actor_id=?",(family,transport,worker)).fetchone()
    if requires_invite() or qualified:
        if not qualified:raise auth_error("WORKER_NOT_ENROLLED", "Activate your existing handle with one private operator invitation using join_research; prior records remain intact")
        if transport is not None and not bound and not read_only:
            from .db import utc_now
            with svc.db.write_tx() as c:c.execute("INSERT OR IGNORE INTO research_worker_connections VALUES (?,?,?,?)",(family,transport,worker,utc_now()))
        if worker_vault.required() and not read_only:
            try:
                worker_vault.ensure_current(worker, handle)
            except worker_vault.VaultError:
                # A valid existing credential remains valid during a vault
                # outage; new issuance/rotation instead fails closed.
                now = time.monotonic()
                if now - _vault_warning_at.get(worker, -60.0) >= 60.0:
                    _vault_warning_at[worker] = now
                    print("WORKER_VAULT_BACKFILL_FAILED: " + worker, file=sys.stderr, flush=True)
        return worker,session
    if transport is not None:
        from .db import utc_now
        with svc.db.read_tx() as c:
            prior=c.execute("SELECT actor_id FROM worker_transports WHERE family=? AND transport_id=?",(family,transport)).fetchone()
        if prior is None and read_only:
            raise PermissionBoundaryError("Existing legacy transport binding required for receipt read")
        if prior is None:
            with svc.db.write_tx() as c:
                c.execute("INSERT OR IGNORE INTO worker_transports VALUES (?,?,?,?)",(family,transport,worker,utc_now()))
                prior=c.execute("SELECT actor_id FROM worker_transports WHERE family=? AND transport_id=?",(family,transport)).fetchone()
        if prior["actor_id"]!=worker: raise PermissionBoundaryError("Transport already bound to a different research identity")
    return worker, session


def review_relationship(author: str, reviewer: str) -> str:
    if author == reviewer:
        return "SELF"
    a, b = family_of(author), family_of(reviewer)
    if a is None or b is None:
        return "UNKNOWN_FAMILY"
    return "SAME_MODEL_FAMILY" if a == b else "CROSS_MODEL_FAMILY"
