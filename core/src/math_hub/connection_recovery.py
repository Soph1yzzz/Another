"""Worker continuity. Owner activation only. Shared production transport never offers credentials."""
from contextlib import closing
import hashlib
import json
from cryptography.exceptions import InvalidTag
from .models import ConflictError
import secrets
import sqlite3
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import request_copy as copies, worker_identity as wi, worker_vault as vault

MAX_PENDING = 4
SWAP = "WORKER_CONNECTION_REPLACED"


class Unavailable(ConflictError):
    reason_code = "RECOVERY_UNAVAILABLE"


def need(condition):
    if not condition:
        raise Unavailable("Continuity check failed")


def check_location(db):
    import os
    path = db.db_path.resolve()
    from pathlib import Path
    # Distribution builds only expose isolated recovery fixtures.
    isolated = path.name == "test.db"
    # The pinned child launcher hardcodes data/research_hub.db. Permit only
    # the synthetic test root explicitly selected under the harness temp dir.
    if not isolated and os.environ.get("ANOTHER_SYNTHETIC_RECEIVER") == "1":
        root = Path(os.environ["ANOTHER_LAB_ROOT"]).resolve()
        isolated = (root.name == "one-slot-fixture" and root.is_relative_to(
            Path(os.environ["TEMP"]).resolve()) and path == root / "data" / "research_hub.db")
    need(isolated and vault.directory().resolve() == path.parent / "escrow")


_TABLES = {
    "pending_connection": """CREATE TABLE pending_connection(
            ticket TEXT PRIMARY KEY, actor TEXT NOT NULL, expected TEXT NOT NULL,
            candidate TEXT UNIQUE NOT NULL, expires REAL NOT NULL,
            receipt TEXT UNIQUE, protected BLOB)""",
    "copy_incident": """CREATE TABLE copy_incident(
            activation INTEGER, op TEXT, seq INTEGER, fingerprint TEXT, decision TEXT,
            PRIMARY KEY(activation,op,seq))""",
    "copy_material": """CREATE TABLE copy_material(
            actor TEXT PRIMARY KEY, protected BLOB NOT NULL)""",
}


def setup(db):
    """Offline only. A lost reply never licenses filling in a partial schema."""
    check_location(db)
    with db.write_tx() as c:
        present = {name: sql for name, sql in c.execute(
            "SELECT name,sql FROM sqlite_master WHERE type='table'") if name in _TABLES}
        if present:
            need(present == _TABLES)
            return "ALREADY_READY"
        need(not c.execute("""SELECT 1 FROM events WHERE entity_type='worker_identity'
            AND event_type IN ('COPY_KEY_ADVANCED',?) LIMIT 1""", (SWAP,)).fetchone())
        for sql in _TABLES.values():
            c.execute(sql)
        return "CREATED"


def active(c, actor):
    row = c.execute("SELECT token_hash FROM actors WHERE actor_id=? AND role='AI'",
                    (actor,)).fetchone()
    need(row and wi.enrolled(c, actor))
    return row[0]


def offer(svc, family, token, actor):
    """Lab tool only. The new handle is inactive until local selection."""
    db = svc.db
    check_location(db)
    with db.write_tx() as c:
        wi.validate_family(svc, family, token, conn=c)
        need(wi.family_of(actor) == family)
        expected = active(c, actor)
        ticket = secrets.token_hex(16)
        handle = family + ".r." + actor.split("-", 1)[1] + "." + secrets.token_urlsafe(32)
        need(wi._identity(handle, family)[0] == actor)
        now = time.time()
        c.execute("DELETE FROM pending_connection WHERE expires<=?", (now,))
        c.execute("DELETE FROM pending_connection WHERE actor=? AND expected<>?", (actor, expected))
        if c.execute("SELECT count(*) FROM pending_connection WHERE actor=?",
                     (actor,)).fetchone()[0] >= MAX_PENDING:
            need(c.execute("""DELETE FROM pending_connection WHERE ticket=(
                SELECT ticket FROM pending_connection WHERE actor=? AND receipt IS NULL
                ORDER BY expires, rowid LIMIT 1)""", (actor,)).rowcount == 1)
        c.execute("INSERT INTO pending_connection VALUES(?,?,?,?,?,NULL,NULL)",
                  (ticket, actor, expected, vault.digest(handle), now + 600))
    return ticket, handle


def confirm(svc, family, token, ticket, handle):
    """Second call from recipient. Only the public receipt goes to owner."""
    db = svc.db
    check_location(db)
    with db.write_tx() as c:
        wi.validate_family(svc, family, token, conn=c)
        actor, _ = wi._identity(handle, family)
        row = c.execute("""SELECT receipt FROM pending_connection
            WHERE ticket=? AND actor=? AND expected=? AND candidate=? AND expires>?""",
            (ticket, actor, active(c, actor), vault.digest(handle), time.time())).fetchone()
        need(row)
        if row[0]:
            return row[0]
        receipt = secrets.token_hex(16)
        c.execute("UPDATE pending_connection SET receipt=?, protected=? WHERE ticket=?",
                  (receipt, vault.dpapi(handle.encode()), ticket))
        return receipt


def clear_pending(db, actor):
    """Local operator only. Cancel pending pairings for one worker, never its login."""
    check_location(db)
    with wi.worker_operation(db, actor), db.write_tx() as c:
        active(c, actor)
        return c.execute("DELETE FROM pending_connection WHERE actor=?", (actor,)).rowcount


def fingerprint(actor, op, row):
    return hashlib.sha256(repr((actor, op, list(row))).encode()).hexdigest()


def incident(c, actor, op, seq, digest):
    # Only the latest successful connection replacement for this actor counts.
    return c.execute("""SELECT activation, decision FROM copy_incident
        WHERE op=? AND seq=? AND fingerprint=? AND activation=(
            SELECT max(event_id) FROM events WHERE entity_type='worker_identity'
            AND entity_id=? AND event_type=? AND actor_id='local-operator'
            AND session_id='local-operator')""", (op, seq, digest, actor, SWAP)).fetchone()


def valid_decision(op, decision):
    if op == "private_draft":
        return decision == "LOCAL_ONLY"
    return decision in ("ACCEPTED_NO_REPLAY", "UNRESOLVED_NO_REPLAY", "NOT_ACCEPTED_NO_REPLAY")


def release_next(db, actor, issue, *, reconciliation):
    """Local operator attests a separate check. Never authorize replay or delivery."""
    check_location(db)
    op, seq, digest = issue
    need(op in copies.OPS and type(seq) is int and seq > 0)
    need(valid_decision(op, reconciliation))
    with wi.worker_operation(db, actor):
        p = copies.checked(db)
        with closing(sqlite3.connect(p.as_uri()+"?mode=ro", uri=True, timeout=5)) as src:
            src.execute("PRAGMA query_only=ON")
            src.execute("BEGIN")
            copies.validate_store(src, copies.seal_key(), p)
            row = src.execute("""SELECT seq,tag,body,epoch,proof FROM copies
                WHERE actor=? AND op=? ORDER BY seq DESC LIMIT 1""", (actor, op)).fetchone()
            need(row and row[0] == seq and fingerprint(actor, op, row) == digest)
        with db.write_tx() as c:
            active(c, actor)
            match = incident(c, actor, op, seq, digest)
            need(match and match[1] in (None, reconciliation))
            if match[1] is None:
                need(c.execute("""UPDATE copy_incident SET decision=? WHERE activation=?
                    AND op=? AND seq=? AND fingerprint=? AND decision IS NULL""",
                    (reconciliation, match[0], op, seq, digest)).rowcount == 1)


def damaged_head(db, actor, op, row):
    with db.read_tx() as c:
        match = incident(c, actor, op, row[0], fingerprint(actor, op, row))
    if not match:
        return None
    if match[1] is None:
        return "DAMAGED_APPROVED"
    return "NEXT_COPY_ALLOWED" if valid_decision(op, match[1]) else None


def data_key(ring, op, seq):
    for ceilings, raw in ring:
        if ceilings is None or seq <= ceilings.get(op, 0):
            return bytes.fromhex(raw)
    raise Unavailable()


def upgrade_store(db):
    """Offline migration. The old binary rejects the added table on every write."""
    from . import legacy_request_copy as old
    check_location(db)
    p = copies.checked(db)
    with closing(sqlite3.connect(p.as_uri()+"?mode=rw", uri=True, timeout=5)) as c:
        c.execute("BEGIN EXCLUSIVE")
        if c.execute("SELECT 1 FROM sqlite_master WHERE name='recovery_v1'").fetchone():
            copies.validate_store(c, copies.seal_key(), p)
            c.commit()
            return "ALREADY_READY"
        old.validate_store(c, copies.seal_key(), p)
        c.execute(copies.RECOVERY)
        copies.validate_store(c, copies.seal_key(), p)
        c.commit()
        return "UPGRADED"


def pending_key_migration(db):
    """Offline inventory only. Never accept an unreadable migrated key as legacy."""
    check_location(db)
    copies.check_store(db)
    p = copies.checked(db)
    pending = []
    with db.read_tx() as c:
        for actor, in c.execute("SELECT actor_id FROM actors WHERE role='AI' ORDER BY actor_id"):
            if not wi.enrolled(c, actor):
                continue
            _, epoch, event = version(c, actor)
            if event <= epoch:
                need(not c.execute("SELECT 1 FROM copy_material WHERE actor=?", (actor,)).fetchone())
                pending.append(actor)
            else:
                material(c, actor, None, copies._scope(actor, p))
    return pending


def version(c, actor):
    event = c.execute("""SELECT max(event_id) FROM events WHERE entity_type='worker_identity'
        AND entity_id=? AND event_type='COPY_KEY_ADVANCED' AND actor_id='local-operator'
        AND session_id='local-operator'""", (actor,)).fetchone()[0] or 0
    return active(c, actor), copies.rotation(c, actor), event


def legacy_key(handle, scope):
    key = copies.HKDF(copies.hashes.SHA256(), 32, salt=copies.DOMAIN,
                      info=scope).derive(handle.encode("utf8"))
    return [[None, key.hex()]]


def material(c, actor, handle, scope):
    login, epoch, event = version(c, actor)
    if handle is not None:
        need(login == vault.digest(handle))
    if event <= epoch:
        # Only pre-migration workers can use this path. Never infer epoch from a name.
        if handle is None:
            handle = vault.load(actor, c)["worker_handle"]
        need(login == vault.digest(handle))
        return epoch, legacy_key(handle, scope)
    row = c.execute("SELECT protected FROM copy_material WHERE actor=?", (actor,)).fetchone()
    need(row)
    binding, ring = json.loads(vault.dpapi(row[0], decrypt=True))
    need(binding == [scope.hex(), epoch, event] and ring[-1][0] is None)
    return epoch, ring


def resolve(db, actor, handle, scope):
    check_location(db)
    try:
        with db.read_tx() as c:
            return material(c, actor, handle, scope)
    except Exception:
        copies.fail("COPY_GENERATION_UNCONFIRMED")


def protect(db, c, actor, scope, epoch, ring):
    event = db.record_event(c, problem_id=None, entity_type="worker_identity", entity_id=actor,
                            event_type="COPY_KEY_ADVANCED", payload={},
                            actor_id="local-operator", session_id="local-operator")
    payload = json.dumps([[scope.hex(), epoch, event], ring]).encode()
    c.execute("INSERT OR REPLACE INTO copy_material VALUES(?,?)", (actor, vault.dpapi(payload)))
    need(material(c, actor, None, scope) == (epoch, ring))


def fresh_epoch(db, c, actor):
    # Only called inside new enrollment or the existing compromise rotation.
    if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='copy_material'").fetchone():
        return
    check_location(db)
    # Credential revocation must not depend on availability of the copy file.
    scope = copies._scope(actor, copies.location(db))
    _, epoch, event = version(c, actor)
    need(event <= epoch)
    protect(db, c, actor, scope, epoch, [[None, secrets.token_hex(32)]])


class Damaged(Unavailable):
    def __init__(self, issues):
        super().__init__("Local review required. Delivery unknown.")
        self.issues = issues


def inspect_store(db, actor, epoch, ring, approved=()):
    """Under the worker fence only. Never hold a main DB transaction during this scan."""
    p = copies.checked(db)
    seal = copies.seal_key()
    scope = copies._scope(actor, p)
    heads, issues = {}, []
    with closing(sqlite3.connect(p.as_uri()+"?mode=ro", uri=True, timeout=5)) as src:
        src.execute("PRAGMA query_only=ON")
        src.execute("BEGIN")
        copies.validate_store(src, seal, p)
        for op, *row in src.execute(
                "SELECT op,seq,tag,body,epoch,proof FROM copies WHERE actor=? ORDER BY op,seq", (actor,)):
            n, tag, blob, saved_epoch, proof = row
            need(type(op) is str and type(n) is int and n > 0 and type(saved_epoch) is int)
            try:
                aad = copies.verify_envelope(seal, p, actor, op, row)
            except ConflictError as exc:
                if getattr(exc, "reason_code", None) != "COPY_INTEGRITY_HOLD":
                    raise
            else:
                # An authentic future generation means the snapshots may differ.
                # Never turn that failure (Unavailable is a ConflictError) into an incident.
                need(op in copies.OPS and 0 <= saved_epoch <= epoch)
                if saved_epoch < epoch:
                    continue
                need(ring is not None)
                try:
                    AESGCM(data_key(ring, op, n)).decrypt(blob[:12], blob[12:], aad)
                except InvalidTag:
                    pass
                else:
                    heads[op] = n
                    continue
            need(ring is not None and all(isinstance(b, bytes) for b in (tag, blob, proof)))
            issues.append((op, n, fingerprint(actor, op, row)))
    if tuple(issues) != approved:
        raise Damaged(tuple(issues))
    return heads


def prepare(db, actor, approved=()):
    scope = copies._scope(actor, copies.checked(db))
    with db.read_tx() as c:
        state = version(c, actor)
        _, epoch, event = state
        try:
            _, ring = material(c, actor, None, scope)
        except vault.HandoffUnavailable as exc:
            need(event <= epoch and exc.reason_code in ("HANDOFF_MISSING", "HANDOFF_STALE"))
            ring = None
    heads = inspect_store(db, actor, epoch, ring, approved)
    # Missing legacy vault is safe only with no current rows and no unknown damage.
    if ring is None:
        ring = [[None, secrets.token_hex(32)]]
    return state, scope, ring, heads


def renew_data_key(db, actor):
    """Explicit maintenance only. Login replacement never advances the key."""
    check_location(db)
    with wi.worker_operation(db, actor):
        state, scope, ring, heads = prepare(db, actor)
        if len(ring) > 1:
            need(all(heads.get(k, 0) >= v for k, v in ring[-2][0].items()))
        if heads and (len(ring) == 1 or heads != ring[-2][0]):
            ring[-1][0] = heads
            ring.append([None, secrets.token_hex(32)])
        else:
            ring[-1] = [None, secrets.token_hex(32)]
        with db.write_tx() as c:
            need(version(c, actor) == state)
            protect(db, c, actor, scope, state[1], ring)


def candidate(c, actor, receipt, before):
    row = c.execute("""SELECT candidate,protected,expires FROM pending_connection
        WHERE actor=? AND receipt=? AND expected=?""", (actor, receipt, before)).fetchone()
    need(row and row[2] > time.time())
    return tuple(row)


def activate(db, actor, receipt, *, approved=()):
    """Operator only. Independently verify the receiver and any damaged rows first."""
    check_location(db)
    with wi.worker_operation(db, actor):
        with db.read_tx() as c:
            before = active(c, actor)
            chosen = candidate(c, actor, receipt, before)
        after, wrapped, deadline = chosen
        handle = vault.dpapi(wrapped, decrypt=True).decode()
        family = wi.family_of(actor)
        need(wi._identity(handle, family)[0] == actor and vault.digest(handle) == after)
        state, scope, ring, _ = prepare(db, actor, approved)
        need(before == state[0])
        vault.store(vault.minimal_bundle(actor, handle))
        with db.write_tx() as c:
            need(version(c, actor) == state and candidate(c, actor, receipt, before) == chosen)
            if state[2] <= state[1]:
                protect(db, c, actor, scope, state[1], ring)
            need(c.execute("UPDATE actors SET token_hash=? WHERE actor_id=? AND token_hash=?",
                           (after, actor, before)).rowcount == 1)
            event = db.record_event(c, problem_id=None, entity_type="worker_identity", entity_id=actor,
                                    event_type=SWAP, payload={"family": family},
                                    actor_id="local-operator", session_id="local-operator")
            for issue in approved:
                c.execute("INSERT INTO copy_incident VALUES(?,?,?,?,NULL)", (event, *issue))
            need(vault.load(actor, c)["worker_handle"] == handle)
            need(material(c, actor, handle, scope) == (state[1], ring))
            c.execute("DELETE FROM pending_connection WHERE actor=?", (actor,))
            need(deadline > time.time())
    return "LOGIN_REPLACED_CHECK_INCIDENTS" if approved else "LOGIN_REPLACED"


OFFER = "offer_recovery_connection"
CONFIRM = "confirm_recovery_connection"


def catalog(db):
    """Test transport only. No administrative tool is exported."""
    import os
    if db is None or os.environ.get("ANOTHER_SYNTHETIC_RECEIVER") != "1":
        return []
    check_location(db)
    return [
        {"name": name, "description": "Synthetic private receiver only. Never forward secrets.",
         "inputSchema": {"type": "object", "additionalProperties": False,
                         "properties": {k: {"type": "string"} for k in fields},
                         "required": fields}}
        for name, fields in ((OFFER, ["worker_id"]), (CONFIRM, ["ticket", "worker_handle"]))]


def receiver(svc, family, token, name, args):
    spec = next((t for t in catalog(svc.db) if t["name"] == name), None)
    need(spec and copies.ready(svc.db) and set(args) == set(spec["inputSchema"]["required"])
         and all(type(v) is str for v in args.values()))
    if name == OFFER:
        ticket, handle = offer(svc, family, token, args["worker_id"])
        return {"ticket": ticket, "worker_handle": handle}
    receipt = confirm(svc, family, token, args["ticket"], args["worker_handle"])
    return {"receipt": receipt}
