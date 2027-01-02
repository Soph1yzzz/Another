"""Local operator registration only. No CLI defaults, MCP routing or release switch.

Caller must first drain the previous writers, establish the earliest outstanding
send, verify the worker's compatible delivery path and get a private head confirmation.
Use a positive through only for an unresolved, previously unnumbered keyed Next.
This does not report the outcome of any call or authorize a new one.
"""
from contextlib import closing
from datetime import datetime, timezone
import sqlite3
import hashlib

from . import worker_identity
from .db import canonical_json
from .models import ConflictError


OPERATIONS = {"next_research_problem": "NEXT_COPY_REQUIRED",
              "record_research_preflight": "PREFLIGHT_COPY_REQUIRED",
              "submit_novelty_report": "NOVELTY_REPORT_COPY_REQUIRED"}


# Old declarations can carry a scoped delivery reference in an ID string.
# Preserve the real ID, including the first citation of a full 30-item list.
LEGACY_PREFIX = "@copy1/"


def delivery_id(op, params):
    if op == "next_research_problem":
        return params.get("received_offer_id")
    if op == "record_research_preflight":
        refs = params.get("literature_ids")
        if isinstance(refs, list) and refs:
            return refs[0]


def wrapped(op, params):
    value = delivery_id(op, params)
    return isinstance(value, str) and value.startswith(LEGACY_PREFIX)


def legacy_input(op, params, row):
    original = delivery_id(op, params)
    if op not in ("next_research_problem", "record_research_preflight") or wrapped(op, params):
        return None
    if original is None and op == "next_research_problem":
        original = ""
    if not isinstance(original, str):
        return None
    # The encrypted row has already been authenticated and decrypted for this worker.
    # This discriminator is not a credential. It prevents aliasing a reused number.
    ref = LEGACY_PREFIX + str(row[0]) + "/" + hashlib.sha256(row[2]).hexdigest()[:32] + "/" + original
    if op == "next_research_problem":
        return {"received_offer_id": ref}
    return {"literature_ids": [ref, *params["literature_ids"][1:]]}


def activate(db, actor, op, since, *, through=0, generation=0):
    from . import request_copy
    if (not isinstance(actor, str) or not actor.startswith("gpt-") or op not in OPERATIONS
            or type(through) is not int or not 0 <= through < 2**53-1
            or (through and op != "next_research_problem")
            or type(generation) is not int or generation < 0):
        raise ValueError("Unknown scope")
    if since.tzinfo is None or since > datetime.now(timezone.utc):
        raise ValueError("Require independently established lower bound")
    floor = since.astimezone(timezone.utc).isoformat()
    kind = OPERATIONS[op]
    with worker_identity.worker_operation(db, actor):
        p = request_copy.checked(db)
        with closing(sqlite3.connect(p.as_uri() + "?mode=ro", uri=True)) as side:
            side.execute("BEGIN")
            key = request_copy.seal_key()
            request_copy.validate_store(side, key, p)
            row = side.execute("""SELECT seq,tag,body,epoch,proof FROM copies
                WHERE actor=? AND op=? ORDER BY seq DESC LIMIT 1""", (actor,op)).fetchone()
            if row and not through:
                raise ConflictError("This procedure requires an empty slot")
            if through:
                if not row or row[0] != through or row[3] != generation:
                    raise ConflictError("Reconcile the private head")
                request_copy.verify_envelope(key, p, actor, op, row)
        with db.write_tx() as c:
            if not (worker_identity.enrolled(c,actor) and c.execute(
                    "SELECT 1 FROM actors WHERE actor_id=? AND role='AI'", (actor,)).fetchone()):
                raise ConflictError("Unknown worker")
            if generation != request_copy.rotation(c,actor):
                raise ConflictError("Recheck credential generation")
            checks = [
                ("SELECT 1 FROM events WHERE entity_id=? AND event_type=?", kind),
                ("SELECT 1 FROM idempotency_keys WHERE actor_id=? AND COALESCE(julianday(created_at)>=julianday(?),1)", floor),
                ("SELECT 1 FROM novelty_preflights WHERE actor_id=? AND COALESCE(julianday(created_at)>=julianday(?),1)", floor),
                ("SELECT 1 FROM events WHERE actor_id=? AND COALESCE(julianday(created_at)>=julianday(?),1)", floor),
            ]
            if any(c.execute(sql, (actor,value)).fetchone() for sql,value in checks):
                raise ConflictError("Prior activity requires independent reconciliation")
            for table, active in (("work_leases","status='ACTIVE'"),("v4_trial","state='ACTIVE'"),
                                  ("research_dispatch","1"),("finalization_dispatch","1")):
                if c.execute(f"SELECT 1 FROM {table} WHERE actor_id=? AND {active} AND COALESCE(julianday(expires_at)>=julianday('now'),1)",(actor,)).fetchone():
                    raise ConflictError("Outstanding assignment")
            payload = {"from":floor, "through":through, "generation":generation}
            event = db.record_event(c,problem_id=None,entity_type="worker_identity",entity_id=actor,
                                    event_type=kind,payload=payload,actor_id="local-operator",
                                    session_id="local-operator")
            if not c.execute("""SELECT 1 FROM events WHERE event_id=? AND entity_type='worker_identity'
                    AND entity_id=? AND event_type=? AND payload_json=? AND actor_id='local-operator'
                    AND session_id='local-operator'""",(event,actor,kind,canonical_json(payload))).fetchone():
                raise ConflictError("Registration not verified")
            return event
