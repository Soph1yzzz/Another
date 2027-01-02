"""Durable intake derived from immutable artifacts. No researcher session required."""
from datetime import datetime, timezone
import logging
import time

from . import prechecks, v4_trials
from .db import sha256_text
from .models import ConflictError, HubError
from .v4_composition import _formal_target

SYSTEM = "trusted-lean4-verifier"
SESSION = "auto-lean-v1"
KINDS = ("lean_proof", "lean4_proof", "lean_source", "LEAN_PROOF")
log = logging.getLogger(__name__)


def canonical_kind(kind):
    return "lean_proof" if kind in KINDS else kind


# Keep the expensive body out of the polling query. Only the latest candidate
# for a claim is eligible unless an explicit immutable attempt selects another.
SQL = """
SELECT a.rowid AS intake_row,a.artifact_id,a.actor_id,a.problem_id,a.claim_id,a.content_hash,
       c.formal_statement,x.attempt_id,p.state,p.artifact_hash,p.precheck_id
FROM claims c JOIN artifacts a ON a.claim_id=c.claim_id AND a.claim_version=c.version
LEFT JOIN formalization_attempts x ON x.formal_artifact_id=a.artifact_id
    AND x.formal_claim_id=c.claim_id
LEFT JOIN lean_prechecks p ON p.artifact_id=a.artifact_id AND p.actor_id=a.actor_id
    AND p.formal_statement=c.formal_statement AND p.target_declaration=?
WHERE a.problem_id=c.problem_id AND a.actor_id=c.actor_id
AND a.kind IN (?,?,?,?) AND length(c.formal_statement) BETWEEN 1 AND 16000
AND ((x.attempt_id IS NULL AND c.formal_status='FORMALIZING')
 OR (x.attempt_id IS NOT NULL AND c.formal_status IN ('FORMALIZING','FORMAL_VERIFIED')))
AND (x.attempt_id IS NOT NULL OR NOT EXISTS (
 SELECT 1 FROM artifacts b WHERE b.claim_id=c.claim_id AND b.claim_version=c.version
 AND b.actor_id=a.actor_id AND b.kind IN (?,?,?,?) AND b.rowid>a.rowid))
AND NOT EXISTS (SELECT 1 FROM verification_jobs j WHERE j.claim_id=c.claim_id
 AND j.claim_version=c.version AND (
 (x.attempt_id IS NULL AND (j.artifact_id=a.artifact_id OR j.artifact_hash=a.content_hash
     OR j.status IN ('QUEUED','RUNNING'))) OR
 (j.artifact_id=a.artifact_id AND j.created_at>=x.created_at)))
"""
PARAMS = KINDS + KINDS


def _target_name(row):
    from .verifier import DECL_NAME_RE
    try:
        name = _formal_target(row["formal_statement"])
    except ValueError:
        return None
    return name if DECL_NAME_RE.fullmatch(name) else None


def candidates(conn):
    if not v4_trials.active(conn):
        return
    for row in conn.execute(SQL + " ORDER BY a.rowid", (None, *PARAMS)):
        target = _target_name(row)
        if target is not None:
            yield row["artifact_id"], target


def current(conn, aid, target):
    if not v4_trials.active(conn):
        raise ConflictError("Automatic verification requires v4")
    rows = conn.execute(SQL + " AND a.artifact_id=?", (target, *PARAMS, aid)).fetchall()
    if len(rows) != 1:
        raise ConflictError("Stale or ambiguous candidate")
    r = rows[0]
    if _formal_target(r["formal_statement"]) != target:
        raise ConflictError("Wrong declaration")
    return r


def check_body(conn, r):
    body = conn.execute("SELECT content FROM artifacts WHERE artifact_id=?",
                        (r["artifact_id"],)).fetchone()[0]
    if len(body.encode()) > 2*1024*1024 or sha256_text(body) != r["content_hash"]:
        raise ConflictError("Invalid artifact body")


def validate_ready(conn, aid, target, attempt, actor):
    r = current(conn, aid, target)
    if (actor != SYSTEM or r["attempt_id"] != attempt or r["state"] != "CHECK_COMPLETED"
            or r["artifact_hash"] != r["content_hash"]):
        raise ConflictError("Unbound or unsuccessful precheck")
    check_body(conn, r)


def advance(svc, aid, target):
    with svc.db.read_tx() as conn:
        r = current(conn, aid, target)
    if r["state"] is None:
        with svc.db.write_tx() as conn:
            r = current(conn, aid, target)
            if r["state"] is not None:
                return
            check_body(conn, r)
            # actor_id on a precheck is the artifact owner (read ACL and quota).
            # The audit event explicitly identifies the system as initiator.
            item = prechecks._enqueue(conn, actor_id=r["actor_id"], artifact_id=aid,
                target_declaration=target, formal_statement=r["formal_statement"], resource=None)
            svc.db.record_event(conn, problem_id=r["problem_id"], entity_type="precheck",
                entity_id=item["precheck_id"], event_type="AUTO_PRECHECK_QUEUED",
                payload={"artifact_id":aid}, actor_id=SYSTEM, session_id=SESSION)
            return item
    if r["state"] == "CHECK_COMPLETED":
        return svc._queue_verification(automatic=True, actor_id=SYSTEM, session_id=SESSION,
            problem_id=r["problem_id"], claim_id=r["claim_id"], artifact_id=aid,
            target_declaration=target, after_attempt_id=r["attempt_id"])


_PAGE = 64


def _page(conn, after, until, grace):
    """A bounded walk through candidate rows, never authority to enqueue."""
    if not v4_trials.active(conn):
        return [], 0
    if until is None:
        until = conn.execute("SELECT coalesce(max(rowid),0) FROM artifacts").fetchone()[0]
    sql = SQL + " AND a.rowid>? AND a.rowid<=?"
    args = (None, *PARAMS, after, until)
    if grace:
        sql += " AND a.created_at<?"
        args += (datetime.fromtimestamp(time.time()-grace, timezone.utc).isoformat(),)
    rows = conn.execute(sql + " ORDER BY a.rowid LIMIT ?", (*args, _PAGE)).fetchall()
    return rows, until


class Intake:
    def __init__(self, svc, *, grace_seconds=0):
        self.grace_seconds=grace_seconds
        self.svc = svc
        self.next_poll = 0
        self.blocked = {}
        self.after, self.until = 0, None

    def poll(self, stop_requested=None):
        if time.monotonic() < self.next_poll or (stop_requested and stop_requested()):
            return
        self.next_poll = time.monotonic() + 15
        try:
            with self.svc.db.read_tx() as conn:
                items, self.until = _page(conn, self.after, self.until, self.grace_seconds)
            count = 0
            blocked = {}
            for row in items:
                if stop_requested and stop_requested():
                    break
                self.after = row["intake_row"]
                aid = row["artifact_id"]
                target = _target_name(row)
                if target is None:
                    continue
                try:
                    if advance(self.svc, aid, target):
                        count += 1
                        if count >= 4:
                            break
                except (ValueError, HubError) as exc:
                    blocked[aid] = str(exc)[:160]
                    if self.blocked.get(aid) != blocked[aid]:
                        log.info("Auto Lean deferred %s: %s", aid, blocked[aid])
                except Exception:
                    log.exception("Auto Lean skipped candidate %s", aid)
            else:
                if len(items) < _PAGE:
                    self.after, self.until = 0, None
            if self.until is not None and self.after >= self.until:
                self.after, self.until = 0, None
            self.blocked = blocked
        except Exception:
            log.exception("Auto Lean intake failed; retaining manual queues")
