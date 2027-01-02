"""Advisory finalization coverage. No authority over election or proof validity."""
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import json

from . import semantic_quorum as quorum, team, observe, verification_retry


def pools(conn, now):
    # An ordinary event is not consent to accept a lease. Only Next callers
    # receive leases. Never insert team_presence or change an election here.
    present = set(team.active(conn, now))
    cooling = {r[0] for r in conn.execute(
        "SELECT actor_id FROM team_closure_cooldown WHERE until_at>?", (now.isoformat(),))}
    recent = {r[0] for r in conn.execute("""
        SELECT DISTINCT actor_id FROM events WHERE event_id >
        (SELECT COALESCE(MAX(event_id),0)-2048 FROM events)
        AND created_at>=? AND created_at<=?""",
        ((now-timedelta(minutes=30)).isoformat(), now.isoformat()))}
    enrolled = {r[0] for r in conn.execute("SELECT actor_id FROM actors WHERE role='AI'")
                if team.worker(r[0]) and (not team.requires_invite() or team.enrolled(conn,r[0]))}
    available = (present | (recent & enrolled)) - cooling
    return enrolled | present, available


def counts(pool, excluded):
    eligible = Counter(quorum.reviewer_family(a) for a in set(pool)-set(excluded))
    return {family: eligible[family] for family in sorted(quorum.FAMILIES)}


def impact(pool, excluded, actor):
    before = counts(pool, excluded)
    after = counts(pool, set(excluded) | {actor})
    return {"remaining": after,
            "exhausts": any(before[f] and not after[f] for f in after),
            "scarce": any(before[f] > after[f] == 1 for f in after)}


def describe(v, enrolled, active):
    missing = v.get("missing_families", [])
    if not missing:
        return {}
    excluded = v["excluded_reviewers"]
    all_counts = counts(enrolled, excluded)
    recent = counts(active, excluded)
    return {f: {"eligible": all_counts[f], "recent": recent[f],
                "state": "NO_INDEPENDENT_REVIEWER" if not all_counts[f] else
                         "NO_RECENT_REVIEWER" if not recent[f] else "PENDING"}
            for f in missing}


def trace(svc, event, actor, task=None, **extra):
    if not hasattr(getattr(svc, "db", None), "db_path") or not observe.active(svc.db):
        return
    task = task or {}
    ref = task.get("binding_hash") or task.get("attempt_id") or task.get("archive_id")
    observe.trace("finalization", phase=event, family=quorum.reviewer_family(actor),
                  worker=hashlib.sha256(actor.encode()).hexdigest()[:12] if actor else None,
                  action=task.get("action"), ref=ref[:24] if ref else None, **extra)


# A completion marker is a scheduling fact only. It cannot attest to Lean
# success or replace the verifier signature. Keep one extra request per
# verified binding after a signed resource failure, with a cooling period.
_RETRY_DELAY = timedelta(minutes=5)


def _retry_time(conn, job, ev, request_event):
    from . import v4_order
    end = v4_order.event(conn, "verification_evidence", ev["evidence_id"], "VERIFICATION_COMPLETED")
    if (not end or end["event_id"] <= request_event
            or end["problem_id"] != job["problem_id"] or end["actor_id"] != ev["verifier_id"]
            or job["finished_at"] != ev["created_at"]):
        return None
    try:
        info = json.loads(end["payload_json"])
        if not isinstance(info, dict) or any(info.get(k) != ev[k] for k in
                ("job_id", "claim_id", "claim_version", "verdict")):
            return None
        dates = [datetime.fromisoformat(value) for value in
                 (job["created_at"], job["started_at"], job["finished_at"], end["created_at"])]
        if any(t.tzinfo != timezone.utc for t in dates) or dates != sorted(dates):
            return None
        return dates[-1] + _RETRY_DELAY
    except (ValueError, TypeError, OverflowError):
        return None


def reverification(svc, conn, attempt, formal, evidence, work):
    """Suggest work only on this submission. No votes transfer to another job."""
    from . import v4_order, v4_trials, snapshot_reads
    from .models import ConflictError

    def hold(reason):
        return {"reverify_reason": reason}

    if not v4_trials.active(conn):
        return hold("V4_BINDING_REQUIRED")
    try:
        declaration = v4_order.submission_declaration(
            conn, attempt, formal["claim"]["formal_statement"])
    except ConflictError:
        return hold("INVALID_SUBMISSION")
    # Inspect live jobs even if a newer job has finished. Event order,
    # never a worker clock, selects the history back to the signed proof.
    jobs = conn.execute("""SELECT j.job_id, e.event_id
        FROM verification_jobs j LEFT JOIN events e ON e.entity_type='verification_job'
          AND e.entity_id=j.job_id AND e.event_type='VERIFICATION_REQUESTED'
        WHERE j.claim_id=? AND j.artifact_id=?
        ORDER BY e.event_id IS NULL DESC, j.status IN ('QUEUED','RUNNING') DESC,
          e.event_id DESC LIMIT ?""",
        (attempt["formal_claim_id"], attempt["formal_artifact_id"], work.remaining + 1))
    retry_at = None
    proposed = None
    for job_id, request_event in jobs:
        work.add_candidate()
        job = snapshot_reads.row(conn, "SELECT * FROM verification_jobs WHERE job_id=?", (job_id,))
        try:
            _,binding = v4_order._request(conn,job,attempt)
        except ConflictError:
            return hold("INVALID_JOB_BINDING")
        if job["status"] in ("QUEUED", "RUNNING"):
            return hold("VERIFICATION_IN_PROGRESS")
        # Older orders can block admission if their binding is damaged,
        # but their results cannot decide the current retry epoch.
        if proposed is not None or (binding and binding.get("purpose") == "EXPLORATION"):
            continue
        if isinstance(binding, dict) and binding.get("attempt_id") != attempt["attempt_id"]:
            if not isinstance(binding.get("attempt_id"), str):
                return hold("INVALID_JOB_BINDING")
            other = snapshot_reads.row(conn, "SELECT * FROM formalization_attempts WHERE attempt_id=?",
                                       (binding.get("attempt_id"),))
            if other is None or not v4_order.matches(svc, conn, other, job):
                return hold("INVALID_JOB_BINDING")
            continue
        if job["target_declaration"] != declaration or not v4_order.matches(svc, conn, attempt, job):
            return hold("INVALID_JOB_BINDING")
        if job["status"] != "DONE":
            return hold("STALE_JOB" if job["status"] == "STALE" else "UNKNOWN_RESULT")
        work.add_candidate()
        rows = conn.execute("SELECT * FROM verification_evidence WHERE job_id=? LIMIT 2",
                            (job["job_id"],)).fetchall()
        if len(rows) != 1:
            return hold("UNKNOWN_RESULT")
        ev = dict(rows[0])
        if ev["policy_version"] != 4 or any(ev[k] != job[k] for k in
                ("claim_id", "claim_version", "artifact_id", "artifact_hash", "claim_hash",
                 "target_declaration", "dependencies_snapshot_json")):
            return hold("INVALID_EVIDENCE")
        # Already fully verified by _ordered_evidence in this transaction.
        if ev in evidence:
            if retry_at and team.now() < retry_at:
                return dict(reverify_reason="RETRY_COOLDOWN", retry_after=retry_at.isoformat())
            proposed = dict(reverify=True, target_declaration=declaration,
                            reverify_reason="TRANSIENT_RETRY" if retry_at else "REVIEWERS_EXHAUSTED")
            continue
        checked = svc._format_evidence(ev, conn, budget=work)
        if not checked["signature_valid"] or checked["effective_verdict"] != ev["verdict"]:
            return hold("INVALID_EVIDENCE")
        # The text of log_excerpt is not signed. Never infer a temporary
        # failure from error messages, or retry compiler or policy failures.
        if ev["verdict"] == "FAILED":
            return hold("VERIFICATION_FAILED")
        if (ev["verdict"] != "UNVERIFIABLE"
                or checked["axioms_used"] != [] or checked["unauthorized_axioms"] != []):
            return hold("UNKNOWN_RESULT")
        if verification_retry.heartbeat_limit(ev["toolchain_version"]):
            return hold("HEARTBEAT_LIMIT")
        if not verification_retry.retryable_backend(ev["toolchain_version"]):
            return hold("UNKNOWN_RESULT")
        if retry_at is not None:
            return hold("RETRY_LIMIT")
        retry_at = _retry_time(conn, job, ev, request_event)
        if retry_at is None:
            return hold("UNKNOWN_RESULT")
    return proposed or hold("MISSING_VERIFIED_JOB")
