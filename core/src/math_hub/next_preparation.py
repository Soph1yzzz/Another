"""Bounded speculative Lane and archive reads for Next dispatch."""
import time

from . import collaboration, research_priority, team
from .db import canonical_json
from .models import ConflictError
from .snapshot_reads import tune_page_cache


def _handoff_scan(svc,conn,actor_id,key):
    """Short Lane path. SQL only nominates candidates, never grants a lease."""
    from . import archive_cache
    other,own=("gpt-%","neon-%") if actor_id.startswith("neon-") else ("neon-%","gpt-%")
    # Include every live dispatch so reconciliation never mistakes a narrow
    # snapshot for a disappeared lease. A dependent may need an old PASS
    # before the parent itself has received any reviews.
    rows=conn.execute("""
        WITH wanted(id) AS (
            SELECT archive_id FROM finalization_dispatch
            UNION
            SELECT f.archive_id FROM formal_alignment_reviews r
            JOIN formalization_attempts f USING(attempt_id)
            WHERE r.verdict='PASS' AND r.actor_id LIKE ?
              AND NOT EXISTS(SELECT 1 FROM alignment_v1_passes v WHERE v.alignment_id=r.alignment_id)
              AND NOT EXISTS(SELECT 1 FROM formal_alignment_reviews s
                WHERE s.attempt_id=r.attempt_id AND s.evidence_id=r.evidence_id
                AND s.binding_hash=r.binding_hash AND s.verdict='PASS' AND s.actor_id LIKE ?)
            UNION
            SELECT f.archive_id FROM formalization_attempts f
            JOIN research_archives a USING(archive_id) JOIN claims c ON c.claim_id=a.claim_id
            WHERE (c.dependencies_json!='[]' OR c.parent_claim_id IS NOT NULL)
        )
        SELECT a.archive_id FROM wanted JOIN research_archives a ON a.archive_id=wanted.id
        WHERE a.status='ARCHIVED_CANDIDATE_NOT_CERTIFIED' ORDER BY a.created_at,a.archive_id
        """,(other,own))
    seen=set()
    required=set()
    for row in rows:
        aid=row[0]
        seen.add(aid)
        item=archive_cache.advisory_status(svc,conn,aid,key=key,prepared=False)
        if item.get("status")=="FORMALIZATION_QUEUE":
            for attempt in item.get("attempts",()):
                required.update(attempt.get("requires_alignment",()))
        yield item
    for aid in sorted(required-seen):
        if conn.execute("SELECT 1 FROM research_archives WHERE archive_id=? AND status='ARCHIVED_CANDIDATE_NOT_CERTIFIED'",(aid,)).fetchone():
            yield archive_cache.advisory_status(svc,conn,aid,key=key,prepared=False)


def scan(svc, conn, actor_id, deadline, *, queue_entries, pending_review):
    from . import archive_cache

    # Private, per-connection page cache. Bound repeated reads of claims
    # and attachments without extending the 60-second advisory lifetime.
    tune_page_cache(conn)
    if time.monotonic() > deadline:
        raise ConflictError("NEXT_PREPARE_BUDGET: no new assignment")
    entries=[]
    for entry in queue_entries(svc,conn,include_archived=False,revision_cache={}):
        if time.monotonic()>deadline:
            raise ConflictError("NEXT_PREPARE_BUDGET: no new assignment")
        entries.append(entry)
        if len(entries)>2048:
            raise ConflictError("NEXT_LANE_BUDGET: no new assignment")
    if collaboration.inbox(conn,actor_id) or team.inbox(conn,actor_id):
        return entries,[]
    # A mandatory own-submission action returns before finalization.
    # A version change still discards the entire speculative view.
    if any(
        actor_id in authors and row["status"] in ("READY","NOVELTY_REPORT_REQUIRED")
        for row,authors in entries
    ):
        return entries,[]
    # A handoff always has a PASS from the other family. A negative
    # prefilter cannot mint a lease or validate a review. Keep the cheap
    # Lane path for empty hubs and protect the original preference fence.
    lane_only=actor_id not in research_priority.preferred_ids() and pending_review(entries, actor_id)
    if lane_only:
        other = "gpt-" if actor_id.startswith("neon-") else "neon-"
        if not conn.execute("""SELECT 1 FROM formal_alignment_reviews
                WHERE verdict='PASS' AND actor_id LIKE ? LIMIT 1""", (other+"%",)).fetchone():
            return entries, (None, [])
    summaries=[]
    size=0
    key=archive_cache.policy_key(svc,conn)
    def collect(source):
        nonlocal size
        for item in source:
            # A blocked candidate has no scheduler action.
            if (item.get("status") in ("WAITING_LANE_AUDIT","FORMALIZATION_QUEUE")
                    or any(v.get("missing_families") for v in item.get("attempts",()) if v["status"]=="FORMALLY_CERTIFIED")):
                size+=len(canonical_json(item).encode())
                summaries.append(item)
            if size>32*1024**2 or time.monotonic()>deadline:
                raise ConflictError("NEXT_PREPARE_BUDGET: no new assignment")
    if lane_only:
        collect(_handoff_scan(svc,conn,actor_id,key))
        occupied={r[0] for r in conn.execute("SELECT archive_id FROM finalization_dispatch")}
        # With no other leases, a single actionable handoff is enough.
        # If another lease competes, calculate the cap from the full queue
        # in the same read snapshot, never under the writer lock.
        from . import semantic_quorum
        if not occupied or not any(
                a["archive_id"] not in occupied and len(v.get("missing_families",()))==1
                and semantic_quorum.eligible(actor_id,v)
                for a in summaries for v in a.get("attempts",())):
            return entries,(key,summaries)
        summaries.clear()
        size=0
    collect(archive_cache.advisory_scan(svc,conn,key=key,prepared=False))
    return entries,(key,summaries)
