"""Bounded speculative Lane and archive reads for Next dispatch."""
import json
import time

from . import collaboration, research_priority, team
from .db import canonical_json
from .models import ConflictError
from .snapshot_reads import tune_page_cache


def _handoff_scan(svc,conn,actor_id,key,*,active_at=None):
    """Short Lane path. SQL only nominates candidates, never grants a lease."""
    from . import archive_cache
    other,own=("gpt-%","neon-%") if actor_id.startswith("neon-") else ("neon-%","gpt-%")
    # Include every live dispatch so reconciliation never mistakes a narrow
    # snapshot for a disappeared lease. A dependent may need an old PASS
    # before the parent itself has received any reviews.
    # Older restored databases can still use the unhinted query.
    indexed = conn.execute("""SELECT count(*) FROM sqlite_master WHERE type='index'
        AND ((name='idx_claims_handoff' AND tbl_name='claims')
          OR (name='idx_archive_source_refs' AND tbl_name='research_archives'))""").fetchone()[0] == 2
    archives = "INDEXED BY idx_archive_source_refs" if indexed else ""
    claims = "INDEXED BY idx_claims_handoff" if indexed else ""
    if active_at is None:
        active_at = team.now().isoformat()
    rows=conn.execute(f"""
        WITH wanted(id) AS (
            SELECT archive_id FROM finalization_dispatch WHERE expires_at>?
            UNION
            SELECT f.archive_id FROM formal_alignment_reviews r
            JOIN formalization_attempts f USING(attempt_id)
            WHERE r.verdict='PASS' AND r.actor_id LIKE ?
              -- A pre-objection PASS cannot suppress a subsequent handoff.
              AND (NOT EXISTS(SELECT 1 FROM formal_alignment_reviews s
                WHERE s.attempt_id=r.attempt_id AND s.evidence_id=r.evidence_id
                AND s.binding_hash=r.binding_hash AND s.verdict='PASS' AND s.actor_id LIKE ?)
                OR instr(r.checks_json,'"_trust_v02"')>0)
            UNION
            SELECT f.archive_id FROM formalization_attempts f
            JOIN research_archives a {archives} USING(archive_id) JOIN claims c {claims} ON c.claim_id=a.claim_id
            WHERE (c.dependencies_json!='[]' OR c.parent_claim_id IS NOT NULL)
        )
        SELECT a.archive_id FROM wanted JOIN research_archives a ON a.archive_id=wanted.id
        WHERE a.status='ARCHIVED_CANDIDATE_NOT_CERTIFIED' ORDER BY a.created_at,a.archive_id
        """,(active_at,other,own))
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


def _lane_plan(rows,actor_id,deadline):
    # Consume the complete ordered stream. Keep every rejection delivery,
    # the first mandatory own action, and the first independent candidate
    # per identical exclusion set. Peer availability can still change.
    entries=[]
    seen=set()
    mandatory=False
    for q,authors in rows:
        if time.monotonic()>deadline:
            raise ConflictError("NEXT_PREPARE_BUDGET: no new assignment")
        status=q["status"]
        if status=="REVISION_REQUIRED":
            if actor_id not in authors:
                continue
        elif mandatory:
            continue
        elif status in ("NOVELTY_REPORT_REQUIRED","READY"):
            if actor_id not in authors and not (status=="READY" and any(
                    r["reviewer_actor_id"]==actor_id for r in q["reviews"])):
                continue
            mandatory=True
        elif status in ("QUEUED","REVIEW_RECEIVED","NOVELTY_REVIEW_REQUIRED"):
            if actor_id in authors:
                key=("avoid",q["problem_id"])
            else:
                excluded=set(authors)
                if status!="NOVELTY_REVIEW_REQUIRED":
                    excluded.update(r["reviewer_actor_id"] for r in q["reviews"])
                if actor_id in excluded:
                    continue
                key=("review",frozenset(excluded))
            if key in seen:
                continue
            seen.add(key)
        else:
            continue
        entries.append((q,authors))
        if len(entries)>2048:
            raise ConflictError("NEXT_LANE_BUDGET: no new assignment")
    return entries


# A nomination only. The writer must return a current ballot or abort.
VOTE_ONLY = object()


def _vote_due(conn, actor):
    now = team.now().isoformat()
    for row in conn.execute("""SELECT eligible_json FROM research_rounds r
            WHERE decision='PENDING' AND deadline>? AND NOT EXISTS(
                SELECT 1 FROM research_votes v WHERE v.round_id=r.round_id AND v.actor_id=?)""",
            (now, actor)):
        if actor in json.loads(row[0]):
            return True
    e = team.latest(conn)
    return bool(e and e["status"] == "VOTING" and e["deadline"] > now
                and actor in json.loads(e["electorate_json"])
                and not conn.execute("SELECT 1 FROM team_topic_votes WHERE election_id=? AND actor_id=?",
                                     (e["election_id"], actor)).fetchone())


def light_plan(conn,actor_id):
    # Delivery is checked again in the write transaction. A subsequent
    # call without mail still has to recover historical Lane rejections.
    if collaboration.inbox(conn,actor_id) or team.inbox(conn,actor_id):
        return None,[]
    if _vote_due(conn,actor_id):
        return VOTE_ONLY,[]


class HandoffOnly(list):
    """A partial view prepared with no unexpired leases."""


class Invalidated(Exception):
    """Discard a speculative read. Never expose its partial selection."""


def scan(svc, conn, actor_id, deadline, *, queue_entries, pending_review, changed=None):
    from . import archive_cache

    # Private, per-connection page cache. Bound repeated reads of claims
    # and attachments within the version-fenced snapshot.
    tune_page_cache(conn)
    if time.monotonic() > deadline:
        raise ConflictError("NEXT_PREPARE_BUDGET: no new assignment")
    light = light_plan(conn,actor_id)
    if light is not None:
        return light
    rows=queue_entries(svc,conn,include_archived=False,revision_cache={})
    def current(source):
        for index, item in enumerate(source):
            if index % 16 == 0 and changed is not None and changed():
                raise Invalidated()
            yield item
    entries=_lane_plan(current(rows),actor_id,deadline)
    # A mandatory own-submission action returns before finalization.
    # A version change still discards the entire speculative view.
    if any(
        row["status"] in ("READY","NOVELTY_REPORT_REQUIRED")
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
        for item in current(source):
            # A blocked candidate has no scheduler action.
            if (item.get("status") in ("WAITING_LANE_AUDIT","FORMALIZATION_QUEUE")
                    or any(v.get("missing_families") for v in item.get("attempts",()) if v["status"]=="FORMALLY_CERTIFIED")):
                size+=len(canonical_json(item).encode())
                summaries.append(item)
            if size>32*1024**2:
                raise ConflictError("NEXT_PREPARE_BUDGET: summary byte limit, no new assignment")
            if time.monotonic()>deadline:
                raise ConflictError("NEXT_PREPARE_BUDGET: no new assignment")
    # Reconciliation is destructive for omitted leases. Never pass a
    # partial archive view if any lease might need to be reconciled.
    if lane_only:
        active_at = team.now().isoformat()
        if not conn.execute("SELECT 1 FROM finalization_dispatch WHERE expires_at>? LIMIT 1",
                            (active_at,)).fetchone():
            summaries = HandoffOnly()
            collect(_handoff_scan(svc,conn,actor_id,key,active_at=active_at))
            return entries,(key,summaries)
    collect(archive_cache.advisory_scan(svc,conn,key=key,prepared=False))
    return entries,(key,summaries)
