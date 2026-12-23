"""Bounded speculative Lane and archive reads for Next dispatch."""
import time

from . import collaboration, research_priority, team
from .db import canonical_json
from .models import ConflictError
from .snapshot_reads import tune_page_cache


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
    # Only a proof specialist can bypass an available independent review.
    # Recheck the preference before using this short preparation.
    if actor_id not in research_priority.preferred_ids() and pending_review(entries, actor_id):
        return entries, (None, [])
    summaries=[]
    size=0
    key=archive_cache.policy_key(svc,conn)
    for item in archive_cache.advisory_scan(svc,conn,key=key,prepared=False):
        # A blocked candidate has no scheduler action.
        if (item.get("status") in ("WAITING_LANE_AUDIT","FORMALIZATION_QUEUE")
                or any(v.get("missing_families") for v in item.get("attempts",()) if v["status"]=="FORMALLY_CERTIFIED")):
            size+=len(canonical_json(item).encode())
            summaries.append(item)
        if size>32*1024**2 or time.monotonic()>deadline:
            raise ConflictError("NEXT_PREPARE_BUDGET: no new assignment")
    return entries,(key,summaries)
