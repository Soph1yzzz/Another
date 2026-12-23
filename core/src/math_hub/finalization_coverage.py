"""Advisory finalization coverage. No authority over election or proof validity."""
from collections import Counter
from datetime import timedelta
import hashlib

from . import semantic_quorum as quorum, team, observe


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
