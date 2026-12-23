"""Pagination of evaluated finalization results, without trust decisions."""
from .models import NotFoundError
from .snapshot_reads import tune_page_cache


def prepare_listing(conn):
    conn.execute("PRAGMA query_only=ON")
    tune_page_cache(conn)


def select_attempts(result, attempt_id, attempt_offset, attempt_limit):
    attempts=result["attempts"]
    if attempt_id is not None:
        selected=next((x for x in attempts if x["attempt_id"]==attempt_id),None)
        if selected is None:
            raise NotFoundError("Attempt does not belong to this archive")
        result["selected_attempt"]=selected
    # Deterministic newest-first pagination; never repeat the selected
    # artifact body inside the compact list.
    newest=list(reversed(attempts))
    page=newest[attempt_offset:attempt_offset+attempt_limit]
    result["attempts"]=[{k:v for k,v in item.items() if k not in ("formal_target","evidence","alignment_reviews")} for item in page]
    result.update(attempt_count=len(attempts),attempt_offset=attempt_offset,
                  next_attempt_offset=attempt_offset+len(page) if attempt_offset+len(page)<len(attempts) else None,
                  attempt_detail_instruction="Use attempt_id in get_finalization_target to inspect one exact attempt. Use read_artifact for source and read_verification for job evidence.")


def summarize_archives(svc, conn, rows, _archive_status):
    cache={}
    result=[]
    from .snapshot_reads import check_budget
    from . import finalization_coverage as coverage, team
    enrolled, active = coverage.pools(conn,team.now())
    for r in rows:
        check_budget()
        item=_archive_status(svc,conn,r["archive_id"],trusted_cache=cache,scheduler=True)
        for key in ("source_authors","excluded_auditors","lane_review"):
            item.pop(key,None)
        for v in item.get("attempts",()):
            if v.get("missing_families"):
                v["review_capacity"] = coverage.describe(v,enrolled,active)
            v.pop("excluded_reviewers",None)
        if "attempts" in item:
            attempts=item["attempts"]
            item["attempt_count"]=len(attempts)
            item["attempts"]=[{k:v for k,v in a.items() if k!="alignment_reviews"} for a in reversed(attempts[-10:])]
            item["next_attempt_offset"]=10 if len(attempts)>10 else None
        result.append(item)
    return result
