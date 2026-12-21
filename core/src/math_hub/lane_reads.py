"""Lane review status and independent reviewer eligibility."""


from . import novelty


def review_entry(conn, q, t, h):
    from .trust_provenance import authors as provenance
    authors=provenance(conn,q["claim_id"],t["claim"]["version"],q["artifact_id"])|{q["requested_by"]}
    reviews=[dict(r) for r in conn.execute("SELECT review_id,verdict,reviewer_actor_id FROM lane_reviews WHERE target_hash=? ORDER BY created_at,review_id",(h,))]
    expected="ALIGNED" if q["disposition"]=="PROOF_CANDIDATE" else "STALLED"
    matching=next((r for r in reviews if r["verdict"]==expected and r["reviewer_actor_id"] not in authors),None)
    rejected=any(r["verdict"]=="MISALIGNED" for r in reviews)
    status="REVISION_REQUIRED" if rejected else ("READY" if matching else ("REVIEW_RECEIVED" if reviews else "QUEUED"))
    nov=novelty.assessment(conn,h)
    if novelty.enabled() and q["disposition"]=="PROOF_CANDIDATE" and status=="READY":
        if nov["status"]=="UNASSESSED": status="NOVELTY_REPORT_REQUIRED"
        elif nov["status"]!="REVIEWED": status="NOVELTY_REVIEW_REQUIRED"
    return {**q,"status":status,"reviews":reviews,"review_id":matching["review_id"] if matching else None,"novelty_status":nov["status"],"novelty_classification":nov["classification"],"novelty_report_id":nov.get("report",{}).get("report_id")},authors


def pending_review(entries, actor_id, preferred_task=None, peers=()):
    for q,authors in entries:
        if q["status"]=="NOVELTY_REVIEW_REQUIRED" and actor_id not in authors:
            if preferred_task and peers-set(authors):
                continue
            return {"action":"NOVELTY_REVIEW",**q,"report_id":q["novelty_report_id"],"expected_target_hash":q["target_hash"],"instruction":"Independently search and compare the exact theorem against prior work. Record your own add_literature sources and review_novelty; uncertainty is legitimate."}
        if q["status"] in ("QUEUED","REVIEW_RECEIVED") and actor_id not in authors and not any(r["reviewer_actor_id"]==actor_id for r in q["reviews"]):
            if preferred_task and peers-set(authors)-{r["reviewer_actor_id"] for r in q["reviews"]}:
                continue
            return {"action":"REVIEW",**q,"required_tools":["get_lane_target","record_lane_review"],"instruction":"Read get_lane_target and independently record_lane_review. Report actual methods and limitations; do not self-review. Continue via next_research_problem."}
    return None
