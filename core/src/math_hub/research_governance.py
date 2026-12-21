"""Persistent research-direction votes; never mathematical certification."""
import json
import uuid
from datetime import datetime, timezone, timedelta
from .db import canonical_json, utc_now
from .models import ConflictError, NotFoundError, PermissionBoundaryError
from .worker_identity import family_of
from . import scheduling

VOTES = ("CONTINUE", "ARCHIVE", "ABSTAIN")

def latest(conn, pid):
    return conn.execute("SELECT * FROM research_rounds WHERE problem_id=? ORDER BY round_no DESC LIMIT 1",(pid,)).fetchone()

def _worker(actor):
    return family_of(actor) is not None and actor not in ("gpt","neon")

def open_round(svc, conn, pid, archive_id, actor, session, authors=(), reason="", allow_defer=False):
    if not _worker(actor): raise PermissionBoundaryError("Chat-scoped research identity required")
    previous=latest(conn,pid)
    if previous and previous["decision"]=="PENDING":
        return previous
    now=datetime.now(timezone.utc)
    voters={r["actor_id"] for r in conn.execute("SELECT actor_id FROM research_dispatch WHERE problem_id=? AND expires_at>?",(pid,now.isoformat()))}
    voters.update((actor,*authors))
    from . import team
    if team.enabled() and scheduling.pending_reconsideration(conn,pid,now):
        if allow_defer: return None
        raise ConflictError("Bounded closure reconsideration is still active; record the assigned actual strategy outcome or wait for its deadline before a fresh vote")
    team_voters=team.electorate(conn,pid,now)
    if team.enabled(): voters=set(team_voters if team_voters is not None else team.active(conn,now))
    voters=sorted(a for a in voters if _worker(a))
    if team.enabled() and (len(voters)<2 or len({family_of(a) for a in voters})<2):
        if allow_defer: return None
        raise ConflictError("Both model families must be active to open a closure vote; the archived result is retained")
    if not voters: raise PermissionBoundaryError("Chat-scoped research identity required")
    rid="round_"+uuid.uuid4().hex
    n=previous["round_no"]+1 if previous else 1
    conn.execute("INSERT INTO research_rounds VALUES (?,?,?,?,?,?,?,?,?,?)",(rid,pid,n,archive_id,canonical_json(voters),now.isoformat(),(now+team.window("VOTING")).isoformat(),"PENDING",reason,None))
    svc.db.record_event(conn,problem_id=pid,entity_type="research_round",entity_id=rid,event_type="RESEARCH_VOTE_OPENED",payload={"eligible":voters,"archive_id":archive_id,"reason":reason},actor_id=actor,session_id=session)
    return latest(conn,pid)

def finish(svc,conn,r,now):
    if r["decision"]!="PENDING": return r
    voters=json.loads(r["eligible_json"])
    votes=list(conn.execute("SELECT * FROM research_votes WHERE round_id=?",(r["round_id"],)))
    from . import team
    team_round=team.enabled()
    # An early continuation majority is safe; early closure would suppress
    # later minority routes. Collect all ballots or wait for the deadline.
    if len(votes)<len(voters) and now.isoformat()<r["deadline"] and not (team_round and len(voters)>=2 and sum(v["vote"]=="CONTINUE" for v in votes)>len(voters)/2): return r
    if team_round and now.isoformat()>=r["deadline"]:
        for missing in set(voters)-{v["actor_id"] for v in votes}:
            team.cooldown(conn,missing,now,"VOTING")
    c=sum(v["vote"]=="CONTINUE" for v in votes)
    a=sum(v["vote"]=="ARCHIVE" for v in votes)
    svc._reap_expired_leases(conn,r["problem_id"],now.isoformat())
    p=conn.execute("SELECT budget_limit,budget_spent,budget_reserved,solved_claim_id FROM problems WHERE problem_id=?",(r["problem_id"],)).fetchone()
    remaining=p["budget_limit"]-p["budget_spent"]-p["budget_reserved"]
    tie_used=conn.execute("SELECT 1 FROM research_rounds WHERE problem_id=? AND decision='TIE_CONTINUE'",(r["problem_id"],)).fetchone()
    if team_round:
        # Only an explicit majority can end a team task. No quorum, abstention,
        # tie and exhausted budget are NOT mathematical closure.
        families={family_of(v) for v in voters}
        archive_families={family_of(v["actor_id"]) for v in votes if v["vote"]=="ARCHIVE"}
        decision="ARCHIVE" if len(voters)>=2 and len(families)>=2 and a>len(voters)/2 and archive_families==families else ("CONTINUE" if len(voters)>=2 and c>len(voters)/2 else "TIE_CONTINUE")
    else:
        decision="ARCHIVE"
    if not team_round and not p["solved_claim_id"]:
        if c>len(voters)/2: decision="CONTINUE"
        elif c==a and c>0 and not tie_used: decision="TIE_CONTINUE"
    reconsideration=None
    if team_round and decision=="ARCHIVE" and team.focus(conn)==r["problem_id"] and not p["solved_claim_id"]:
        reconsideration=scheduling.reconsider_before_archive(conn,r,votes,now)
        if reconsideration: decision="TIE_CONTINUE"
    conn.execute("UPDATE research_rounds SET decision=?,closed_at=? WHERE round_id=? AND decision='PENDING'",(decision,now.isoformat(),r["round_id"]))
    if decision=="ARCHIVE":
        conn.execute("DELETE FROM research_dispatch WHERE problem_id=?",(r["problem_id"],))
    svc.db.record_event(conn,problem_id=r["problem_id"],entity_type="research_round",entity_id=r["round_id"],event_type="RESEARCH_VOTE_CLOSED",payload={"decision":decision,"continue":c,"archive":a,"abstain":len(voters)-c-a,"remaining_budget":remaining,"budget_enforced":False,"closure_reconsideration":reconsideration},actor_id="system",session_id="research-governance")
    return latest(conn,r["problem_id"])

def status(conn,r):
    result=dict(r);result["eligible"]=json.loads(result.pop("eligible_json"))
    rows=list(conn.execute("SELECT actor_id,vote,reason_json,created_at FROM research_votes WHERE round_id=? ORDER BY actor_id",(r["round_id"],)))
    result["votes_received"]=len(rows)
    challenge=conn.execute("SELECT * FROM closure_reconsiderations WHERE round_id=?",(r["round_id"],)).fetchone()
    if challenge: result["closure_reconsideration"]={**dict(challenge),"route":json.loads(challenge["route_json"])}
    if r["decision"]!="PENDING":
        result["votes"]=[{"actor_id":v["actor_id"],"vote":v["vote"],"reason":json.loads(v["reason_json"]),"created_at":v["created_at"]} for v in rows]
        result["abstentions"]=len(result["eligible"])-len(rows)
    return result

def get_research_vote(svc, problem_id):
    with svc.db.read_tx() as conn:
        r=latest(conn,problem_id)
        return status(conn,r) if r else {"problem_id":problem_id,"decision":"NONE"}

def cast_research_vote(svc, *, round_id, vote, reason, actor_id, session_id):
    if vote not in VOTES: raise ValueError("Invalid vote")
    keys={"remaining_question","promising_route","expected_mathematical_value","difference_from_failed_routes"}
    if not isinstance(reason,dict) or set(reason)!=keys or any(not isinstance(v,str) or not v.strip() or len(v)>4000 for v in reason.values()):
        raise ValueError("Four substantive research-value findings required")
    with svc.db.write_tx() as conn:
        r=conn.execute("SELECT * FROM research_rounds WHERE round_id=?",(round_id,)).fetchone()
        if not r: raise NotFoundError("Vote round not found")
        if actor_id not in json.loads(r["eligible_json"]): raise PermissionBoundaryError("Not an eligible voter in this round")
        prior=conn.execute("SELECT * FROM research_votes WHERE round_id=? AND actor_id=?",(round_id,actor_id)).fetchone()
        if prior:
            if prior["vote"]!=vote or prior["reason_json"]!=canonical_json(reason): raise ConflictError("Vote is immutable")
            return {**status(conn,finish(svc,conn,r,datetime.now(timezone.utc))),"vote_accepted":True}
        now=datetime.now(timezone.utc)
        if r["decision"]!="PENDING" or now.isoformat()>=r["deadline"]:
            return {**status(conn,finish(svc,conn,r,now)),"vote_accepted":False}
        conn.execute("INSERT INTO research_votes VALUES (?,?,?,?,?)",(round_id,actor_id,vote,canonical_json(reason),utc_now()))
        return {**status(conn,finish(svc,conn,r,now)),"vote_accepted":True}

def reopen_research(svc, *, problem_id, reason, actor_id, session_id):
    if not _worker(actor_id): raise PermissionBoundaryError("Chat-scoped research identity required")
    if not isinstance(reason,str) or not reason.strip() or len(reason)>4000: raise ValueError("Explain a substantive new mathematical route")
    with svc.db.write_tx() as conn:
        p=conn.execute("SELECT * FROM problems WHERE problem_id=?",(problem_id,)).fetchone()
        if not p: raise NotFoundError("Problem not found")
        if p["solved_claim_id"]: raise ConflictError("Human-certified solved problem cannot be reopened here")
        r=latest(conn,problem_id)
        if r and r["decision"] in ("CONTINUE","TIE_CONTINUE","PENDING"): raise ConflictError("Research is already open or voting")
        a=conn.execute("SELECT archive_id FROM research_archives WHERE problem_id=? ORDER BY created_at DESC LIMIT 1",(problem_id,)).fetchone()
        if not a: raise ConflictError("Only previously archived research can be reopened")
        svc._reap_expired_leases(conn,problem_id,utc_now())
        return status(conn,open_round(svc,conn,problem_id,a["archive_id"],actor_id,session_id,reason=reason))
