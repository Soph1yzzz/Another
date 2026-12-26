"""Team agenda and discussion; scheduling is separate from mathematical truth."""
import json, os, uuid
from datetime import datetime, timezone, timedelta
from .db import canonical_json, sha256_text, utc_now
from .models import ConflictError, NotFoundError, PermissionBoundaryError
from .worker_identity import family_of,requires_invite,enrolled
from . import discovery

MODES=("DISCOVERY","ADVERSARIAL_AUDIT")
PRESENCE_WINDOW = timedelta(minutes=30)
KINDS=("QUESTION","HELP_REQUEST","HYPOTHESIS","RESPONSE","CRITIQUE","INSIGHT","REVISION_REQUEST","DISCUSSION","PROPOSAL")
SCHEMA="""
CREATE TABLE IF NOT EXISTS team_closure_cooldown(actor_id TEXT PRIMARY KEY REFERENCES actors(actor_id), until_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS team_presence(actor_id TEXT PRIMARY KEY REFERENCES actors(actor_id), seen_at TEXT NOT NULL, first_seen_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS team_elections(
 election_id TEXT PRIMARY KEY, round_no INTEGER NOT NULL UNIQUE, electorate_json TEXT NOT NULL,
 discovery_actor TEXT NOT NULL, audit_actor TEXT NOT NULL, opened_at TEXT NOT NULL, deadline TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('PROPOSING','VOTING','SELECTED','EXPIRED')),
 selected_proposal_id TEXT, problem_id TEXT REFERENCES problems(problem_id), closed_at TEXT);
CREATE TABLE IF NOT EXISTS team_runoffs(election_id TEXT PRIMARY KEY REFERENCES team_elections(election_id),parent_election_id TEXT NOT NULL REFERENCES team_elections(election_id));
CREATE TABLE IF NOT EXISTS team_proposals(
 proposal_id TEXT PRIMARY KEY, election_id TEXT NOT NULL REFERENCES team_elections(election_id),
 mode TEXT NOT NULL CHECK(mode IN ('DISCOVERY','ADVERSARIAL_AUDIT')), actor_id TEXT NOT NULL REFERENCES actors(actor_id),
 candidate_json TEXT NOT NULL, rationale_json TEXT NOT NULL, proposal_hash TEXT NOT NULL, created_at TEXT NOT NULL,
 UNIQUE(election_id,mode));
CREATE TABLE IF NOT EXISTS team_topic_votes(
 election_id TEXT NOT NULL REFERENCES team_elections(election_id), actor_id TEXT NOT NULL REFERENCES actors(actor_id),
 proposal_id TEXT REFERENCES team_proposals(proposal_id), rationale TEXT NOT NULL, created_at TEXT NOT NULL,
 PRIMARY KEY(election_id,actor_id));
CREATE TABLE IF NOT EXISTS team_discussions(
 message_id TEXT PRIMARY KEY, election_id TEXT NOT NULL REFERENCES team_elections(election_id),
 problem_id TEXT REFERENCES problems(problem_id), sender_id TEXT NOT NULL REFERENCES actors(actor_id),
 kind TEXT NOT NULL, body TEXT NOT NULL, reply_to TEXT REFERENCES team_discussions(message_id),
 claim_id TEXT REFERENCES claims(claim_id), claim_version INTEGER, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS team_discussion_receipts(
 message_id TEXT NOT NULL REFERENCES team_discussions(message_id), actor_id TEXT NOT NULL REFERENCES actors(actor_id),
 seen_at TEXT, PRIMARY KEY(message_id,actor_id));
CREATE INDEX IF NOT EXISTS team_receipt_inbox ON team_discussion_receipts(actor_id,seen_at);
"""
def enabled():
    return os.environ.get("MATH_HUB_TEAM_MODE")=="1"
def worker(actor):
    return family_of(actor) is not None and actor not in ("gpt","neon")
def require_worker(actor):
    if not worker(actor): raise PermissionBoundaryError("Chat-scoped worker required")
def window(phase):
    return timedelta(minutes=max(1,min(60,int(os.environ.get("MATH_HUB_"+phase+"_MINUTES","20")))))
def now():
    return datetime.now(timezone.utc)
def presence(conn,actor,at=None):
    if worker(actor):
        stamp=(at or now()).isoformat()
        if conn.execute("SELECT 1 FROM team_closure_cooldown WHERE actor_id=? AND until_at>?",(actor,stamp)).fetchone():return
        conn.execute("INSERT INTO team_presence VALUES (?,?,?) ON CONFLICT(actor_id) DO UPDATE SET seen_at=excluded.seen_at",(actor,stamp,stamp))
def cooldown(conn,actor,at,phase):
    conn.execute("DELETE FROM team_presence WHERE actor_id=?",(actor,))
    conn.execute("INSERT INTO team_closure_cooldown VALUES (?,?) ON CONFLICT(actor_id) DO UPDATE SET until_at=max(until_at,excluded.until_at)",(actor,(at+window(phase)).isoformat()))
def check_in_due(conn, actor):
    """Identity reads never enroll a voter, acquire a lease, or select a target."""
    at = now()
    return bool(conn.execute("""
        SELECT 1 WHERE NOT EXISTS (
            SELECT 1 FROM team_presence WHERE actor_id=? AND seen_at>?)
        AND NOT EXISTS (
            SELECT 1 FROM team_closure_cooldown WHERE actor_id=? AND until_at>?)
        """, (actor, (at-PRESENCE_WINDOW).isoformat(), actor, at.isoformat())).fetchone())

def active(conn,at):
    query="SELECT p.actor_id FROM team_presence p WHERE p.seen_at>?"
    if requires_invite():
        query+=" AND EXISTS (SELECT 1 FROM research_worker_invites i WHERE i.redeemed_actor_id=p.actor_id AND (i.credential_version>=4 OR i.activation_existing=1))"
    return sorted([r[0] for r in conn.execute(query,((at-PRESENCE_WINDOW).isoformat(),)) if worker(r[0])],key=lambda a:a.split("-",1)[1],reverse=True)
def latest(conn):
    return conn.execute("SELECT * FROM team_elections ORDER BY round_no DESC LIMIT 1").fetchone()
def focus(conn):
    e=latest(conn)
    return e["problem_id"] if e and e["status"]=="SELECTED" else None
def _get(conn,eid):
    r=conn.execute("SELECT * FROM team_elections WHERE election_id=?",(eid,)).fetchone()
    if not r: raise NotFoundError("Election not found")
    return r
def _parent(conn,eid):
    r=conn.execute("SELECT parent_election_id FROM team_runoffs WHERE election_id=?",(eid,)).fetchone()
    if r:return r[0]
    # Compatibility with v3.2 event-only links.
    r=conn.execute("SELECT payload_json FROM events WHERE entity_id=? AND event_type='TEAM_RUNOFF_OPENED' ORDER BY event_id DESC LIMIT 1",(eid,)).fetchone()
    return json.loads(r[0]).get("previous_election") if r else None
def _thread(conn,eid):
    ids=[]
    while eid and eid not in ids:
        ids.append(eid);eid=_parent(conn,eid)
    return ids
def _status(conn,e,include_source=False):
    out=dict(e); out["electorate"]=json.loads(out.pop("electorate_json"))
    out["parent_election_id"]=_parent(conn,e["election_id"])
    out["proposals"]=[{**dict(p),"candidate":json.loads(p["candidate_json"]),"rationale":json.loads(p["rationale_json"])} for p in conn.execute("SELECT * FROM team_proposals WHERE election_id=? ORDER BY mode",(e["election_id"],))]
    for p in out["proposals"]:
        p.pop("candidate_json"); p.pop("rationale_json")
        c=p["candidate"]
        if "proof_text" in c and not include_source:
            proof=c.pop("proof_text");c["proof_text_sha256"]=sha256_text(proof);c["proof_text_length"]=len(proof)
    out["vote_count"]=conn.execute("SELECT count(*) FROM team_topic_votes WHERE election_id=?",(e["election_id"],)).fetchone()[0]
    if e["status"] in ("SELECTED","EXPIRED"):
        out["votes"]=[dict(v) for v in conn.execute("SELECT * FROM team_topic_votes WHERE election_id=? ORDER BY actor_id",(e["election_id"],))]
    return out
def _event(svc,conn,eid,event,actor,session,payload,pid=None):
    svc.db.record_event(conn,problem_id=pid,entity_type="team_election",entity_id=eid,event_type=event,payload=payload,actor_id=actor,session_id=session)
def _open(svc,conn,at):
    roster=active(conn,at)
    if len(roster)<2 or len({family_of(x) for x in roster})<2: return None
    # Initial enrollment allows other concurrently starting chats to arrive.
    if latest(conn) is None and not conn.execute("SELECT 1 FROM team_presence WHERE first_seen_at<=? AND seen_at>?",((at-timedelta(seconds=45)).isoformat(),(at-timedelta(minutes=30)).isoformat())).fetchone(): return None
    e=latest(conn)
    n=e["round_no"]+1 if e else 1
    # Rotate proposer pair and roles; never sort on model family.
    i=(n-1)%len(roster)
    d,a=roster[i],roster[(i+1)%len(roster)]
    eid="election_"+uuid.uuid4().hex
    conn.execute("INSERT INTO team_elections VALUES (?,?,?,?,?,?,?,?,NULL,NULL,NULL)",(eid,n,canonical_json(roster),d,a,at.isoformat(),(at+window("PROPOSING")).isoformat(),"PROPOSING"))
    _event(svc,conn,eid,"TEAM_ELECTION_OPENED","system","team",{"electorate":roster,"discovery_actor":d,"audit_actor":a})
    if e and e["status"]=="EXPIRED" and roster==json.loads(e["electorate_json"]):
        votes=list(conn.execute("SELECT proposal_id FROM team_topic_votes WHERE election_id=?",(e["election_id"],)))
        if len(votes)==len(roster) and len({v["proposal_id"] for v in votes if v["proposal_id"]})==2:
            # At most one runoff for these proposals. If consensus still fails,
            # the next round may explore new proposals instead.
            prev=conn.execute("SELECT 1 FROM events WHERE entity_id=? AND event_type='TEAM_RUNOFF_OPENED'",(e["election_id"],)).fetchone()
            if not prev and not conn.execute("SELECT 1 FROM events WHERE entity_id=? AND event_type='TEAM_MATERIALIZATION_FAILED'",(e["election_id"],)).fetchone():
                old=list(conn.execute("SELECT * FROM team_proposals WHERE election_id=?",(e["election_id"],)))
                for p in old:
                    conn.execute("INSERT INTO team_proposals VALUES (?,?,?,?,?,?,?,?)",("proposal_"+uuid.uuid4().hex,eid,p["mode"],p["actor_id"],p["candidate_json"],p["rationale_json"],p["proposal_hash"],at.isoformat()))
                conn.execute("UPDATE team_elections SET status='VOTING',deadline=?,discovery_actor=?,audit_actor=? WHERE election_id=?",((at+window("VOTING")).isoformat(),e["discovery_actor"],e["audit_actor"],eid))
                conn.execute("INSERT INTO team_runoffs VALUES (?,?)",(eid,e["election_id"]))
                _event(svc,conn,eid,"TEAM_RUNOFF_OPENED","system","team",{"previous_election":e["election_id"],"instruction":"Read prior votes and discuss disagreements; cast a fresh ballot."})
    return _get(conn,eid)
def _eligible_existing(conn,pid):
    p=conn.execute("SELECT * FROM problems WHERE problem_id=?",(pid,)).fetchone()
    if not p or p["solved_claim_id"]: return False
    if conn.execute("SELECT 1 FROM audit_targets WHERE problem_id=?",(pid,)).fetchone(): return False
    r=conn.execute("SELECT decision FROM research_rounds WHERE problem_id=? ORDER BY round_no DESC LIMIT 1",(pid,)).fetchone()
    return (r["decision"] in ("CONTINUE","TIE_CONTINUE")) if r else not conn.execute("SELECT 1 FROM research_archives WHERE problem_id=?",(pid,)).fetchone()
def _materialize(svc,conn,p,at):
    from . import adversarial
    c=json.loads(p["candidate_json"])
    if c.get("survey_id"):
        survey=conn.execute("SELECT resolved_problem_id FROM discovery_surveys WHERE survey_id=?",(c["survey_id"],)).fetchone()
        if not survey:return None
        if survey["resolved_problem_id"]:
            pid=survey["resolved_problem_id"]
            return pid if _eligible_existing(conn,pid) else None
    if c.get("direction_id"):
        d=conn.execute("SELECT registered_problem_id FROM research_directions WHERE direction_id=?",(c["direction_id"],)).fetchone()
        if not d:return None
        if d["registered_problem_id"]:
            pid=d["registered_problem_id"]
            return pid if _eligible_existing(conn,pid) else None
    if c.get("problem_id"):
        if not _eligible_existing(conn,c["problem_id"]): return None
        return c["problem_id"]
    if p["mode"]=="ADVERSARIAL_AUDIT":
        existing=conn.execute("SELECT problem_id FROM audit_targets WHERE target_hash=?",(adversarial.target_hash(c),)).fetchone()
        if existing: return None # do not silently reuse completed audits
        title,statement,source=c["title"],c["statement"],c["source_url"]
    else:
        title,statement,source=c["title"],c["statement"],c["source_url"]
        norm=lambda v:" ".join(v.split())
        for old in conn.execute("SELECT problem_id,original_statement,source_ref FROM problems"):
            if norm(old["original_statement"])==norm(statement) and norm(old["source_ref"])==norm(source):
                return old["problem_id"] if _eligible_existing(conn,old["problem_id"]) else None
    pid="prob_"+uuid.uuid4().hex[:10]
    # Same DB defaults and event stream as register_problem, election and registration atomic.
    conn.execute("INSERT INTO problems(problem_id,title,source_ref,original_statement,scope,goal,assumptions_json,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                 (pid,title,source,statement,c.get("scope",""),"Audit the exact published statement and proof" if p["mode"]=="ADVERSARIAL_AUDIT" else "Research the elected statement",canonical_json(c.get("assumptions",[])),at.isoformat(),at.isoformat()))
    if p["mode"]=="ADVERSARIAL_AUDIT":
        adversarial.insert_target(conn,pid,c,p["actor_id"],at.isoformat())
    elif c.get("survey_id"):
        conn.execute("INSERT INTO discovery_provenance VALUES (?,?,?,?)",(pid,c["survey_id"],c["field"],discovery.source_family(source,title)))
        conn.execute("UPDATE discovery_surveys SET resolved_problem_id=? WHERE survey_id=?",(pid,c["survey_id"]))
    if c.get("direction_id"):
        conn.execute("UPDATE research_directions SET registered_problem_id=? WHERE direction_id=?",(pid,c["direction_id"]))
    svc.db.record_event(conn,problem_id=pid,entity_type="problem",entity_id=pid,event_type="PROBLEM_CREATED",payload={"title":title,"research_mode":p["mode"],"election_id":p["election_id"]},actor_id=p["actor_id"],session_id="team")
    return pid
def _advance(svc,conn,e,at):
    if e["status"] not in ("PROPOSING","VOTING"): return e
    eid=e["election_id"]
    if e["status"]=="PROPOSING":
        if conn.execute("SELECT count(*) FROM team_proposals WHERE election_id=?",(eid,)).fetchone()[0]==2:
            conn.execute("UPDATE team_elections SET status='VOTING',deadline=? WHERE election_id=?",((at+window("VOTING")).isoformat(),eid))
            return _get(conn,eid)
    else:
        electorate=json.loads(e["electorate_json"])
        winner=conn.execute("SELECT proposal_id,count(*) n FROM team_topic_votes WHERE election_id=? AND proposal_id IS NOT NULL GROUP BY proposal_id HAVING count(*)>? ORDER BY n DESC",(eid,len(electorate)//2)).fetchone()
        if winner:
            supporting=[v[0] for v in conn.execute("SELECT actor_id FROM team_topic_votes WHERE election_id=? AND proposal_id=?",(eid,winner["proposal_id"]))]
            if {family_of(x) for x in supporting}!={family_of(x) for x in electorate}: winner=None
        if winner:
            p=conn.execute("SELECT * FROM team_proposals WHERE proposal_id=? AND election_id=?",(winner["proposal_id"],eid)).fetchone()
            pid=_materialize(svc,conn,p,at)
            if pid:
                conn.execute("UPDATE team_elections SET status='SELECTED',selected_proposal_id=?,problem_id=?,closed_at=? WHERE election_id=?",(p["proposal_id"],pid,at.isoformat(),eid))
                _event(svc,conn,eid,"TEAM_TOPIC_SELECTED","system","team",{"proposal_id":p["proposal_id"]},pid)
                return _get(conn,eid)
            _event(svc,conn,eid,"TEAM_MATERIALIZATION_FAILED","system","team",{"proposal_id":p["proposal_id"]})
            conn.execute("UPDATE team_elections SET status='EXPIRED',closed_at=? WHERE election_id=?",(at.isoformat(),eid))
            return _get(conn,eid)
        if conn.execute("SELECT count(*) FROM team_topic_votes WHERE election_id=?",(eid,)).fetchone()[0]==len(electorate):
            conn.execute("UPDATE team_elections SET status='EXPIRED',closed_at=? WHERE election_id=?",(at.isoformat(),eid))
            return _get(conn,eid)
    if at.isoformat()>=e["deadline"]:
        if e["status"]=="VOTING":
            for actor in json.loads(e["electorate_json"]):
                if not conn.execute("SELECT 1 FROM team_topic_votes WHERE election_id=? AND actor_id=?",(eid,actor)).fetchone():
                    cooldown(conn,actor,at,"VOTING")
        if e["status"]=="PROPOSING":
            for mode,key in (("DISCOVERY","discovery_actor"),("ADVERSARIAL_AUDIT","audit_actor")):
                if not conn.execute("SELECT 1 FROM team_proposals WHERE election_id=? AND mode=?",(eid,mode)).fetchone():
                    # Polling cannot immediately bypass the timeout.
                    cooldown(conn,e[key],at,"PROPOSING")
        conn.execute("UPDATE team_elections SET status='EXPIRED',closed_at=? WHERE election_id=?",(at.isoformat(),eid))
    return _get(conn,eid)
def get_team_state(svc):
    with svc.db.read_tx() as conn:
        e=latest(conn)
        return {"active_workers":active(conn,now()),"election":_status(conn,e) if e else None,"enabled":enabled()}
def list_topic_proposals(svc,election_id=None,include_source=False):
    with svc.db.read_tx() as conn:
        e=_get(conn,election_id) if election_id else latest(conn)
        return _status(conn,e,include_source=include_source) if e else None
def submit_topic_proposal(svc,*,election_id,mode,candidate,rationale,actor_id,session_id):
    require_worker(actor_id)
    if mode not in MODES or not isinstance(candidate,dict): raise ValueError("Invalid proposal")
    keys={"curiosity","mathematical_value","route","uncertainty"}
    if not isinstance(rationale,dict) or set(rationale)!=keys or any(not isinstance(v,str) or not v.strip() or len(v)>8000 for v in rationale.values()): raise ValueError("Describe curiosity, value, route and uncertainty")
    with svc.db.write_tx() as conn:
        e=_get(conn,election_id)
        if actor_id != e["discovery_actor" if mode=="DISCOVERY" else "audit_actor"]: raise PermissionBoundaryError("Not your assigned proposal")
        if mode=="ADVERSARIAL_AUDIT":
            from .adversarial import validate_target
            candidate=validate_target(candidate)
        old=conn.execute("SELECT * FROM team_proposals WHERE election_id=? AND mode=?",(election_id,mode)).fetchone()
        if old:
            prior=json.loads(old["candidate_json"])
            same=(candidate==prior or (mode=="DISCOVERY" and any(set(candidate)=={k} and candidate[k]==prior.get(k) for k in ("survey_id","direction_id"))))
            if not same or json.loads(old["rationale_json"])!=rationale:raise ConflictError("Proposal is immutable")
            return _status(conn,e)
        if mode=="DISCOVERY":
            if set(candidate)=={"problem_id"}:
                if not _eligible_existing(conn,candidate["problem_id"]): raise ConflictError("Not an eligible discovery topic")
            elif set(candidate)=={"survey_id"}:
                r=conn.execute("SELECT * FROM discovery_surveys WHERE survey_id=? AND actor_id=?",(candidate["survey_id"],actor_id)).fetchone()
                if not r or r["selected_index"] is None or r["resolved_problem_id"] is not None: raise ConflictError("Use own unused comparison survey")
                candidate={**json.loads(r["candidates_json"])[r["selected_index"]],"survey_id":r["survey_id"]}
            elif set(candidate)=={"direction_id"}:
                d=conn.execute("SELECT * FROM research_directions WHERE direction_id=? AND actor_id=?",(candidate["direction_id"],actor_id)).fetchone()
                if not d or d["origin"]!="GENERATED_CONJECTURE" or d["registered_problem_id"]: raise ConflictError("Use own unregistered generated conjecture")
                candidate={"direction_id":d["direction_id"],"title":d["title"],"statement":d["statement"],"source_url":"another:"+d["direction_id"]}
            else: raise ValueError("Provide existing problem_id, own survey_id or direction_id")
        h=sha256_text(canonical_json({"candidate":candidate,"rationale":rationale,"mode":mode}))
        at=now()
        if e["status"]!="PROPOSING" or at.isoformat()>=e["deadline"]: raise ConflictError("Proposal phase closed")
        pid="proposal_"+uuid.uuid4().hex
        conn.execute("INSERT INTO team_proposals VALUES (?,?,?,?,?,?,?,?)",(pid,election_id,mode,actor_id,canonical_json(candidate),canonical_json(rationale),h,at.isoformat()))
        _event(svc,conn,election_id,"TEAM_PROPOSAL",actor_id,session_id,{"proposal_id":pid,"mode":mode,"hash":h})
        return _status(conn,_advance(svc,conn,e,at))
def cast_topic_vote(svc,*,election_id,proposal_id,rationale,actor_id,session_id):
    require_worker(actor_id)
    if proposal_id=="ABSTAIN": proposal_id=None
    if not isinstance(rationale,str) or not rationale.strip() or len(rationale)>8000: raise ValueError("Explain independent choice")
    with svc.db.write_tx() as conn:
        e=_get(conn,election_id)
        if actor_id not in json.loads(e["electorate_json"]): raise PermissionBoundaryError("Not in frozen electorate")
        if proposal_id is not None and not conn.execute("SELECT 1 FROM team_proposals WHERE election_id=? AND proposal_id=?",(election_id,proposal_id)).fetchone(): raise ConflictError("Proposal from another election")
        old=conn.execute("SELECT * FROM team_topic_votes WHERE election_id=? AND actor_id=?",(election_id,actor_id)).fetchone()
        if old:
            if (old["proposal_id"],old["rationale"])!=(proposal_id,rationale): raise ConflictError("Vote is immutable")
            return _status(conn,e)
        at=now()
        if e["status"]!="VOTING" or at.isoformat()>=e["deadline"]: raise ConflictError("Voting closed")
        conn.execute("INSERT INTO team_topic_votes VALUES (?,?,?,?,?)",(election_id,actor_id,proposal_id,rationale,at.isoformat()))
        return _status(conn,_advance(svc,conn,e,at))
def dispatch(svc,conn,actor_id,at):
    """Only agenda assignment. Pending reviews/inbox are handled by existing scheduler."""
    if not enabled() or not worker(actor_id): return None
    e=latest(conn)
    if e and e["status"]=="SELECTED":
        pid=e["problem_id"]
        from . import research_governance as g
        r=g.latest(conn,pid)
        svc._reap_expired_leases(conn,pid,at.isoformat())
        p=conn.execute("SELECT * FROM problems WHERE problem_id=?",(pid,)).fetchone()
        if not p["solved_claim_id"] and (not r or r["decision"]!="ARCHIVE"):
            from . import novelty
            if novelty.enabled() and not novelty.current_preflight(conn,pid):
                return {"action":"PREFLIGHT","problem_id":pid,"research_mode":"ADVERSARIAL_AUDIT" if conn.execute("SELECT 1 FROM audit_targets WHERE problem_id=?",(pid,)).fetchone() else "DISCOVERY","instruction":"Read exact source and check prior work; record preflight. For audits investigate the current published proof and prior corrections."}
            audit=conn.execute("SELECT 1 FROM audit_targets WHERE problem_id=?",(pid,)).fetchone()
            return {"action":"RESEARCH","problem_id":pid,"election_id":e["election_id"],"research_mode":"ADVERSARIAL_AUDIT" if audit else "DISCOVERY","instruction":"Shared team topic. For audit call get_audit_target to read frozen source. Explore independent branches, ask peers via send_team_message, record failures and findings. Do not abandon the team goal without a valid team vote."}
        if conn.execute("SELECT 1 FROM work_leases WHERE problem_id=? AND status='ACTIVE' AND expires_at>?",(pid,at.isoformat())).fetchone():
            return {"action":"TEAM_WAIT","problem_id":pid,"instruction":"Allow active leases to finish; handle independent review and formalization."}
        e=_open(svc,conn,at)
    elif not e or e["status"]=="EXPIRED":
        e=_open(svc,conn,at)
    if not e: return {"action":"TEAM_WAIT","instruction":"At least two active researchers from both model families and initial 45-second enrollment needed. Three distinct researchers are required for final Lane audit. Check finalization queue and return after peers join; do not fabricate participants."}
    e=_advance(svc,conn,e,at)
    if e["status"]=="SELECTED": return dispatch(svc,conn,actor_id,at)
    if e["status"]=="EXPIRED": return {"action":"TEAM_WAIT","instruction":"No valid consensus. Discuss disagreements before voting in a new election; no topic was rejected by silence."}
    state=_status(conn,e)
    if e["status"]=="PROPOSING":
        mode=next((m for m,k in (("DISCOVERY","discovery_actor"),("ADVERSARIAL_AUDIT","audit_actor")) if e[k]==actor_id),None)
        if mode and not any(p["mode"]==mode for p in state["proposals"]):
            return {"action":"TEAM_PROPOSE","mode":mode,"election":state,"required_tools":["submit_topic_proposal"],"instruction":"Find an intriguing topic. DISCOVERY: existing eligible problem or own record_discovery_survey selection or generated direction_id; AUDIT: exact published theorem and proof with source version and source text. Search FORMAL_PAPERS via search_literature_catalog for disproof/errata/megatheorem leads; inspect pinned notes and original source, not flags alone. AI_FORMALIZATION audits must use pinned Lean text and commit version, and conclusions apply only to that formalization. Explain curiosity, value, route and uncertainty."}
    if e["status"]=="VOTING" and actor_id in state["electorate"] and not conn.execute("SELECT 1 FROM team_topic_votes WHERE election_id=? AND actor_id=?",(e["election_id"],actor_id)).fetchone():
        return {"action":"TEAM_VOTE","election":state,"required_tools":["cast_topic_vote"],"instruction":"Read both proposals and discuss disagreements from the prior election if this is a runoff. Vote independently for mathematical value, or use ABSTAIN. Votes are not proof evidence."}
    return {"action":"TEAM_WAIT","election":state,"instruction":"Discuss proposals or handle pending review/verification; do not busy-poll. No self-selected next topic."}
def electorate(conn,pid,at):
    e=latest(conn)
    if enabled() and e and e["status"]=="SELECTED" and e["problem_id"]==pid:
        return active(conn,at)
    return None
def request_team_review(svc,*,problem_id,reason,actor_id,session_id):
    require_worker(actor_id)
    if not isinstance(reason,str) or not reason.strip() or len(reason)>4000: raise ValueError("Explain why team should reconsider")
    from . import research_governance as g
    with svc.db.write_tx() as conn:
        if focus(conn)!=problem_id: raise ConflictError("Not the current team topic")
        prior=g.latest(conn,problem_id)
        if prior and prior["decision"]=="ARCHIVE": raise ConflictError("Team already voted to end; propose a new topic")
        a=conn.execute("SELECT archive_id FROM research_archives WHERE problem_id=? ORDER BY created_at DESC LIMIT 1",(problem_id,)).fetchone()
        if not a: raise ConflictError("Archive reviewed progress first")
        return g.status(conn,g.open_round(svc,conn,problem_id,a["archive_id"] if a else None,actor_id,session_id,reason=reason))
def _member(conn,e,actor):
    return actor in json.loads(e["electorate_json"]) or bool(conn.execute("SELECT 1 FROM team_discussion_receipts r JOIN team_discussions m ON m.message_id=r.message_id WHERE m.election_id=? AND r.actor_id=?",(e["election_id"],actor)).fetchone()) or (e["status"]=="SELECTED" and latest(conn)["election_id"]==e["election_id"] and actor in active(conn,now()))
def send_team_message(svc,*,election_id,kind,body,idempotency_key,actor_id,session_id,reply_to=None,claim_id=None,claim_version=None):
    require_worker(actor_id)
    if kind not in KINDS or not isinstance(body,str) or not 1<=len(body.strip())<=12000: raise ValueError("Invalid discussion")
    if not isinstance(idempotency_key,str) or not idempotency_key: raise ValueError("idempotency_key required")
    if (claim_id is None)!=(claim_version is None): raise ValueError("Exact claim version required")
    if kind=="RESPONSE" and not reply_to: raise ValueError("Response requires reply_to")
    if kind=="REVISION_REQUEST" and not claim_id: raise ValueError("Revision requires exact claim")
    req=sha256_text(canonical_json({k:v for k,v in locals().items() if k not in ("svc","session_id","idempotency_key")}))
    with svc.db.write_tx() as conn:
        cached=svc._check_idempotency(conn,idempotency_key,"send_team_message",actor_id,req)
        if cached is not None:return cached
        e=_get(conn,election_id)
        if not _member(conn,e,actor_id): raise PermissionBoundaryError("Not a member of this discussion")
        pid=e["problem_id"]
        if claim_id and not conn.execute("SELECT 1 FROM claim_revisions r JOIN claims c ON c.claim_id=r.claim_id WHERE r.claim_id=? AND r.version=? AND c.problem_id=?",(claim_id,claim_version,pid)).fetchone(): raise ConflictError("Unrelated claim revision")
        if reply_to:
            p=conn.execute("SELECT * FROM team_discussions WHERE message_id=?",(reply_to,)).fetchone()
            if p and (p["election_id"] not in _thread(conn,election_id) or not _member(conn,_get(conn,p["election_id"]),actor_id)):p=None
            if not p or (p["claim_id"],p["claim_version"])!=(claim_id,claim_version): raise ConflictError("Reply must retain subject revision")
            conn.execute("UPDATE team_discussion_receipts SET seen_at=? WHERE message_id=? AND actor_id=?",(utc_now(),reply_to,actor_id))
        mid="teammsg_"+uuid.uuid4().hex
        conn.execute("INSERT INTO team_discussions VALUES (?,?,?,?,?,?,?,?,?,?)",(mid,election_id,pid,actor_id,kind,body,reply_to,claim_id,claim_version,utc_now()))
        recipients=set(json.loads(e["electorate_json"]))
        if e["status"]=="SELECTED" and latest(conn)["election_id"]==election_id:recipients.update(active(conn,now()))
        for a in sorted(recipients-{actor_id}):conn.execute("INSERT INTO team_discussion_receipts VALUES (?,?,NULL)",(mid,a))
        result={"message_id":mid,"recipient_count":len(recipients-{actor_id}),"mathematical_certification":False}
        svc._save_idempotency(conn,idempotency_key,"send_team_message",actor_id,result,req)
        return result
def inbox(conn,actor):
    r=conn.execute("SELECT m.* FROM team_discussions m JOIN team_discussion_receipts r ON r.message_id=m.message_id WHERE r.actor_id=? AND r.seen_at IS NULL ORDER BY m.created_at,m.message_id LIMIT 1",(actor,)).fetchone()
    return dict(r) if r else None
def list_team_messages(svc,*,election_id,actor_id,limit=50,offset=0):
    with svc.db.read_tx() as conn:
        e=_get(conn,election_id)
        if not _member(conn,e,actor_id): raise PermissionBoundaryError("Not a member")
        thread=[eid for eid in _thread(conn,election_id) if _member(conn,_get(conn,eid),actor_id)]
        placeholders=",".join("?" for _ in thread)
        return [dict(r) for r in conn.execute("SELECT * FROM team_discussions WHERE election_id IN ("+placeholders+") ORDER BY created_at,message_id LIMIT ? OFFSET ?",(*thread,max(1,min(100,limit)),max(0,offset)))]
def acknowledge_team_message(svc,*,message_id,actor_id,session_id):
    with svc.db.write_tx() as conn:
        if not conn.execute("SELECT 1 FROM team_discussion_receipts WHERE message_id=? AND actor_id=?",(message_id,actor_id)).fetchone(): raise PermissionBoundaryError("Not a recipient")
        conn.execute("UPDATE team_discussion_receipts SET seen_at=COALESCE(seen_at,?) WHERE message_id=? AND actor_id=?",(utc_now(),message_id,actor_id))
        return {"message_id":message_id,"acknowledged":True,"mathematical_issue_resolved":False}
