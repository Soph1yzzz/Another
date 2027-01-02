"""Research novelty is independently assessed, never automatically certified."""
import hashlib
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
from .db import canonical_json, utc_now
from .models import ConflictError, NotFoundError, PermissionBoundaryError
from .worker_identity import review_relationship

CLASSES=("KNOWN","NEW_PROOF","PARTIAL_ADVANCE","POTENTIALLY_NOVEL","OPEN_PROBLEM_SOLUTION_CANDIDATE","UNCERTAIN")
BASELINES=("OPEN","KNOWN","UNCERTAIN")

def enabled():
    return os.environ.get("MATH_HUB_REQUIRE_NOVELTY")=="1"

def _row(conn,pid):
    p=conn.execute("SELECT * FROM problems WHERE problem_id=?",(pid,)).fetchone()
    if not p: raise NotFoundError("Problem not found")
    return p

def current_preflight(conn,pid):
    p=_row(conn,pid)
    cutoff=(datetime.now(timezone.utc)-timedelta(days=7)).isoformat()
    return conn.execute("SELECT * FROM novelty_preflights WHERE problem_id=? AND problem_version=? AND created_at>=? ORDER BY created_at DESC,preflight_id DESC LIMIT 1",(pid,p["version"],cutoff)).fetchone()

def require_preflight(conn,pid):
    if enabled() and not current_preflight(conn,pid):
        raise ConflictError("Novelty preflight required: search original source and related literature, record add_literature, then record_research_preflight. Do not start a new research allocation yet.")

def _text(value,label):
    if not isinstance(value,str) or len(value.strip())<12 or len(value)>12000:
        raise ValueError(label+" needs substantive findings (12-12000 characters)")
    return value.strip()

def _findings(conn,pid,actor,classification,queries,literature_ids,baseline,delta,limitations,allowed):
    if classification not in allowed: raise ValueError("Invalid novelty classification")
    if not isinstance(queries,list) or not 2<=len(queries)<=20 or any(not isinstance(q,str) or not 5<=len(q.strip())<=500 for q in queries) or len({q.strip().casefold() for q in queries})<2:
        raise ValueError("Record at least two distinct actual search queries")
    if not isinstance(literature_ids,list) or not 1<=len(literature_ids)<=30 or len(set(literature_ids))!=len(literature_ids):
        raise ValueError("Reference distinct literature IDs from add_literature")
    refs=[]
    for lid in literature_ids:
        r=conn.execute("SELECT * FROM literature WHERE lit_id=? AND problem_id=? AND actor_id=?",(lid,pid,actor)).fetchone()
        if not r: raise ConflictError("Each reference must be your own recorded literature for this problem")
        u=urlsplit(r["url"])
        if u.scheme not in ("http","https") or not u.hostname or u.username or u.password or not all(r[k].strip() for k in ("citation","reference_section","checked_scope","relation_to_problem")):
            raise ValueError("Literature requires source URL, citation, section, checked scope and relation")
        refs.append(dict(r))
    if classification not in ("UNCERTAIN",) and len({(urlsplit(r["url"]).hostname,urlsplit(r["url"]).path.rstrip("/")) for r in refs})<2:
        raise ValueError("Non-uncertain assessment requires at least two distinct source URLs; otherwise report UNCERTAIN")
    return {"classification":classification,"queries":queries,"literature":refs,"baseline":_text(baseline,"Known baseline"),"delta":_text(delta,"Mathematical difference"),"limitations":_text(limitations,"Search limitations"),"self_reported_search":True}

def _event(svc,conn,pid,kind,id,actor,session,payload):
    svc.db.record_event(conn,problem_id=pid,entity_type="novelty",entity_id=id,event_type=kind,payload=payload,actor_id=actor,session_id=session)

def delivery_id(actor, sequence):
    stamp = canonical_json(["copy-preflight-v1", actor, sequence]).encode()
    return "preflight_" + hashlib.sha256(stamp).hexdigest()[:32]


def preflight_observation(conn, actor, sequence, params):
    """Private observation only. Never grants a lease or extends the validity window."""
    ident = delivery_id(actor, sequence)
    row = conn.execute("SELECT * FROM novelty_preflights WHERE preflight_id=?", (ident,)).fetchone()
    events = conn.execute("""SELECT actor_id,problem_id FROM events WHERE entity_id=?
                          AND event_type='NOVELTY_PREFLIGHT' AND entity_type='novelty' LIMIT 2""",
                          (ident,)).fetchall()
    if row is None and not events:
        return "NOT_OBSERVED"
    if row is None or len(events) != 1 or row["actor_id"] != actor:
        return "UNCONFIRMED"
    pid = row["problem_id"]
    if params.get("problem_id") != pid or tuple(events[0]) != (actor, pid):
        return "UNCONFIRMED"
    try:
        fields = ("classification","queries","literature_ids","baseline","delta","limitations")
        if set(params) != {"problem_id", *fields}:
            return "UNCONFIRMED"
        exact = _findings(conn, pid, actor, *(params[k] for k in fields), BASELINES)
        if canonical_json(exact) != row["findings_json"]:
            return "UNCONFIRMED"
        problem = _row(conn, pid)
    except (ConflictError, NotFoundError, ValueError, TypeError, KeyError):
        return "UNCONFIRMED"
    return "MATCHED_HISTORY" if problem["version"] == row["problem_version"] else "STALE_HISTORY"


def record_research_preflight(svc,*,problem_id,classification,queries,literature_ids,baseline,delta,limitations,actor_id,session_id,_delivery=None):
    with svc.db.write_tx() as conn:
        p=_row(conn,problem_id)
        f=_findings(conn,problem_id,actor_id,classification,queries,literature_ids,baseline,delta,limitations,BASELINES)
        if _delivery is None:
            id="preflight_"+uuid.uuid4().hex
        else:
            # Existing primary key and transaction: a duplicate cannot refresh the 7-day window.
            id = delivery_id(actor_id, _delivery)
            if conn.execute("SELECT 1 FROM novelty_preflights WHERE preflight_id=?", (id,)).fetchone():
                raise ConflictError("Preflight copy already recorded; inspect status, do not resend.")
        conn.execute("INSERT INTO novelty_preflights VALUES (?,?,?,?,?,?)",(id,problem_id,p["version"],actor_id,canonical_json(f),utc_now()))
        _event(svc,conn,problem_id,"NOVELTY_PREFLIGHT",id,actor_id,session_id,{"classification":classification})
        return {"preflight_id":id,"classification":classification,"next_action":"next_research_problem","note":"Known/uncertain results may be explored but never represented as established novelty."}

def _target(svc,conn,claim_id,artifact_id,expected_target_hash):
    from .research_cycle import _target as lane_target
    t,h=lane_target(svc,conn,claim_id,artifact_id)
    if h!=expected_target_hash: raise ConflictError("Stale exact target; reread get_lane_target")
    from .trust_provenance import authors
    return t,h,authors(conn,claim_id,t["claim"]["version"],artifact_id)

def report_authors(target):
    return {target["author_actor_id"], target["artifact"]["actor_id"]}

def submit_novelty_report(svc,*,claim_id,artifact_id,expected_target_hash,classification,queries,literature_ids,baseline,delta,limitations,actor_id,session_id):
    with svc.db.write_tx() as conn:
        t,h,authors=_target(svc,conn,claim_id,artifact_id,expected_target_hash)
        if actor_id not in report_authors(t): raise PermissionBoundaryError("Only a current proof/claim author submits its novelty report")
        pid=t["problem"]["problem_id"]
        pre=current_preflight(conn,pid)
        if not pre: raise ConflictError("Current research preflight required")
        f=_findings(conn,pid,actor_id,classification,queries,literature_ids,baseline,delta,limitations,CLASSES)
        existing=conn.execute("SELECT * FROM novelty_reports WHERE target_hash=?",(h,)).fetchone()
        if existing:
            if existing["actor_id"]!=actor_id or existing["findings_json"]!=canonical_json(f):
                raise ConflictError("Report is immutable; create a revised claim or artifact for a changed report")
            return {"report_id":existing["report_id"],"target_hash":h}
        id="novelty_"+uuid.uuid4().hex
        conn.execute("INSERT INTO novelty_reports VALUES (?,?,?,?,?,?,?,?,?)",(id,h,pid,claim_id,artifact_id,pre["preflight_id"],actor_id,canonical_json(f),utc_now()))
        _event(svc,conn,pid,"NOVELTY_REPORT",id,actor_id,session_id,{"classification":classification,"target_hash":h})
        return {"report_id":id,"target_hash":h,"status":"AWAITING_INDEPENDENT_REVIEW"}

def review_novelty(svc,*,report_id,expected_target_hash,classification,queries,literature_ids,baseline,delta,limitations,actor_id,session_id):
    with svc.db.write_tx() as conn:
        r=conn.execute("SELECT * FROM novelty_reports WHERE report_id=?",(report_id,)).fetchone()
        if not r: raise NotFoundError("Novelty report not found")
        t,h,authors=_target(svc,conn,r["claim_id"],r["artifact_id"],expected_target_hash)
        if h!=r["target_hash"]: raise ConflictError("Stale novelty report")
        if actor_id in authors|{r["actor_id"]}: raise PermissionBoundaryError("Independent novelty reviewer must not be a claim or proof author")
        f=_findings(conn,r["problem_id"],actor_id,classification,queries,literature_ids,baseline,delta,limitations,CLASSES)
        existing=conn.execute("SELECT * FROM novelty_reviews WHERE report_id=? AND actor_id=?",(report_id,actor_id)).fetchone()
        if existing:
            if existing["findings_json"]!=canonical_json(f): raise ConflictError("Novelty review is immutable")
            return assessment(conn,h)
        id="novreview_"+uuid.uuid4().hex
        conn.execute("INSERT INTO novelty_reviews VALUES (?,?,?,?,?)",(id,report_id,actor_id,canonical_json(f),utc_now()))
        _event(svc,conn,r["problem_id"],"NOVELTY_REVIEW",id,actor_id,session_id,{"classification":classification,"target_hash":h})
        return assessment(conn,h)

def _decode(row):
    d=dict(row); d["findings"]=json.loads(d.pop("findings_json")); return d

def assessment(conn,h):
    r=conn.execute("SELECT * FROM novelty_reports WHERE target_hash=?",(h,)).fetchone()
    if not r: return {"status":"UNASSESSED","classification":"UNCERTAIN","certified_novel":False}
    report=_decode(r)
    from .trust_provenance import authors
    art=conn.execute("SELECT claim_version FROM artifacts WHERE artifact_id=?",(r["artifact_id"],)).fetchone()
    excluded=authors(conn,r["claim_id"],art["claim_version"],r["artifact_id"])|{r["actor_id"]}
    reviews=[_decode(x) for x in conn.execute("SELECT * FROM novelty_reviews WHERE report_id=? ORDER BY created_at,review_id",(r["report_id"],)) if x["actor_id"] not in excluded]
    for x in reviews: x["review_relationship"]=review_relationship(r["actor_id"],x["actor_id"])
    # Keep conflicting historical observations, even if a new exclusion removes an affirmative vote.
    classes={report["findings"]["classification"],*(json.loads(x[0])["classification"] for x in
        conn.execute("SELECT findings_json FROM novelty_reviews WHERE report_id=?",(r["report_id"],)))}
    pre=conn.execute("SELECT * FROM novelty_preflights WHERE preflight_id=?",(r["preflight_id"],)).fetchone()
    return {"status":"REVIEWED" if reviews else "AWAITING_INDEPENDENT_REVIEW","classification":next(iter(classes)) if reviews and len(classes)==1 else "UNCERTAIN","agreement":bool(reviews) and len(classes)==1,"certified_novel":False,"report":report,"reviews":reviews,"preflight":_decode(pre)}

def get_novelty_status(svc,*,problem_id=None,claim_id=None,artifact_id=None):
    with svc.db.read_tx() as conn:
        if claim_id and artifact_id:
            from .research_cycle import _target as lane_target
            t,h=lane_target(svc,conn,claim_id,artifact_id)
            return {"target_hash":h,**assessment(conn,h)}
        if not problem_id or claim_id or artifact_id: raise ValueError("Provide problem_id or claim_id and artifact_id")
        p=current_preflight(conn,problem_id)
        return {"problem_id":problem_id,"preflight":_decode(p) if p else None,"required":enabled()}
