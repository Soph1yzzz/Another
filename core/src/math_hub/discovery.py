"""Diversity-aware discovery. Compare opportunities, never impose topic quotas or certify novelty."""
import json
import os
import re
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
from .db import canonical_json, sha256_text, utc_now
from .models import ConflictError, PermissionBoundaryError

FIELDS=("NUMBER_THEORY","COMBINATORICS","GRAPH_THEORY","GEOMETRY","ALGEBRA","ANALYSIS","TOPOLOGY","PROBABILITY","LOGIC","COMPUTER_SCIENCE","DYNAMICAL_SYSTEMS","MATHEMATICAL_PHYSICS","OTHER")
KEYS=("title","statement","source_url","field","significance","known_frontier","feasible_route","uncertainty")
INSTRUCTION="Compare at least three real currently open problems across at least three mathematical fields and at least two independent source families. Search original papers, survey/open-problem lists, conference or specialist repositories, not just Erdős Problems. Prefer general theorems, structural improvements, meaningful bounds and reusable ideas. Compare mathematical significance, known frontier, feasible route and uncertainty. Do not fabricate sources or novelty. Record a discovery survey; choose the strongest opportunity even if it is from a familiar source, or select none if no candidate is worth doing. The portfolio is advisory, not a topic quota."

def enabled():
    return os.environ.get("MATH_HUB_REQUIRE_DISCOVERY_SURVEY")=="1"

def source_family(source, title=""):
    if source.startswith('another:dir_'): return 'GENERATED_CONJECTURE'
    # Legacy source_ref can contain several links; identify the named catalog.
    if re.search(r"erdosproblems\.(?:com|ai)\b",source,re.I) or re.match(r"erd(?:ő|o|\?)s\s+problem\s*#",title,re.I):
        return "ERDOS_PROBLEMS"
    urls=re.findall(r"https?://[^\s;,)]+",source,re.I)
    if not urls: return "UNKNOWN"
    try: host=(urlsplit(urls[0]).hostname or "").lower()
    except ValueError: return "UNKNOWN"
    return host.removeprefix("www.") or "UNKNOWN"

def portfolio(conn):
    fields,sources=Counter(),Counter()
    for p in conn.execute("SELECT p.title,p.source_ref,d.field,d.source_family FROM problems p LEFT JOIN discovery_provenance d ON d.problem_id=p.problem_id"):
        fields[p["field"] or "UNCLASSIFIED"]+=1
        sources[p["source_family"] or source_family(p["source_ref"],p["title"])]+=1
    total=sum(sources.values())
    dominant, count=sources.most_common(1)[0] if total else (None,0)
    known_fields={k:v for k,v in fields.items() if k!="UNCLASSIFIED"}
    top_field,n=max(known_fields.items(),key=lambda kv:kv[1]) if known_fields else (None,0)
    concentration=bool(total>=3 and (dominant!="UNKNOWN" and count/total>=.7 or sum(known_fields.values())>=3 and n/sum(known_fields.values())>=.7))
    return {"registered_problems":total,"source_families":dict(sources),"fields":dict(fields),"dominant_source":dominant,"dominant_source_share":count/total if total else 0.0,"dominant_classified_field":top_field,"concentration_detected":concentration,"unclassified_legacy_problems":fields.get("UNCLASSIFIED",0),"policy":"Mathematical value first; diversity informs discovery only. Field and source classifications are advisory."}

def get_research_portfolio(svc):
    with svc.db.read_tx() as conn:
        p=portfolio(conn)
        recent=[]
        for row in conn.execute("SELECT * FROM discovery_surveys ORDER BY created_at DESC LIMIT 5"):
            candidates=json.loads(row["candidates_json"])
            selected=candidates[row["selected_index"]] if row["selected_index"] is not None else None
            recent.append({"survey_id":row["survey_id"],"candidate_count":len(candidates),"fields":sorted({c["field"] for c in candidates}),"source_families":sorted({source_family(c["source_url"],c["title"]) for c in candidates}),"selected_title":selected["title"] if selected else None,"resolved_problem_id":row["resolved_problem_id"],"rationale":row["rationale"],"created_at":row["created_at"]})
        return {**p,"recent_surveys":recent}

def _assignment(conn, actor_id, now, proactive=False):
    conn.execute("INSERT INTO discovery_assignments VALUES (?,?,?) ON CONFLICT(actor_id) DO UPDATE SET proactive=excluded.proactive,expires_at=excluded.expires_at",(actor_id,int(proactive),(now+timedelta(minutes=30)).isoformat()))

def _pending(conn,actor_id,now):
    latest=conn.execute("SELECT * FROM discovery_surveys WHERE actor_id=? ORDER BY created_at DESC,survey_id DESC LIMIT 1",(actor_id,)).fetchone()
    if latest and latest["selected_index"] is not None and latest["resolved_problem_id"] is None and latest["created_at"]>(now-timedelta(minutes=30)).isoformat():
        return latest
    return None

def discovery_action(conn,actor_id,now,*,no_eligible=False):
    """Reserve at most one proactive survey at a time; don't cancel existing research."""
    conn.execute("DELETE FROM discovery_assignments WHERE expires_at<=?",(now.isoformat(),))
    pending=_pending(conn,actor_id,now)
    if pending:
        candidate=json.loads(pending["candidates_json"])[pending["selected_index"]]
        return {"action":"DISCOVER","stage":"REGISTER_SELECTED","survey_id":pending["survey_id"],"selected_candidate":candidate,"instruction":"Register the selected candidate with discovery_survey_id, exact title, statement and source URL; then continue normal preflight. If it is no longer promising record a new survey with no selection."}
    existing=conn.execute("SELECT * FROM discovery_assignments WHERE actor_id=?",(actor_id,)).fetchone()
    p=portfolio(conn)
    if not existing and not no_eligible:
        if not p["concentration_detected"]: return None
        if conn.execute("SELECT 1 FROM discovery_assignments WHERE proactive=1").fetchone(): return None
        if conn.execute("SELECT 1 FROM discovery_surveys WHERE created_at>?",((now-timedelta(hours=2)).isoformat(),)).fetchone(): return None
        # Do not pull a researcher out of an actively leased computation.
        if conn.execute("SELECT 1 FROM work_leases WHERE actor_id=? AND status='ACTIVE' AND expires_at>?",(actor_id,now.isoformat())).fetchone(): return None
        _assignment(conn,actor_id,now,True)
    elif not existing:
        _assignment(conn,actor_id,now,False)
    return {"action":"DISCOVER","stage":"COMPARE","portfolio":p,"required_tools":["record_discovery_survey"],"instruction":INSTRUCTION}

def record_discovery_survey(svc, *, candidates, selected_index, rationale, actor_id, session_id, idempotency_key):
    if not isinstance(candidates,list) or not 3<=len(candidates)<=8:
        raise ValueError("Compare 3-8 actual candidate problems")
    if type(selected_index) is not int or not -1<=selected_index<len(candidates):
        raise ValueError("selected_index must be a valid index or -1 (no selection)")
    selected_index=None if selected_index==-1 else selected_index
    if not isinstance(rationale,str) or not 30<=len(rationale.strip())<=8000:
        raise ValueError("Explain the mathematical-value comparison and selection/no selection")
    if not isinstance(idempotency_key,str) or not idempotency_key:
        raise ValueError("Stable idempotency key required")
    fields, sources, titles=set(),set(),set()
    for c in candidates:
        if not isinstance(c,dict) or set(c)!=set(KEYS) or any(not isinstance(c[k],str) or not c[k].strip() or len(c[k])>8000 for k in KEYS):
            raise ValueError("Each candidate needs exact title, statement, source_url, field, significance, known_frontier, feasible_route, uncertainty")
        u=urlsplit(c["source_url"])
        if u.scheme not in ("https","http") or not u.hostname or u.username or u.password or any(x.isspace() for x in c["source_url"]):
            raise ValueError("Use a real public original source URL")
        if c["field"] not in FIELDS: raise ValueError("Unsupported mathematical field")
        title=" ".join(c["title"].casefold().split())
        if title in titles: raise ValueError("Compare distinct problems")
        titles.add(title); fields.add(c["field"]); sources.add(source_family(c["source_url"],c["title"]))
    if len(fields)<3 or len(sources)<2:
        raise ValueError("Compare at least three fields and two source families; selected field/source is unconstrained")
    request_hash=sha256_text(canonical_json({"candidates":candidates,"selected_index":selected_index,"rationale":rationale}))
    now=utc_now()
    with svc.db.write_tx() as conn:
        cached=svc._check_idempotency(conn,idempotency_key,"record_discovery_survey",actor_id,request_hash)
        if cached is not None: return cached
        # Supersede an earlier unregistered selection for this worker without deleting its history.
        # Only the newest survey (including a no-selection survey) can be used for registration.
        sid="survey_"+uuid.uuid4().hex
        conn.execute("INSERT INTO discovery_surveys(survey_id,actor_id,candidates_json,selected_index,rationale,created_at) VALUES (?,?,?,?,?,?)",(sid,actor_id,canonical_json(candidates),selected_index,rationale,now))
        conn.execute("DELETE FROM discovery_assignments WHERE actor_id=?",(actor_id,))
        result={"survey_id":sid,"selected_index":selected_index,"selected_candidate":candidates[selected_index] if selected_index is not None else None,"source_families":sorted(sources),"fields":sorted(fields),"certified_novel":False,"next_action":"register_problem" if selected_index is not None else "next_research_problem"}
        svc._save_idempotency(conn,idempotency_key,"record_discovery_survey",actor_id,result,request_hash)
        return result

def validate_registration(conn,actor_id,survey_id,title,statement,source_ref):
    now=datetime.now(timezone.utc)
    latest=conn.execute("SELECT * FROM discovery_surveys WHERE actor_id=? ORDER BY created_at DESC,survey_id DESC LIMIT 1",(actor_id,)).fetchone()
    pending=_pending(conn,actor_id,now)
    assignment=conn.execute("SELECT 1 FROM discovery_assignments WHERE actor_id=? AND expires_at>?",(actor_id,now.isoformat())).fetchone()
    if survey_id is None:
        if enabled() and (pending or assignment):
            raise ConflictError("Complete discovery comparison with record_discovery_survey and supply discovery_survey_id for the selected candidate; no field quota")
        return None
    if not latest or latest["survey_id"]!=survey_id:
        raise PermissionBoundaryError("Use your own latest discovery survey")
    if not pending: raise ConflictError("Survey selection expired, consumed, or absent")
    c=json.loads(latest["candidates_json"])[latest["selected_index"]]
    norm=lambda s:" ".join(s.split())
    if norm(title)!=norm(c["title"]) or norm(statement)!=norm(c["statement"]) or c["source_url"] not in source_ref:
        raise ConflictError("Registration must match the selected survey candidate exactly")
    return c

def assign_selected(conn,actor_id,pid,now):
    # The selected new topic must actually receive research time, without
    # touching any active computation leases or other researchers' dispatch.
    if not conn.execute("SELECT 1 FROM work_leases WHERE actor_id=? AND status='ACTIVE' AND expires_at>?",(actor_id,now)).fetchone():
        deadline=(datetime.fromisoformat(now)+timedelta(hours=2)).isoformat()
        conn.execute("INSERT INTO research_dispatch VALUES (?,?,?) ON CONFLICT(actor_id) DO UPDATE SET problem_id=excluded.problem_id,expires_at=excluded.expires_at",(actor_id,pid,deadline))
