"""Another: advisory research memory and strategy evolution. Never certifies truth."""
import json
import uuid
from .db import canonical_json, sha256_text, utc_now
from .models import ConflictError, NotFoundError, PermissionBoundaryError
from . import discovery
from .worker_identity import review_relationship

DIRECTIONS = ("GENERALIZE","STRENGTHEN","WEAKEN_ASSUMPTIONS","DECOMPOSE","CONNECT","COUNTEREXAMPLE","ALTERNATIVE_PROOF","FORMALIZE","OTHER")
OUTCOMES = ("PROMISING","PARTIAL","FAILED","INCONCLUSIVE")
FACTS = ("THEOREM","LEMMA","BOUND","OPEN_QUESTION","METHOD","LIMITATION")
SCHEMA = """
CREATE TABLE IF NOT EXISTS research_directions (
 direction_id TEXT PRIMARY KEY, problem_id TEXT NOT NULL REFERENCES problems(problem_id),
 parent_direction_id TEXT REFERENCES research_directions(direction_id),
 kind TEXT NOT NULL, title TEXT NOT NULL, statement TEXT NOT NULL,
 rationale TEXT NOT NULL, route TEXT NOT NULL, uncertainty TEXT NOT NULL,
 related_problem_ids_json TEXT NOT NULL, origin TEXT NOT NULL,
 registered_problem_id TEXT UNIQUE REFERENCES problems(problem_id),
 actor_id TEXT NOT NULL REFERENCES actors(actor_id), created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_another_direction_problem ON research_directions(problem_id,created_at);
CREATE TABLE IF NOT EXISTS strategy_outcomes (
 outcome_id TEXT PRIMARY KEY, problem_id TEXT NOT NULL REFERENCES problems(problem_id),
 artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id), artifact_hash TEXT NOT NULL,
 strategy TEXT NOT NULL, outcome TEXT NOT NULL, findings TEXT NOT NULL,
 limitations TEXT NOT NULL, transferable TEXT NOT NULL,
 actor_id TEXT NOT NULL REFERENCES actors(actor_id), created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS literature_facts (
 fact_id TEXT PRIMARY KEY, lit_id TEXT NOT NULL REFERENCES literature(lit_id),
 kind TEXT NOT NULL, statement TEXT NOT NULL, locator TEXT NOT NULL,
 limitations TEXT NOT NULL, actor_id TEXT NOT NULL REFERENCES actors(actor_id),
 created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS catalog_rate_limits (provider TEXT PRIMARY KEY, last_request REAL NOT NULL);
CREATE TABLE IF NOT EXISTS harness_improvement_proposals (
 proposal_id TEXT PRIMARY KEY, title TEXT NOT NULL, observation TEXT NOT NULL,
 change_proposal TEXT NOT NULL, evaluation_plan TEXT NOT NULL, risks TEXT NOT NULL,
 actor_id TEXT NOT NULL REFERENCES actors(actor_id), created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS harness_improvement_dispositions (
 proposal_id TEXT PRIMARY KEY REFERENCES harness_improvement_proposals(proposal_id),
 status TEXT NOT NULL CHECK(status IN ('OPEN','IN_PROGRESS','RESOLVED','DEFERRED','DUPLICATE','REJECTED')),
 note TEXT NOT NULL CHECK(length(trim(note))>0), updated_at TEXT NOT NULL
);
"""

def _text(value, name, maximum=8000):
    if not isinstance(value,str) or not value.strip() or len(value)>maximum:
        raise ValueError(name+" must be nonempty text, max "+str(maximum))
    return value.strip()

def _row(conn, sql, args):
    row=conn.execute(sql,args).fetchone()
    if row is None: raise NotFoundError("Referenced research record not found")
    return row

def _save(svc, conn, *, operation, actor_id, session_id, idempotency_key, payload, entity, problem_id, insert):
    _text(idempotency_key,"idempotency_key",128)
    h=sha256_text(canonical_json(payload))
    cached=svc._check_idempotency(conn,idempotency_key,operation,actor_id,h)
    if cached is not None: return cached
    ident=entity+"_"+uuid.uuid4().hex
    now=utc_now()
    result=insert(ident,now)
    svc.db.record_event(conn,problem_id=problem_id,entity_type=entity,entity_id=ident,event_type=operation.upper(),payload=payload,actor_id=actor_id,session_id=session_id)
    svc._save_idempotency(conn,idempotency_key,operation,actor_id,result,h)
    return result

def _direction(svc, *, problem_id, kind, title, statement, rationale, route, uncertainty, actor_id, session_id, idempotency_key, parent_direction_id=None, related_problem_ids=None, origin):
    if kind not in DIRECTIONS: raise ValueError("Unknown direction kind")
    title=_text(title,"title",500)
    statement,rationale,route,uncertainty=[_text(x,n) for x,n in ((statement,"statement"),(rationale,"rationale"),(route,"route"),(uncertainty,"uncertainty"))]
    related=[] if related_problem_ids is None else related_problem_ids
    if not isinstance(related,list) or len(related)>8 or any(not isinstance(x,str) for x in related) or len(set(related))!=len(related): raise ValueError("Supply up to eight distinct related problem IDs")
    payload=dict(problem_id=problem_id,kind=kind,title=title,statement=statement,rationale=rationale,route=route,uncertainty=uncertainty,parent_direction_id=parent_direction_id,related_problem_ids=related,origin=origin)
    op="evolve_research_problem" if origin=="GENERATED_CONJECTURE" else "propose_research_direction"
    with svc.db.write_tx() as conn:
        _row(conn,"SELECT 1 FROM problems WHERE problem_id=?",(problem_id,))
        for ref in related: _row(conn,"SELECT 1 FROM problems WHERE problem_id=?",(ref,))
        if parent_direction_id is not None:
            parent=_row(conn,"SELECT problem_id FROM research_directions WHERE direction_id=?",(parent_direction_id,))
            if parent["problem_id"]!=problem_id: raise ConflictError("Parent direction must belong to the same source problem; use related_problem_ids for other problems")
        def insert(ident,now):
            conn.execute("INSERT INTO research_directions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",(ident,problem_id,parent_direction_id,kind,title,statement,rationale,route,uncertainty,canonical_json(related),origin,None,actor_id,now))
            return {"direction_id":ident,"origin":origin,"status":"PROPOSED_UNVERIFIED","registration_source_ref":"another:"+ident if origin=="GENERATED_CONJECTURE" else None,"certified_novel":False}
        return _save(svc,conn,operation=op,actor_id=actor_id,session_id=session_id,idempotency_key=idempotency_key,payload=payload,entity="dir",problem_id=problem_id,insert=insert)

def propose_research_direction(svc,**kwargs):
    return _direction(svc,origin="RESEARCH_DIRECTION",**kwargs)

def evolve_research_problem(svc,**kwargs):
    return _direction(svc,origin="GENERATED_CONJECTURE",**kwargs)

def validate_direction_registration(conn,direction_id,title,statement,source_ref):
    if direction_id is None:
        if source_ref.startswith("another:"): raise ConflictError("Derived research must supply its direction_id")
        return None
    d=_row(conn,"SELECT * FROM research_directions WHERE direction_id=?",(direction_id,))
    if d["origin"]!="GENERATED_CONJECTURE": raise ConflictError("Only generated conjectures may be registered as derived problems")
    if (title.strip(),statement.strip(),source_ref)!= (d["title"],d["statement"],"another:"+direction_id):
        raise ConflictError("Derived registration must match the exact proposed title, statement and source")
    return d

def list_research_directions(svc,problem_id=None,limit=20,offset=0):
    with svc.db.read_tx() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM research_directions WHERE (? IS NULL OR problem_id=?) ORDER BY created_at DESC,direction_id LIMIT ? OFFSET ?",(problem_id,problem_id,_limit(limit),_offset(offset)))]

def _limit(v):
    if type(v) is not int or not 1<=v<=50: raise ValueError("limit must be 1-50")
    return v

def _offset(v):
    if type(v) is not int or not 0<=v<=100000: raise ValueError("offset must be 0-100000")
    return v

def record_strategy_outcome(svc, *, artifact_id, strategy, outcome, findings, limitations, transferable, actor_id, session_id, idempotency_key, trial_ref=None, scope=None, close_as=None):
    from . import v4_trials
    if outcome not in OUTCOMES: raise ValueError("Unknown outcome")
    strategy,findings,limitations,transferable=[_text(v,n) for v,n in ((strategy,"strategy"),(findings,"findings"),(limitations,"limitations"),(transferable,"transferable"))]
    with svc.db.write_tx() as conn:
        a=_row(conn,"SELECT * FROM artifacts WHERE artifact_id=?",(artifact_id,))
        if a["actor_id"]!=actor_id: raise PermissionBoundaryError("Record only your own artifact-backed strategy outcome")
        if sha256_text(a["content"])!=a["content_hash"]: raise ConflictError("Artifact integrity failure")
        payload=dict(artifact_id=artifact_id,artifact_hash=a["content_hash"],strategy=strategy,outcome=outcome,findings=findings,limitations=limitations,transferable=transferable)
        extended=any(x is not None for x in (trial_ref,scope,close_as))
        if extended:
            if not v4_trials.active(conn): raise ConflictError("v4 not migrated")
            payload["v4"]={"schema_version":1,"trial_ref":trial_ref,"scope":scope,"close_as":close_as}
        def insert(ident,now):
            conn.execute("INSERT INTO strategy_outcomes VALUES (?,?,?,?,?,?,?,?,?,?,?)",(ident,a["problem_id"],artifact_id,a["content_hash"],strategy,outcome,findings,limitations,transferable,actor_id,now))
            result={"outcome_id":ident,"status":"SELF_REPORTED","artifact_id":artifact_id}
            if extended:
                result["attribution"]=v4_trials.store_scope(conn,ident,actor_id,a,scope,trial_ref,close_as,outcome)
            return result
        return _save(svc,conn,operation="record_strategy_outcome",actor_id=actor_id,session_id=session_id,idempotency_key=idempotency_key,payload=payload,entity="strategy",problem_id=a["problem_id"],insert=insert)

def record_literature_fact(svc, *, lit_id, kind, statement, locator, limitations, actor_id, session_id, idempotency_key):
    if kind not in FACTS: raise ValueError("Unknown literature fact kind")
    statement,locator,limitations=[_text(v,n) for v,n in ((statement,"statement"),(locator,"locator"),(limitations,"limitations"))]
    with svc.db.write_tx() as conn:
        l=_row(conn,"SELECT * FROM literature WHERE lit_id=?",(lit_id,))
        if l["actor_id"]!=actor_id: raise PermissionBoundaryError("First record your own checked citation with add_literature")
        if not l["url"].strip(): raise ValueError("Literature must have a source URL")
        payload=dict(lit_id=lit_id,kind=kind,statement=statement,locator=locator,limitations=limitations)
        def insert(ident,now):
            conn.execute("INSERT INTO literature_facts VALUES (?,?,?,?,?,?,?,?)",(ident,lit_id,kind,statement,locator,limitations,actor_id,now))
            return {"fact_id":ident,"status":"REPORTED_EXTRACTION_NOT_VERIFIED","lit_id":lit_id}
        return _save(svc,conn,operation="record_literature_fact",actor_id=actor_id,session_id=session_id,idempotency_key=idempotency_key,payload=payload,entity="fact",problem_id=l["problem_id"],insert=insert)

def propose_harness_improvement(svc, *, title, observation, change_proposal, evaluation_plan, risks, actor_id, session_id, idempotency_key):
    title=_text(title,"title",500)
    observation,change_proposal,evaluation_plan,risks=[_text(v,n) for v,n in ((observation,"observation"),(change_proposal,"change_proposal"),(evaluation_plan,"evaluation_plan"),(risks,"risks"))]
    payload=dict(title=title,observation=observation,change_proposal=change_proposal,evaluation_plan=evaluation_plan,risks=risks)
    with svc.db.write_tx() as conn:
        def insert(ident,now):
            conn.execute("INSERT INTO harness_improvement_proposals VALUES (?,?,?,?,?,?,?,?)",(ident,title,observation,change_proposal,evaluation_plan,risks,actor_id,now))
            return {"proposal_id":ident,"status":"HUMAN_REVIEW_REQUIRED","applied":False}
        return _save(svc,conn,operation="propose_harness_improvement",actor_id=actor_id,session_id=session_id,idempotency_key=idempotency_key,payload=payload,entity="improve",problem_id=None,insert=insert)

def _composition_search_item(conn,r,scope,actor_id,scoped_trial_id,goal_ref,budget):
    from . import v4_graph
    if scope and scope.get("mine_only") and r["actor_id"]!=actor_id: return None
    if scoped_trial_id is not None and not conn.execute("SELECT 1 FROM v4_trial_ref WHERE trial_id=? AND ref_kind='artifact' AND ref_id=?",(scoped_trial_id,r["artifact_id"])).fetchone():
        return None
    if goal_ref is not None and not conn.execute("SELECT 1 FROM v4_link WHERE goal_id=? AND goal_rev=? AND claim_id=? AND claim_version=?",(goal_ref["goal_id"],goal_ref["rev"],r["claim_id"],r["claim_version"])).fetchone():
        return None
    ev=conn.execute("SELECT evidence_id,target_declaration FROM verification_evidence WHERE claim_id=? AND claim_version=? AND artifact_id=? AND policy_version=4 ORDER BY created_at DESC,evidence_id DESC LIMIT 1",(r["claim_id"],r["claim_version"],r["artifact_id"])).fetchone()
    item={
        "claim_id":r["claim_id"],"claim_version":r["claim_version"],"claim_ref":f"{r['claim_id']}@{r['claim_version']}",
        "claim_hash":r["claim_hash"],"artifact_id":r["artifact_id"],"content_hash":r["content_hash"],
        "import_line":"import HubDep_"+r["content_hash"],"title":r["title"],
        "target_declaration":ev["target_declaration"] if ev else None,
        "evidence_id":ev["evidence_id"] if ev else None,
        "evidence_status":"UNVERIFIED_CANDIDATE" if r["claim_version"]==r["current_version"] else "STALE",
        "advisory_only":True,"lean_typecheck_performed":False,
    }
    if r["claim_hash"] is None:
        item["claim_hash_unavailable"]=True
    return item


def _evidence_search_item(conn,r,scope,actor_id,scoped_trial_id,goal_ref,budget):
    from . import v4_graph
    if scope and scope.get("mine_only") and r["actor_id"]!=actor_id: return None
    if scoped_trial_id is not None and not conn.execute("SELECT 1 FROM v4_trial_ref WHERE trial_id=? AND ref_kind='strategy' AND ref_id=? AND role='RESULT'",(scoped_trial_id,r["outcome_id"])).fetchone():return None
    if goal_ref is not None and (r["goal_id"],r["goal_rev"])!=(goal_ref["goal_id"],goal_ref["rev"]): return None
    withdrawn_flag=v4_graph.withdrawn(conn,"outcome_id",r["outcome_id"])
    first = budget.candidates == 1
    try:
        objs=v4_graph._unresolved_objections(conn,"n.outcome_id=?",(r["outcome_id"],),budget)
    except TimeoutError:
        # Only a first row that cannot fit even on a fresh page. Each
        # charged note is unresolved. Never claim its ID list is complete.
        if not first or budget.reason != "CANDIDATE_BUDGET_EXCEEDED" or budget.max_candidates < 2:
            raise
        return {"outcome_id":r["outcome_id"],"artifact_id":r["artifact_id"],
                "scope_hash":r["scope_hash"],"disputed":True,"withdrawn":withdrawn_flag,
                "truncated_to_ref":True,"objection_ids_truncated":True}
    item={
        "kind":"STRATEGY_OUTCOME","outcome_id":r["outcome_id"],"problem_id":r["problem_id"],
        "artifact_id":r["artifact_id"],"strategy":r["strategy"],"outcome":r["outcome"],
        "findings":r["findings"],"limitations":r["limitations"],
        "failure_scope_kind":r["scope_kind"] or "LEGACY_UNSCOPED",
        "scope_hash":r["scope_hash"],"disputed":bool(objs),"objection_ids":[o["note_id"] for o in objs],
        "withdrawn":withdrawn_flag,"created_at":r["created_at"],
    }
    return item


def _search_response(page):
    if any(item.get("objection_ids_truncated") for item in page["results"]):
        page.update(status="UNKNOWN", coverage="PARTIAL", budget_exceeded=True,
                    budget_reason="CANDIDATE_BUDGET_EXCEEDED", objection_ids_truncated=True)
    return page


def _append_search_item(items, used, item, view):
    # canonical_json uses compact arrays. Count both brackets once and one
    # comma per additional record, without re-encoding the preceding records.
    limit = 24576 - 2048
    size = len(canonical_json(item).encode("utf-8"))
    if size + 2 > limit:
        keys = (("claim_id","claim_version","artifact_id","content_hash","evidence_status")
                if view == "composition" else ("outcome_id","artifact_id","scope_hash","disputed","withdrawn"))
        item = {k:item[k] for k in keys}
        item["truncated_to_ref"] = True
        size = len(canonical_json(item).encode("utf-8"))
    total = used + size + (1 if items else 0)
    if total > limit:
        return None
    items.append(item)
    return total


def _bounded_knowledge_search(conn,search,graph,view,problem_id,scope,actor_id,trial,goal_ref,query,limit,after,skip,high,st,q_fp,indexed,previous):
    from . import v4_ngram
    index_generation = None
    route = None
    degraded = None
    import time,sqlite3
    budget=graph.ReadBudget()
    budget.deadline=min(budget.deadline,conn.deadline)
    conn.set_progress_handler(lambda:int(time.monotonic()>budget.deadline),1000)
    result=[]
    used=2
    has_more=True
    error=None
    last=after
    examined=0
    trial_id=trial["trial_id"] if trial else None
    render=_composition_search_item if view=="composition" else _evidence_search_item
    try:
        if not search.indexes_present(conn,all_required=True):
            raise TimeoutError("SEARCH_INDEX_UNAVAILABLE")
        mine=bool(scope and scope.get("mine_only"))
        window=None
        if indexed:
            try:
                window,index_generation,route=v4_ngram.window(
                    conn,view,query,problem_id,actor_id if mine and problem_id is None else None,
                    after,budget.max_candidates,budget)
            except v4_ngram.Unavailable as exc:
                degraded=str(exc)
            if previous and previous.get("r2")!=index_generation:
                raise ConflictError("Search index generation changed; re-query")
        if window is None:
            window=search.window(conn,view,problem_id,actor_id,mine,trial,after,budget.max_candidates)
        has_more=len(window)>budget.max_candidates
        candidates=window[:budget.max_candidates]
        for pos,raw in enumerate(candidates):
            if len(result)>=limit:
                has_more=True;break
            budget.add_candidate()
            row=search.match(conn,view,raw["search_id"],query,budget)
            if row is not None and (problem_id is None or row["problem_id"]==problem_id):
                if problem_id is not None and trial is None and skip:
                    # The original problem-scoped OFFSET precedes visibility rendering.
                    skip-=1
                    item=None
                else:
                    item=render(conn,row,scope,actor_id,trial_id,goal_ref,budget)
                budget.check_time()
                if item is not None and skip:
                    skip-=1
                elif item is not None:
                    used=_append_search_item(result,used,item,view)
                    if used is None:
                        has_more=True;break
            # Advance only after this candidate is fully checked or skipped.
            # Never lose a row when the time/byte/objection budget interrupts.
            last=[raw["created_at"],raw["search_id"]]
            examined+=1
        else:
            if has_more:error="CANDIDATE_BUDGET_EXCEEDED"
    except TimeoutError as exc:
        error=str(exc) or "READ_BUDGET_EXCEEDED"
        has_more=True
    except sqlite3.OperationalError as exc:
        if "interrupt" not in str(exc).lower():raise
        error="TIME_BUDGET_EXCEEDED";has_more=True
    finally:
        conn.set_progress_handler(None,0)
    cursor=graph._encode_cursor({"generation":st["generation"],"query_hash":q_fp,"snapshot_event_id":high,"last_key":last,"skip_remaining":skip,**({"r2":index_generation} if indexed else {})}) if has_more and last is not None else None
    response={"view":view,"advisory_only":True,"snapshot_event_id":high,"generation":st["generation"],
              "results":result,"has_more":has_more,"next_cursor":cursor,
              "coverage":"PARTIAL" if has_more else "COMPLETE","candidate_rows_examined":examined,
              "notice":"Exact literal search. A continuation means unexamined candidates, not guaranteed additional matches. Empty partial results never imply absence. Original references remain available."}
    if has_more:
        response["status"]="UNKNOWN"
        response["unexamined_range"]={"after_key":last,"remaining_offset":skip,"resumable":cursor is not None}
    if route:
        response["search_mode"]=route
    if degraded:
        response.update(search_mode="BOUNDED_FALLBACK",index_reason=degraded,status="UNKNOWN",
                        coverage="PARTIAL" if has_more else "SOURCE_EXHAUSTED")
    if error:
        response["budget_exceeded"]=error!="SEARCH_INDEX_UNAVAILABLE"
        response["budget_reason"]=error
    return _search_response(response)


class SearchBudgetExceeded(ConflictError):
    """Expose an exhausted read budget separately from invalid input."""
    reason_code = "SEARCH_BUDGET_EXCEEDED"

    def __init__(self):
        super().__init__(self.reason_code + ": search timed out; no complete result. "
                         "Retry later or narrow the query if appropriate.")


def search_research_knowledge(svc, *, query, problem_id=None, limit=20, offset=0, view="legacy", cursor=None, scope=None, goal_ref=None, actor_id=None, titles_only=False):
    query=_text(query,"query",300)
    limit,offset=_limit(limit),_offset(offset)
    if type(titles_only) is not bool:
        raise ValueError("titles_only must be boolean")
    if titles_only:
        if view != "legacy" or any(x is not None for x in (scope, cursor, goal_ref)):
            raise ValueError("Title lookup cannot replace scoped search")
        # Look up prior proof candidates without scanning large research bodies.
        sql = """
          SELECT a.artifact_id AS id, a.artifact_id AS reference, a.title,
                 a.problem_id, a.claim_id, a.claim_version, a.created_at,
                 'ARTIFACT' AS kind, 'STORED_ARTIFACT' AS status,
                 EXISTS(SELECT 1 FROM research_archives r WHERE r.artifact_id=a.artifact_id
                        AND r.claim_id=a.claim_id) AS has_archive
          FROM artifacts a WHERE {scope_filter}
          AND (instr(lower(a.title),lower(?))>0 OR a.artifact_id=? OR a.claim_id=?)
          ORDER BY a.created_at DESC,a.artifact_id LIMIT ? OFFSET ?"""
        with svc.db.read_tx() as conn:
            from .tx_observe import search_stage
            import time
            tick=time.perf_counter()
            try:
                scope_filter = "1" if problem_id is None else "a.problem_id=?"
                args = () if problem_id is None else (problem_id,)
                rows=[dict(r) for r in conn.execute(sql.format(scope_filter=scope_filter),
                      (*args,query,query,query,limit+1,offset))]
            finally:
                search_stage("titles",tick)
        return {"results":rows[:limit],"next_offset":offset+limit if len(rows)>limit else None,
                "notice":"Historical references only. Verify exact assumptions, versions and evidence. An archive is not certification."}
    if view not in ("legacy","evidence","composition"):
        raise ValueError("view must be legacy, evidence, or composition")
    if view=="legacy" and cursor is None and scope is None and goal_ref is None:
        # Literal substring search, SQL parameters only; excerpts are untrusted research data.
        # Every global page is contained in the first offset+limit matches
        # of each branch under the very same order. Keep the literal recheck.
        branches = (
            "SELECT 'CLAIM_REVISION' kind,r.revision_id id,c.problem_id,c.title title,r.statement body,r.created_at,r.claim_id||'@'||r.version reference,'UNVERIFIED_REFERENCE' status FROM claim_revisions r JOIN claims c ON c.claim_id=r.claim_id",
            "SELECT 'ARTIFACT',artifact_id,problem_id,title,content,created_at,artifact_id,'STORED_ARTIFACT' FROM artifacts",
            "SELECT 'DIRECTION',direction_id,problem_id,title,statement||' '||route||' '||rationale,created_at,direction_id,origin FROM research_directions",
            "SELECT 'STRATEGY',outcome_id,problem_id,strategy,findings||' '||limitations||' '||transferable,created_at,artifact_id,outcome||'_SELF_REPORTED' FROM strategy_outcomes",
            "SELECT 'LITERATURE',lit_id,problem_id,citation,checked_scope||' '||relation_to_problem||' '||url, retrieved_at,lit_id,'REPORTED_CITATION' FROM literature",
            "SELECT 'LITERATURE_FACT',f.fact_id,l.problem_id,l.citation,f.statement||' '||f.locator||' '||f.limitations,f.created_at,f.lit_id,'REPORTED_EXTRACTION' FROM literature_facts f JOIN literature l ON l.lit_id=f.lit_id",
            "SELECT 'SKILL',v.skill_version_id,NULL,s.name,v.definition_text||' '||v.failure_conditions,v.created_at,s.name||'@'||v.version,v.status FROM skill_versions v JOIN skills s ON s.skill_id=v.skill_id",
        )
        if problem_id is not None:
            branches = branches[:-1]  # SKILL has a NULL problem_id.
        where = ("problem_id=? AND " if problem_id is not None else "") + (
            "(instr(lower(title),lower(?))>0 OR instr(lower(body),lower(?))>0)")
        scope_args = (problem_id,) if problem_id is not None else ()
        result_columns = "kind,id,problem_id,title,substr(body,1,1800) excerpt,reference,status,created_at"
        sql = ("WITH knowledge AS (" + " UNION ALL ".join(branches) + ") SELECT "
               + result_columns + " FROM knowledge WHERE " + where +
               " ORDER BY created_at DESC,id LIMIT ? OFFSET ?")
        params = (*scope_args,query,query,limit,offset)
        with svc.db.read_tx() as conn:
            from . import literal_index
            import sqlite3,time
            deadline=time.monotonic()+25
            conn.set_progress_handler(lambda:int(time.monotonic()>=deadline),4000)
            try:
                from .tx_observe import search_stage
                tick=time.perf_counter()
                # Reserve most of the request for the exact SQL fallback.
                with literal_index.planning_until(min(deadline, time.monotonic()+4)):
                    fast,values=literal_index.candidates(conn,sql,params,query)
                search_stage("plan",tick)
                search_stage("direct" if fast==sql else "accelerated",tick)
                if fast == sql:
                    # Each CTE supplies the same aliases, even for computed bodies.
                    columns = "(kind,id,problem_id,title,body,created_at,reference,status)"
                    sources = [f"src{i}{columns} AS ({branch})" for i,branch in enumerate(branches)]
                    pages = [f"SELECT * FROM (SELECT {result_columns} FROM src{i} WHERE {where} "
                             "ORDER BY created_at DESC,id LIMIT ?)" for i in range(len(branches))]
                    fast = ("WITH " + ",".join(sources) + " " + " UNION ALL ".join(pages) +
                            " ORDER BY created_at DESC,id LIMIT ? OFFSET ?")
                    values = (*scope_args,query,query,limit+offset)*len(branches) + (limit,offset)
                if time.monotonic() >= deadline:
                    raise SearchBudgetExceeded()
                try:
                    tick=time.perf_counter()
                    try:
                        rows=[dict(r) for r in conn.execute(fast,values)]
                    finally:
                        search_stage("sql",tick)
                except sqlite3.Error as exc:
                    if time.monotonic()>=deadline:
                        raise SearchBudgetExceeded() from exc
                    if fast==sql:
                        raise
                    try:
                        tick=time.perf_counter()
                        try:
                            rows=[dict(r) for r in conn.execute(sql,params)]
                        finally:
                            search_stage("retry_sql",tick)
                    except sqlite3.Error as fallback:
                        if time.monotonic()>=deadline:
                            raise SearchBudgetExceeded() from fallback
                        raise
            finally:
                conn.set_progress_handler(None,0)
            return {"results":rows,"next_offset":offset+limit if len(rows)==limit else None,"notice":"Literal search across stored research records; references are not certified mathematics. Read exact versions and independently verify."}

    # D2 scoped views (Contract §3 B-02, §5, M04).
    from . import v4_trials, v4_graph, v4_search
    import time,sqlite3
    from .v4_read import search_snapshot
    if scope is not None:
        if not isinstance(scope,dict): raise ValueError("scope must be an object")
        allowed_scope={"problem_id","kind","method","trial_ref","mine_only","presented_history","assigned"}
        if set(scope)-allowed_scope: raise ValueError("Unknown scope field")
        if "actor_id" in scope: raise PermissionBoundaryError("Caller cannot specify actor_id in scope")
        for key in ("mine_only","presented_history","assigned"):
            if key in scope and type(scope[key]) is not bool: raise ValueError("Invalid scope flag")
        for key in ("kind","method","problem_id"):
            if key in scope and not isinstance(scope[key],str):raise ValueError("Invalid scope field")
        if "problem_id" in scope:
            if problem_id is not None and scope["problem_id"]!=problem_id: raise ValueError("Conflicting problem_id")
            problem_id=scope["problem_id"]
    if goal_ref is not None:
        if not isinstance(goal_ref,dict) or set(goal_ref)!={"goal_id","rev"} or not isinstance(goal_ref["goal_id"],str) or type(goal_ref["rev"]) is not int or goal_ref["rev"]<1:
            raise ValueError("Invalid goal_ref")

    private_keys={"trial_ref","mine_only","presented_history","assigned"}
    needs_auth=bool(scope and any(scope.get(k) not in (None,False) for k in private_keys))
    if needs_auth and not actor_id:
        raise PermissionBoundaryError("Personal search view requires authenticated worker_handle")

    with search_snapshot(svc.db) as conn:
        st=v4_trials.state_info(conn)
        if not st["migrated"] or st["mode"]=="ORDER_ONLY":
            raise ConflictError("D2 scoped search unavailable in current operational mode")
        high=conn.execute("SELECT COALESCE(max(event_id),0) FROM events").fetchone()[0]
        q_fp=sha256_text(canonical_json({"query":query,"problem_id":problem_id,"view":view,"scope":scope,"goal_ref":goal_ref,"actor_id":actor_id if needs_auth else None}))
        after = None
        remaining_skip=0
        if cursor is not None:
            cur_data=v4_graph._decode_cursor(cursor)
            if cur_data.get("generation")!=st["generation"] or cur_data.get("query_hash")!=q_fp or cur_data.get("snapshot_event_id")!=high:
                raise ConflictError("Stale or mismatched search cursor; re-query")
            after = cur_data.get("last_key")
            if after is None:
                # Previous clients could receive one final page beyond the manual cap.
                offset = cur_data.get("offset")
                if type(offset) is not int or not 0 <= offset <= 100000 + 50:
                    raise ConflictError("Invalid legacy search cursor")
            else:
                if not isinstance(after, list) or len(after) != 2 or not all(isinstance(v, str) for v in after):
                    raise ConflictError("Invalid search cursor")
                offset = 0
                remaining_skip=cur_data.get("skip_remaining",0)
                if type(remaining_skip) is not int or not 0<=remaining_skip<=100050:
                    raise ConflictError("Invalid search cursor offset")
        if after is None:remaining_skip=offset

        # Validate private trial_ref without leaking existence of other actors' trials (M04).
        scoped_trial_id=None
        trial=None
        if scope and scope.get("trial_ref") is not None:
            tr=scope["trial_ref"]
            if not isinstance(tr,dict) or set(tr)-{"trial_id","generation","state_rev"} or not isinstance(tr.get("trial_id"),str) or any(type(tr[k]) is not int or tr[k]<1 for k in ("generation","state_rev") if k in tr):
                raise ValueError("Invalid trial_ref in scope")
            trow=conn.execute("SELECT trial_id,generation,state_rev,problem_id FROM v4_trial WHERE trial_id=? AND actor_id=?",(tr["trial_id"],actor_id)).fetchone()
            if trow and any(trow[k]!=tr[k] for k in ("generation","state_rev") if k in tr):trow=None
            if trow is None:
                # Identical empty response for another actor's ID or nonexistent ID.
                return {"view":view,"advisory_only":True,"snapshot_event_id":high,"generation":st["generation"],"results":[],"has_more":False,"next_cursor":None,"notice":"Scoped search; no matching visible records."}
            scoped_trial_id=trow["trial_id"]
            trial=dict(trow)

        if scope and any(scope.get(k) for k in ("presented_history","assigned","kind","method")):
            return {"view":view,"advisory_only":True,"snapshot_event_id":high,"generation":st["generation"],"results":[],"has_more":False,"next_cursor":None,"status":"UNKNOWN","notice":"Requested scope is not implemented; no broader search substituted."}
        # RA1: global and personal-trial searches must not scan all history
        # for a rare substring. Scoped legacy offsets retain their old meaning.
        indexed=view in ("evidence","composition") and bool(
            conn.execute("SELECT 1 FROM v4_meta WHERE component='search_r2'").fetchone())
        if indexed and trial:
            # Prefer exact private refs for small trials. Never enumerate another owner's refs.
            role="" if view=="composition" else " AND role='RESULT'"
            indexed=bool(conn.execute(
                "SELECT 1 FROM v4_trial_ref INDEXED BY idx_v4_trial_ref_role "
                "WHERE trial_id=? AND ref_kind=?"+role+" LIMIT 1 OFFSET 64",
                (trial["trial_id"],"artifact" if view=="composition" else "strategy")).fetchone())
        if not indexed and cursor and cur_data.get("r2"):
            raise ConflictError("Search index generation changed; re-query")
        if problem_id is None or trial is not None or indexed:
            return _bounded_knowledge_search(conn,v4_search,v4_graph,view,problem_id,scope,actor_id,trial,goal_ref,query,limit,after,remaining_skip,high,st,q_fp,indexed,cur_data if cursor else None)
        budget=v4_graph.ReadBudget()
        budget.deadline=min(budget.deadline,conn.deadline)
        conn.set_progress_handler(lambda: int(time.monotonic()>budget.deadline),1000)
        results=[]
        budget_exceeded=False
        budget_reason=None
        has_more=False
        consumed=0
        used=2
        # Resume after the last consumed raw row, including filtered-out rows.
        # Both views order by descending time and ascending ID.
        seek_args = (after[0],after[0],after[1]) if after else ()
        last_key = None
        try:
            if view=="composition":
                rows=conn.execute(
                    """SELECT a.artifact_id,a.problem_id,a.claim_id,a.claim_version,a.title,a.content_hash,
                              c.version AS current_version,a.actor_id,a.created_at,
                              CASE WHEN a.claim_version=c.version THEN c.content_hash ELSE
                                (SELECT r.content_hash FROM claim_revisions r
                                 WHERE r.claim_id=a.claim_id AND r.version=a.claim_version) END AS claim_hash
                       FROM artifacts a JOIN claims c ON c.claim_id=a.claim_id
                       WHERE a.kind='lean_proof' AND """ + ("a.problem_id=?" if problem_id is not None else "1=1")
                       + (" AND (a.created_at < ? OR (a.created_at = ? AND a.artifact_id > ?))" if after else "") + """
                         AND (instr(lower(a.title),lower(?))>0 OR instr(lower(c.title),lower(?))>0 OR instr(lower(c.formal_statement),lower(?))>0)
                       ORDER BY a.created_at DESC,a.artifact_id LIMIT ? OFFSET ?""",
                    ((problem_id,) if problem_id is not None else ())+seek_args+(query,query,query,limit+1,offset),
                ).fetchall()
                render=_composition_search_item
            else:
                # evidence view (or legacy with scope/cursor): includes v4_failure_scope or LEGACY_UNSCOPED and unresolved objections.
                rows=conn.execute(
                    """SELECT s.outcome_id,s.problem_id,s.artifact_id,s.strategy,s.outcome,
                              substr(s.findings,1,600) AS findings,substr(s.limitations,1,600) AS limitations,
                              s.actor_id,s.created_at,
                              fs.kind AS scope_kind,fs.scope_hash,fs.goal_id,fs.goal_rev,fs.trial_id
                       FROM strategy_outcomes s
                       LEFT JOIN v4_failure_scope fs ON fs.outcome_id=s.outcome_id
                       WHERE """ + ("s.problem_id=?" if problem_id is not None else "1=1")
                       + (" AND (s.created_at < ? OR (s.created_at = ? AND s.outcome_id > ?))" if after else "") + """
                         AND (instr(lower(s.strategy),lower(?))>0 OR instr(lower(s.findings),lower(?))>0 OR instr(lower(s.limitations),lower(?))>0)
                       ORDER BY s.created_at DESC,s.outcome_id LIMIT ? OFFSET ?""",
                    ((problem_id,) if problem_id is not None else ())+seek_args+(query,query,query,limit+1,offset),
                ).fetchall()
                render=_evidence_search_item
            has_more=len(rows)>limit
            for r in rows[:limit]:
                budget.add_candidate()
                item=render(conn,r,scope,actor_id,scoped_trial_id,goal_ref,budget)
                if item is not None:
                    used=_append_search_item(results,used,item,view)
                    if used is None:
                        has_more=True;break
                # Only fully examined rows can advance the cursor. In particular,
                # an interrupted objection check must resume at the same row.
                consumed+=1
        except TimeoutError as exc:
            budget_exceeded=True
            budget_reason=str(exc)
        except sqlite3.OperationalError as exc:
            if "interrupt" not in str(exc).lower():raise
            budget_exceeded=True
            budget_reason="TIME_BUDGET_EXCEEDED"
        finally:
            conn.set_progress_handler(None,0)

        if budget_exceeded:
            has_more=True
        if has_more and consumed:
            last = rows[consumed-1]
            last_key = [last["created_at"], last["artifact_id" if view=="composition" else "outcome_id"]]
        next_cursor=v4_graph._encode_cursor({"generation":st["generation"],"query_hash":q_fp,"snapshot_event_id":high,"last_key":last_key}) if last_key else None
        resp={
            "view":view,"advisory_only":True,"snapshot_event_id":high,"generation":st["generation"],
            "results":results,"has_more":has_more,"next_cursor":next_cursor,
            "notice":"Scoped D2 search; objections and LEGACY_UNSCOPED status are preserved. Does not certify or restrict exploration.",
        }
        if budget_exceeded:
            resp["status"]="UNKNOWN"
            resp["coverage"]="PARTIAL"
            resp["budget_exceeded"]=True
            resp["budget_reason"]=budget_reason
        return _search_response(resp)

def get_verification_profile(svc, *, claim_id, artifact_id):
    from . import research_cycle
    with svc.db.read_tx() as conn:
        t,h=research_cycle._target(svc,conn,claim_id,artifact_id)
        reviews=[]
        for r in conn.execute("SELECT r.*,m.methods_json FROM lane_reviews r LEFT JOIN lane_review_methods m ON m.review_id=r.review_id WHERE r.target_hash=? ORDER BY r.created_at",(h,)):
            reviews.append({"review_id":r["review_id"],"reviewer_id":r["reviewer_actor_id"],"relationship":review_relationship(t["author_actor_id"],r["reviewer_actor_id"]),"verdict":r["verdict"],"reported_methods":json.loads(r["methods_json"] or "{}")})
        evidence=[]
        for e in conn.execute("SELECT * FROM verification_evidence WHERE claim_id=? AND artifact_id=? AND claim_version=?",(claim_id,artifact_id,t["claim"]["version"])):
            f=svc._format_evidence(dict(e),conn)
            evidence.append({k:f[k] for k in ("evidence_id","effective_verdict","signature_valid","toolchain_version","target_declaration")})
        return {"target_hash":h,"claim_version":t["claim"]["version"],"lane_reviews":reviews,"reported_methods_are_not_certification":True,"trusted_verifier_evidence":evidence,"conflicting_lane_review":any(r["verdict"]=="MISALIGNED" for r in reviews),"trusted_module_import_guidance":"For a currently trusted dependency, use import HubDep_<exact artifact content_hash> and declare the exact dependency claim/version. The verifier independently validates signatures, dependency closure, source hashes, toolchain and axioms. No client .olean accepted.","notice":"No aggregate score or mathematical truth verdict. Formal evidence scope is the formal statement only; stale or invalid signature evidence is not trusted."}

def get_research_health(svc):
    with svc.db.read_tx() as conn:
        counts={t:conn.execute("SELECT count(*) FROM "+t).fetchone()[0] for t in ("problems","claims","artifacts","research_archives","lane_reviews","novelty_reports","novelty_reviews","research_directions","strategy_outcomes","literature_facts","harness_improvement_proposals")}
        outcomes={r[0]:r[1] for r in conn.execute("SELECT outcome,count(*) FROM strategy_outcomes GROUP BY outcome")}
        conflicts=conn.execute("SELECT count(DISTINCT target_hash) FROM lane_reviews WHERE verdict='MISALIGNED'").fetchone()[0]
        proposal_view = "SELECT p.*,coalesce(d.status,'OPEN') AS status,d.note AS disposition_note,d.updated_at AS disposition_updated_at FROM harness_improvement_proposals p LEFT JOIN harness_improvement_dispositions d USING(proposal_id)"
        proposal_counts={r[0]:r[1] for r in conn.execute("SELECT status,count(*) FROM ("+proposal_view+") GROUP BY status")}
        proposals=[dict(r) for r in conn.execute(proposal_view+" WHERE coalesce(d.status,'OPEN') IN ('OPEN','IN_PROGRESS') ORDER BY p.created_at DESC,p.proposal_id DESC LIMIT 10")]
        recent_proposals=[dict(r) for r in conn.execute(proposal_view+" ORDER BY p.created_at DESC,p.proposal_id DESC LIMIT 10")]
        stages={r[0]:r[1] for r in conn.execute("SELECT decision,count(*) FROM research_rounds GROUP BY decision")}
        pending=conn.execute("SELECT count(*) FROM lane_queue q WHERE NOT EXISTS(SELECT 1 FROM research_archives a WHERE a.target_hash=q.target_hash)").fetchone()[0]
        job_counts={r[0]:r[1] for r in conn.execute("SELECT status,count(*) FROM verification_jobs GROUP BY status")}
        oldest=conn.execute("SELECT min(created_at) FROM verification_jobs WHERE status='QUEUED'").fetchone()[0]
        delayed=conn.execute("SELECT count(*) FROM verification_retry_state r JOIN verification_jobs j ON j.job_id=r.job_id WHERE j.status='QUEUED' AND r.ready_at>?",(utc_now(),)).fetchone()[0]
        from .memory_budget import serial_host_floor_mb
        tiers={}
        blocked={}
        def note_wait(kind, tier, waits, ready):
            if tier not in (4096, 8192, 12288, 16384):
                return
            row = blocked.setdefault(f"{kind}_{tier}", dict(
                jobs=0, max_waits=0, next_probe_not_before=ready,
                serial_host_floor_mb=serial_host_floor_mb(tier) if tier >= 8192 else 2048))
            row["jobs"] += 1
            row["max_waits"] = max(row["max_waits"], waits)
            row["next_probe_not_before"] = min(row["next_probe_not_before"], ready)

        admission_waiting=0
        for row in conn.execute("SELECT diagnostics_json,j.status,r.ready_at FROM verification_retry_state r JOIN verification_jobs j ON j.job_id=r.job_id WHERE j.status IN ('QUEUED','RUNNING')"):
            history=json.loads(row[0])
            last=history[-1] if history else {}
            tier=str(last.get("next_memory_mb",4096))
            tiers[tier]=tiers.get(tier,0)+1
            if row[1]=="QUEUED" and last.get("resource_kind")=="ADMISSION_WAIT":
                admission_waiting += 1
                note_wait("verify", last.get("next_memory_mb"), last.get("admission_waits", 0), row[2])
        queue={"job_counts":job_counts,"oldest_queued_at":oldest,"cooldown_count":delayed,"admission_waiting_count":admission_waiting,"retry_memory_tiers_mb":tiers}
        from . import exclusive_resources
        queue["exclusive_resources"]=exclusive_resources.health(conn)
        from datetime import datetime, timezone
        for tier, waits, ready in conn.execute("""SELECT r.memory_mb,r.admission_waits,r.ready_at
                FROM lean_precheck_retry_state r JOIN lean_prechecks p USING(precheck_id)
                WHERE p.state='QUEUED' AND r.reason='ADMISSION_WAIT'"""):
            note_wait("precheck", tier, waits, datetime.fromtimestamp(ready, timezone.utc).isoformat())
        queue["resource_waits"] = blocked
        queue["resource_attention"] = sorted(
            name for name, stats in blocked.items() if stats["max_waits"] >= 8
        )
        queue["noncertifying_precheck_counts"]={r[0]:r[1] for r in conn.execute("SELECT state,count(*) FROM lean_prechecks GROUP BY state")}
        return {"counts":counts,"portfolio":discovery.portfolio(conn),"reported_strategy_outcomes":outcomes,"historical_misaligned_targets":conflicts,"unarchived_queue_entries_including_stale":pending,"vote_decisions":stages,"recent_pending_improvement_proposals":proposals,"improvement_proposal_counts":proposal_counts,"recent_improvement_proposals":recent_proposals,"verification_queue":queue,"notice":"Descriptive diagnostics, not productivity or mathematical significance scores; human approval required for harness changes."}

def search_literature_catalog(svc, *, provider, query, limit=5, offset=0):
    from datetime import datetime, timezone
    from urllib.parse import urlencode
    from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler
    from urllib.error import URLError
    import xml.etree.ElementTree as ET
    query=_text(query,"public search query",300)
    if provider=="FORMAL_PAPERS":
        from .formal_papers import search
        return search(query,limit,offset)
    if offset!=0:raise ValueError("offset is supported for FORMAL_PAPERS only")
    if provider not in ("ARXIV","CROSSREF") or type(limit) is not int or not 1<=limit<=10:
        raise ValueError("Choose ARXIV/CROSSREF and limit 1-10")
    now=datetime.now(timezone.utc).timestamp()
    with svc.db.write_tx() as conn:
        last=conn.execute("SELECT last_request FROM catalog_rate_limits WHERE provider=?",(provider,)).fetchone()
        if last and now-last[0]<4: raise ConflictError("Catalog busy; retry after 4 seconds or search original site")
        conn.execute("INSERT INTO catalog_rate_limits VALUES (?,?) ON CONFLICT(provider) DO UPDATE SET last_request=excluded.last_request",(provider,now))
    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs): return None
    if provider=="ARXIV":
        url="https://export.arxiv.org/api/query?"+urlencode({"search_query":query,"start":0,"max_results":limit})
    else:
        url="https://api.crossref.org/works?"+urlencode({"query.bibliographic":query,"rows":limit,"select":"DOI,title,author,published,URL"})
    try:
        opener=build_opener(ProxyHandler({}),NoRedirect())
        with opener.open(Request(url,headers={"User-Agent":"AnotherResearchHub/2.9 (interactive public literature lookup)"}),timeout=15) as response:
            raw=response.read(2*1024*1024+1)
    except (URLError,TimeoutError,OSError) as e:
        raise ValueError("Public catalog unavailable; use original source or try later") from e
    if len(raw)>2*1024*1024: raise ValueError("Catalog response exceeds limit")
    results=[]
    try:
        if provider=="ARXIV":
            if b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper(): raise ValueError("Unsupported XML declarations")
            ns={"a":"http://www.w3.org/2005/Atom"}
            root=ET.fromstring(raw)
            if root.tag!='{http://www.w3.org/2005/Atom}feed': raise ValueError('Invalid Atom feed')
            for e in root.findall("a:entry",ns)[:limit]:
                get=lambda k:(e.findtext("a:"+k,default="",namespaces=ns) or "").strip()
                ident=get("id").replace("http://arxiv.org/","https://arxiv.org/",1)
                if not ident.startswith("https://arxiv.org/abs/"): continue
                results.append({"title":" ".join(get("title").split()),"url":ident,"published":get("published"),"authors":[a.findtext("a:name",default="",namespaces=ns) for a in e.findall("a:author",ns)][:30]})
        else:
            items=json.loads(raw)["message"]["items"]
            if not isinstance(items,list): raise ValueError("Invalid Crossref items")
            for e in items[:limit]:
                doi=e.get("DOI","")
                if not doi: continue
                results.append({"title":" ".join(e.get("title",[]))[:1000],"doi":doi,"url":"https://doi.org/"+doi,"published":e.get("published"),"authors":[" ".join([a.get("given",""),a.get("family","")]).strip() for a in e.get("author",[])[:30]]})
    except (ET.ParseError,ValueError,KeyError,TypeError,AttributeError) as exc:
        raise ValueError('Malformed public catalog response; retry later or consult original source') from exc
    return {"provider":provider,"query":query,"results":results,"retrieved_at":utc_now(),"notice":"Public catalog metadata only; read actual original text before citing or evaluating novelty. No result does not imply novelty."}
