"""Short, non-certifying checks of immutable Lean source. No evidence writes."""
import json
import time
import uuid

from .db import sha256_text
from . import exclusive_resources
from .memory_budget import (
    ADMISSION_DELAY_SECONDS, MAX_ADMISSION_WAITS, MEMORY_TIERS,
    next_memory_tier, validate_memory_tier,
)


ADVISORY_OPT_IN = '{"advisory_ok":true}'
ADVISORY_RUNNING = '{"advisory_running":true}'
ADVISORY_MAX_BYTES = 256 * 1024


def request_lean_precheck(svc, *, actor_id, session_id, artifact_id, target_declaration, formal_statement,
                          resource_mode=None, requested_memory_mb=None, resource_reason=None,
                          advisory_ok=False):
    from .verifier import DECL_NAME_RE
    resource=exclusive_resources.parse(resource_mode,requested_memory_mb,resource_reason)
    if type(advisory_ok) is not bool or (advisory_ok and resource):
        raise ValueError("Advisory checks cannot request exclusive resources")
    if not isinstance(artifact_id,str) or not artifact_id:
        raise ValueError("Precheck requires own bounded immutable artifact")
    if not isinstance(target_declaration,str) or not DECL_NAME_RE.fullmatch(target_declaration):
        raise ValueError("Invalid declaration")
    if not isinstance(formal_statement,str) or not 1 <= len(formal_statement) <= 16000:
        raise ValueError("Invalid formal statement")
    with svc.db.write_tx() as conn:
        return _enqueue(conn, actor_id=actor_id, artifact_id=artifact_id,
                        target_declaration=target_declaration, formal_statement=formal_statement,
                        resource=resource, advisory_ok=advisory_ok)


# Preserve the existing same-input manual retry policy for these specific
# resource deadlines while displaying their actual outcome as TIMEOUT.
_RESOURCE_TIMEOUT_KINDS = ("CPU_OR_WALL_LIMIT", "HEARTBEAT_LIMIT")
_RESOURCE_TIMEOUT_CLASS = "PRECHECK_RESOURCE_TIMEOUT_V1"


def _retryable_previous_precheck(row):
    if row["state"] in ("UNAVAILABLE","INTERRUPTED"):
        return True
    if row["state"] != "TIMEOUT":
        return False
    try:
        diagnostics=json.loads(row["diagnostics_json"])
    except (ValueError,TypeError):
        return False
    return (isinstance(diagnostics,dict)
            and diagnostics.get("timeout_classification")==_RESOURCE_TIMEOUT_CLASS
            and diagnostics.get("resource_kind") in _RESOURCE_TIMEOUT_KINDS)


def _enqueue(conn, *, actor_id, artifact_id, target_declaration, formal_statement, resource, advisory_ok=False):
    a=conn.execute("SELECT actor_id,content_hash,kind,claim_id,length(CAST(content AS BLOB)) AS size FROM artifacts WHERE artifact_id=?",(artifact_id,)).fetchone()
    if not a or a["actor_id"]!=actor_id or a["size"]>2*1024*1024:
        raise ValueError("Precheck requires own bounded immutable artifact")
    if a["kind"] != "lean_proof" or a["claim_id"] is not None or a["size"] > ADVISORY_MAX_BYTES:
        advisory_ok = False
    consent = ADVISORY_OPT_IN if advisory_ok else None
    row=conn.execute("SELECT precheck_id,state,diagnostics_json FROM lean_prechecks WHERE actor_id=? AND artifact_id=? AND target_declaration=? AND formal_statement=?",
                     (actor_id,artifact_id,target_declaration,formal_statement)).fetchone()
    # An advisory compile never satisfies a subsequent request for a local target check.
    upgrade = row and not advisory_ok and row["state"] == "ADVISORY"
    if row and not upgrade and not _retryable_previous_precheck(row):
        if not advisory_ok and row["state"] in ("QUEUED","RUNNING") and row["diagnostics_json"] in (ADVISORY_OPT_IN, ADVISORY_RUNNING):
            raise ValueError("Advisory request pending; read its outcome first")
        exclusive_resources.match(conn,"precheck",row["precheck_id"],actor_id,resource)
        return {"precheck_id":row["precheck_id"],"state":row["state"],**({"resource_request":resource} if resource else {})}
    if conn.execute("SELECT count(*) FROM lean_prechecks WHERE actor_id=? AND state IN ('QUEUED','RUNNING')",(actor_id,)).fetchone()[0]>=2:
        raise ValueError("Precheck quota exceeded")
    if conn.execute("SELECT count(*) FROM lean_prechecks WHERE state IN ('QUEUED','RUNNING')").fetchone()[0]>=32:
        raise ValueError("Global precheck quota exceeded")
    if upgrade:
        from .draft_ledger import DispatchLog
        DispatchLog.legacy_claim(conn,[(actor_id,artifact_id)])
    if row:
        conn.execute("DELETE FROM lean_precheck_retry_state WHERE precheck_id=?",(row["precheck_id"],))
        conn.execute("UPDATE lean_prechecks SET state='QUEUED',created_at=?,started_at=NULL,finished_at=NULL,diagnostics_json=? WHERE precheck_id=?",
                     (time.time(),consent,row["precheck_id"]))
        conn.execute("DELETE FROM exclusive_resource_requests WHERE precheck_id=?",(row["precheck_id"],))
        exclusive_resources.attach(conn,"precheck",row["precheck_id"],actor_id,resource)
        return {"precheck_id":row["precheck_id"],"state":"QUEUED",**({"resource_request":resource} if resource else {})}
    uid="precheck_"+uuid.uuid4().hex
    conn.execute("INSERT INTO lean_prechecks VALUES (?,?,?,?,?,?,'QUEUED',?,NULL,NULL,?)",
                 (uid,actor_id,artifact_id,a["content_hash"],target_declaration,formal_statement,time.time(),consent))
    exclusive_resources.attach(conn,"precheck",uid,actor_id,resource)
    return {"precheck_id":uid,"state":"QUEUED",**({"resource_request":resource} if resource else {})}


def read_lean_precheck(svc, *, actor_id, precheck_id):
    if not isinstance(precheck_id,str) or not precheck_id:
        raise ValueError("Unknown precheck")
    with svc.db.read_tx() as conn:
        row=conn.execute("SELECT * FROM lean_prechecks WHERE precheck_id=? AND actor_id=?",(precheck_id,actor_id)).fetchone()
        if not row:
            raise ValueError("Unknown precheck")
        result=dict(row)
        result["diagnostics"]=json.loads(result.pop("diagnostics_json") or "{}")
        retry=conn.execute("SELECT memory_mb,admission_waits,ready_at,reason FROM lean_precheck_retry_state WHERE precheck_id=?",(precheck_id,)).fetchone() if result["state"] in ("QUEUED","RUNNING") else None
        result["retry"]=dict(retry) if retry else None
        resource=exclusive_resources.read(conn,"precheck",precheck_id)
        if resource:result["resource_request"]=resource
        result["certification"]=False
        return result


def process_next(db, runner=None, *, resource_filter=None, stop_requested=None, tier_ceiling=None):
    predicate = exclusive_resources.selection_filter("precheck", resource_filter, tier_ceiling)
    from .verifier import _lean_runner_once, _diagnostic_excerpt, _first_memory_tier, _observe_attempt
    runner=runner or _lean_runner_once
    with db.write_tx() as conn:
        if stop_requested is not None and stop_requested(): return None
        now=time.time()
        # A crashed precheck never becomes evidence and cannot stick forever.
        conn.execute("UPDATE lean_prechecks SET state='INTERRUPTED',finished_at=? WHERE state='RUNNING' AND (started_at IS NULL OR started_at<?)",(now,now-600))
        conn.execute("DELETE FROM lean_precheck_retry_state WHERE EXISTS (SELECT 1 FROM lean_prechecks p WHERE p.precheck_id=lean_precheck_retry_state.precheck_id AND p.state NOT IN ('QUEUED','RUNNING'))")
        # One local slot. Remote diagnostics count toward quotas and exclusive admission.
        if conn.execute("SELECT 1 FROM lean_prechecks WHERE state='RUNNING' "
                        "AND diagnostics_json IS NOT ?", (ADVISORY_RUNNING,)).fetchone():
            return None
        from .verifier import _install_tier_hint
        _install_tier_hint(conn)
        # A restarted/independent worker sees the same isolated dispatch log.
        # The authoritative verification queue never consults it.
        from .draft_ledger import DispatchLog
        import sqlite3
        try:
            held = getattr(db,"__dict__",{}).get("draft_held") or DispatchLog.paired(db)
            snapshot = held() if held is not None else None
        except (OSError, sqlite3.Error):
            return None
        if snapshot is not None:
            conn.create_function("draft_held",2,snapshot)
            predicate = f"({predicate}) AND NOT draft_held(p.actor_id,p.artifact_id)"
        row=conn.execute(
            "SELECT p.*,r.ready_at AS retry_at,COALESCE(r.memory_mb,e.memory_mb,?) AS memory_mb,e.memory_mb AS exclusive_mb,"
            "COALESCE(r.admission_waits,0) AS admission_waits "
            "FROM lean_prechecks p JOIN artifacts a USING(artifact_id) "
             "LEFT JOIN lean_precheck_retry_state r USING(precheck_id) "
            "LEFT JOIN exclusive_resource_requests e USING(precheck_id) "
            "WHERE p.state='QUEUED' AND (r.ready_at IS NULL OR r.ready_at<=?) "
            "AND NOT EXISTS (SELECT 1 FROM verification_jobs j WHERE j.artifact_id=p.artifact_id "
            "AND j.artifact_hash=p.artifact_hash AND j.target_declaration=p.target_declaration "
            "AND j.formal_statement=p.formal_statement AND (j.status='RUNNING' "
            "OR (j.status='QUEUED' AND p.created_at>?))) "
            f"AND ({predicate}) "
            # A real memory-limit attempt yields briefly to already queued work.
            # Resource deferrals do not repeatedly reset the age.
            "ORDER BY CASE WHEN r.reason='MEMORY_LIMIT' THEN min(p.created_at+30,r.ready_at) "
            "ELSE p.created_at END,p.created_at,p.precheck_id LIMIT 1",
            (MEMORY_TIERS[0],now,now-300)).fetchone()
        if not row or not exclusive_resources.can_claim(conn,row["exclusive_mb"] is not None):
            return None
        if stop_requested is not None and stop_requested(): return None
        # Keep large drafts out of the sort. Retrieve one selected body
        # in the same transaction before taking the lease.
        content=conn.execute("SELECT content FROM artifacts WHERE artifact_id=?",(row["artifact_id"],)).fetchone()[0]
        started=now
        conn.execute("UPDATE lean_prechecks SET state='RUNNING',started_at=?,"
                     "diagnostics_json=CASE WHEN diagnostics_json=? THEN NULL ELSE diagnostics_json END "
                     "WHERE precheck_id=?",(started,ADVISORY_OPT_IN,row["precheck_id"]))
    from .queue_observe import selected
    selected(db,"precheck",row["precheck_id"],resource_filter)
    retry=None
    memory=MEMORY_TIERS[0]
    waits=row["admission_waits"]
    try:
        tick=time.monotonic()
        memory=validate_memory_tier(row["memory_mb"])
        if sha256_text(content)!=row["artifact_hash"]:
            raise ValueError("Artifact hash mismatch")
        if row["exclusive_mb"] is None and row["retry_at"] is None and runner is _lean_runner_once:
            memory=_first_memory_tier(content,resource_filter)
        kw={"memory_mb":memory} if memory!=MEMORY_TIERS[0] else {}
        if row["exclusive_mb"] is not None:kw["exclusive"]=True
        res=runner(content,row["target_declaration"],60,row["formal_statement"],**kw)
        resource_timeout=not res.unavailable and res.timed_out and res.resource_kind in _RESOURCE_TIMEOUT_KINDS
        state="TIMEOUT" if resource_timeout else "UNAVAILABLE" if res.unavailable or res.resource_kind else "TIMEOUT" if res.timed_out else "CHECK_COMPLETED" if res.exit_code==0 else "CHECK_FAILED"
        diagnostics={"exit_code":res.exit_code,"output":_diagnostic_excerpt(res.stdout+"\n"+res.stderr,res.diagnostics),"toolchain_version":res.toolchain_version,"resource_kind":res.resource_kind,"memory_mb":memory}
        if resource_timeout: diagnostics["timeout_classification"]=_RESOURCE_TIMEOUT_CLASS
        if res.resource_kind=="ADMISSION_WAIT":
            waits+=1
            if waits<MAX_ADMISSION_WAITS:
                from .memory_budget import admission_delay
                retry=(memory,waits,time.time()+admission_delay(waits, ADMISSION_DELAY_SECONDS),"ADMISSION_WAIT")
        elif res.resource_kind=="MEMORY_LIMIT":
            higher=next_memory_tier(memory) if row["exclusive_mb"] is None else None
            if higher is not None:
                retry=(higher,waits,time.time(),"MEMORY_LIMIT")
        _observe_attempt(db,"precheck",row["precheck_id"],row["retry_at"] or row["created_at"],
                         started,tick,memory,res,retry[3] if retry else None)
        diagnostics["admission_waits"]=waits
        if retry:
            state="QUEUED"
            diagnostics["next_memory_mb"]=retry[0]
            diagnostics["retry_at"]=retry[2]
    except Exception as exc:
        state="UNAVAILABLE" if isinstance(exc,(OSError,MemoryError,sqlite3.OperationalError)) else "CHECK_FAILED"
        diagnostics={"output":str(exc)[:4000],"memory_mb":memory}
    with db.write_tx() as conn:
        # Fence stale completions, including a manual requeue after interruption.
        cur=conn.execute("SELECT state,started_at FROM lean_prechecks WHERE precheck_id=?",(row["precheck_id"],)).fetchone()
        if not cur or cur["state"]!="RUNNING" or cur["started_at"]!=started:
            return {"precheck_id":row["precheck_id"],"state":"STALE","certification":False}
        if retry:
            conn.execute("INSERT INTO lean_precheck_retry_state(precheck_id,memory_mb,admission_waits,ready_at,reason) VALUES (?,?,?,?,?) "
                         "ON CONFLICT(precheck_id) DO UPDATE SET memory_mb=excluded.memory_mb,admission_waits=excluded.admission_waits,ready_at=excluded.ready_at,reason=excluded.reason",
                         (row["precheck_id"],*retry))
            conn.execute("UPDATE lean_prechecks SET state='QUEUED',started_at=NULL,finished_at=NULL,diagnostics_json=? WHERE precheck_id=?",
                         (json.dumps(diagnostics),row["precheck_id"]))
        else:
            conn.execute("DELETE FROM lean_precheck_retry_state WHERE precheck_id=?",(row["precheck_id"],))
            conn.execute("UPDATE lean_prechecks SET state=?,finished_at=?,diagnostics_json=? WHERE precheck_id=?",
                         (state,time.time(),json.dumps(diagnostics),row["precheck_id"]))
    result={"precheck_id":row["precheck_id"],"state":state,"certification":False}
    if retry:
        result.update(reason=retry[3],next_memory_mb=retry[0],retry_at=retry[2])
    return result

