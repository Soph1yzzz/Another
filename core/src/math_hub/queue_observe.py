"""Separate, bounded read snapshots. These do not drive scheduling."""
from contextlib import closing
from datetime import datetime,timezone
import sqlite3
import time
from . import observe

# Match the exact immutable inputs in the real cross-stage gate.
MATCH = """p.artifact_id=j.artifact_id AND p.artifact_hash=j.artifact_hash
 AND p.formal_statement=j.formal_statement AND p.target_declaration=j.target_declaration"""
JOBS = f"""SELECT j.job_id,j.requested_by,j.status,j.created_at,r.ready_at,
 e.memory_mb, r.next_attempt,
 EXISTS(SELECT 1 FROM lean_prechecks p WHERE p.state='RUNNING'
        AND p.started_at>? AND {MATCH}),
 EXISTS(SELECT 1 FROM verification_job_dependencies d JOIN verification_jobs parent
        ON parent.claim_id=d.claim_id AND parent.claim_version=d.version
        AND parent.claim_hash=d.claim_hash WHERE d.job_id=j.job_id
        AND parent.job_id<>j.job_id AND parent.status IN ('RUNNING','QUEUED')),
 (SELECT count(*) FROM (SELECT requested_by FROM verification_jobs
        WHERE status='DONE' ORDER BY finished_at DESC,job_id DESC LIMIT 4) s WHERE s.requested_by=j.requested_by),
 json_extract(CASE WHEN json_valid(r.diagnostics_json) THEN r.diagnostics_json
        ELSE '[]' END,'$[#-1].next_memory_mb')
 FROM verification_jobs j LEFT JOIN verification_retry_state r USING(job_id)
 LEFT JOIN exclusive_resource_requests e ON e.job_id=j.job_id
 WHERE j.status IN ('RUNNING','QUEUED') ORDER BY j.created_at,j.job_id LIMIT 33"""
PRE = f"""SELECT p.precheck_id,p.actor_id,p.state,p.created_at,r.ready_at,
 e.memory_mb,r.admission_waits,
 EXISTS(SELECT 1 FROM verification_jobs j WHERE j.status='RUNNING' AND {MATCH}),
 EXISTS(SELECT 1 FROM verification_jobs j WHERE j.status='QUEUED' AND {MATCH}),
 r.memory_mb
 FROM lean_prechecks p LEFT JOIN lean_precheck_retry_state r USING(precheck_id)
 LEFT JOIN exclusive_resource_requests e ON e.precheck_id=p.precheck_id
 WHERE p.state IN ('RUNNING','QUEUED') ORDER BY p.created_at,p.precheck_id LIMIT 33"""


def _epoch(t):
    return datetime.fromisoformat(t).timestamp() if isinstance(t,str) else t


def snapshot(path):
    tick=time.perf_counter()
    # Never join the operational transaction, acquire work, or run migrations.
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=.025)) as c:
        c.execute("PRAGMA query_only=ON")
        c.set_progress_handler(lambda:int(time.perf_counter()-tick>.080),1000)
        c.execute("BEGIN DEFERRED")
        now=time.time()
        counts=[c.execute("SELECT count(*) FROM "+table+" WHERE "+col+" IN ('QUEUED','RUNNING')").fetchone()[0]
                for table,col in (("verification_jobs","status"),("lean_prechecks","state"))]
        jobs=c.execute(JOBS,(now-600,)).fetchall() if counts[0] else []
        checks=c.execute(PRE).fetchall() if counts[1] else []
        c.rollback()
    result=[]
    for kind,items in (("verify",jobs),("precheck",checks)):
        for r in items[:32]:
            ident,actor,state,created,ready,exclusive,tries=r[:7]
            age=round(1000*(now-_epoch(created)))
            until=round(1000*(_epoch(ready)-now)) if ready is not None else 0
            gates=[]
            if until>0:
                gates.append("backoff")
            if kind=="verify":
                if r[7]:gates.append("precheck")
                if r[8]:gates.append("dependency")
            else:
                if r[7]:gates.append("formal_running")
                if r[8] and age<300000:gates.append("formal_grace")
            tier=exclusive or r[-1]
            result.append(dict(kind=kind,ref=observe.token(ident),
                actor=observe.token(actor)[:16],running=state=="RUNNING",age_ms=age,
                backoff_ms=max(0,until),gates=gates,exclusive=exclusive is not None,
                tier_mb=tier if tier in (4096,8192,12288,16384) else None,
                attempts=tries if type(tries) is int else None,
                recent_served=r[9] if kind=="verify" else None))
    return dict(verify_count=counts[0],precheck_count=counts[1],sample_ms=round(now*1000),
                truncated=any(n>32 for n in counts),rows=result,
                elapsed_us=round((time.perf_counter()-tick)*1000000))


def sample(path):
    try:
        row=snapshot(path)
        for kind in ("verify","precheck"):
            items=[v for v in row["rows"] if v["kind"]==kind]
            if items or kind=="verify":
                observe.trace("queue",**{**row,"rows":items,"kind":kind})
    except sqlite3.Error as exc:
        code = getattr(exc, "sqlite_errorcode", None)
        reason = {sqlite3.SQLITE_INTERRUPT:"budget", sqlite3.SQLITE_BUSY:"busy",
                  sqlite3.SQLITE_LOCKED:"locked"}.get(code,"sqlite")
        observe.trace("queue_missed", reason=reason)
    except Exception:
        observe.trace("queue_missed", reason="sample")


def selected(db,kind,ident,resource_filter):
    try:
        if observe.active(db):
            observe.trace("selected",kind=kind,ref=observe.token(ident),
                          lane=resource_filter or "any")
    except Exception:
        pass


def deferred(db,reason):
    try:
        if observe.active(db):
            observe.trace("defer",reason=reason)
    except Exception:
        pass
