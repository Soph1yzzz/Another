"""Bounded, advisory resource requests. No mathematical authority."""
from .memory_budget import EXCLUSIVE_MEMORY_TIERS, windows_available_mb

SCHEMA = """
CREATE TABLE IF NOT EXISTS exclusive_resource_requests (
 request_id INTEGER PRIMARY KEY,
 job_id TEXT UNIQUE REFERENCES verification_jobs(job_id),
 precheck_id TEXT UNIQUE REFERENCES lean_prechecks(precheck_id),
 actor_id TEXT NOT NULL REFERENCES actors(actor_id),
 memory_mb INTEGER NOT NULL CHECK(memory_mb IN (8192,12288,16384)),
 reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 1000),
 CHECK((job_id IS NULL) != (precheck_id IS NULL))
);
"""
ACTIVE = """FROM exclusive_resource_requests e
 LEFT JOIN verification_jobs j ON j.job_id=e.job_id
 LEFT JOIN lean_prechecks p ON p.precheck_id=e.precheck_id
 WHERE (j.status IN ('QUEUED','RUNNING') OR p.state IN ('QUEUED','RUNNING'))"""
RUNNING = """FROM exclusive_resource_requests e
 LEFT JOIN verification_jobs j ON j.job_id=e.job_id
 LEFT JOIN lean_prechecks p ON p.precheck_id=e.precheck_id
 WHERE (j.status='RUNNING' OR p.state='RUNNING')"""


def parse(mode, memory, reason):
    if mode is None and memory is None and reason is None:
        return None
    if mode != "exclusive" or type(memory) is not int or memory not in EXCLUSIVE_MEMORY_TIERS:
        raise ValueError("Exclusive request requires resource_mode=exclusive and 8192, 12288 or 16384 MiB")
    if not isinstance(reason,str) or not 1<=len(reason.strip())<=1000 or len(reason)>1000:
        raise ValueError("Exclusive request requires a bounded resource_reason")
    return {"resource_mode":"exclusive","requested_memory_mb":memory,"resource_reason":reason}


def read(conn, kind, ident):
    column = {"job":"job_id","precheck":"precheck_id"}[kind]
    row=conn.execute("SELECT actor_id,memory_mb,reason FROM exclusive_resource_requests WHERE "+column+"=?", (ident,)).fetchone()
    return {"resource_mode":"exclusive","requested_memory_mb":row["memory_mb"],"resource_reason":row["reason"]} if row else None


def match(conn, kind, ident, actor, spec):
    """No silent promotion, downgrade or duplication of an existing live request."""
    if spec is None:
        return
    column={"job":"job_id","precheck":"precheck_id"}[kind]
    row=conn.execute("SELECT actor_id FROM exclusive_resource_requests WHERE "+column+"=?",(ident,)).fetchone()
    if not row or row["actor_id"]!=actor or read(conn,kind,ident)!=spec:
        raise ValueError("Existing target already has a different resource request; do not duplicate or promote an active job")


def attach(conn, kind, ident, actor, spec):
    if spec is None:
        return
    if conn.execute("SELECT count(*) "+ACTIVE+" AND e.actor_id=?",(actor,)).fetchone()[0]:
        raise ValueError("One active exclusive request per researcher")
    # The new row has not yet been attached, so three other rows means full.
    if conn.execute("SELECT count(*) "+ACTIVE).fetchone()[0]>=3:
        raise ValueError("Exclusive queue full (3 requests)")
    column={"job":"job_id","precheck":"precheck_id"}[kind]
    conn.execute("INSERT INTO exclusive_resource_requests("+column+",actor_id,memory_mb,reason) VALUES (?,?,?,?)",
                 (ident,actor,spec["requested_memory_mb"],spec["resource_reason"]))


def can_claim(conn, spec):
    # Atomic with existing job claim. No overlapping formal/precheck while an
    # explicit exclusive stage runs. Linux reservation remains the final guard.
    if conn.execute("SELECT 1 "+RUNNING+" LIMIT 1").fetchone():
        return False
    if spec and (conn.execute("SELECT 1 FROM verification_jobs WHERE status='RUNNING' LIMIT 1").fetchone()
                 or conn.execute("SELECT 1 FROM lean_prechecks WHERE state='RUNNING' LIMIT 1").fetchone()):
        return False
    return True


def health(conn):
    rows=list(conn.execute("SELECT e.memory_mb,j.status,p.state "+ACTIVE))
    return {"active":len(rows),"running":sum((r[1] or r[2])=="RUNNING" for r in rows),
            "waiting":sum((r[1] or r[2])=="QUEUED" for r in rows),
            "max_active":3,"per_researcher":1,"memory_tiers_mb":list(EXCLUSIVE_MEMORY_TIERS),
            "host_available_mb":windows_available_mb(),"policy":"bounded priority at stage boundaries; no forced termination"}


def has_pending_stages(db):
    """Idle hint only: RUNNING rows also require crash-recovery polling.

    A submission racing this snapshot waits at most one normal poll interval.
    This function does not claim work or make a certification decision.
    """
    import time
    from .db import utc_now
    now=utc_now(); epoch=time.time()
    with db.read_tx() as conn:
        return bool(conn.execute('''SELECT
            EXISTS(SELECT 1 FROM verification_jobs j LEFT JOIN verification_retry_state r USING(job_id)
              WHERE j.status='RUNNING' OR (j.status='QUEUED' AND (r.ready_at IS NULL OR r.ready_at<=?)))
            OR EXISTS(SELECT 1 FROM lean_prechecks p LEFT JOIN lean_precheck_retry_state r USING(precheck_id)
              WHERE p.state='RUNNING' OR (p.state='QUEUED' AND (r.ready_at IS NULL OR r.ready_at<=?)))''',(now,epoch)).fetchone()[0])


# Both the idle hint and the transactional selector use the same tier.
# A ceiling filters candidates only. It never changes a retry's assigned RAM.
_VERIFY_MB = """COALESCE(e.memory_mb,
    json_extract(CASE WHEN json_valid(r.diagnostics_json)
        THEN r.diagnostics_json ELSE '[]' END, '$[#-1].next_memory_mb'),
    (SELECT lean_initial_mb(substr(content,1,8193)) FROM artifacts
     WHERE artifact_id=j.artifact_id))"""
_PRECHECK_MB = "COALESCE(e.memory_mb,r.memory_mb,lean_initial_mb(substr(a.content,1,8193)))"


def selection_filter(kind, lane, ceiling):
    if lane not in (None, "normal", "exclusive", "light"):
        raise ValueError("Invalid resource filter")
    terms = []
    if lane == "exclusive":
        terms.append("e.memory_mb IS NOT NULL")
    elif lane in ("normal", "light"):
        terms.append("e.memory_mb IS NULL")
    if lane == "light":
        ceiling = 4096
    if ceiling is not None:
        if ceiling not in (4096, 8192, 12288):
            raise ValueError("Invalid selection ceiling")
        tier = _VERIFY_MB if kind == "verify" else _PRECHECK_MB
        terms.append(tier + ("=4096" if ceiling == 4096 else "<=" + str(int(ceiling))))
    return " AND ".join(terms) or "1"


def lane_pending(db, kind, lane, ceiling):
    """Avoid acquiring a writer just to find an empty or cooling lane.

    A racing submission is seen on the next poll. Always let the real selector
    recover abandoned RUNNING rows. Dependency and ownership checks stay there.
    """
    from .verifier import _install_tier_hint
    from .db import utc_now
    import time
    predicate = selection_filter(kind, lane, ceiling)
    if kind == "verify":
        query = """SELECT 1 FROM verification_jobs j
            LEFT JOIN verification_retry_state r USING(job_id)
            LEFT JOIN exclusive_resource_requests e ON e.job_id=j.job_id
            WHERE j.status='RUNNING' OR (j.status='QUEUED'
              AND (r.ready_at IS NULL OR r.ready_at<=?) AND ("""
        now = utc_now()
    elif kind == "precheck":
        query = """SELECT 1 FROM lean_prechecks p
            LEFT JOIN artifacts a USING(artifact_id)
            LEFT JOIN lean_precheck_retry_state r USING(precheck_id)
            LEFT JOIN exclusive_resource_requests e ON e.precheck_id=p.precheck_id
            WHERE p.state='RUNNING' OR (p.state='QUEUED'
              AND (r.ready_at IS NULL OR r.ready_at<=?) AND ("""
        now = time.time()
    else:
        raise ValueError("Unknown stage")
    with db.read_tx() as conn:
        _install_tier_hint(conn)
        return conn.execute(query + predicate + ")) LIMIT 1", (now,)).fetchone() is not None


class SerialScheduler:
    """Alternate exclusive stages with normal work, retaining normal 5:1 fairness.

    No long-lived reservation during admission backoff. After a crash the
    existing job fencing/recovery applies; fairness counters are advisory.
    """
    def __init__(self):
        self.heavy_turn=True
        self.heavy_precheck_first=False
        self.completed=0

    def step(self, verify, precheck):
        def heavy():
            f,g=(precheck,verify) if self.heavy_precheck_first else (verify,precheck)
            r=f(resource_filter="exclusive")
            if r is None:r=g(resource_filter="exclusive")
            if r is not None:self.heavy_precheck_first=not self.heavy_precheck_first
            return r
        def normal():
            if self.completed>=5:
                r=precheck(resource_filter="normal")
                self.completed=0
                if r is not None:return r
            r=verify(resource_filter="normal")
            if r is not None:
                self.completed+=1
                return r
            return precheck(resource_filter="normal")
        f,g=(heavy,normal) if self.heavy_turn else (normal,heavy)
        r=f()
        used_heavy=self.heavy_turn
        if r is None:
            r=g();used_heavy=not used_heavy
        if r is not None:self.heavy_turn=not used_heavy
        return r

class AdaptiveScheduler:
    """Bounded light-job waves interleaved with the unchanged serial policy.

    Only baseline 4 GiB non-exclusive work enters the two-slot wave. A serial
    turn always follows a wave, so large jobs and prechecks keep their legacy
    service opportunities. All slots finish before the next turn starts.
    """
    def __init__(self, available=None):
        self.serial = SerialScheduler()
        self.wave_turn = False
        if available is None:
            import os
            from .memory_budget import linux_available_mb
            available = windows_available_mb if os.name == "nt" else linux_available_mb
        self.available = available

    def step(self, verify, precheck):
        from concurrent.futures import ThreadPoolExecutor
        from .memory_budget import stage_parallelism
        available = self.available()
        # Exactly the existing two-slot host threshold for baseline tiers;
        # the host and guest admission checks still run for every job.
        wave = self.wave_turn and available is not None and available >= 11264
        self.wave_turn = not self.wave_turn
        if wave:
            def first():
                with stage_parallelism(2):
                    return verify(resource_filter="light")
            def second():
                with stage_parallelism(2):
                    result = precheck(resource_filter="light")
                    return verify(resource_filter="light") if result is None else result
            with ThreadPoolExecutor(max_workers=2) as pool:
                left = pool.submit(first)
                right = pool.submit(second)
                results = [x for x in (left.result(), right.result()) if x is not None]
            if results:
                return results
        with stage_parallelism(1):
            result = self.serial.step(verify, precheck)
        return [] if result is None else [result]
