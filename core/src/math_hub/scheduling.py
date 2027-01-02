"""Persistent work allocation and bounded closure reconsideration, never proof evidence."""
from datetime import datetime, timezone, timedelta
import json
from .db import canonical_json
from .models import ConflictError
from . import semantic_quorum, finalization_coverage as coverage

SCHEMA = """
CREATE TABLE IF NOT EXISTS finalization_dispatch (
 archive_id TEXT PRIMARY KEY REFERENCES research_archives(archive_id),
 actor_id TEXT NOT NULL UNIQUE REFERENCES actors(actor_id),
 task_key TEXT NOT NULL, assigned_at TEXT NOT NULL, expires_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS formalization_return (
 actor_id TEXT PRIMARY KEY REFERENCES actors(actor_id),
 problem_id TEXT NOT NULL REFERENCES problems(problem_id),
 archive_id TEXT NOT NULL REFERENCES research_archives(archive_id),
 assigned_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS finalization_deferrals (
 archive_id TEXT NOT NULL REFERENCES research_archives(archive_id),
 actor_id TEXT NOT NULL REFERENCES actors(actor_id), task_key TEXT NOT NULL,
 until_at TEXT NOT NULL, PRIMARY KEY(archive_id,actor_id,task_key));
CREATE TABLE IF NOT EXISTS closure_reconsiderations (
 round_id TEXT PRIMARY KEY REFERENCES research_rounds(round_id),
 problem_id TEXT NOT NULL REFERENCES problems(problem_id),
 basis_key TEXT NOT NULL, actor_id TEXT NOT NULL REFERENCES actors(actor_id),
 route_json TEXT NOT NULL, reason TEXT NOT NULL,
 opened_at TEXT NOT NULL, deadline TEXT NOT NULL,
 UNIQUE(problem_id,basis_key));
"""

FINAL_ACTIONS = {"REPAIR_SOURCE_DEPENDENCY", "LANE_REAUDIT", "FORMALIZE_OR_RETRY",
                 "REQUEST_TRUSTED_VERIFICATION", "SEMANTIC_ALIGNMENT"}
_REQUIRED = {
    "REPAIR_SOURCE_DEPENDENCY": ["get_finalization_target","read_claim_revision","get_lane_target"],
    "LANE_REAUDIT": ["get_finalization_target", "record_lane_audit"],
    "FORMALIZE_OR_RETRY": ["get_finalization_target", "propose_claim", "commit_result",
                            "get_lane_target", "submit_formalization", "request_verification"],
    "REQUEST_TRUSTED_VERIFICATION": ["get_finalization_target", "request_verification"],
    "SEMANTIC_ALIGNMENT": ["get_finalization_target", "record_formal_alignment"],
}
_INSTRUCTIONS = {
    "REPAIR_SOURCE_DEPENDENCY": "Inspect the selected attempt and exact dependency diagnostics. Repair stale pins before requesting verification. If a signed parent proof is retained, preserve it and do not requeue it. Resolve the specified source obstruction through a corrected submission and fresh independent reviews or document the blocker. Never override a human rejection.",
    "LANE_REAUDIT": "Primary task: independently inspect the exact archived source and Lane review, then record_lane_audit. Preserve independence and both-family requirement.",
    "FORMALIZE_OR_RETRY": "Check get_finalization_target first. If repair_plan is present, stop before formal submission. Compare the layer 1 revisions, coordinate with their authors and require fresh reviews of changed targets. Never auto-repin. Otherwise build a faithful Lean formalization of the exact archived candidate, not a weaker substitute. Inspect prior attempts; commit the separate exact formal claim/artifact, submit_formalization and immediately request_verification. If blocked, preserve the actual obstacle in an artifact and record_strategy_outcome; never claim success without trusted evidence.",
    "REQUEST_TRUSTED_VERIFICATION": "Primary task: recover a submitted exact formalization that has no verification job. Read its declaration and request_verification; do not create a duplicate formalization.",
    "SEMANTIC_ALIGNMENT": "Prioritize this independent review before further exploration. A missing family must submit its own findings, including any objection. Do not repeat Lean for a signed binding. Independently compare the original candidate and exact trusted formal statement, including scope, assumptions and vacuity. Pass the assigned attempt_id to get_finalization_target to retrieve its exact formal target and evidence. Record alignment for the exact binding; do not equate kernel success with semantic correctness.",
}

def _repair_task(attempts):
    for v in attempts:
        if v["status"]!="WAITING_SOURCE_DEPENDENCY_CERTIFICATION": continue
        for d in v["source_dependency_diagnostics"]:
            if d["state"]!="PENDING":
                return {"action":"REPAIR_SOURCE_DEPENDENCY","attempt_id":v["attempt_id"],"dependency":d}

def _tasks(svc, conn, roster, trusted_cache=None, prepared_archives=None, held=None, deferred=None):
    from . import finalization as f
    from .archive_cache import advisory_scan
    source = (advisory_scan(svc,conn,trusted_cache=trusted_cache)
              if prepared_archives is None else prepared_archives)
    for a in source:
        base={k:a[k] for k in ("archive_id","problem_id","target_hash","review_hash") if k in a}
        if a["status"]=="WAITING_LANE_AUDIT":
            excluded=set(a["excluded_auditors"])
            eligible={x for x in roster if x not in excluded and f._mixed_review(a["lane_review"],x)}
            if eligible:
                # Recheck the exact inputs of the roster filter on full read.
                yield {**base,"action":"LANE_REAUDIT","_lane_authors":sorted(excluded),
                       "_lane_author":a["lane_review"]["author_actor_id"],
                       "_lane_reviewer":a["lane_review"]["reviewer_actor_id"]},eligible
        elif a["status"] in ("FORMALIZATION_QUEUE","FORMALLY_CERTIFIED"):
            attempts=a["attempts"]
            legacy=a["status"]=="FORMALLY_CERTIFIED"
            align=[v for v in attempts if v.get("missing_families") and
                   v["status"]==("FORMALLY_CERTIFIED" if legacy else "WAITING_SEMANTIC_ALIGNMENT")]
            if legacy and not any(v.get("review_purpose")=="OWNER" for v in align) and (not align or any(v.get("dual_ready") or
                    (v["status"]=="FORMALLY_CERTIFIED" and not v.get("missing_families") and not v.get("requires_alignment")) for v in attempts)):
                continue
            if align:
                # Rank a new handoff only after an eligible live exact lease.
                lease = (held or {}).get(a["archive_id"])
                def rank_attempt(v):
                    exact = (lease and semantic_quorum.eligible(lease["actor_id"],v)
                             and lease["task_key"] == _key({**base, "action":"SEMANTIC_ALIGNMENT","review_purpose":v.get("review_purpose"),
                                 "attempt_id":v["attempt_id"],"binding_hash":v["binding_hash"]}))
                    return (not exact,len(v["missing_families"]))
                for v in sorted(align, key=rank_attempt):
                    if v.get("reverify"):
                        continue
                    eligible={who for who in roster if semantic_quorum.eligible(who,v)}
                    task={**base,"action":"SEMANTIC_ALIGNMENT","attempt_id":v["attempt_id"],
                          "missing_families":v["missing_families"],"binding_hash":v["binding_hash"],
                          "supplemental":legacy,"review_purpose":v.get("review_purpose","CERTIFY"),"_excluded":sorted(v["excluded_reviewers"]),
                          "alignment_count":v.get("alignment_count",0)}
                    if not lease or lease["task_key"]!=_key(task):
                        eligible.difference_update((deferred or {}).get((a["archive_id"],_key(task)),()))
                    if eligible:
                        yield task,eligible
                        break
                else:
                    for v in align:
                        if v.get("reverify"):
                            yield {**base,"action":"REQUEST_TRUSTED_VERIFICATION",
                                   "reverify":True,**{k:v[k] for k in ("attempt_id","binding_hash",
                                   "formal_claim_id","formal_artifact_id","target_declaration")}},set(roster)
                            break
                continue
            if any(v["status"]=="WAITING_SOURCE_DEPENDENCY_CERTIFICATION" for v in attempts):
                repair=_repair_task(attempts)
                if repair: yield {**base,**repair},set(roster)
                continue
            pending=[v for v in attempts if v["status"]=="WAITING_TRUSTED_VERIFICATION"]
            if pending:
                if not any(v["job"] for v in pending):
                    v=pending[0]
                    task={**base,"action":"REQUEST_TRUSTED_VERIFICATION","attempt_id":v["attempt_id"],"formal_claim_id":v["formal_claim_id"],"formal_artifact_id":v["formal_artifact_id"]}
                    if v.get("target_declaration"): task["target_declaration"]=v["target_declaration"]
                    yield task,set(roster)
                continue
            if any(v["status"] in ("ON_HOLD","WAITING_DEPENDENCY_VERIFICATION","WAITING_SOURCE_DEPENDENCY_CERTIFICATION") for v in attempts):
                continue
            yield {**base,"action":"FORMALIZE_OR_RETRY","previous_attempt_count":len(attempts),"previous_attempt_ids":[v["attempt_id"] for v in reversed(attempts[-10:])]},set(roster)

def _key(task):
    parts=[task["action"],task.get("attempt_id"),task["target_hash"],task["review_hash"]]
    if task.get("reverify"): parts.extend(["REVERIFY",task["binding_hash"]])
    if task["action"]=="REPAIR_SOURCE_DEPENDENCY": parts.append(task["dependency"])
    if task["action"]=="SEMANTIC_ALIGNMENT":
        parts.append(task["binding_hash"])
        if task.get("review_purpose")=="OWNER": parts.append("OWNER")
    return canonical_json(parts)

def current_assignment(conn, actor):
    return conn.execute("SELECT * FROM finalization_dispatch WHERE actor_id=? AND expires_at>?",(actor,datetime.now(timezone.utc).isoformat())).fetchone()


def _closed_target(conn,archive,attempt,target,review,*,rejected=False):
    """Check the pinned identity even when a failed full read omits its hashes."""
    from . import trust_provenance as tp
    from .db import sha256_text
    if attempt is None:  # Lane audit and first formalization pin the source only.
        pair=conn.execute("""SELECT review_id,problem_id,claim_id,artifact_id
            FROM research_archives WHERE archive_id=? AND target_hash=?""",
            (archive,target)).fetchone()
    else:
        pair=conn.execute("""SELECT a.review_id,a.problem_id,a.claim_id,a.artifact_id,
            x.formal_claim_id,x.formal_artifact_id FROM research_archives a
            JOIN formalization_attempts x USING(archive_id)
            WHERE a.archive_id=? AND x.attempt_id=? AND a.target_hash=? AND x.source_hash=?""",
            (archive,attempt,target,target)).fetchone()
    if not pair:
        return False
    lane=conn.execute("SELECT * FROM lane_reviews WHERE review_id=? AND target_hash=?",
                      (pair[0],target)).fetchone()
    if not lane or sha256_text(canonical_json(dict(lane)))!=review:
        return False
    if rejected:
        return True
    for cid,aid in zip(pair[2::2],pair[3::2]):
        newer=conn.execute("""SELECT c.version FROM claims c JOIN artifacts a USING(claim_id)
            WHERE c.problem_id=? AND a.problem_id=? AND c.claim_id=? AND a.artifact_id=?
            AND a.claim_version>=1 AND a.claim_version<c.version""",(pair[1],pair[1],cid,aid)).fetchone()
        if newer:
            try:
                tp.authors(conn,cid,newer[0])
            except (tp.ProvenanceError,tp.ProvenanceLimit):
                return False
            return True
    return False


def _alignment_state(svc,conn,lease,*,ordinary=False):
    """Only LIVE can take new results. HOLD reserves identity, never authority."""
    from . import finalization
    try:
        key=json.loads(lease["task_key"])
    except (TypeError,ValueError):
        return "HOLD"
    if not isinstance(key,list) or not key:
        return "HOLD"
    if key[0]!="SEMANTIC_ALIGNMENT":
        return "RETIRE" if ordinary else "HOLD"
    archive=lease["archive_id"]
    if (len(key) not in (5,6) or key[5:] not in ([],["OWNER"])
            or not all(isinstance(k,str) and k for k in key)
            or canonical_json(key)!=lease["task_key"]):
        if ordinary:
            source=finalization._archive_status(svc,conn,archive,scheduler=True)
            if source.get("status")=="FORMALIZATION_QUEUE" and source.get("attempts")==[]:
                return "RETIRE"
        return "HOLD"
    _,attempt,target,review,binding=key[:5]
    purpose="OWNER" if key[5:] else "CERTIFY"
    a=finalization._archive_status(svc,conn,archive,scheduler=True)
    if a.get("status")=="BLOCKED_OR_STALE" and ordinary and not a.get("reason_code"):
        rejected=a.get("complete") is True and a.get("current_verdict")=="REJECTED"
        if _closed_target(conn,archive,attempt,target,review,rejected=rejected):
            return "RETIRE"
    if a.get("target_hash")!=target or a.get("review_hash")!=review:
        return "HOLD"
    v=next((v for v in a.get("attempts",()) if v["attempt_id"]==attempt),None)
    if ordinary and v and v["status"]=="STALE" and _closed_target(conn,archive,attempt,target,review):
        return "RETIRE"
    if not v or v.get("complete") is not True:
        return "HOLD"
    if v["status"]=="ALIGNMENT_REJECTED" and v.get("current_verdict")=="REJECTED":
        # The full verdict includes re-packaged attempts. Early release remains exact.
        if ordinary or conn.execute("""SELECT 1 FROM formal_alignment_reviews
            WHERE attempt_id=? AND binding_hash=? AND verdict='REJECT' LIMIT 1""",
            (attempt,binding)).fetchone():
            return "RETIRE"
        return "HOLD"
    if v["status"] not in ("WAITING_SEMANTIC_ALIGNMENT","FORMALLY_CERTIFIED"):
        return "HOLD"
    route=v.get("review_binding",v.get("binding_hash"))
    if not route:
        return "HOLD"
    if v.get("review_purpose","CERTIFY")!=purpose:
        if ordinary and purpose=="CERTIFY" and v.get("dual_ready") and v.get("review_purpose")=="OWNER":
            return "RETIRE"
        return "HOLD"
    if route!=binding:
        return "HOLD" if v.get("reverify") else "RETIRE"
    if not v.get("missing_families") or v.get("reverify") or not semantic_quorum.eligible(lease["actor_id"],v):
        return "RETIRE" if ordinary else "HOLD"
    return "LIVE"


def _retire_alignment(svc,conn,lease,*,ordinary=False):
    return _alignment_state(svc,conn,lease,ordinary=ordinary)=="RETIRE"


def release_obsolete_alignment(svc,conn,actor,at):
    lease=conn.execute("SELECT * FROM finalization_dispatch WHERE actor_id=? AND expires_at>?",
                       (actor,at.isoformat())).fetchone()
    if lease and _retire_alignment(svc,conn,lease):
        conn.execute("""DELETE FROM finalization_dispatch WHERE actor_id=? AND archive_id=?
            AND task_key=? AND assigned_at=? AND expires_at=?""",
            (actor,lease["archive_id"],lease["task_key"],lease["assigned_at"],lease["expires_at"]))


class _AuditChanged(ConflictError):
    def __init__(self, current):
        super().__init__("NEXT_SNAPSHOT_CHANGED: audit eligibility changed")
        self.current = current


def _protect_lease(svc, conn, lease, roster, trusted_cache):
    """A nomination disappearing is not proof that the exact lease ended."""
    from . import finalization
    try:
        key=json.loads(lease["task_key"])
    except (TypeError,ValueError):
        return True
    if not isinstance(key,list) or not key or not isinstance(key[0],str):
        return True
    if key[0]=="SEMANTIC_ALIGNMENT":
        return not _retire_alignment(svc,conn,lease,ordinary=True)
    if lease["actor_id"] not in roster:
        return False
    a=finalization._archive_status(svc,conn,lease["archive_id"],scheduler=True,
                                   trusted_cache=trusted_cache)
    blocked=a.get("status")=="BLOCKED_OR_STALE"
    if blocked and a.get("complete") is True and a.get("current_verdict")=="REJECTED":
        return False
    attempts=a.get("attempts",())
    if any(v.get("status")=="ON_HOLD" for v in attempts):
        return True
    stale=next((v for v in attempts if len(key)>1 and key[1] and v.get("attempt_id")==key[1]
                and v.get("complete") is False and v.get("status")=="STALE"),None)
    if blocked or stale:
        # Only a proven revision retires an otherwise unresolved lease.
        if a.get("reason_code") or (stale and stale.get("reason_code")):
            return True
        if len(key)<4 or canonical_json(key)!=lease["task_key"]:
            return True
        action,attempt,target,review=key[:4]
        if not all(isinstance(k,str) and k for k in (target,review)):
            return True
        if action in ("LANE_REAUDIT","FORMALIZE_OR_RETRY"):
            if attempt is not None or len(key)!=4:
                return True
        elif not isinstance(attempt,str) or not attempt:
            return True
        elif action=="REQUEST_TRUSTED_VERIFICATION":
            if len(key)!=4 and not (len(key)==6 and key[4]=="REVERIFY" and isinstance(key[5],str) and key[5]):
                return True
        elif action!="REPAIR_SOURCE_DEPENDENCY" or len(key)!=5 or not isinstance(key[4],dict):
            return True
        return not _closed_target(conn,lease["archive_id"],attempt,target,review)
    # Scheduler projections carry the exact review binding on re-verification.
    a = dict(a, attempts=[dict(v,binding_hash=v.get("review_binding",v.get("binding_hash")))
                          for v in a.get("attempts",())])
    for task, eligible in _tasks(svc,conn,roster,prepared_archives=[a]):
        if lease["task_key"]==_key(task) and lease["actor_id"] in eligible:
            return True
    return False


def _retrievable(svc,conn,task,trusted_cache=None):
    # Advisory scans avoid large attachment reads, but actual leases must pass
    # the authoritative full getter before being assigned or returned again.
    from . import finalization as f
    a=f._archive_status(svc,conn,task["archive_id"],scheduler=True,trusted_cache=trusted_cache)
    if a.get("target_hash")!=task["target_hash"] or a.get("review_hash")!=task["review_hash"]:
        return False
    action=task["action"]
    if action=="LANE_REAUDIT":
        if a["status"]!="WAITING_LANE_AUDIT":
            return False
        if (task.get("_lane_authors") != sorted(a["excluded_auditors"])
                or task.get("_lane_author") != a["lane_review"]["author_actor_id"]
                or task.get("_lane_reviewer") != a["lane_review"]["reviewer_actor_id"]):
            raise _AuditChanged(a)
        return True
    if task.get("reverify"):
        return action=="REQUEST_TRUSTED_VERIFICATION" and any(
            v.get("reverify") and all(v.get(k)==task.get(k) for k in
                ("attempt_id","binding_hash","formal_claim_id","formal_artifact_id","target_declaration"))
            for v in a.get("attempts",()))
    if action=="SEMANTIC_ALIGNMENT":
        expected="FORMALLY_CERTIFIED" if task.get("supplemental") else "WAITING_SEMANTIC_ALIGNMENT"
        return any(not v.get("reverify") and v["attempt_id"]==task.get("attempt_id") and v["status"]==expected
                   and v.get("review_binding",v.get("binding_hash"))==task["binding_hash"]
                   and v.get("review_purpose","CERTIFY")==task.get("review_purpose","CERTIFY")
                   and v.get("missing_families")==task["missing_families"]
                   and sorted(v["excluded_reviewers"])==task["_excluded"] for v in a.get("attempts",()))
    if a["status"]!="FORMALIZATION_QUEUE":
        return False
    attempts=a["attempts"]
    if action=="REPAIR_SOURCE_DEPENDENCY":
        repair=_repair_task(attempts)
        return bool(repair and all(task.get(k)==v for k,v in repair.items()) and
                    not any(v["status"]=="WAITING_SEMANTIC_ALIGNMENT" for v in attempts))
    if action=="REQUEST_TRUSTED_VERIFICATION" and any(v["status"]=="WAITING_SOURCE_DEPENDENCY_CERTIFICATION" for v in attempts):
        return False
    if action=="FORMALIZE_OR_RETRY":
        return not any(v["status"] in ("ON_HOLD","WAITING_TRUSTED_VERIFICATION","WAITING_SEMANTIC_ALIGNMENT","WAITING_DEPENDENCY_VERIFICATION","WAITING_SOURCE_DEPENDENCY_CERTIFICATION") for v in attempts)
    expected="WAITING_TRUSTED_VERIFICATION"
    return any(v["attempt_id"]==task.get("attempt_id") and v["status"]==expected and (action!="REQUEST_TRUSTED_VERIFICATION" or (not v["job"] and (not task.get("target_declaration") or task["target_declaration"]==v.get("target_declaration")))) for v in attempts)


def recent_resource_blocks(conn,at):
    """Advisory tie-break only, never a mathematical objection or exclusion.

    Require two distinct workers reporting the same structured resource or
    environment obstacle for the same immutable stage, within ten minutes.
    Free text, expired trials and mathematical method failures do not count.
    """
    rows=conn.execute("""SELECT t.archive_id,t.task_key,group_concat(DISTINCT t.actor_id)
        FROM v4_trial t JOIN v4_failure_scope fs ON fs.trial_id=t.trial_id
        JOIN strategy_outcomes s ON s.outcome_id=fs.outcome_id
        WHERE t.assignment_kind='FINAL' AND t.action='FORMALIZE_OR_RETRY'
          AND t.state='BLOCKED' AND t.closed_at>=? AND t.closed_at<=?
          AND fs.kind IN ('RESOURCE','ENVIRONMENT')
          AND s.actor_id=t.actor_id AND s.created_at>=t.assigned_at
          AND s.created_at<=t.closed_at AND s.outcome IN ('FAILED','PARTIAL','INCONCLUSIVE')
        GROUP BY t.archive_id,t.task_key,fs.kind,fs.method_json,fs.env_json,fs.limits_json,fs.assumptions_json,fs.domain_json,fs.basis_json,fs.revisit_json
        HAVING count(DISTINCT t.actor_id)>=2""",
        ((at-timedelta(minutes=10)).isoformat(),at.isoformat()))
    from .worker_identity import family_of
    return {(r[0],r[1]) for r in rows if len({family_of(a) for a in r[2].split(",") if family_of(a)})>=2}


def _legacy_block(conn,lease):
    # Use the same immutable outcome check in the return and cleanup paths.
    return conn.execute("""SELECT 1 FROM strategy_outcomes s
        JOIN artifacts a ON a.artifact_id=s.artifact_id
        JOIN research_archives r ON r.problem_id=s.problem_id
        WHERE r.archive_id=? AND s.actor_id=? AND s.created_at>=? AND a.created_at>=?
        AND s.artifact_hash=a.content_hash
        AND s.outcome IN ('FAILED','INCONCLUSIVE','PARTIAL') LIMIT 1""",
        (lease["archive_id"],lease["actor_id"],lease["assigned_at"],lease["assigned_at"])).fetchone()


def finalization_assignment(svc,conn,actor,at,*,proof_peers=(),prepared_archives=None,handoff_only=False,return_topic=None,existing_only=False):
    def choose():
        return _assign(svc,conn,actor,at,proof_peers=proof_peers,prepared_archives=prepared_archives,
                       handoff_only=handoff_only,return_topic=return_topic,existing_only=existing_only)
    if not conn.in_transaction:
        return choose()
    # Roll back speculative deferrals/releases before ranking the corrected
    # set. Never skip an audit or grant from the stale list. One rebuild only.
    conn.execute("SAVEPOINT final_selection")
    try:
        return choose()
    except _AuditChanged as mismatch:
        conn.execute("ROLLBACK TO final_selection")
        current=mismatch.current
        aid=current["archive_id"]
        conn.execute("DELETE FROM archive_status_cache WHERE archive_id=?", (aid,))
        if prepared_archives is not None:
            prepared_archives=[current if a["archive_id"]==aid else a for a in prepared_archives]
        return choose()
    finally:
        conn.execute("RELEASE final_selection")


def _assign(svc,conn,actor,at,*,proof_peers=(),prepared_archives=None,handoff_only=False,return_topic=None,existing_only=False):
    from . import team, v4_trials
    if not team.enabled() or not team.worker(actor): return None
    enrolled, recently_seen = coverage.pools(conn,at)
    # Activity without an active team presence cannot cover a reviewer slot.
    roster = set(team.active(conn,at)) & recently_seen
    if actor not in roster: return None
    # Complete the furthest advanced actionable pipeline stages first;
    # FIFO within each stage. The actual Lean backlog takes precedence over
    # admitting more candidates into it.
    priority={"REPAIR_SOURCE_DEPENDENCY":4,"SEMANTIC_ALIGNMENT":0,"REQUEST_TRUSTED_VERIFICATION":1,"FORMALIZE_OR_RETRY":2,"LANE_REAUDIT":3}
    trusted_cache={}
    migrated=v4_trials.active(conn)
    resource_blocks=recent_resource_blocks(conn,at) if migrated else set()
    def rank(item):
        task=item[0]
        return (-1 if task.get("handoff") else 5 if task.get("supplemental") else priority[task["action"]],
                (task["archive_id"],_key(task)) in resource_blocks,
                task.get("previous_attempt_count",0))
    # Existing leases, independent eligibility and reserved retry opportunities
    # are unchanged. An obstacle never removes a candidate from the queue.
    if prepared_archives is None:
        from .archive_cache import advisory_scan
        prepared_archives=list(advisory_scan(svc,conn,trusted_cache=trusted_cache))
    required={aid for a in prepared_archives for v in a.get("attempts",())
              if a["status"]=="FORMALIZATION_QUEUE" for aid in v.get("requires_alignment",())}
    held={r["archive_id"]:r for r in conn.execute(
        "SELECT * FROM finalization_dispatch WHERE expires_at>?",(at.isoformat(),))
        if r["actor_id"] in roster}
    # Apply exact deferrals before choosing one attempt per archive.
    # Include leases expiring on this very call, even if we select a
    # different attempt before reconciling the dispatch table.
    deferrals={}
    for row in conn.execute("""SELECT archive_id,task_key,actor_id FROM finalization_deferrals WHERE until_at>?
        UNION ALL SELECT archive_id,task_key,actor_id FROM finalization_dispatch WHERE expires_at<=?""",
        (at.isoformat(),at.isoformat())):
        deferrals.setdefault((row["archive_id"],row["task_key"]),set()).add(row["actor_id"])
    tasks=list(_tasks(svc,conn,roster,trusted_cache,prepared_archives=prepared_archives,
                      held=held,deferred=deferrals))
    for task,_ in tasks:
        if task["action"]=="SEMANTIC_ALIGNMENT":
            task["handoff"]=len(task["missing_families"])==1 and (
                not task["supplemental"] or task.get("review_purpose")=="OWNER" or task["archive_id"] in required)
    tasks.sort(key=rank)
    candidates = [t for t,e in tasks if t.get("handoff") and actor in e]
    coverage.trace(svc, "candidates", actor, candidates[0] if candidates else None,
                   urgent=len(candidates), active=len(roster), recent=len(recently_seen), enrolled=len(enrolled))
    if handoff_only and not candidates:
        return None
    retrieval_cache={}
    def retrievable(task):
        key=task["archive_id"]
        if key not in retrieval_cache:
            retrieval_cache[key]=_retrievable(svc,conn,task,trusted_cache)
        return retrieval_cache[key]
    available={task["archive_id"]:(task,eligible) for task,eligible in tasks}
    conn.execute("DELETE FROM finalization_deferrals WHERE until_at<=?",(at.isoformat(),))
    # A lease is for the exact stage and immutable binding. Completion, rejection,
    # loss of eligibility or expiry releases it; queued/running verifier jobs need no worker.
    unresolved=set()
    for lease in list(conn.execute("SELECT * FROM finalization_dispatch")):
        item=available.get(lease["archive_id"])
        if lease["expires_at"]<=at.isoformat():
            conn.execute("DELETE FROM finalization_dispatch WHERE archive_id=?",(lease["archive_id"],))
            conn.execute("INSERT INTO finalization_deferrals VALUES (?,?,?,?) ON CONFLICT DO UPDATE SET until_at=max(until_at,excluded.until_at)",
                         (lease["archive_id"],lease["actor_id"],lease["task_key"],(at+timedelta(minutes=10)).isoformat()))
            continue
        if not item or lease["actor_id"] not in item[1] or lease["task_key"]!=_key(item[0]) or not retrievable(item[0]):
            if _protect_lease(svc,conn,lease,roster,trusted_cache):
                unresolved.add(lease["archive_id"])
                continue
            conn.execute("DELETE FROM finalization_dispatch WHERE archive_id=?",(lease["archive_id"],))
            continue
        blocked=not migrated and item[0]["action"]=="FORMALIZE_OR_RETRY" and _legacy_block(conn,lease)
        if blocked:
            deferrals.setdefault((lease["archive_id"],lease["task_key"]),set()).add(lease["actor_id"])
            conn.execute("DELETE FROM finalization_dispatch WHERE archive_id=?",(lease["archive_id"],))
            conn.execute("INSERT INTO finalization_deferrals VALUES (?,?,?,?) ON CONFLICT DO UPDATE SET until_at=max(until_at,excluded.until_at)",
                         (lease["archive_id"],lease["actor_id"],lease["task_key"],(at+timedelta(minutes=10)).isoformat()))
    by_archive={a["archive_id"]:a for a in prepared_archives}
    def impact(task, worker):
        # A new formalization is a new attempt. Only source authors are
        # necessarily excluded before a new formal target is chosen.
        authors=by_archive[task["archive_id"]].get("source_authors",())
        return coverage.impact(roster,authors,worker)
    for task,eligible in tasks:
        if task["action"]=="FORMALIZE_OR_RETRY":
            # Feasibility precedes quota, delegation and tie-breaking.
            # Do not revoke an already granted lease on presence changes.
            protected={w for w in eligible if impact(task,w)["exhausts"]}
            if actor in protected:
                coverage.trace(svc,"reserve_reviewer",actor,task,**impact(task,actor))
            eligible.difference_update(protected)
        eligible.difference_update(deferrals.get((task["archive_id"],_key(task)),()))
    tasks=[(task,eligible) for task,eligible in tasks if eligible and task['archive_id'] not in unresolved]
    # Scale by actionable unique archives, not asynchronous jobs or blocked candidates.
    # Historical catch-up cannot expand the normal backlog or occupy more
    # than one slot. Prefer exact dependencies of new signed work.
    background=[item for item in tasks if item[0].get("supplemental") and not item[0].get("handoff")]
    tasks=[item for item in tasks if not item[0].get("supplemental") or item[0].get("handoff")]
    live_ids={row[0] for row in conn.execute("SELECT archive_id FROM finalization_dispatch")}
    active_backfill=next((i for i in background if i[0]["archive_id"] in live_ids),None)
    backlog=len(tasks)
    if active_backfill:
        tasks.append(active_backfill)
    elif not any(t.get("handoff") and actor in e for t,e in tasks):
        # One idle worker can supplement old votes. Do not scan every old
        # certificate under the writer lock or divert the whole research team.
        # Supplement high-consensus single-family results first. Preserve
        # oldest-first fairness for ordinary single-vote candidates.
        multiple=[i for i in reversed(background) if i[0].get("alignment_count",0)>1]
        background=multiple+[i for i in background if i[0].get("alignment_count",0)<=1]
        candidate=next((i for i in background if actor in i[1]),None)
        if candidate:
            if backlog>=10:
                # One historical review may make progress even with a constant
                # formalization backlog. New semantic work always comes first.
                pos=next((i for i,(t,_) in enumerate(tasks)
                          if t["action"]!="SEMANTIC_ALIGNMENT"),len(tasks))
                tasks.insert(pos,candidate)
            else:
                tasks.append(candidate)
    if tasks and not backlog: backlog=1
    cap=min(5 if backlog>=50 else 4 if backlog>=20 else 3 if backlog>=10 else 2 if backlog>=5 else 1,max(1,len(roster)-1),backlog)
    leases=list(conn.execute("SELECT * FROM finalization_dispatch ORDER BY expires_at,archive_id"))
    # Never evict another live assignment just because the queue shrank.
    mine=next((x for x in leases if x["actor_id"]==actor),None)
    if mine and mine["archive_id"] in unresolved:
        return None
    if handoff_only and mine and not available[mine["archive_id"]][0].get("handoff"):
        return None
    if existing_only and not mine:
        return None
    # A held lease blocks duplicate grants, not unrelated capacity or family quotas.
    reserved=leases
    leases=[x for x in reserved if x["archive_id"] not in unresolved]
    if not mine and len(leases)<cap:
        occupied={x["archive_id"] for x in reserved}
        from .worker_identity import family_of
        busy={x["actor_id"] for x in reserved}
        # Prioritize an eligible second family over discretionary research,
        # without preempting existing leases or bypassing the capacity cap.
        urgent=next(([item] for item in tasks if item[0].get("handoff") and actor in item[1]
                     and item[0]["archive_id"] not in occupied and retrievable(item[0])),[])
        # Use a second free slot for a same-rank single-reviewer handoff.
        # Preserve FIFO once the first archive has aged one lease interval.
        if urgent and cap-len(leases)>=2 and urgent[0][1]-busy-{actor}:
            first=urgent[0]
            alternative=next((pair for pair in tasks if pair[0].get("handoff")
                and pair[1]-busy=={actor} and pair[0]["archive_id"] not in occupied
                and rank(pair)==rank(first)),None)
            if alternative and conn.execute("""SELECT 1 FROM research_archives
                    WHERE archive_id=? AND created_at>? AND created_at<=?""",
                    (first[0]["archive_id"],(at-timedelta(minutes=20)).isoformat(),at.isoformat())).fetchone():
                if retrievable(alternative[0]):
                    urgent=[alternative]
        if handoff_only and not urgent:
            coverage.trace(svc, "deferred_busy_or_stale", actor)
            return None
        # Calculate willing workers once, before reserving family slots.
        # Otherwise a free worker can reserve the last slot for an author
        # who in turn expects that same worker to perform the job.
        preferred=frozenset()
        # An author with a free delegate can also be waiting for a new agenda.
        # Only the broader research preference needs a live return topic.
        if not urgent:
            from . import research_priority
            preferred=research_priority.preferred_ids()
            peers=roster-preferred
            for task,eligible in tasks:
                if task["archive_id"] in occupied or not (eligible & (peers-busy)):
                    continue
                # Mirror proof_peers' two-worker preference. Even one
                # available delegate suffices for an author's own target.
                if return_topic and len(peers)>=2 and not (task["action"]=="FORMALIZE_OR_RETRY"
                                          and task.get("previous_attempt_count",0)>0):
                    eligible.difference_update(preferred)
                elif task["action"]=="FORMALIZE_OR_RETRY":
                    authors=by_archive[task["archive_id"]].get("source_authors",())
                    eligible.difference_update(preferred.intersection(authors))
        # At high load balance family slots symmetrically whenever eligible:
        # each family is guaranteed at least cap//2 slots; odd slots are first-come.
        # If a family has no eligible remaining work, use any available worker.
        min_quota=cap//2
        families=("gpt","neon")
        family=family_of(actor)
        if not urgent and cap>=3 and family in families:
            counts={f:sum(family_of(x["actor_id"])==f for x in leases) for f in families}
            other=next(f for f in families if f!=family)
            remaining=cap-len(leases)
            needed=max(0,min_quota-counts[other])
            if needed>=remaining:
                # Match distinct idle workers to distinct authoritatively
                # retrievable targets, never advisory-only targets.
                edges=[]
                matches={}
                def match(i,seen):
                    for worker in edges[i]-seen:
                        seen.add(worker)
                        if worker not in matches or match(matches[worker],seen):
                            matches[worker]=i
                            return True
                    return False
                # The question is existential. Stop only after finding
                # enough distinct, fully revalidated targets. A negative
                # answer still exhausts every feasible edge.
                for task,eligible in tasks:
                    idle={x for x in eligible-busy if family_of(x)==other}
                    if idle and task["archive_id"] not in occupied and retrievable(task):
                        edges.append(idle)
                        match(len(edges)-1,set())
                        if len(matches)>=remaining: return None
        ordered=urgent or tasks
        # Under sustained audit backlog, allocate at least one slot to that
        # stage if an eligible auditor exists. Do not preempt live leases.
        if not urgent and cap>=3 and sum(t["action"]=="LANE_REAUDIT" for t,_ in tasks)>=10:
            if not any(available[x["archive_id"]][0]["action"]=="LANE_REAUDIT" for x in leases):
                if any(t["action"]=="LANE_REAUDIT" and actor in e and t["archive_id"] not in occupied and retrievable(t) for t,e in tasks):
                    ordered=sorted(tasks,key=lambda item:item[0]["action"]!="LANE_REAUDIT")
                elif len(leases)>=cap-1 and any(t["action"]=="LANE_REAUDIT" and (e-busy) and t["archive_id"] not in occupied and retrievable(t) for t,e in tasks):
                    return None
        # Repeatedly unsuccessful routes should not monopolize work, but
        # neither should they starve forever behind newly arriving attempts.
        if ordered is tasks and cap>=4 and len(leases)>=cap-1:
            def retry(t): return t["action"]=="FORMALIZE_OR_RETRY" and t.get("previous_attempt_count",0)>0
            if not any(retry(available[x["archive_id"]][0]) for x in leases):
                ordered=sorted(tasks,key=lambda item:not retry(item[0]))
        # Prefer jobs that retain two reviewers within the same stage.
        # A sole remaining reviewer is never consumed by a new auto-lease.
        if not urgent and ordered is tasks:
            slots = [i for i,(t,e) in enumerate(ordered)
                     if actor in e and t["action"]=="FORMALIZE_OR_RETRY"]
            ordered = list(ordered)
            viable = sorted((ordered[i] for i in slots),
                            key=lambda item: impact(item[0],actor)["scarce"])
            for i,item in zip(slots,viable):
                ordered[i] = item
        for task,eligible in ordered:
            # Soft priority: protect proof time when an independent complementary
            # worker can take this task. Hard formalization retries and tasks
            # with no eligible idle peer remain available to the proof specialist.
            if not urgent and proof_peers and (eligible & set(proof_peers))-busy:
                if not (task["action"]=="FORMALIZE_OR_RETRY" and task.get("previous_attempt_count",0)>0):
                    continue
            if actor in eligible and task["archive_id"] not in occupied and retrievable(task):
                expiry=(at+timedelta(minutes=20)).isoformat()
                conn.execute("INSERT INTO finalization_dispatch VALUES (?,?,?,?,?)",(task["archive_id"],actor,_key(task),at.isoformat(),expiry))
                if (return_topic and task["action"]=="FORMALIZE_OR_RETRY"
                        and (actor in preferred or actor in by_archive[task["archive_id"]].get("source_authors",()))):
                    conn.execute("""INSERT INTO formalization_return VALUES(?,?,?,?)
                        ON CONFLICT(actor_id) DO UPDATE SET problem_id=excluded.problem_id,
                        archive_id=excluded.archive_id,assigned_at=excluded.assigned_at""",
                        (actor,return_topic,task["archive_id"],at.isoformat()))
                mine={"archive_id":task["archive_id"],"actor_id":actor,"expires_at":expiry}
                break
    if not mine:
        coverage.trace(svc, "capacity" if len(leases)>=cap else "no_match", actor)
        return None
    task=dict(available[mine["archive_id"]][0])
    for private in ("_excluded","_lane_authors","_lane_author","_lane_reviewer"):
        task.pop(private,None)
    coverage.trace(svc, "selected", actor, task, capacity=cap)
    instruction=_INSTRUCTIONS[task["action"]]
    if task.get("reverify"):
        instruction="No remaining independent reviewer for this binding. Confirm review_target.reverify, then request one fresh verification using this exact after_attempt_id. Never transfer votes."
    if task["action"]=="SEMANTIC_ALIGNMENT":
        instruction+=" Use the exact review_target evidence_id and binding_hash matching this assignment. Stop if changed."
    return {**task,"required_tools":_REQUIRED[task["action"]],"instruction":instruction+' Retrieve with get_finalization_target(archive_id="assigned", worker_handle=your existing handle) to avoid transcription errors. Verify exact returned hashes; never substitute another target. Call next_research_problem after a real attempt or stage completion. Lease expires automatically; it is not proof evidence.',
            "finalization_lease_expires_at":mine["expires_at"],"finalization_capacity":cap,"actionable_backlog":backlog}

def resume_topic(svc,conn,actor,at):
    """One-shot continuation. A return marker grants no work or proof authority."""
    from . import team
    marker=conn.execute("SELECT * FROM formalization_return WHERE actor_id=?",(actor,)).fetchone()
    if not marker:
        return None
    lease=conn.execute("SELECT * FROM finalization_dispatch WHERE actor_id=?",(actor,)).fetchone()
    same=lease and all(lease[k]==marker[k] for k in ("archive_id","assigned_at"))
    from . import v4_trials
    blocked=same and not v4_trials.active(conn) and _legacy_block(conn,lease)
    if same and lease["expires_at"]>at.isoformat() and not blocked:
        submitted=conn.execute("""SELECT 1 FROM formalization_attempts WHERE archive_id=?
            AND actor_id=? AND created_at>=? LIMIT 1""",(marker["archive_id"],actor,marker["assigned_at"])).fetchone()
        if not submitted:
            return None
        # A submitted attempt ends this authoring turn, including a fast
        # failed check. Normal verification recovery stays in the queue.
        conn.execute("DELETE FROM finalization_dispatch WHERE actor_id=? AND archive_id=? AND assigned_at=?",
                     (actor,marker["archive_id"],marker["assigned_at"]))
    elif same:
        # Retain cooldown on expiry and verified legacy obstacle reports.
        conn.execute("DELETE FROM finalization_dispatch WHERE actor_id=?",(actor,))
        conn.execute("""INSERT INTO finalization_deferrals VALUES(?,?,?,?)
            ON CONFLICT DO UPDATE SET until_at=max(until_at,excluded.until_at)""",
            (lease["archive_id"],actor,lease["task_key"],(at+timedelta(minutes=10)).isoformat()))
    # Revalidate with the team dispatcher. A required preflight is a
    # prerequisite, not the return itself. Keep the marker until research.
    task=None
    if (not lease or same) and team.focus(conn)==marker["problem_id"]:
        current=team.dispatch(svc,conn,actor,at)
        if current and current.get("problem_id")==marker["problem_id"]:
            if current["action"]=="PREFLIGHT":
                return current
            if current["action"]=="RESEARCH":
                task=current
    conn.execute("DELETE FROM formalization_return WHERE actor_id=?",(actor,))
    return task


def pending_reconsideration(conn,pid,at):
    row=conn.execute("SELECT * FROM closure_reconsiderations WHERE problem_id=? ORDER BY opened_at DESC LIMIT 1",(pid,)).fetchone()
    if not row or row["deadline"]<=at.isoformat(): return None
    if conn.execute("""SELECT 1 FROM strategy_outcomes s JOIN artifacts a ON a.artifact_id=s.artifact_id
        WHERE s.problem_id=? AND s.actor_id=? AND s.created_at>=? AND s.artifact_hash=a.content_hash
        AND (?!='DISSENT' OR a.created_at>=?) LIMIT 1""",
        (pid,row["actor_id"],row["opened_at"],row["reason"],row["opened_at"])).fetchone(): return None
    return dict(row)

def reconsider_before_archive(conn,r,votes,at):
    """One bounded opportunity per exact archive, not a minority veto forever."""
    basis=r["archive_id"] or "NO_ARCHIVE"
    if conn.execute("SELECT 1 FROM closure_reconsiderations WHERE problem_id=? AND basis_key=?",(r["problem_id"],basis)).fetchone(): return None
    dissent=[v for v in votes if v["vote"]=="CONTINUE"]
    documented=conn.execute("SELECT 1 FROM strategy_outcomes WHERE problem_id=? LIMIT 1",(r["problem_id"],)).fetchone()
    if not dissent and documented: return None
    # Dissenting researcher gets the opportunity to actually test their own route.
    # If no structured outcome exists, ask one voter to document exploration instead.
    candidates=dissent or [v for v in votes if v["vote"]=="ARCHIVE"]
    # Rotate over family-neutral suffix ordering, preferring workers who have
    # carried fewer previous reconsiderations; no fixed GPT/Neon assignment.
    counts={row["actor_id"]:row["n"] for row in conn.execute("SELECT actor_id,count(*) n FROM closure_reconsiderations GROUP BY actor_id")}
    who=min(candidates,key=lambda v:(counts.get(v["actor_id"],0),v["created_at"],v["actor_id"].split("-",1)[-1]))
    reason="DISSENT" if dissent else "MISSING_STRATEGY_RECORD"
    route=json.loads(who["reason_json"])
    conn.execute("INSERT INTO closure_reconsiderations VALUES (?,?,?,?,?,?,?,?)",
                 (r["round_id"],r["problem_id"],basis,who["actor_id"],canonical_json(route),reason,at.isoformat(),(at+timedelta(minutes=20)).isoformat()))
    return reason

def closure_assignment(conn,pid,actor,at):
    p=conn.execute("SELECT solved_claim_id FROM problems WHERE problem_id=?",(pid,)).fetchone()
    latest=conn.execute("SELECT round_id,decision FROM research_rounds WHERE problem_id=? ORDER BY round_no DESC LIMIT 1",(pid,)).fetchone()
    if not p or p["solved_claim_id"] or not latest or latest["decision"]!="TIE_CONTINUE":return None
    row=pending_reconsideration(conn,pid,at)
    if row and row["round_id"]!=latest["round_id"]: return None
    if not row:
        # An expired or documented opportunity is not automatic closure; obtain
        # a new vote. Only the current round may trigger the fresh ballot.
        from . import team
        from .worker_identity import family_of
        ready=conn.execute("""SELECT c.* FROM closure_reconsiderations c JOIN research_rounds r ON r.round_id=c.round_id
          WHERE c.problem_id=? AND r.round_no=(SELECT max(round_no) FROM research_rounds WHERE problem_id=?)""",(pid,pid)).fetchone()
        roster=team.active(conn,at) if ready else []
        if ready and actor in roster and len({family_of(x) for x in roster})>=2:
            return {"action":"CLOSURE_REVIEW_READY","problem_id":pid,"round_id":ready["round_id"],"required_tools":["request_team_review"],
                    "instruction":"The bounded reconsideration was documented or its deadline passed. Inspect the actual result or missing attempt, then request_team_review for a fresh independent vote. Expiry alone is not closure or mathematical evidence."}
        return None
    if row["actor_id"]!=actor:return None
    conn.execute("DELETE FROM finalization_dispatch WHERE actor_id=?",(actor,))
    return {"action":"CLOSURE_RECONSIDERATION","problem_id":pid,"round_id":row["round_id"],
            "route":json.loads(row["route_json"]),"reason":row["reason"],"deadline":row["deadline"],
            "required_tools":["commit_result","record_strategy_outcome","request_team_review"],
            "instruction":"Before reconsidering closure, test the concrete distinct route if dissenting, or document the actual explored routes and remaining obstacles if missing provenance. Use real artifact-backed findings; a timeout is not impossibility. Do not repeat futile attempts or fabricate outcomes. Record_strategy_outcome, then request_team_review for a fresh independent vote. The opportunity is bounded; no automatic proof or closure follows."}
