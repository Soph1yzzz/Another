"""Finalization is a derived, fail-closed gate, separate from exploration."""
import json
import re
import uuid
from .trust_provenance import MAX_DEPENDENCY_DEPTH
from .db import canonical_json, sha256_text, utc_now
from .models import ConflictError, NotFoundError, PermissionBoundaryError, CertificationError
from . import semantic_quorum
from . import research_cycle, novelty, adversarial, attachments
from .trusted_profile import current_profile
from . import finalization_reads as _finalization_reads, snapshot_reads

AUDIT_CHECKS = ("original_problem", "scope_quantifiers", "proof_gaps", "dependency_validity", "lane_findings", "counterexample_search")
ALIGNMENT_CHECKS = ("original_problem", "candidate_to_formal", "quantifiers", "hypotheses", "definitions", "scope_and_conclusion", "counterexample_or_vacuity")
SCHEMA = """
CREATE TABLE IF NOT EXISTS final_lane_audits (
 audit_id TEXT PRIMARY KEY, archive_id TEXT NOT NULL REFERENCES research_archives(archive_id),
 target_hash TEXT NOT NULL, review_hash TEXT NOT NULL, actor_id TEXT NOT NULL REFERENCES actors(actor_id),
 verdict TEXT NOT NULL CHECK(verdict IN ('PASS','REJECT')), checks_json TEXT NOT NULL, created_at TEXT NOT NULL,
 UNIQUE(archive_id,target_hash,review_hash,actor_id)
);
CREATE TABLE IF NOT EXISTS formalization_attempts (
 attempt_id TEXT PRIMARY KEY, archive_id TEXT NOT NULL REFERENCES research_archives(archive_id),
 source_hash TEXT NOT NULL, audit_id TEXT NOT NULL REFERENCES final_lane_audits(audit_id),
 formal_claim_id TEXT NOT NULL REFERENCES claims(claim_id), formal_artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id),
 formal_hash TEXT NOT NULL, actor_id TEXT NOT NULL REFERENCES actors(actor_id), created_at TEXT NOT NULL,
 UNIQUE(archive_id,source_hash,formal_hash)
);
CREATE INDEX IF NOT EXISTS idx_formalization_archive_order ON formalization_attempts(archive_id,created_at,attempt_id);
CREATE INDEX IF NOT EXISTS idx_formalization_target_order ON formalization_attempts(formal_claim_id,formal_artifact_id,attempt_id);
CREATE TABLE IF NOT EXISTS formal_alignment_reviews (
 alignment_id TEXT PRIMARY KEY, attempt_id TEXT NOT NULL REFERENCES formalization_attempts(attempt_id),
 evidence_id TEXT NOT NULL REFERENCES verification_evidence(evidence_id), binding_hash TEXT NOT NULL,
 actor_id TEXT NOT NULL REFERENCES actors(actor_id), verdict TEXT NOT NULL CHECK(verdict IN ('PASS','REJECT')),
 checks_json TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE(attempt_id,evidence_id,actor_id)
);
CREATE TABLE IF NOT EXISTS final_publication_approvals (
 problem_id TEXT PRIMARY KEY REFERENCES problems(problem_id), attempt_id TEXT NOT NULL REFERENCES formalization_attempts(attempt_id),
 binding_hash TEXT NOT NULL, actor_id TEXT NOT NULL REFERENCES actors(actor_id), created_at TEXT NOT NULL,
 world_first INTEGER NOT NULL DEFAULT 0 CHECK(world_first IN (0,1))
);
"""

def _one(conn, sql, args):
    row=snapshot_reads.row(conn, sql, args)
    if row is None: raise NotFoundError("Finalization target not found")
    return dict(row)

def _authors(conn,t):
    from .trust_provenance import authors
    return authors(conn,t["claim"]["claim_id"],t["claim"]["version"],t["artifact"]["artifact_id"])

def _require_human_clear(conn,cid):
    row=_one(conn,"SELECT alignment_status,alignment_certified_by FROM claims WHERE claim_id=?",(cid,))
    if row["alignment_certified_by"] and row["alignment_status"]!="SUFFICIENT":
        raise ConflictError("Human alignment rejected or withdrawn")

def _content_key(conn,artifact_id):
    # Negative reviews follow the exact revision and bytes across re-packaging.
    # Positive reviews, jobs and evidence still require original IDs and hashes.
    a=_one(conn,"SELECT claim_id,claim_version,content_hash,metadata_json FROM artifacts WHERE artifact_id=?",(artifact_id,))
    manifest=json.loads(a["metadata_json"]).get("attachments_v1",[])
    return (a["claim_id"],a["claim_version"],a["content_hash"],
            tuple(sorted((m["sha256"],m["size_bytes"]) for m in manifest)))

def _rejected_pair(conn,a,x):
    rows=conn.execute("""SELECT s.artifact_id,b.formal_artifact_id FROM formal_alignment_reviews r
        JOIN formalization_attempts b ON b.attempt_id=r.attempt_id
        JOIN research_archives s ON s.archive_id=b.archive_id
        WHERE r.verdict='REJECT' AND s.claim_id=? AND b.formal_claim_id=?""",
        (a["claim_id"],x["formal_claim_id"]))
    for row in rows:
        if (_content_key(conn,row[0])==_content_key(conn,a["artifact_id"]) and
                _content_key(conn,row[1])==_content_key(conn,x["formal_artifact_id"])):
            return True
    return False

def _lane_negative(conn,cid,artifact_id,archive_id=None):
    for row in conn.execute("""SELECT artifact_id FROM lane_reviews WHERE claim_id=? AND verdict='MISALIGNED'
            UNION ALL SELECT a.artifact_id FROM research_archives a JOIN final_lane_audits r USING(archive_id)
            WHERE a.claim_id=? AND r.verdict='REJECT' AND a.archive_id!=?""",(cid,cid,archive_id or "")):
        if _content_key(conn,row[0])==_content_key(conn,artifact_id):
            return True
    return False

def _source(svc,conn,archive_id,*,full_attachments=True,budget=None,pin_stats=None):
    a=_one(conn, """SELECT archive_id,status,problem_id,claim_id,artifact_id,target_hash,review_id
        FROM research_archives INDEXED BY idx_archive_source_refs WHERE archive_id=?""", (archive_id,))
    if a["status"]!="ARCHIVED_CANDIDATE_NOT_CERTIFIED": raise ConflictError("Not a proof candidate archive")
    _require_human_clear(conn,a["claim_id"])
    t,h=research_cycle._target(svc,conn,a["claim_id"],a["artifact_id"],full_attachments=full_attachments,budget=budget,pin_stats=pin_stats)
    if h!=a["target_hash"]: raise ConflictError("Source archive is stale; fresh Lane required")
    adversarial.require_candidate(t,"PROOF_CANDIDATE")
    r=_one(conn,"SELECT * FROM lane_reviews WHERE review_id=?",(a["review_id"],))
    authors=_authors(conn,t)
    if r["target_hash"]!=h or r["verdict"]!="ALIGNED" or r["reviewer_actor_id"] in authors:
        raise ConflictError("Invalid Lane review")
    if _lane_negative(conn,a["claim_id"],a["artifact_id"],archive_id):
        raise ConflictError("Conflicting Lane review; revise")
    return a,t,h,r,authors,sha256_text(canonical_json(r))

def _checks(values,keys,verdict):
    if verdict not in ("PASS","REJECT"):
        raise ValueError("verdict must be PASS or REJECT")
    if not isinstance(values,dict):
        raise ValueError("checks must be an object mapping exact check names to nonempty written findings")
    missing=set(keys)-set(values)
    extra=set(values)-set(keys)
    if missing or extra:
        raise ValueError("checks keys mismatch: missing="+", ".join(sorted(missing))+"; unexpected="+", ".join(sorted(extra))+". Copy exact audit_checks/alignment_checks from get_finalization_target.")
    for key,value in values.items():
        if not isinstance(value,str) or not value.strip() or len(value)>16000:
            raise ValueError("checks."+key+" must be a nonblank string of at most 16000 characters; verdict is a separate top-level field")

def _audits(conn,a,h,rh,authors,r):
    rows=[dict(x) for x in snapshot_reads.rows(conn,"SELECT * FROM final_lane_audits WHERE archive_id=? AND target_hash=? AND review_hash=? ORDER BY created_at,audit_id",(a["archive_id"],h,rh))]
    return [x for x in rows if x["actor_id"] not in authors|{r["reviewer_actor_id"]}]

def _mixed_review(r, auditor):
    from .worker_identity import family_of
    families={family_of(k) for k in (r["author_actor_id"],r["reviewer_actor_id"],auditor)}
    return None not in families and len(families)>=2

def _passed_audit(conn,a,h,rh,authors,r):
    rows=_audits(conn,a,h,rh,authors,r)
    if any(x["verdict"]=="REJECT" for x in rows): raise ConflictError("Lane audit rejected; revise source")
    return next((x for x in rows if x["verdict"]=="PASS" and _mixed_review(r,x["actor_id"])),None)

def _event(svc,conn,a,kind,id,actor,session,payload):
    svc.db.record_event(conn,problem_id=a["problem_id"],entity_type="finalization",entity_id=id,event_type=kind,payload=payload,actor_id=actor,session_id=session)

def record_lane_audit(svc,*,archive_id,expected_target_hash,expected_review_hash,verdict,checks,actor_id,session_id):
    with svc.db.write_tx() as conn:
        a,t,h,r,authors,rh=_source(svc,conn,archive_id)
        _checks(checks,AUDIT_CHECKS+(adversarial.AUDIT_CHECKS if "adversarial_audit" in t else ()),verdict)
        if (h,rh)!=(expected_target_hash,expected_review_hash): raise ConflictError("Stale audit target")
        if actor_id in authors|{r["reviewer_actor_id"]}: raise PermissionBoundaryError("Audit requires a third independent researcher")
        if verdict=="PASS" and not _mixed_review(r,actor_id): raise PermissionBoundaryError("Positive final Lane audit requires both model families across revision author, reviewer and auditor")
        existing=conn.execute("SELECT audit_id,verdict,checks_json FROM final_lane_audits WHERE archive_id=? AND target_hash=? AND review_hash=? AND actor_id=?",(archive_id,h,rh,actor_id)).fetchone()
        if existing:
            if (existing["verdict"],existing["checks_json"])!=(verdict,canonical_json(checks)): raise ConflictError("Lane audit is immutable")
            return {"audit_id":existing["audit_id"],"verdict":verdict,"next_action":"next_research_problem"}
        aid="audit_"+uuid.uuid4().hex
        conn.execute("INSERT INTO final_lane_audits VALUES (?,?,?,?,?,?,?,?)",(aid,archive_id,h,rh,actor_id,verdict,canonical_json(checks),utc_now()))
        _event(svc,conn,a,"FINAL_LANE_AUDIT",aid,actor_id,session_id,{"verdict":verdict,"target_hash":h})
        _revoke_all_invalid(svc,conn,a["problem_id"])
        return {"audit_id":aid,"verdict":verdict,"next_action":"next_research_problem"}

def _require_result_kind(t,f):
    expected=t["claim"]["math_result_kind"]
    actual=f["claim"]["math_result_kind"]
    if expected not in ("PROOF_CANDIDATE","COUNTEREXAMPLE_CANDIDATE") or actual!=expected:
        raise ConflictError("Formalization requires matching unconditional proof or counterexample candidate")
    if "adversarial_audit" in t and t["adversarial_audit"]["finding"]["classification"]=="THEOREM_COUNTEREXAMPLE" and actual!="COUNTEREXAMPLE_CANDIDATE":
        raise ConflictError("Formal refutation must be a counterexample candidate")

def submit_formalization(svc,*,archive_id,expected_target_hash,formal_claim_id,formal_artifact_id,expected_formal_hash,actor_id,session_id,trial_ref=None):
    from . import v4_trials
    from .v4_composition import _formal_target
    with svc.db.write_tx() as conn:
        a,t,h,r,authors,rh=_source(svc,conn,archive_id)
        audit=_passed_audit(conn,a,h,rh,authors,r)
        if h!=expected_target_hash or audit is None: raise ConflictError("Current positive Lane audit required")
        f,fh=research_cycle._target(svc,conn,formal_claim_id,formal_artifact_id)
        if fh!=expected_formal_hash or f["problem"]["problem_id"]!=a["problem_id"]: raise ConflictError("Formal target stale or different problem")
        if not f["claim"]["formal_statement"].strip() or f["artifact"]["kind"]!="lean_proof": raise ConflictError("Exact formal statement and lean_proof artifact required")
        _require_result_kind(t,f)
        if actor_id not in {f["author_actor_id"],f["artifact"]["actor_id"]}: raise PermissionBoundaryError("Formalization must be submitted by a current author")
        if trial_ref is not None and not v4_trials.active(conn):
            raise ConflictError("v4 not migrated")
        old=conn.execute("SELECT attempt_id FROM formalization_attempts WHERE archive_id=? AND source_hash=? AND formal_hash=?",(archive_id,h,fh)).fetchone()
        if old:
            status=_evaluate(svc,conn,old["attempt_id"])
            if status["status"]=="WAITING_SOURCE_DEPENDENCY_CERTIFICATION":
                return {**status,"next_action":"get_finalization_target","archive_id":archive_id}
            if status.get("binding_error"):
                return {**status,"next_action":"get_finalization_target","archive_id":archive_id}
            resp={"attempt_id":old["attempt_id"],"next_action":"request_verification","after_attempt_id":old["attempt_id"],"next_verification_ref":{"problem_id":a["problem_id"],"claim_id":formal_claim_id,"artifact_id":formal_artifact_id,"after_attempt_id":old["attempt_id"]}}
            if trial_ref is not None:
                # Never hijack an existing unique attempt onto a different trial.
                trow=v4_trials.exact(conn,actor_id,trial_ref,history=True)
                owner=v4_trials.owner_trial_id(conn,"attempt",old["attempt_id"])
                if owner is not None and owner!=trow["trial_id"]:
                    raise ConflictError("Existing formalization attempt belongs to another trial")
                if owner==trow["trial_id"]:
                    resp["trial_ref"]=v4_trials.ref_of(trow)
            return resp
        if v4_trials.active(conn):
            try:
                _formal_target(f["claim"]["formal_statement"])
            except ValueError as e:
                raise ConflictError("Exact formal submission requires a named theorem or lemma declaration; revise the claim and artifact before submitting.") from e
        if any(_stale_source_pins(conn,t["dependency_snapshot"])):
            raise ConflictError("Source pin is stale. Rebuild the source with current pins and fresh reviews before submitting.")
        id="formal_"+uuid.uuid4().hex
        conn.execute("INSERT INTO formalization_attempts VALUES (?,?,?,?,?,?,?,?,?)",(id,archive_id,h,audit["audit_id"],formal_claim_id,formal_artifact_id,fh,actor_id,utc_now()))
        _event(svc,conn,a,"FORMALIZATION_SUBMITTED",id,actor_id,session_id,{"formal_hash":fh,"source_hash":h})
        resp={"attempt_id":id,"next_action":"request_verification","after_attempt_id":id,"next_verification_ref":{"problem_id":a["problem_id"],"claim_id":formal_claim_id,"artifact_id":formal_artifact_id,"after_attempt_id":id}}
        if trial_ref is not None:
            resp["trial_ref"]=v4_trials.link_ref(conn,actor_id,trial_ref,"attempt",id)
        return resp

MAX_TRUST_WORK=50000

class _TrustLimit(ConflictError):
    pass

class _Evaluation(dict):
    """One read evaluation only. Never reuse across calls, writes or connections."""
    max_depth=MAX_DEPENDENCY_DEPTH

    def __init__(self):
        super().__init__()
        self.semantic={}
        self.remaining=MAX_TRUST_WORK

    def add_candidate(self,n=1):
        self.remaining-=n
        if self.remaining<0:
            raise _TrustLimit("Trust evaluation work limit exceeded")

    add_signature=add_candidate
    def add_bytes(self,n):
        self.add_candidate(1+n//4096)

def _scope(cache):
    return cache if isinstance(cache,_Evaluation) else _Evaluation()

def _run_steps(first):
    """Drive depth-first trust checks without nesting Python calls.

    Each frame yields one child check. Send the result or propagate a source
    error to the enclosing archive handler. A spent budget always aborts.
    """
    stack = [first]
    value = error = None
    while stack:
        try:
            child = stack[-1].send(value) if error is None else stack[-1].throw(error)
        except StopIteration as done:
            stack.pop()
            value, error = done.value, None
        except _TrustLimit:
            raise
        except (ConflictError, NotFoundError, ValueError) as exc:
            stack.pop()
            if not stack:
                raise
            value, error = None, exc
        else:
            stack.append(child)
            value = error = None
    return value


def _trusted(svc,conn,claim_id,artifact_id=None,seen=None,cache=None,*,budget=None):
    if budget is None:
        budget = _scope(cache)
    if cache is None:
        cache = {}
    active = set(seen or ())
    return _run_steps(_proof_steps(svc, conn, claim_id, artifact_id, active, cache, budget, seen is None))


def _proof_steps(svc, conn, claim_id, artifact_id, active, cache, budget, root=False):
    key = (claim_id, artifact_id)
    if claim_id in active:
        return []
    if isinstance(budget, _Evaluation): budget.add_candidate()
    if key in cache:
        return cache[key]
    c=_one(conn,"SELECT * FROM claims WHERE claim_id=?",(claim_id,))
    if c["formal_status"]!="FORMAL_VERIFIED":
        cache[key]=[]
        return []
    deps=svc._dependency_snapshot(conn,claim_id,c["problem_id"],budget=budget)
    active.add(claim_id)
    try:
        for dep in deps:
            if not (yield _proof_steps(svc, conn, dep, None, active, cache, budget)):
                if root: cache[key]=[]
                return []
    finally:
        active.remove(claim_id)
    rows=conn.execute("SELECT * FROM verification_evidence WHERE claim_id=? AND claim_version=? ORDER BY created_at DESC",(claim_id,c["version"]))
    result=[]
    for e in rows:
        if budget is not None:budget.add_candidate()
        if (artifact_id is None or e["artifact_id"]==artifact_id) and e["policy_version"]==4 and svc._format_evidence(dict(e),conn,budget=budget)["effective_verdict"]=="FORMAL_VERIFIED" and not json.loads(e["unauthorized_axioms_json"]) and current_profile(e["toolchain_version"]):
            result.append(dict(e))
    # A successful proof of the dependency DAG is independent of its caller.
    # Never cache context-dependent failures or cycles.
    if isinstance(budget, _Evaluation): budget.add_candidate(0)
    if result or root: cache[key]=result
    return result

def _semantic_trusted(svc,conn,cid,expected,*,seen=frozenset(),trusted_cache=None):
    return _semantic_state(svc,conn,cid,expected,seen,_scope(trusted_cache))["state"]=="TRUSTED"

def _semantic_state(svc,conn,cid,expected,seen,work):
    return _run_steps(_semantic_steps(svc, conn, cid, expected, set(seen), work))


def _semantic_steps(svc, conn, cid, expected, active, work):
    key = (cid, expected["version"], expected["hash"])
    work.add_candidate()
    if key in active:
        raise _TrustLimit("Cyclic semantic dependency")
    if key not in work.semantic:
        active.add(key)
        try:
            work.semantic[key] = yield from _resolve_source(svc, conn, cid, expected, active, work)
        finally:
            active.remove(key)
    return work.semantic[key]


def _resolve_source(svc,conn,cid,expected,seen,work):
    c=_one(conn,"SELECT version,content_hash,problem_id FROM claims WHERE claim_id=?",(cid,))
    def state(code,reason,archive=None):
        repair={"PENDING":"Follow the dependency review or verification queue",
                "STALE":"Rebuild the source with current explicit pins and fresh independent reviews",
                "REJECTED":"Address the objection in a revised source or formal mapping and obtain fresh independent reviews",
                "NO_SOURCE":"Provide a complete source artifact, independent Lane review and source archive",
                "TRUSTED":"None"}[code]
        return {"claim_id":cid,"version":expected["version"],"hash":expected["hash"],
                "state":code,"reason":reason,"repair":repair,"archive_id":archive,"problem_id":c["problem_id"]}
    if (c["version"],c["content_hash"])!=(expected["version"],expected["hash"]):
        return state("STALE","Source pin is no longer current")
    try: _require_human_clear(conn,cid)
    except ConflictError as e: return state("REJECTED",str(e))
    rows=conn.execute("""SELECT a.archive_id FROM research_archives a
      JOIN artifacts ar ON ar.artifact_id=a.artifact_id
      WHERE a.claim_id=? AND ar.claim_id=? AND ar.claim_version=?
      AND a.status='ARCHIVED_CANDIDATE_NOT_CERTIFIED' ORDER BY a.archive_id""",(cid,cid,c["version"]))
    best=None
    legacy=None
    for row in rows:
        aid=row[0]
        work.add_candidate()
        try:
            source=_source(svc,conn,aid,budget=work)
            a,t,h,r,authors,rh=source
            if not _passed_audit(conn,a,h,rh,authors,r):
                candidate=state("PENDING","Waiting for independent Lane audit",aid)
            else:
                candidate=state("PENDING","Waiting for formalization",aid)
                outcomes=[]
                for x in conn.execute("SELECT attempt_id FROM formalization_attempts WHERE archive_id=? ORDER BY attempt_id",(aid,)):
                    try:
                        prepared = yield from _attempt_steps(svc,conn,x[0],source_prepared=source,trusted_cache=work,semantic_seen=seen)
                        if prepared[4]:
                            result=_evaluate(svc,conn,x[0],prepared=prepared,trusted_cache=work)
                            if result["status"]=="FORMALLY_CERTIFIED":
                                if result["dual_ready"]:
                                    return state("TRUSTED","Current source certification",aid)
                                legacy = dict(state("TRUSTED","Existing certificate; cross-family review pending",aid),
                                              requires_alignment=result.get("requires_alignment") or [aid])
                                continue
                            outcomes.append(state("PENDING","Waiting for semantic review",aid))
                        else:
                            outcomes.append(state("PENDING","Waiting for proof or downstream source certification",aid))
                    except _TrustLimit: raise
                    except (ConflictError,NotFoundError,ValueError) as e:
                        outcomes.append(_source_error(state,e,aid))
                if outcomes:
                    candidate=next((s for s in outcomes if s["state"]=="PENDING"),outcomes[0])
        except _TrustLimit: raise
        except (ConflictError,NotFoundError,ValueError) as e:
            candidate=_source_error(state,e,aid)
        if best is None or candidate["state"]=="PENDING": best=candidate
    if legacy is not None: return legacy
    if best is not None: return best
    # No archive at this revision. Only an exact signed formal result can
    # stand alone. A Lane objection vetoes semantic use, never kernel import.
    signed=_trusted(svc,conn,cid,cache=work)
    damaged=False
    for e in signed:
        # Kernel evidence does not attest to the source attachments. Check
        # each candidate independently before using it as a semantic witness.
        artifact=conn.execute("""SELECT * FROM artifacts WHERE artifact_id=? AND claim_id=?
            AND claim_version=? AND content_hash=? AND problem_id=?""",
            (e["artifact_id"],cid,c["version"],e["artifact_hash"],c["problem_id"])).fetchone()
        try:
            if artifact is None: raise ConflictError("Direct source artifact mismatch")
            attachments.checked_rows(conn,artifact)
        except (ConflictError,ValueError,KeyError,TypeError,AttributeError):
            damaged=True
            continue
        if not _lane_negative(conn,cid,e["artifact_id"]):
            return state("TRUSTED","Direct signed proof")
    if damaged: return state("STALE","Direct source artifact or attachment integrity check failed")
    if signed: return state("REJECTED","Direct proof has a negative Lane review")
    if conn.execute("""SELECT 1 FROM verification_jobs WHERE claim_id=? AND claim_version=?
            AND claim_hash=? AND status IN ('QUEUED','RUNNING')""",(cid,c["version"],c["content_hash"])).fetchone():
        return state("PENDING","Current source verification in progress")
    return state("NO_SOURCE","No current proof archive or signed proof")

def _source_error(state,e,aid):
    rejected=any(word in str(e).lower() for word in ("reject","conflicting lane"))
    return state("REJECTED" if rejected else "STALE",str(e),aid)

def _ordered_evidence(svc,conn,x,trusted_cache):
    from . import v4_trials,v4_order
    ev=_trusted(svc,conn,x["formal_claim_id"],x["formal_artifact_id"],cache=trusted_cache)
    if v4_trials.active(conn):
        return [e for e in ev if v4_order.matches(svc,conn,x,_one(conn,"SELECT * FROM verification_jobs WHERE job_id=?",(e["job_id"],)))]
    return [e for e in ev if _one(conn,"SELECT created_at FROM verification_jobs WHERE job_id=?",(e["job_id"],))["created_at"]>=x["created_at"]]

def _stale_source_pins(conn,pins):
    for cid,pin in pins.items():
        dep=_one(conn,"SELECT version,content_hash FROM claims WHERE claim_id=?",(cid,))
        if (dep["version"],dep["content_hash"])!=(pin["version"],pin["hash"]):
            yield cid,pin

def _attempt(svc,conn,attempt_id,*,full_attachments=True,source_prepared=None,trusted_cache=None,check_order=True,semantic_seen=frozenset()):
    return _run_steps(_attempt_steps(svc,conn,attempt_id,full_attachments=full_attachments,
                                     source_prepared=source_prepared,trusted_cache=_scope(trusted_cache),
                                     check_order=check_order,semantic_seen=set(semantic_seen)))


def _attempt_steps(svc,conn,attempt_id,*,source_prepared,trusted_cache,semantic_seen,full_attachments=True,check_order=True):
    trusted_cache.add_candidate()
    x=_one(conn,"SELECT * FROM formalization_attempts WHERE attempt_id=?",(attempt_id,))
    a,t,h,r,authors,rh=source_prepared if source_prepared is not None else _source(svc,conn,x["archive_id"],full_attachments=full_attachments,budget=trusted_cache)
    if a["archive_id"]!=x["archive_id"]: raise ConflictError("Formalization source mismatch")
    audit=_passed_audit(conn,a,h,rh,authors,r)
    if not audit or x["source_hash"]!=h: raise ConflictError("Source audit is no longer valid")
    f,fh=research_cycle._target(svc,conn,x["formal_claim_id"],x["formal_artifact_id"],full_attachments=full_attachments,budget=trusted_cache)
    if x["formal_hash"]!=fh: raise ConflictError("Formalization stale")
    _require_result_kind(t,f)
    _require_human_clear(conn,x["formal_claim_id"])
    if _rejected_pair(conn,a,x):
        raise ConflictError("Semantic rejection requires a revised formal target")
    original_deps=t["dependency_snapshot"]
    # Gate order: exploratory Lean runs before the independent audit are useful
    # research evidence, but a final attempt requires a freshly queued job.
    evidence=_ordered_evidence(svc,conn,x,trusted_cache) if check_order else []
    if not check_order and any(_stale_source_pins(conn,original_deps)):
        raise ConflictError("Source dependency has changed")
    if evidence:
        # A prepared attempt with evidence has all source decisions cached.
        for d,pin in original_deps.items():
            dep = yield _semantic_steps(svc,conn,d,pin,semantic_seen,trusted_cache)
            if dep["state"] != "TRUSTED":
                evidence=[]
                break
    excluded=authors|_authors(conn,f)|{x["actor_id"]}
    trusted_cache.add_candidate(0)
    return x,a,t,f,evidence,excluded

def _binding(x,e):
    return sha256_text(canonical_json({"attempt":x,"evidence":e}))

def _evaluate(svc,conn,attempt_id,*,prepared=None,trusted_cache=None,semantic_seen=frozenset()):
    trusted_cache=_scope(trusted_cache)
    x,a,t,f,ev,excluded=prepared if prepared is not None else _attempt(svc,conn,attempt_id,trusted_cache=trusted_cache,semantic_seen=semantic_seen)
    if not ev:
        from . import v4_trials,v4_order
        if v4_trials.active(conn):job=v4_order.latest(svc,conn,x)
        else:
            job=conn.execute("SELECT job_id,status FROM verification_jobs WHERE claim_id=? AND artifact_id=? AND created_at>=? ORDER BY created_at DESC,job_id DESC LIMIT 1",(x["formal_claim_id"],x["formal_artifact_id"],x["created_at"])).fetchone()
        result = {"attempt_id":attempt_id,"status":"VERIFICATION_RETRY_REQUIRED" if job and job["status"] in ("DONE","STALE") else "WAITING_TRUSTED_VERIFICATION","job":dict(job) if job else None,"formal_claim_id":x["formal_claim_id"],"formal_artifact_id":x["formal_artifact_id"]}
        signed=_ordered_evidence(svc,conn,x,trusted_cache)
        # A stale pin already makes an unsigned v4 submission impossible to
        # queue. Do not wait on ordinary pending dependencies before Lean.
        pins=t["dependency_snapshot"]
        inspect=pins.items() if signed else _stale_source_pins(conn,pins)
        diagnostics=[_semantic_state(svc,conn,cid,pin,semantic_seen,trusted_cache)
                     for cid,pin in sorted(inspect)]
        blocked=[s for s in diagnostics if s["state"]!="TRUSTED"]
        if blocked:
            ids=[s["claim_id"] for s in blocked]
            result.update(status="WAITING_SOURCE_DEPENDENCY_CERTIFICATION",
                source_dependency_ids=ids,unverified_dependency_ids=ids,
                source_dependency_diagnostics=blocked,parent_proof_retained=bool(signed),
                parent_verification_required=not signed,
                reason="Source pin is stale. Rebuild the source with current pins and fresh reviews before requesting verification.")
            if signed:
                result.update(reason="Signed formal proof retained. Resolve source dependencies without resubmitting the parent.",
                    evidence_id=signed[0]["evidence_id"],last_verdict=signed[0]["verdict"])
            return result
        if not job and v4_trials.active(conn):
            # Dispatch must use the same immutable submission/declaration gates
            # as request_verification. Historical attempts may predate this
            # validation; preserve their evidence and schedule repair instead
            # of repeatedly leasing a verification which can never enqueue.
            try:
                result["target_declaration"]=v4_order.submission_declaration(conn,x,f["claim"]["formal_statement"])
            except ConflictError as e:
                result.update(status="VERIFICATION_RETRY_REQUIRED",binding_error=str(e),
                    reason="Exact formal submission is not enqueueable. Revise the formal target and submit a new attempt; do not retry this immutable attempt.")
                return result
        if job and job["status"]=="DONE":
            latest=conn.execute("SELECT verdict,log_excerpt,toolchain_version FROM verification_evidence WHERE job_id=? ORDER BY created_at DESC,evidence_id DESC LIMIT 1",(job["job_id"],)).fetchone()
            missing_source={cid for cid,pin in t["dependency_snapshot"].items()
                if not _semantic_trusted(svc,conn,cid,pin,seen=semantic_seen,trusted_cache=trusted_cache)}
            missing_formal={cid for cid in f["dependency_snapshot"] if not _trusted(svc,conn,cid,cache=trusted_cache)}
            missing=sorted(missing_source|missing_formal)
            if missing:
                result.update(reason="Trusted evidence cannot bind until all exact source/formal dependencies are trusted",unverified_dependency_ids=missing)
                pending=[]
                for cid in missing:
                    dep=conn.execute("""SELECT j.job_id,j.status FROM verification_jobs j JOIN claims c ON c.claim_id=j.claim_id
                        WHERE j.claim_id=? AND j.claim_version=c.version AND j.claim_hash=c.content_hash AND j.status IN ('QUEUED','RUNNING')
                        ORDER BY j.created_at DESC LIMIT 1""",(cid,)).fetchone()
                    if dep: pending.append({"claim_id":cid,**dict(dep)})
                dependency_failure = latest and (latest["verdict"]=="FORMAL_VERIFIED" or
                    (latest["verdict"]=="FAILED" and latest["toolchain_version"]=="policy-v2" and
                     re.match(r"^Module HubDep_[0-9a-f]{64} lacks current signed evidence for a declared exact dependency(?:\n|$)",latest["log_excerpt"])))
                if pending and dependency_failure:
                    result.update(status="WAITING_DEPENDENCY_VERIFICATION",pending_dependency_jobs=pending)
            if latest:
                result["last_verdict"]=latest["verdict"]
                log=latest["log_excerpt"]
                result["error_summary"]=log[:500]+("\n...\n"+log[-500:] if len(log)>1000 else log[500:])
        return result
    # Preserve the status of existing signed mappings while preventing a
    # single-family certificate from satisfying a new chain transitively.
    pending = set()
    for cid, pin in t["dependency_snapshot"].items():
        dep = _semantic_state(svc,conn,cid,pin,semantic_seen,trusted_cache)
        pending.update(dep.get("requires_alignment", ()))
    candidates=[]
    for e in ev:
        bh=_binding(x,e)
        reviews=[dict(r) for r in conn.execute("SELECT * FROM formal_alignment_reviews WHERE attempt_id=? AND evidence_id=? AND binding_hash=?",(attempt_id,e["evidence_id"],bh)) if r["actor_id"] not in excluded]
        missing, legacy = semantic_quorum.decision(conn, reviews)
        rejected = any(r["verdict"]=="REJECT" for r in reviews)
        ready = not (missing or pending or rejected)
        if rejected:
            status="ALIGNMENT_REJECTED"
        elif ready or legacy:
            status="FORMALLY_CERTIFIED"
        elif missing:
            status="WAITING_SEMANTIC_ALIGNMENT"
        else:
            status="WAITING_SOURCE_DEPENDENCY_CERTIFICATION"
        result = dict(attempt_id=attempt_id, status=status, binding_hash=bh,
                      alignment_since=min((r["created_at"] for r in reviews), default=e["created_at"]),
                      evidence_id=e["evidence_id"], formal_claim_id=x["formal_claim_id"],
                      formal_artifact_id=x["formal_artifact_id"], missing_families=missing,
                      alignment_policy="legacy" if legacy and not ready else "dual", dual_ready=ready, alignment_count=len(reviews))
        if pending:
            result["source_dependency_diagnostics"] = [
                dict(dep,state="PENDING",repair="Complete the missing independent family review.")
                for cid,pin in t["dependency_snapshot"].items()
                for dep in [_semantic_state(svc,conn,cid,pin,semantic_seen,trusted_cache)]
                if dep.get("requires_alignment")]
            result.update(requires_alignment=sorted(pending),parent_proof_retained=True,
                          parent_verification_required=False,
                          reason="Complete cross-family alignment on existing source certificates. Keep the signed parent.")
        if rejected:
            return result
        # Do not disclose a first review through the target or write receipt.
        if ready:
            result["alignment_reviews"]=reviews
        candidates.append(result)
    # An existing vote stays on its own signed evidence, even after another
    # verification finishes. Never combine votes across different bindings.
    return min(candidates, key=lambda v:(not v["dual_ready"],v["status"]!="FORMALLY_CERTIFIED",
                                         len(v["missing_families"])))

def record_formal_alignment(svc,*,attempt_id,evidence_id,expected_binding_hash,verdict,checks,actor_id,session_id):
    with svc.db.write_tx() as conn:
        existing=conn.execute("SELECT * FROM formal_alignment_reviews WHERE attempt_id=? AND evidence_id=? AND actor_id=?",(attempt_id,evidence_id,actor_id)).fetchone()
        if existing:
            if (existing["binding_hash"],existing["verdict"],existing["checks_json"])!=(expected_binding_hash,verdict,canonical_json(checks)): raise ConflictError("Formal alignment review is immutable")
            if verdict=="REJECT":
                return {"attempt_id":attempt_id,"evidence_id":evidence_id,"binding_hash":expected_binding_hash,"status":"ALIGNMENT_REJECTED"}
            return _evaluate(svc,conn,attempt_id)
        x,a,t,f,ev,excluded=_attempt(svc,conn,attempt_id)
        _checks(checks,ALIGNMENT_CHECKS+(adversarial.AUDIT_CHECKS if "adversarial_audit" in t else ()),verdict)
        if actor_id in excluded or not semantic_quorum.reviewer_family(actor_id): raise PermissionBoundaryError("Independent semantic reviewer required")
        e=next((e for e in ev if e["evidence_id"]==evidence_id),None)
        if e is None or _binding(x,e)!=expected_binding_hash: raise ConflictError("Stale or unsigned formal evidence")
        id="align_"+uuid.uuid4().hex
        conn.execute("INSERT INTO formal_alignment_reviews VALUES (?,?,?,?,?,?,?,?)",(id,attempt_id,evidence_id,expected_binding_hash,actor_id,verdict,canonical_json(checks),utc_now()))
        _event(svc,conn,a,"FORMAL_ALIGNMENT_REVIEWED",id,actor_id,session_id,{"verdict":verdict,"binding_hash":expected_binding_hash})
        _revoke_all_invalid(svc,conn,a["problem_id"])
        if verdict=="REJECT":
            result={"attempt_id":attempt_id,"evidence_id":evidence_id,"binding_hash":expected_binding_hash,"status":"ALIGNMENT_REJECTED"}
        else:
            result=_evaluate(svc,conn,attempt_id)
            adversarial.enqueue(svc,conn,attempt_id,result)
    from .finalization_coverage import trace
    trace(svc,"review_committed",actor_id,{"action":"SEMANTIC_ALIGNMENT","binding_hash":expected_binding_hash},verdict=verdict)
    return result

def _archive_status(svc,conn,archive_id,detail=False,*,advisory=False,scheduler=False,trusted_cache=None,detail_attempt_id=None):
    # Each archive has an independent trust-work budget. Caller-supplied
    # legacy cache is deliberately not reused; never share authority across archives.
    trusted_cache=_Evaluation()
    try:
        stats = {} if detail and not advisory else None
        a,t,h,r,authors,rh=_source(svc,conn,archive_id,full_attachments=not advisory,budget=trusted_cache,pin_stats=stats)
        result={"archive_id":archive_id,"problem_id":a["problem_id"],"target_hash":h,"review_hash":rh}
        if stats and "repair_plan" in stats:
            result["repair_plan"] = stats["repair_plan"]
        if scheduler:
            result["source_authors"] = sorted(authors)
        if "adversarial_audit" in t:
            result["research_mode"]="ADVERSARIAL_AUDIT"
            result["audit_classification"]=t["adversarial_audit"]["finding"]["classification"]
            result["source_kind"]=adversarial.source_kind(t["adversarial_audit"]["source"])
            result["certification_scope"]="Frozen AI formalization only, never the original paper." if result["source_kind"]=="AI_FORMALIZATION" else "Formal support for the exact finding only, not external consensus or original proof validity unless fidelity established."
        if detail:
            extra=list(adversarial.AUDIT_CHECKS) if "adversarial_audit" in t else []
            result.update(source_target=t,lane_review=r,audit_checks=list(AUDIT_CHECKS)+extra,alignment_checks=list(ALIGNMENT_CHECKS)+extra)
        audit=_passed_audit(conn,a,h,rh,authors,r)
        if not audit:
            if scheduler: result.update(excluded_auditors=sorted(authors|{r["reviewer_actor_id"]}),lane_review=r)
            return {**result,"status":"WAITING_LANE_AUDIT","requirement":"Third distinct researcher; author, Lane reviewer and auditor must include both model families."}
        result["audit"]=audit
        attempts=[]
        for x in conn.execute("SELECT attempt_id,formal_claim_id,formal_artifact_id,formal_hash,source_hash FROM formalization_attempts WHERE archive_id=? ORDER BY created_at,attempt_id",(archive_id,)):
            try:
                prepared=_attempt(svc,conn,x["attempt_id"],full_attachments=not advisory,source_prepared=(a,t,h,r,authors,rh),trusted_cache=trusted_cache)
                v=_evaluate(svc,conn,x["attempt_id"],prepared=prepared,trusted_cache=trusted_cache)
                if detail or scheduler:
                    _,_,_,f,ev,excluded=prepared
                    v.update(excluded_reviewers=sorted(excluded))
                    if detail and not advisory and x["attempt_id"]==detail_attempt_id:v.update(formal_target=f,evidence=ev)
                if x["attempt_id"]!=detail_attempt_id:
                    v.pop("alignment_reviews",None)
                attempts.append(v)
            except _TrustLimit: raise
            except (ConflictError,NotFoundError,ValueError) as e:
                v={**dict(x),"status":"STALE","reason":str(e)}
                if str(e)=="Semantic rejection requires a revised formal target":
                    v["status"]="ALIGNMENT_REJECTED"
                if detail and x["attempt_id"]==detail_attempt_id:
                    v["alignment_reviews"]=[dict(row) for row in conn.execute(
                        "SELECT r.* FROM formal_alignment_reviews r JOIN formalization_attempts f ON f.attempt_id=r.attempt_id JOIN formalization_attempts target ON target.source_hash=f.source_hash AND target.formal_hash=f.formal_hash WHERE target.attempt_id=? ORDER BY r.created_at,r.alignment_id",(x["attempt_id"],))]
                attempts.append(v)
        return {**result,"status": "FORMALLY_CERTIFIED" if any(v["status"]=="FORMALLY_CERTIFIED" for v in attempts) else "FORMALIZATION_QUEUE","attempts":attempts}
    except (ConflictError,NotFoundError,ValueError) as e: return {"archive_id":archive_id,"status":"BLOCKED_OR_STALE","reason":str(e)}

def get_finalization_target(svc,archive_id,*,actor_id=None,attempt_limit=10,attempt_offset=0,attempt_id=None,compact_content=False):
    from . import scheduling
    if not isinstance(compact_content,bool):
        raise ValueError("compact_content must be a boolean")
    if attempt_id is not None and (not isinstance(attempt_id,str) or not attempt_id.strip()):
        raise ValueError("attempt_id must be a nonblank string")
    if not isinstance(attempt_limit,int) or isinstance(attempt_limit,bool) or not 1<=attempt_limit<=50:
        raise ValueError("attempt_limit must be an integer from 1 to 50")
    if not isinstance(attempt_offset,int) or isinstance(attempt_offset,bool) or attempt_offset<0:
        raise ValueError("attempt_offset must be a nonnegative integer")
    explicitly_assigned=archive_id=="assigned"
    with svc.db.read_tx() as conn:
        # Explicit alias only; never silently substitute a different immutable target.
        lease = scheduling.current_assignment(conn, actor_id) if actor_id else None
        if archive_id == "assigned":
            if not lease:
                return {"archive_id":archive_id,"status":"BLOCKED_OR_STALE","reason":"No active finalization assignment for this authenticated worker","next_action":"next_research_problem"}
            archive_id = lease["archive_id"]
        if attempt_id is not None and not conn.execute("SELECT 1 FROM formalization_attempts WHERE archive_id=? AND attempt_id=?",(archive_id,attempt_id)).fetchone():
            raise NotFoundError("Attempt does not belong to this archive")
        # Only explicitly requested attempt bodies are returned. The source and
        # immutable hashes remain exact; old attempts are compact summaries.
        result = _archive_status(svc,conn,archive_id,True,detail_attempt_id=attempt_id,trusted_cache={})
        if "attempts" in result:
            _finalization_reads.select_attempts(
                result, attempt_id, attempt_offset, attempt_limit,
            )
        elif attempt_id is not None:
            row=_one(conn,"SELECT attempt_id,formal_claim_id,formal_artifact_id,formal_hash,source_hash FROM formalization_attempts WHERE attempt_id=?",(attempt_id,))
            result["selected_attempt"]={**row,"status":"STALE","reason":result.get("reason",result["status"]),
                "alignment_reviews":[dict(row) for row in conn.execute("SELECT * FROM formal_alignment_reviews WHERE attempt_id=? ORDER BY created_at,alignment_id",(attempt_id,))]}
        if result["status"] == "BLOCKED_OR_STALE" and lease:
            result["assigned_archive_id"] = lease["archive_id"]
            result["recovery"] = "Use next_research_problem to recover the blocked assignment." if explicitly_assigned or archive_id==lease["archive_id"] else 'Use get_finalization_target with archive_id="assigned", or next_research_problem if the assignment is blocked.'
        selected = result.get("selected_attempt")
        if selected and selected.get("status") != "FORMALLY_CERTIFIED":
            if "alignment_reviews" in selected:
                selected["alignment_reviews"] = [r for r in selected["alignment_reviews"] if r["verdict"]=="REJECT"]
        from .finalization_coverage import trace
        trace(svc, "retrieved", actor_id, selected or result)
        if compact_content: research_cycle.compact_artifact_content(result)
        return result

def list_finalization_queue(svc,problem_id=None,limit=100,offset=0):
    if not isinstance(limit,int) or isinstance(limit,bool) or not 1<=limit<=200:
        raise ValueError("limit must be an integer from 1 to 200")
    if not isinstance(offset,int) or isinstance(offset,bool) or offset<0:
        raise ValueError("offset must be a nonnegative integer")
    with svc.db.read_tx() as conn:
        _finalization_reads.prepare_listing(conn)
        with snapshot_reads.read_budget(conn), snapshot_reads.read_scope(conn):
            return _queue_page(svc, conn, problem_id, limit, offset)


def _queue_page(svc, conn, problem_id, limit, offset):
    # Select a covering index for either global or per-problem pages.
    clause = "" if problem_id is None else " AND problem_id=?"
    args = () if problem_id is None else (problem_id,)
    rows=conn.execute("SELECT archive_id FROM research_archives WHERE status='ARCHIVED_CANDIDATE_NOT_CERTIFIED'"
                      + clause + " ORDER BY created_at DESC,archive_id DESC LIMIT ? OFFSET ?",
                      (*args, limit, offset))
    return _finalization_reads.summarize_archives(svc, conn, rows, _archive_status)

def require_certification(svc,conn,problem_id,claim_id=None,*,require_dual=False):
    if adversarial.source(conn,problem_id): raise CertificationError("Audit findings cannot mark a discovery problem solved")
    rows=conn.execute("SELECT f.attempt_id FROM formalization_attempts f JOIN research_archives a ON a.archive_id=f.archive_id WHERE a.problem_id=? AND (? IS NULL OR f.formal_claim_id=?) ORDER BY f.created_at DESC",(problem_id,claim_id,claim_id))
    for r in rows:
        try:
            v=_evaluate(svc,conn,r["attempt_id"])
            if v["status"]=="FORMALLY_CERTIFIED" and (not require_dual or v["dual_ready"]): return v
        except (ConflictError,NotFoundError,ValueError): pass
    raise CertificationError("No current Lane audit + trusted formal verification + independent semantic alignment")

def approve(svc,conn,problem_id,actor,claim_world_first=False,attempt_id=None,expected_binding_hash=None):
    if not attempt_id or not expected_binding_hash: raise CertificationError("Explicit attempt_id and binding hash required")
    x=_one(conn,"SELECT f.attempt_id,a.problem_id FROM formalization_attempts f JOIN research_archives a ON a.archive_id=f.archive_id WHERE f.attempt_id=?",(attempt_id,))
    v=_evaluate(svc,conn,attempt_id)
    if x["problem_id"]!=problem_id or v["status"]!="FORMALLY_CERTIFIED" or not v["dual_ready"] or v["binding_hash"]!=expected_binding_hash:
        raise CertificationError("Selected publication target is stale or uncertified")
    if claim_world_first:
        x=_one(conn,"SELECT source_hash FROM formalization_attempts WHERE attempt_id=?",(v["attempt_id"],))
        n=novelty.assessment(conn,x["source_hash"])
        if n["status"]!="REVIEWED" or n["classification"] not in ("POTENTIALLY_NOVEL","OPEN_PROBLEM_SOLUTION_CANDIDATE"):
            raise CertificationError("Exact candidate novelty not independently reviewed as potentially novel")
    conn.execute("INSERT OR REPLACE INTO final_publication_approvals (problem_id,attempt_id,binding_hash,actor_id,created_at,world_first) VALUES (?,?,?,?,?,?)",(problem_id,v["attempt_id"],v["binding_hash"],actor,utc_now(),int(claim_world_first)))
    return v

def require_publication(svc,conn,problem_id,claim_world_first=False):
    p=conn.execute("SELECT * FROM final_publication_approvals WHERE problem_id=?",(problem_id,)).fetchone()
    if not p: raise CertificationError("No exact current final publication approval")
    v=_evaluate(svc,conn,p["attempt_id"])
    if v["status"]!="FORMALLY_CERTIFIED" or v["binding_hash"]!=p["binding_hash"]: raise CertificationError("Publication approval stale")
    if claim_world_first:
        problem=_one(conn,"SELECT novelty_status FROM problems WHERE problem_id=?",(problem_id,))
        if problem["novelty_status"]!="POTENTIALLY_NOVEL_WITHIN_SCOPE": raise CertificationError("Human novelty classification no longer supports world-first claim")
        if not p["world_first"]: raise CertificationError("Human did not approve a world-first claim")
        x=_one(conn,"SELECT source_hash FROM formalization_attempts WHERE attempt_id=?",(p["attempt_id"],))
        n=novelty.assessment(conn,x["source_hash"])
        if n["status"]!="REVIEWED" or n["classification"] not in ("POTENTIALLY_NOVEL","OPEN_PROBLEM_SOLUTION_CANDIDATE"):
            raise CertificationError("Exact candidate novelty no longer supports world-first claim")
    return v

def _revoke_all_invalid(svc,conn,problem_id):
    # Only previously marked or approved problems need re-evaluation. Source
    # certificates can cross problems via an archive's separate formal claim.
    ids={problem_id}|{r[0] for r in conn.execute("SELECT problem_id FROM problems WHERE solved_claim_id IS NOT NULL OR publication_status='APPROVED'")}
    for pid in sorted(ids): _revoke_if_invalid(svc,conn,pid)

def _revoke_if_invalid(svc,conn,problem_id):
    p=_one(conn,"SELECT * FROM problems WHERE problem_id=?",(problem_id,))
    if p["solved_claim_id"]:
        try: require_certification(svc,conn,problem_id,p["solved_claim_id"])
        except (ConflictError,NotFoundError,CertificationError,ValueError):
            conn.execute("UPDATE problems SET solved_claim_id=NULL,solved_claim_version=NULL,progress_status='EXPLORING' WHERE problem_id=?",(problem_id,))
    if p["publication_status"]=="APPROVED":
        approval=conn.execute("SELECT world_first FROM final_publication_approvals WHERE problem_id=?",(problem_id,)).fetchone()
        try: require_publication(svc,conn,problem_id,claim_world_first=bool(approval and approval["world_first"]))
        except (ConflictError,NotFoundError,CertificationError,ValueError):
            conn.execute("UPDATE problems SET publication_status='INTERNAL',publication_approved_by=NULL WHERE problem_id=?",(problem_id,))

def next_advisory(svc,actor_id):
    with svc.db.read_tx() as conn:
        for row in conn.execute("SELECT archive_id FROM research_archives WHERE status='ARCHIVED_CANDIDATE_NOT_CERTIFIED' ORDER BY created_at"):
            a=_archive_status(svc,conn,row["archive_id"],True,advisory=True)
            if a["status"]=="WAITING_LANE_AUDIT":
                t=a["source_target"]
                if actor_id not in _authors(conn,t)|{a["lane_review"]["reviewer_actor_id"]} and _mixed_review(a["lane_review"],actor_id):
                    return {"action":"LANE_REAUDIT","archive_id":a["archive_id"],"required_tool":"record_lane_audit"}
            elif a["status"]=="FORMALIZATION_QUEUE":
                for v in a["attempts"]:
                    if v["status"]=="WAITING_SEMANTIC_ALIGNMENT" and semantic_quorum.eligible(actor_id,v):
                        return {"action":"SEMANTIC_ALIGNMENT","archive_id":a["archive_id"],"attempt_id":v["attempt_id"],"required_tool":"record_formal_alignment"}
                from .scheduling import _repair_task
                repair=_repair_task(a["attempts"])
                if repair: return {**repair,"archive_id":a["archive_id"],"required_tool":"get_finalization_target"}
                if not any(v["status"] in ("WAITING_TRUSTED_VERIFICATION","WAITING_SEMANTIC_ALIGNMENT","WAITING_DEPENDENCY_VERIFICATION","WAITING_SOURCE_DEPENDENCY_CERTIFICATION") for v in a["attempts"]):
                    return {"action":"FORMALIZE_OR_RETRY","archive_id":a["archive_id"],"required_tool":"submit_formalization"}
        return None
