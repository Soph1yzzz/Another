"""Immutable audit source/finding bindings. No audit can mutate a discovery problem."""
import json, uuid, re
from urllib.parse import urlsplit, unquote
from .db import canonical_json, sha256_text, utc_now
from .models import ConflictError, NotFoundError, PermissionBoundaryError, CertificationError

KINDS=("THEOREM_COUNTEREXAMPLE","PROOF_INVALID","PROOF_GAP","PROOF_REPAIRED","PROOF_VERIFIED","INCONCLUSIVE","NO_FLAW_FOUND")
NEGATIVE={"THEOREM_COUNTEREXAMPLE","PROOF_INVALID","PROOF_GAP"}
NONCERTIFIED={"INCONCLUSIVE","NO_FLAW_FOUND"}
AUDIT_CHECKS=("source_fidelity","classification_and_scope")
SCHEMA="""
CREATE TABLE IF NOT EXISTS audit_targets(
 problem_id TEXT PRIMARY KEY REFERENCES problems(problem_id), target_hash TEXT NOT NULL UNIQUE,
 source_json TEXT NOT NULL, actor_id TEXT NOT NULL REFERENCES actors(actor_id), created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_findings(
 finding_id TEXT PRIMARY KEY, problem_id TEXT NOT NULL REFERENCES audit_targets(problem_id),
 claim_id TEXT NOT NULL REFERENCES claims(claim_id), claim_version INTEGER NOT NULL,
 artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id), artifact_hash TEXT NOT NULL,
 target_hash TEXT NOT NULL, classification TEXT NOT NULL, details_json TEXT NOT NULL,
 actor_id TEXT NOT NULL REFERENCES actors(actor_id), created_at TEXT NOT NULL,
 UNIQUE(claim_id,claim_version,artifact_id));
CREATE TABLE IF NOT EXISTS audit_dependencies(
 target_hash TEXT NOT NULL REFERENCES audit_targets(target_hash), problem_id TEXT NOT NULL REFERENCES problems(problem_id),
 problem_version INTEGER NOT NULL, lit_id TEXT NOT NULL REFERENCES literature(lit_id),
 relation TEXT NOT NULL, actor_id TEXT NOT NULL REFERENCES actors(actor_id), created_at TEXT NOT NULL,
 PRIMARY KEY(target_hash,problem_id,problem_version,lit_id));
CREATE TABLE IF NOT EXISTS deferred_revalidation(
 deferred_id TEXT PRIMARY KEY, finding_id TEXT NOT NULL REFERENCES audit_findings(finding_id),
 binding_hash TEXT NOT NULL, affected_problem_id TEXT NOT NULL REFERENCES problems(problem_id),
 affected_version INTEGER NOT NULL, snapshot_hash TEXT NOT NULL, snapshot_json TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('WAITING_EXTERNAL_CONFIRMATION','APPROVED_FOR_REVIEW')),
 created_at TEXT NOT NULL, approval_json TEXT,
 UNIQUE(finding_id,binding_hash,affected_problem_id,snapshot_hash));
CREATE INDEX IF NOT EXISTS audit_finding_artifact ON audit_findings(artifact_id);
"""
def is_formal_source(url):
    p=urlsplit(url)
    host=(p.hostname or "").lower().rstrip(".")
    path=unquote(p.path).lower()
    return (((host=="github.com" or host.endswith(".github.com") or host=="raw.githubusercontent.com") and "/google-deepmind/formal-papers" in path)
            or (host=="google-deepmind.github.io" and path.startswith("/formal-papers")))

def source_kind(c):
    # Historical mistaken catalog registrations must not propagate to original-paper dependencies.
    return "AI_FORMALIZATION" if is_formal_source(c["source_url"]) else c.get("source_kind","ORIGINAL_PAPER")

def validate_target(c):
    keys={"title","statement","source_url","source_version","locator","proof_text","scope","assumptions","field"}
    if not isinstance(c,dict) or set(c)-{"source_kind"}!=keys:raise ValueError("Audit needs exact title, statement, source_url, source_version, locator, proof_text, scope, assumptions, field")
    from .discovery import FIELDS
    if c["field"] not in FIELDS:raise ValueError("Invalid field")
    if any(not isinstance(c[k],str) or not c[k].strip() or len(c[k])>(250000 if k=="proof_text" else 16000) for k in keys-{"assumptions"}):raise ValueError("Source and scope must be substantive")
    if not isinstance(c["assumptions"],list) or any(not isinstance(x,str) or not x.strip() or len(x)>8000 for x in c["assumptions"]):raise ValueError("Explicit hypotheses required (empty only if none)")
    u=urlsplit(c["source_url"])
    if u.scheme not in ("http","https") or not u.hostname or u.username or u.password or any(x.isspace() for x in c["source_url"]):raise ValueError("Public original source URL required")
    kind=c.get("source_kind","ORIGINAL_PAPER")
    if kind not in ("ORIGINAL_PAPER","AI_FORMALIZATION"):raise ValueError("Invalid source_kind")
    if kind=="ORIGINAL_PAPER" and is_formal_source(c["source_url"]):raise ValueError("Formal Papers is not an original paper; use AI_FORMALIZATION and pinned Lean source")
    if kind=="AI_FORMALIZATION":
        from .literature_text import normalize
        if not is_formal_source(c["source_url"]) or normalize(c["source_url"])!=c["source_url"] or u.hostname!="raw.githubusercontent.com" or not u.path.endswith(".lean"):
            raise ValueError("AI_FORMALIZATION requires a commit-pinned Formal Papers Lean source")
        if c["source_version"]!=u.path.split("/")[3]:raise ValueError("source_version must equal repository commit")
    if kind=="ORIGINAL_PAPER" and "source_kind" in c: return {k:v for k,v in c.items() if k!="source_kind"}
    return c
def target_hash(c):return sha256_text(canonical_json(c))
def insert_target(conn,pid,c,actor,at):
    c=validate_target(c)
    conn.execute("INSERT INTO audit_targets VALUES (?,?,?,?,?)",(pid,target_hash(c),canonical_json(c),actor,at))
def source(conn,pid):
    from .snapshot_reads import row
    r=row(conn, "SELECT * FROM audit_targets WHERE problem_id=?", (pid,))
    if not r:return None
    data=json.loads(r["source_json"])
    if target_hash(data)!=r["target_hash"]:raise ConflictError("Audit source hash mismatch")
    return {"target_hash":r["target_hash"],"source":data,"proof_text_sha256":sha256_text(data["proof_text"])}
def finding(conn,claim_id,version,artifact_id):
    r=conn.execute("SELECT * FROM audit_findings WHERE claim_id=? AND claim_version=? AND artifact_id=?",(claim_id,version,artifact_id)).fetchone()
    if not r:return None
    x=dict(r);x["details"]=json.loads(x.pop("details_json"))
    return x
def binding(conn,t):
    src=source(conn,t["problem"]["problem_id"])
    if not src:return None
    c=t["claim"];a=t["artifact"]
    s=finding(conn,c["claim_id"],c["version"],a["artifact_id"])
    if s and (s["artifact_hash"]!=a["content_hash"] or s["target_hash"]!=src["target_hash"]):raise ConflictError("Audit finding binding mismatch")
    return {**src,"finding":s}
def require_candidate(t,disposition=None):
    if "adversarial_audit" not in t:return
    src=t["adversarial_audit"]["source"]
    if source_kind(src)=="AI_FORMALIZATION":
        if src.get("source_kind")!="AI_FORMALIZATION":raise ConflictError("Legacy Formal Papers source needs a separately registered, explicit pinned AI_FORMALIZATION target")
        validate_target(src)
    f=t["adversarial_audit"]["finding"]
    if not f:raise ConflictError("Bind exact audit finding before obtaining Lane review")
    if disposition=="PROOF_CANDIDATE" and f["classification"] in NONCERTIFIED:raise ConflictError("Inconclusive or no flaw found is a scoped stalled result, not a proof")
    if disposition=="STALLED" and f["classification"] not in NONCERTIFIED:raise ConflictError("Use INCONCLUSIVE for findings not established, or submit proof candidate for formalization")
def get_audit_target(svc,problem_id,blinded=False):
    with svc.db.read_tx() as conn:
        s=source(conn,problem_id)
        if not s:raise NotFoundError("Not an audit topic")
        if blinded:
            # Presentation-only metadata masking. Never alter the hashed original.
            data=dict(s["source"]); data.pop("title",None); data.pop("source_url",None)
            return {**s,"source":data,"blinded":True,"limitation":"Source text may itself identify authors. Full source must be independently checked before certification."}
        return s
def submit_audit_finding(svc,*,claim_id,artifact_id,expected_source_hash,classification,details,actor_id,session_id):
    if classification not in KINDS:raise ValueError("Invalid audit classification")
    keys={"locator","exact_excerpt","reasoning","counterexample_or_evidence","hypotheses_and_scope","limitations","proof_fidelity"}
    if not isinstance(details,dict) or set(details)!=keys or any(not isinstance(v,str) or not v.strip() or len(v)>30000 for v in details.values()):raise ValueError("Supply exact excerpt and locator, rationale, evidence, scope, limits, proof fidelity")
    from . import research_cycle
    with svc.db.write_tx() as conn:
        t,h=research_cycle._target(svc,conn,claim_id,artifact_id)
        s=t.get("adversarial_audit")
        if not s or s["target_hash"]!=expected_source_hash:raise ConflictError("Wrong audit source")
        if details["exact_excerpt"] not in s["source"]["proof_text"] and details["exact_excerpt"] not in s["source"]["statement"]:raise ConflictError("Excerpt not found in frozen source")
        if actor_id not in (t["author_actor_id"],t["artifact"]["actor_id"]):raise PermissionBoundaryError("Only target author may bind finding")
        c,a=t["claim"],t["artifact"]
        if classification not in NONCERTIFIED and c["math_result_kind"] not in ("PROOF_CANDIDATE","COUNTEREXAMPLE_CANDIDATE"):raise ConflictError("Mathematical proof/counterexample candidate required")
        if classification=="THEOREM_COUNTEREXAMPLE" and c["math_result_kind"]!="COUNTEREXAMPLE_CANDIDATE":raise ConflictError("Use a counterexample candidate for theorem refutation")
        existing=s["finding"]
        if existing:
            if existing["classification"]!=classification or existing["details"]!=details:raise ConflictError("Finding immutable; create a new claim/artifact revision")
            return {"finding_id":existing["finding_id"],"target_hash":h,"status":"CANDIDATE","source_kind":source_kind(s["source"]),"instruction":"For AI_FORMALIZATION, classification applies only to the frozen Lean source, never the original paper. Lane review then independent audit, formal verification and exact semantic alignment. Classification is proposed, not established."}
        fid="finding_"+uuid.uuid4().hex
        conn.execute("INSERT INTO audit_findings VALUES (?,?,?,?,?,?,?,?,?,?,?)",(fid,t["problem"]["problem_id"],claim_id,c["version"],artifact_id,a["content_hash"],s["target_hash"],classification,canonical_json(details),actor_id,utc_now()))
        svc.db.record_event(conn,problem_id=t["problem"]["problem_id"],entity_type="audit_finding",entity_id=fid,event_type="AUDIT_CANDIDATE_BOUND",payload={"classification":classification,"target_hash":s["target_hash"]},actor_id=actor_id,session_id=session_id)
        _,newhash=research_cycle._target(svc,conn,claim_id,artifact_id)
        return {"finding_id":fid,"target_hash":newhash,"status":"CANDIDATE","source_kind":source_kind(s["source"]),"instruction":"For AI_FORMALIZATION, classification applies only to the frozen Lean source, never the original paper. Lane review then independent audit, formal verification and exact semantic alignment. Classification is proposed, not established."}
def record_audit_dependency(svc,*,target_hash,problem_id,lit_id,relation,actor_id,session_id):
    if not isinstance(relation,str) or not relation.strip() or len(relation)>8000:raise ValueError("Explain documented dependency")
    with svc.db.write_tx() as conn:
        t=conn.execute("SELECT * FROM audit_targets WHERE target_hash=?",(target_hash,)).fetchone()
        p=conn.execute("SELECT version FROM problems WHERE problem_id=?",(problem_id,)).fetchone()
        l=conn.execute("SELECT * FROM literature WHERE lit_id=? AND problem_id=?",(lit_id,problem_id)).fetchone()
        if not t or not p or not l or problem_id==t["problem_id"]:raise ConflictError("Need exact target and literature in another problem")
        if source_kind(json.loads(t["source_json"]))=="AI_FORMALIZATION":raise ConflictError("AI formalization findings cannot create original-paper revalidation dependencies")
        conn.execute("INSERT OR IGNORE INTO audit_dependencies VALUES (?,?,?,?,?,?,?)",(target_hash,problem_id,p["version"],lit_id,relation,actor_id,utc_now()))
        # Record an additional snapshot only if current formal audit support already exists.
        from . import finalization
        for f in conn.execute("SELECT attempt_id FROM formalization_attempts a JOIN research_archives r ON r.archive_id=a.archive_id WHERE r.problem_id=?",(t["problem_id"],)):
            try:v=finalization._evaluate(svc,conn,f["attempt_id"])
            except (ConflictError,NotFoundError,ValueError):continue
            if v["status"]=="FORMALLY_CERTIFIED": enqueue(svc,conn,f["attempt_id"],v)
        return {"recorded":True,"existing_research_changed":False}
def _source_key(url):
    from urllib.parse import urlsplit
    import re
    try: u=urlsplit(url);host=(u.hostname or "").lower()
    except ValueError: return ("raw",url)
    if host in ("arxiv.org","www.arxiv.org","export.arxiv.org"):
        m=re.fullmatch(r"/(?:abs|pdf|html)/(.+?)(?:\.pdf)?/?",u.path)
        if m:return ("arxiv",re.sub(r"v[0-9]+$","",m.group(1)))
    return (host,u.path.rstrip("/"),u.query)

def enqueue(svc,conn,attempt_id,v):
    """Called only after effective signed evidence and independent alignment. Copy references, never revoke."""
    if v["status"]!="FORMALLY_CERTIFIED":return
    from . import finalization
    x,a,t,formal,ev,excluded=finalization._attempt(svc,conn,attempt_id)
    s=t.get("adversarial_audit")
    if not s or not s["finding"] or s["finding"]["classification"] not in NEGATIVE:return
    f=s["finding"]
    src=s["source"];url=src["source_url"]
    if source_kind(src)=="AI_FORMALIZATION":return
    # Exact URL hits are possible dependencies, not claims that a proof uses this theorem.
    rows=conn.execute("SELECT problem_id,url FROM literature WHERE problem_id<>?",(a["problem_id"],)).fetchall()
    affected={r["problem_id"] for r in rows if _source_key(r["url"])==_source_key(url)}
    affected.update(r[0] for r in conn.execute("SELECT problem_id FROM audit_dependencies WHERE target_hash=?",(s["target_hash"],)))
    # Follow recorded claim references, never infer unrecorded external dependencies.
    allclaims=list(conn.execute("SELECT claim_id,problem_id,dependencies_json FROM claims UNION SELECT r.claim_id,c.problem_id,r.dependencies_json FROM claim_revisions r JOIN claims c ON c.claim_id=r.claim_id"))
    owners={c["claim_id"]:c["problem_id"] for c in allclaims}
    changed=True
    while changed:
        before=len(affected)
        for c in allclaims:
            if c["problem_id"]!=a["problem_id"] and any(owners.get(ref.split("@",1)[0]) in affected for ref in json.loads(c["dependencies_json"])): affected.add(c["problem_id"])
        changed=len(affected)>before
    for pid in sorted(affected):
        p=conn.execute("SELECT problem_id,version,title,source_ref,original_statement,scope,assumptions_json FROM problems WHERE problem_id=?",(pid,)).fetchone()
        if not p:continue
        refs=[dict(q) for q in conn.execute("SELECT lit_id,url,reference_section,relation_to_problem,checked_scope FROM literature WHERE problem_id=? ORDER BY lit_id",(pid,)) if _source_key(q["url"])==_source_key(url)]
        explicit=[dict(q) for q in conn.execute("SELECT * FROM audit_dependencies WHERE target_hash=? AND problem_id=? ORDER BY lit_id",(s["target_hash"],pid))]
        claims=[dict(q) for q in conn.execute("SELECT r.claim_id,r.version,r.content_hash,r.dependencies_json FROM claim_revisions r JOIN claims c ON c.claim_id=r.claim_id WHERE c.problem_id=? ORDER BY r.claim_id,r.version",(pid,))]
        archives=[dict(q) for q in conn.execute("SELECT archive_id,target_hash FROM research_archives WHERE problem_id=? ORDER BY archive_id",(pid,))]
        snap={"problem":dict(p),"claim_revisions":claims,"archives":archives,"possible_citations":refs,"reported_dependencies":explicit,"audit_target_hash":s["target_hash"],"audit_classification":f["classification"],"attempt_id":attempt_id,"binding_hash":v["binding_hash"],"policy":"Advisory copy only; external confirmation and human approval required. Existing research unchanged."}
        h=sha256_text(canonical_json(snap))
        conn.execute("INSERT OR IGNORE INTO deferred_revalidation VALUES (?,?,?,?,?,?,?,?,?,NULL)",("deferred_"+uuid.uuid4().hex,f["finding_id"],v["binding_hash"],pid,p["version"],h,canonical_json(snap),"WAITING_EXTERNAL_CONFIRMATION",utc_now()))
def list_audit_findings(svc,problem_id=None,limit=50,offset=0):
    from . import finalization
    with svc.db.read_tx() as conn:
        out=[]; cache={}
        for row in conn.execute("SELECT * FROM audit_findings WHERE (? IS NULL OR problem_id=?) ORDER BY created_at DESC LIMIT ? OFFSET ?",(problem_id,problem_id,max(1,min(100,limit)),max(0,offset))):
            f=dict(row);f["details"]=json.loads(f.pop("details_json"))
            archives=[dict(r) for r in conn.execute("SELECT archive_id,status FROM research_archives WHERE claim_id=? AND artifact_id=? ORDER BY created_at",(f["claim_id"],f["artifact_id"]))]
            f["status"]="CANDIDATE"
            for a in archives:
                if a["status"]=="ARCHIVED_STALLED_NOT_SOLVED":
                    if f["status"]=="CANDIDATE":f["status"]="SCOPED_OBSERVATION_NOT_CERTIFIED"
                else:
                    state=finalization._archive_status(svc,conn,a["archive_id"],trusted_cache=cache)
                    candidate="AUDIT_FORMALLY_SUPPORTED" if state["status"]=="FORMALLY_CERTIFIED" else state["status"]
                    ranks={"CANDIDATE":0,"SCOPED_OBSERVATION_NOT_CERTIFIED":1,"BLOCKED_OR_STALE":2,"WAITING_LANE_AUDIT":3,"FORMALIZATION_QUEUE":4,"WAITING_TRUSTED_VERIFICATION":5,"VERIFICATION_RETRY_REQUIRED":5,"WAITING_SEMANTIC_ALIGNMENT":6,"AUDIT_FORMALLY_SUPPORTED":7}
                    if ranks.get(candidate,2)>ranks.get(f["status"],0):f["status"]=candidate
                    if f["status"]=="AUDIT_FORMALLY_SUPPORTED":break
            src=source(conn,f["problem_id"])["source"]
            f["source_kind"]=source_kind(src)
            f["certification_scope"]="Frozen AI formalization only; not an original-paper conclusion" if f["source_kind"]=="AI_FORMALIZATION" else "Exact original source and finding only"
            f["external_confirmation"]=False
            out.append(f)
        return out
def list_deferred_revalidation(svc,problem_id=None,limit=50,offset=0):
    from . import finalization
    with svc.db.read_tx() as conn:
        out=[]; cache={}
        for r in conn.execute("SELECT * FROM deferred_revalidation WHERE (? IS NULL OR affected_problem_id=?) ORDER BY created_at DESC LIMIT ? OFFSET ?",(problem_id,problem_id,max(1,min(100,limit)),max(0,offset))):
            x=dict(r);x["snapshot"]=json.loads(x.pop("snapshot_json"));x["current_support"]=False
            try:
                v=finalization._evaluate(svc,conn,x["snapshot"]["attempt_id"],trusted_cache=cache)
                x["current_support"]=v["status"]=="FORMALLY_CERTIFIED" and v["binding_hash"]==x["binding_hash"]
            except (ConflictError,NotFoundError,ValueError):pass
            out.append(x)
        return out
def approve_deferred(svc,*,deferred_id,expected_snapshot_hash,external_confirmation,human_actor_id):
    from . import finalization
    if not isinstance(external_confirmation,str) or not external_confirmation.strip():raise ValueError("Provide external mathematical confirmation reference and rationale")
    with svc.db.write_tx() as conn:
        svc._require_human(conn,human_actor_id)
        row=conn.execute("SELECT * FROM deferred_revalidation WHERE deferred_id=?",(deferred_id,)).fetchone()
        if not row or row["snapshot_hash"]!=expected_snapshot_hash:raise ConflictError("Snapshot mismatch")
        snap=json.loads(row["snapshot_json"])
        if sha256_text(canonical_json(snap))!=expected_snapshot_hash:raise ConflictError("Snapshot damaged")
        v=finalization._evaluate(svc,conn,snap["attempt_id"])
        if v["status"]!="FORMALLY_CERTIFIED" or v["binding_hash"]!=row["binding_hash"]:raise CertificationError("Audit support stale")
        if row["status"]=="WAITING_EXTERNAL_CONFIRMATION":
            conn.execute("UPDATE deferred_revalidation SET status='APPROVED_FOR_REVIEW',approval_json=? WHERE deferred_id=?",(canonical_json({"human":human_actor_id,"evidence":external_confirmation,"at":utc_now()}),deferred_id))
        return {"deferred_id":deferred_id,"status":"APPROVED_FOR_REVIEW","existing_research_changed":False}
