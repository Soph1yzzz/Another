"""Owner-authorized serial calculation. No credentials, remote queue or authority on the node."""
import hashlib,json,secrets,time
from dataclasses import dataclass
from datetime import datetime, timezone
from .trusted_profile import PROFILE_SHA256,current_profile
from .axiom_report import parse_print_axioms

TAG="another/formal-node/1"
HELD=datetime.max.replace(tzinfo=timezone.utc).isoformat()
COLUMNS="job_id problem_id session_id claim_id claim_version claim_hash artifact_id artifact_hash target_declaration formal_statement requested_by dependencies_snapshot_json allowed_axioms_json started_at".split()
def encoded(x):
    return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def digest(x):
    return hashlib.sha256(x).hexdigest()
def require(ok):
    if not ok: raise ValueError("untrusted or stale node response")
def binding(row):
    return digest(encoded({k:row[k] for k in COLUMNS}))

@dataclass(frozen=True)
class Endpoint:
    public: bytes
    boot: str
    runner: str
    enabled: object  # Trusted local policy, exact key + runner + boot + transfer scope
    exchange: object
    ready: object

def packet(job,source,budget,node):
    from .verifier import _prepare_lean
    require(digest(source.encode())==job["artifact_hash"] and not json.loads(job["dependencies_snapshot_json"]))
    _,expected,checker=_prepare_lean(source,job["target_declaration"],job["formal_statement"],permitted_modules=set())
    return dict(tag=TAG,policy=4,nonce=secrets.token_hex(32),binding=binding(job),key=digest(node.public),
        profile=PROFILE_SHA256,boot=node.boot,runner=node.runner,target=job["target_declaration"],
        source=source,expected=expected,checker=checker,timeout=budget,memory_mb=8192)

def accept(raw,request,node):
    from .verifier import LeanRunResult
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    require(type(raw) is bytes and len(raw)<=8192)
    envelope=json.loads(raw)
    require(set(envelope)=={"receipt","signature"} and encoded(envelope)==raw)
    r=envelope["receipt"]
    Ed25519PublicKey.from_public_bytes(node.public).verify(bytes.fromhex(envelope["signature"]),encoded(r))
    require(r["tag"]==TAG and r["request"]==digest(request))
    if r.get("finished")=="LOCAL_ONLY":
        require(set(r)=={"tag","request","finished"} or (set(r)=={"tag","request","finished","reason"}
            and r["reason"] in ("COOLING","ADMISSION_WAIT","MEMORY_LIMIT","CPU_OR_WALL_LIMIT",
                "OUTPUT_LIMIT","SANDBOX_UNAVAILABLE","HEARTBEAT_LIMIT","UNAVAILABLE","OTHER_EXIT")))
        return None
    if r.get("finished")=="CANDIDATE_ERROR":
        require(set(r)=={"tag","request","finished","version","line","column"} and len(raw)<1800)
        require(current_profile(r["version"]) and len(r["version"])<400 and "\n" not in r["version"])
        require(type(r["line"]) is int and 1<=r["line"]<10**7 and type(r["column"]) is int and 0<=r["column"]<10**7)
        version="node="+digest(node.public)+" receipt="+digest(raw)+" "+r["version"]
        return LeanRunResult(1,"",raw.decode(),version)
    require(set(r)=={"tag","request","axioms","version"} and r["tag"]==TAG and r["request"]==digest(request))
    require(current_profile(r["version"]) and len(r["version"])<400 and "\n" not in r["version"])
    target=json.loads(request)["target"]
    require(type(r["axioms"]) is list and all(type(a) is str for a in r["axioms"]))
    report="'"+target+"' "+("depends on axioms: ["+", ".join(r["axioms"])+"]" if r["axioms"] else "does not depend on any axioms")
    require(parse_print_axioms(report,target)==r["axioms"])
    # Bind receipt hash and key fingerprint through the existing Windows evidence signature.
    version="node="+digest(node.public)+" receipt="+digest(raw)+" "+r["version"]
    require(len(raw)<1800)
    return LeanRunResult(0,report,raw.decode(),version)

def matches(a,j):
    return (a and a["kind"]=="lean_proof" and a["actor_id"]==j["requested_by"]
        and a["content_hash"]==j["artifact_hash"] and digest(a["content"].encode())==j["artifact_hash"]
        and all(a[k]==j[k] for k in ("problem_id","claim_id","claim_version","session_id")))

def authorized(node,j):
    try:return node.enabled(node,j) is True
    except Exception:return False

def current(conn,j,node):
    row=conn.execute("SELECT * FROM verification_jobs WHERE job_id=?",(j["job_id"],)).fetchone()
    artifact=conn.execute("SELECT * FROM artifacts WHERE artifact_id=?",(j["artifact_id"],)).fetchone()
    return bool(row and row["status"]=="RUNNING" and binding(row)==binding(j) and artifact and
        matches(artifact,j) and manual(conn,j) and authorized(node,j))

def attempt(verifier,node,j,source,budget,history):
    """Use the leased 8 GiB stage. A remote request never advances the retry index."""
    try:
        if not waiting(history) or not node.ready():return unsent(verifier,j)
        request=encoded(packet(j,source,budget,node))
    except Exception:
        return unsent(verifier,j)
    marker={"node_request":digest(request),"binding":binding(j),"generation":j["started_at"],"next_memory_mb":8192}
    with verifier.db.write_tx() as conn:
        reason=verifier._stale_reason(conn,j)
        if not owned(conn,j):return {"job_id":j["job_id"],"verdict":"STALE"}
        if reason:return verifier._mark_stale(conn,j,reason)
        state=conn.execute("""SELECT diagnostics_json FROM verification_retry_state
            WHERE job_id=? AND next_attempt=? AND ready_at=?""",
            (j["job_id"],j["retry_attempt"],j["eligible_at"])).fetchone()
        if not state or state[0]!=j["retry_diagnostics"] or not current(conn,j,node):
            a=conn.execute('SELECT * FROM artifacts WHERE artifact_id=?',(j['artifact_id'],)).fetchone()
            if not matches(a,j):return verifier._mark_stale(conn,j,'Artifact changed')
            return {'verdict':'NOT_SENT'}
        conn.execute("""INSERT INTO verification_retry_state(job_id,next_attempt,ready_at,diagnostics_json)
            VALUES (?,?,?,?) ON CONFLICT(job_id) DO UPDATE SET ready_at=excluded.ready_at, diagnostics_json=excluded.diagnostics_json""",
            (j["job_id"],j["retry_attempt"],HELD,encoded(history+[marker]).decode()))
    # A process crash leaves HELD even if the existing RUNNING lease expires.
    try:
        begin=time.monotonic()
        require(authorized(node,j))
        raw=node.exchange(request,budget)
        require(time.monotonic()-begin<=budget*5+180)
        result=accept(raw,request,node)
        receipt=json.loads(raw)["receipt"]
        if result is None:
            marker["node_reason"]=receipt.get("reason","LEGACY")
            return confirmed_local(verifier,j,node,digest(request),history,marker)
        if receipt.get("finished")=="CANDIDATE_ERROR":
            return result
        require(set(receipt["axioms"]) <= set(json.loads(j["allowed_axioms_json"])))
        require(not any(a=="sorryAx" or "_native" in a for a in receipt["axioms"]))
        return result
    except Exception:
        return None

def owned(conn,j):
    return conn.execute("SELECT 1 FROM verification_jobs WHERE job_id=? AND status='RUNNING' AND started_at=?",
                        (j["job_id"],j["started_at"])).fetchone() is not None

def back(conn,j,state):
    changed=conn.execute("UPDATE verification_jobs SET status='QUEUED',started_at=NULL WHERE job_id=? AND status='RUNNING' AND started_at=?",
                 (j["job_id"],j["started_at"])).rowcount
    return {"job_id":j["job_id"],"verdict":state if changed else "STALE"}

def unsent(verifier,j):
    return verifier._after_modules(j) or {'verdict':'NOT_SENT'}

def release_running(conn,j):
    require(conn.execute("SELECT 1 FROM verification_retry_state WHERE job_id=? AND ready_at=?",(j["job_id"],HELD)).fetchone())
    return back(conn,j,"NODE_HOLD")

def resume_local(verifier,job_id,request_digest,*,stopped):
    """Operator only. Quiesce remote dispatch and confirm the exact trial is finished outside SQLite."""
    from .db import utc_now
    require(stopped(job_id,request_digest) is True)
    with verifier.db.write_tx() as conn:
        row=conn.execute("""SELECT j.*,r.diagnostics_json FROM verification_jobs j
            JOIN verification_retry_state r USING(job_id) WHERE j.job_id=? AND j.status='QUEUED'
            AND j.started_at IS NULL AND r.ready_at=? AND NOT EXISTS
            (SELECT 1 FROM verification_evidence WHERE job_id=j.job_id)""",(job_id,HELD)).fetchone()
        require(row is not None)
        history=json.loads(row["diagnostics_json"])
        marker=history[-1]
        require(marker["node_request"]==request_digest)
        snap=dict(row,started_at=marker["generation"])
        require(binding(snap)==marker["binding"] and not verifier._stale_reason(conn,row))
        content=conn.execute("SELECT * FROM artifacts WHERE artifact_id=?",(row["artifact_id"],)).fetchone()
        require(matches(content,row))
        marker["local_only"]=utc_now()
        conn.execute("UPDATE verification_retry_state SET ready_at=?,diagnostics_json=? WHERE job_id=?",
            (marker["local_only"],encoded(history).decode(),job_id))
    return "LOCAL_ONLY"

def waiting(history):
    return bool(history and history[-1].get("resource_kind")=="ADMISSION_WAIT"
        and history[-1].get("next_memory_mb")==8192 and history[-1].get("memory_mb")==8192
        and history[-1].get("admission_waits",0)>0
        and all("node_request" not in x and "local_only" not in x for x in history))


def manual(conn,j):
    from . import v4_order
    try:
        event,b=v4_order._request(conn,j)
        payload=json.loads(event["payload_json"])
        return (b and b.get("purpose") in ("FORMAL","EXPLORATION") and event["session_id"]==j["session_id"]
            and "automatic" not in payload and "resource_request" not in payload
            and not conn.execute('''SELECT 1 FROM exclusive_resource_requests WHERE job_id=?
                UNION ALL SELECT 1 FROM lean_prechecks WHERE artifact_id=? AND state IN ('RUNNING','QUEUED','INTERRUPTED')
                UNION ALL SELECT 1 FROM verification_evidence WHERE job_id=?
                UNION ALL SELECT 1 FROM verification_retry_state WHERE ready_at=? AND job_id<>? LIMIT 1''',
                (j["job_id"],j["artifact_id"],j["job_id"],HELD,j["job_id"])).fetchone())
    except Exception:return False

def held(conn,j,request=None):
    s=conn.execute("SELECT diagnostics_json FROM verification_retry_state WHERE job_id=? AND ready_at=? AND next_attempt=?",
        (j["job_id"],HELD,j["retry_attempt"])).fetchone()
    if not s:return False
    history=json.loads(s[0])
    if not history or history[:-1]!=json.loads(j["retry_diagnostics"]):return False
    m=history[-1]
    return m["binding"]==binding(j) and m["generation"]==j["started_at"] and (request is None or m["node_request"]==request)

def confirmed_local(verifier,j,node,request,history,marker):
    from .db import utc_now
    with verifier.db.write_tx() as c:
        if not owned(c,j):return {"job_id":j["job_id"],"verdict":"STALE"}
        if not held(c,j,request) or verifier._stale_reason(c,j) or not current(c,j,node):return release_running(c,j)
        marker['local_only']=utc_now()
        c.execute("UPDATE verification_retry_state SET ready_at=?,diagnostics_json=? WHERE job_id=?",
            (marker["local_only"],encoded(history+[marker]).decode(),j["job_id"]))
        return back(c,j,"LOCAL_ONLY")


def stage_ok(history,index,budgets):
    """Only a scheduled admission wait, never a new budget or a replay."""
    if (type(index) is not int or not 0 <= index < len(budgets)
            or budgets[0] != 120 or not waiting(history)):
        return False
    # Older initial waits can lack a recorded budget. Retries must match exactly.
    recorded = history[-1].get("budget_seconds")
    return ((index == 0 and "budget_seconds" not in history[-1])
            or (type(recorded) is int and recorded == budgets[index]))


def candidate(conn,row,node,budgets):
    """Read-only hint. Does not grant authority or acquire a lease."""
    from .trusted_modules import imported_modules
    from .verifier import _mask_comments, _prepare_lean
    try:
        if (json.loads(row["dependencies_snapshot_json"])
                or not stage_ok(json.loads(row["retry_diagnostics"]),row["retry_attempt"],budgets)
                or not authorized(node,row) or not manual(conn,row)):
            return False
        a=conn.execute("SELECT * FROM artifacts WHERE artifact_id=?",(row["artifact_id"],)).fetchone()
        if not matches(a,row) or imported_modules(_mask_comments(a["content"])):return False
        # A source rejected before dispatch must remain selectable on Windows.
        _prepare_lean(a["content"],row["target_declaration"],row["formal_statement"],permitted_modules=set())
        return True
    except (TypeError,KeyError,ValueError,AttributeError):
        return False
