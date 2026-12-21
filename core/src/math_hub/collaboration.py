"""Persistent, chat-scoped research dialogue. Messages are not authority or verdicts."""
import json
import uuid
from .db import utc_now, canonical_json, sha256_text
from .models import ConflictError, NotFoundError, PermissionBoundaryError

KINDS=("QUESTION","REVISION_REQUEST","COUNTEREXAMPLE","SUGGESTION","RESPONSE","COLLABORATION","HELP_REQUEST","HYPOTHESIS","CRITIQUE","INSIGHT","DISCUSSION","PROPOSAL")
RECEIPTS=("ACKNOWLEDGED","DEFERRED","RESPONDED")

def _insert(conn, *, problem_id, claim_id, claim_version, sender_id, recipient_id, kind, body, reply_to=None, lane_review_id=None, message_id=None):
    mid=message_id or "msg_"+uuid.uuid4().hex
    conn.execute("INSERT INTO research_messages VALUES (?,?,?,?,?,?,?,?,?,?,?)",(mid,problem_id,claim_id,claim_version,sender_id,recipient_id,kind,body,reply_to,lane_review_id,utc_now()))
    return mid

def send_research_message(svc, *, problem_id, recipient_id, kind, body, actor_id, session_id, idempotency_key, claim_id=None, claim_version=None, reply_to=None):
    if kind not in KINDS or not isinstance(body,str) or not 1<=len(body.strip())<=12000:
        raise ValueError("Valid message kind and substantive body (max 12000 characters) required")
    if not isinstance(idempotency_key,str) or not idempotency_key:
        raise ValueError("idempotency_key required")
    if actor_id==recipient_id:
        raise PermissionBoundaryError("Cannot send a research message to yourself")
    if (claim_id is None)!=(claim_version is None):
        raise ValueError("claim_id and exact claim_version must be supplied together")
    if kind in ("REVISION_REQUEST","COUNTEREXAMPLE") and claim_id is None:
        raise ValueError("Revision requests and counterexamples require an exact claim version")
    request_hash=sha256_text(canonical_json({k:v for k,v in locals().items() if k not in {"svc","session_id","idempotency_key"}}))
    with svc.db.write_tx() as conn:
        cached=svc._check_idempotency(conn,idempotency_key,"send_research_message",actor_id,request_hash)
        if cached is not None: return cached
        if not conn.execute("SELECT 1 FROM actors WHERE actor_id=? AND role='AI'",(recipient_id,)).fetchone():
            raise NotFoundError("Recipient researcher not found")
        if not conn.execute("SELECT 1 FROM problems WHERE problem_id=?",(problem_id,)).fetchone():
            raise NotFoundError("Problem not found")
        if claim_id is not None and not conn.execute("SELECT 1 FROM claim_revisions r JOIN claims c ON c.claim_id=r.claim_id WHERE r.claim_id=? AND r.version=? AND c.problem_id=?",(claim_id,claim_version,problem_id)).fetchone():
            raise ConflictError("Claim revision not found in target problem")
        if reply_to:
            parent=conn.execute("SELECT * FROM research_messages WHERE message_id=?",(reply_to,)).fetchone()
            if not parent or parent["recipient_id"]!=actor_id or parent["sender_id"]!=recipient_id:
                raise PermissionBoundaryError("Reply requires a message received from that researcher")
            if (parent["problem_id"],parent["claim_id"],parent["claim_version"])!=(problem_id,claim_id,claim_version):
                raise ConflictError("Reply must preserve the original subject revision")
        elif kind=="RESPONSE":
            raise ValueError("RESPONSE requires reply_to")
        mid=_insert(conn,problem_id=problem_id,claim_id=claim_id,claim_version=claim_version,sender_id=actor_id,recipient_id=recipient_id,kind=kind,body=body,reply_to=reply_to)
        if reply_to:
            conn.execute("INSERT OR IGNORE INTO research_message_receipts VALUES (?,?,?,?,?)",(reply_to,actor_id,"RESPONDED","Reply "+mid,utc_now()))
        svc.db.record_event(conn,problem_id=problem_id,entity_type="research_message",entity_id=mid,event_type="RESEARCH_MESSAGE_SENT",payload={"kind":kind,"recipient_id":recipient_id,"claim_id":claim_id,"claim_version":claim_version},actor_id=actor_id,session_id=session_id)
        response={"message_id":mid,"recipient_id":recipient_id,"kind":kind,"reply_to":reply_to}
        svc._save_idempotency(conn,idempotency_key,"send_research_message",actor_id,response,request_hash)
        return response

_SELECT="SELECT m.*,r.disposition AS receipt,r.note AS receipt_note,r.created_at AS acknowledged_at FROM research_messages m LEFT JOIN research_message_receipts r ON m.message_id=r.message_id"

def inbox(conn, actor_id, limit=1):
    return [dict(r) for r in conn.execute(_SELECT+" WHERE m.recipient_id=? AND r.message_id IS NULL ORDER BY CASE WHEN m.lane_review_id IS NOT NULL THEN 0 ELSE 1 END,m.created_at,m.message_id LIMIT ?",(actor_id,limit))]

def list_research_messages(svc, *, actor_id, problem_id=None, unread_only=False, limit=20, offset=0):
    with svc.db.read_tx() as conn:
        return [dict(r) for r in conn.execute(_SELECT+" WHERE (m.sender_id=? OR m.recipient_id=?) AND (? IS NULL OR m.problem_id=?) AND (?=0 OR (m.recipient_id=? AND r.message_id IS NULL)) ORDER BY m.created_at DESC,m.message_id DESC LIMIT ? OFFSET ?",(actor_id,actor_id,problem_id,problem_id,int(bool(unread_only)),actor_id,max(1,min(50,int(limit))),max(0,int(offset))))]

def acknowledge_research_message(svc, *, message_id, disposition, note, actor_id, session_id):
    if disposition not in RECEIPTS or not isinstance(note,str) or not 1<=len(note.strip())<=4000:
        raise ValueError("Receipt requires disposition and note")
    if disposition=="RESPONDED":
        raise ValueError("Use send_research_message with reply_to to record a response")
    with svc.db.write_tx() as conn:
        m=conn.execute("SELECT * FROM research_messages WHERE message_id=?",(message_id,)).fetchone()
        if not m or m["recipient_id"]!=actor_id:
            raise PermissionBoundaryError("Only the recipient can acknowledge")
        previous=conn.execute("SELECT * FROM research_message_receipts WHERE message_id=?",(message_id,)).fetchone()
        if previous:
            if previous['disposition']!=disposition or previous['note']!=note:
                raise ConflictError('Receipt is immutable')
            return {'message_id':message_id,'disposition':disposition,'note':note,'mathematical_issue_resolved':False}
        conn.execute("INSERT INTO research_message_receipts VALUES (?,?,?,?,?)",(message_id,actor_id,disposition,note,utc_now()))
        svc.db.record_event(conn,problem_id=m["problem_id"],entity_type="research_message",entity_id=message_id,event_type="RESEARCH_MESSAGE_ACKNOWLEDGED",payload={"disposition":disposition},actor_id=actor_id,session_id=session_id)
        return {"message_id":message_id,"disposition":disposition,"note":note,"mathematical_issue_resolved":False}

def deliver_lane(conn, review, target):
    """Deduplicate automatic routing by immutable review ID and recipient."""
    for recipient in {target["author_actor_id"],target["artifact"]["actor_id"]}:
        if recipient==review["reviewer_actor_id"]: continue
        if conn.execute("SELECT 1 FROM research_messages WHERE lane_review_id=? AND recipient_id=?",(review["review_id"],recipient)).fetchone(): continue
        body="Independent Lane review MISALIGNED. Read the exact review and target, correct or rebut the findings, then submit a new target for independent review. Acknowledgement is not resolution."
        _insert(conn,problem_id=review["problem_id"],claim_id=review["claim_id"],claim_version=target["claim"]["version"],sender_id=review["reviewer_actor_id"],recipient_id=recipient,kind="REVISION_REQUEST",body=body,lane_review_id=review["review_id"])

def read_lane_review(svc, review_id):
    with svc.db.read_tx() as conn:
        r=conn.execute("SELECT * FROM lane_reviews WHERE review_id=?",(review_id,)).fetchone()
        if not r: raise NotFoundError("Lane review not found")
        result=dict(r)
        result["checks"]=json.loads(result.pop("checks_json"))
        methods=conn.execute("SELECT methods_json FROM lane_review_methods WHERE review_id=?",(review_id,)).fetchone()
        result["methods"]=json.loads(methods["methods_json"]) if methods else {}
        return result
