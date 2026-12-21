"""Local operator recovery; intentionally not an MCP tool."""
from .db import utc_now
from .worker_identity import worker_operation, _rotate_in_transaction
from . import worker_vault


def force_handoff(db, actor_id, *, persist=None, restore=None):
    """Return a compact consistent snapshot and replacement secret.

    Existing session ID, leases, votes and evidence are deliberately preserved.
    Never publish the returned bundle as an artifact or log it.
    """
    with worker_operation(db, actor_id):
        with db.write_tx() as c:
            # Check the current stored credential under the same per-worker
            # fence as rotation. A repeated recovery must not invalidate it.
            if restore is not None:
                current=restore(c)
                if current is not None:
                    return current
            handle = _rotate_in_transaction(db, c, actor_id)
            def rows(sql, *params):
                return [dict(row) for row in c.execute(sql, params)]
            snapshot = {
                "captured_at": utc_now(),
                "researcher_id": actor_id,
                "worker_handle": handle,
                "research_dispatch": rows("SELECT problem_id,expires_at FROM research_dispatch WHERE actor_id=?", actor_id),
                "finalization_dispatch": rows("SELECT d.archive_id,a.problem_id,a.claim_id,d.task_key,d.expires_at FROM finalization_dispatch d JOIN research_archives a USING(archive_id) WHERE d.actor_id=?", actor_id),
                "active_leases": rows("SELECT lease_id,problem_id,substr(work_key,1,512) AS work_key,length(work_key) AS work_key_length,fencing_token,expires_at FROM work_leases WHERE actor_id=? AND status='ACTIVE' AND expires_at>? ORDER BY updated_at DESC LIMIT 20", actor_id, utc_now()),
                "recent_artifacts": rows("SELECT artifact_id,problem_id,claim_id,claim_version,substr(kind,1,128) AS kind,substr(title,1,250) AS title,content_hash,created_at FROM artifacts WHERE actor_id=? ORDER BY created_at DESC,artifact_id DESC LIMIT 20", actor_id),
                "recent_claims": rows("SELECT claim_id,problem_id,version,substr(title,1,250) AS title,content_hash,formal_status,updated_at FROM claims WHERE actor_id=? ORDER BY updated_at DESC,claim_id DESC LIMIT 10", actor_id),
                "recent_jobs": rows("SELECT job_id,problem_id,claim_id,artifact_id,status,created_at FROM verification_jobs WHERE requested_by=? ORDER BY created_at DESC,job_id DESC LIMIT 10", actor_id),
                "recent_events": rows("SELECT event_id,problem_id,entity_type,entity_id,event_type,created_at FROM events WHERE actor_id=? ORDER BY event_id DESC LIMIT 30", actor_id),
                "unread_messages": rows("SELECT m.message_id,m.problem_id,m.claim_id,m.kind,m.sender_id,m.created_at FROM research_messages m LEFT JOIN research_message_receipts r USING(message_id) WHERE m.recipient_id=? AND r.message_id IS NULL ORDER BY m.created_at DESC,m.message_id DESC LIMIT 20", actor_id),
                "team_election": rows("SELECT election_id,problem_id,status,deadline,discovery_actor,audit_actor FROM team_elections ORDER BY round_no DESC LIMIT 1"),
                "unread_team_messages": rows("SELECT d.message_id,d.election_id,d.problem_id,d.kind,d.sender_id,d.created_at FROM team_discussions d JOIN team_discussion_receipts r USING(message_id) WHERE r.actor_id=? AND r.seen_at IS NULL ORDER BY d.created_at DESC,d.message_id DESC LIMIT 20", actor_id),
            }
            # Prefer explicit existing handoff artifacts; do not synthesize proof evidence.
            snapshot["handoff_artifacts"] = rows("SELECT artifact_id,problem_id,claim_id,content_hash,substr(title,1,250) AS title,created_at FROM artifacts WHERE actor_id=? AND (lower(title) LIKE '%handoff%' OR lower(title) LIKE '%handover%' OR title LIKE '%引継%' OR title LIKE '%引き継%') ORDER BY created_at DESC,artifact_id DESC LIMIT 5", actor_id)
            snapshot["resume_instructions"] = [
                "Use this private worker_handle with get_research_identity; verify researcher_id exactly. Do not join_research.",
                "Read handoff_artifacts and relevant recent_artifacts by exact artifact ID; independently verify current claims, evidence and reviews.",
                "Check current assignments, research messages and finalization queue before next_research_problem. Expired assignments are hints, not authorization.",
                "The snapshot is bounded metadata, not a full history or private reasoning. Reconcile with the current DB; do not assume unsaved work was committed.",
            ]
            # Flush the private prompt before committing rotation. A disk/write
            # failure rolls back the credential update, leaving the old worker valid.
            if worker_vault.required():
                worker_vault.store(snapshot)
            if persist is not None:
                persist(snapshot)
            return snapshot
