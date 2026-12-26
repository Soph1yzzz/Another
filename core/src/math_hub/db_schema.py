"""Base SQLite schema and ordered migrations inside the caller's transaction."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable

SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 10000;

CREATE TABLE IF NOT EXISTS artifact_uploads (
 upload_id TEXT PRIMARY KEY, actor_id TEXT NOT NULL REFERENCES actors(actor_id),
 problem_id TEXT NOT NULL REFERENCES problems(problem_id), idempotency_key TEXT NOT NULL,
 expected_bytes INTEGER NOT NULL, expected_sha256 TEXT NOT NULL, data BLOB NOT NULL,
 expires_at REAL NOT NULL, artifact_id TEXT REFERENCES artifacts(artifact_id),
 UNIQUE(actor_id,idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_artifact_upload_expiry ON artifact_uploads(expires_at);
CREATE INDEX IF NOT EXISTS idx_live_upload_actor_expiry ON artifact_uploads(actor_id,expires_at) WHERE artifact_id IS NULL;
CREATE INDEX IF NOT EXISTS idx_live_upload_expiry ON artifact_uploads(expires_at) WHERE artifact_id IS NULL;
CREATE TABLE IF NOT EXISTS lean_prechecks (
 precheck_id TEXT PRIMARY KEY, actor_id TEXT NOT NULL REFERENCES actors(actor_id),
 artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id), artifact_hash TEXT NOT NULL,
 target_declaration TEXT NOT NULL, formal_statement TEXT NOT NULL,
 state TEXT NOT NULL, created_at REAL NOT NULL, started_at REAL, finished_at REAL,
 diagnostics_json TEXT, UNIQUE(actor_id,artifact_id,target_declaration,formal_statement)
);





CREATE TABLE IF NOT EXISTS lean_precheck_retry_state (
 precheck_id TEXT PRIMARY KEY REFERENCES lean_prechecks(precheck_id) ON DELETE CASCADE,
 memory_mb INTEGER NOT NULL CHECK(memory_mb IN (4096,8192,12288,16384)),
 admission_waits INTEGER NOT NULL CHECK(admission_waits>=0),
 ready_at REAL NOT NULL,
 reason TEXT NOT NULL CHECK(reason IN ('ADMISSION_WAIT','MEMORY_LIMIT'))
);
CREATE INDEX IF NOT EXISTS idx_lean_prechecks_ready ON lean_precheck_retry_state(ready_at);
CREATE INDEX IF NOT EXISTS idx_precheck_actor_state ON lean_prechecks(actor_id,state);
CREATE INDEX IF NOT EXISTS idx_lean_prechecks_state ON lean_prechecks(state,created_at);
CREATE TABLE IF NOT EXISTS lane_reviews (
 review_id TEXT PRIMARY KEY, problem_id TEXT NOT NULL REFERENCES problems(problem_id),
 claim_id TEXT NOT NULL REFERENCES claims(claim_id), artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id),
 target_hash TEXT NOT NULL, reviewer_actor_id TEXT NOT NULL, author_actor_id TEXT NOT NULL,
 verdict TEXT NOT NULL, checks_json TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS research_archives (
 archive_id TEXT PRIMARY KEY, problem_id TEXT NOT NULL REFERENCES problems(problem_id),
 claim_id TEXT NOT NULL REFERENCES claims(claim_id), artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id),
 target_hash TEXT NOT NULL, status TEXT NOT NULL, snapshot_json TEXT NOT NULL, review_id TEXT NOT NULL REFERENCES lane_reviews(review_id),
 actor_id TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE(target_hash,status)
);
CREATE TABLE IF NOT EXISTS research_dispatch (
 actor_id TEXT PRIMARY KEY, problem_id TEXT NOT NULL REFERENCES problems(problem_id), expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS lane_queue (
 target_hash TEXT PRIMARY KEY, problem_id TEXT NOT NULL REFERENCES problems(problem_id),
 claim_id TEXT NOT NULL REFERENCES claims(claim_id), artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id),
 requested_by TEXT NOT NULL REFERENCES actors(actor_id), disposition TEXT NOT NULL,
 created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS lane_review_methods (
 review_id TEXT PRIMARY KEY REFERENCES lane_reviews(review_id),
 methods_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS novelty_preflights (
 preflight_id TEXT PRIMARY KEY, problem_id TEXT NOT NULL REFERENCES problems(problem_id),
 problem_version INTEGER NOT NULL, actor_id TEXT NOT NULL REFERENCES actors(actor_id),
 findings_json TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS novelty_preflight_problem ON novelty_preflights(problem_id,problem_version,created_at);
CREATE TABLE IF NOT EXISTS novelty_reports (
 report_id TEXT PRIMARY KEY, target_hash TEXT NOT NULL UNIQUE,
 problem_id TEXT NOT NULL REFERENCES problems(problem_id), claim_id TEXT NOT NULL REFERENCES claims(claim_id),
 artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id), preflight_id TEXT NOT NULL REFERENCES novelty_preflights(preflight_id),
 actor_id TEXT NOT NULL REFERENCES actors(actor_id), findings_json TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS novelty_reviews (
 review_id TEXT PRIMARY KEY, report_id TEXT NOT NULL REFERENCES novelty_reports(report_id),
 actor_id TEXT NOT NULL REFERENCES actors(actor_id), findings_json TEXT NOT NULL, created_at TEXT NOT NULL,
 UNIQUE(report_id,actor_id)
);
CREATE TABLE IF NOT EXISTS research_messages (
 message_id TEXT PRIMARY KEY, problem_id TEXT NOT NULL REFERENCES problems(problem_id),
 claim_id TEXT REFERENCES claims(claim_id), claim_version INTEGER,
 sender_id TEXT NOT NULL REFERENCES actors(actor_id), recipient_id TEXT NOT NULL REFERENCES actors(actor_id),
 kind TEXT NOT NULL, body TEXT NOT NULL, reply_to TEXT REFERENCES research_messages(message_id),
 lane_review_id TEXT REFERENCES lane_reviews(review_id), created_at TEXT NOT NULL,
 UNIQUE(lane_review_id,recipient_id)
);
CREATE INDEX IF NOT EXISTS research_messages_inbox ON research_messages(recipient_id,created_at,message_id);
CREATE TABLE IF NOT EXISTS research_message_receipts (
 message_id TEXT PRIMARY KEY REFERENCES research_messages(message_id),
 recipient_id TEXT NOT NULL REFERENCES actors(actor_id), disposition TEXT NOT NULL,
 note TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS artifact_attachments (
 artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id), filename TEXT NOT NULL,
 kind TEXT NOT NULL, sha256 TEXT NOT NULL, data BLOB NOT NULL,
 PRIMARY KEY(artifact_id,filename)
);
CREATE TABLE IF NOT EXISTS research_rounds (
 round_id TEXT PRIMARY KEY, problem_id TEXT NOT NULL REFERENCES problems(problem_id),
 round_no INTEGER NOT NULL, archive_id TEXT REFERENCES research_archives(archive_id),
 eligible_json TEXT NOT NULL, opened_at TEXT NOT NULL, deadline TEXT NOT NULL,
 decision TEXT NOT NULL CHECK(decision IN ('PENDING','CONTINUE','TIE_CONTINUE','ARCHIVE')),
 reason TEXT NOT NULL, closed_at TEXT, UNIQUE(problem_id,round_no)
);
CREATE TABLE IF NOT EXISTS discovery_assignments (
 actor_id TEXT PRIMARY KEY REFERENCES actors(actor_id), proactive INTEGER NOT NULL,
 expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS discovery_surveys (
 survey_id TEXT PRIMARY KEY, actor_id TEXT NOT NULL REFERENCES actors(actor_id),
 candidates_json TEXT NOT NULL, selected_index INTEGER, rationale TEXT NOT NULL,
 created_at TEXT NOT NULL, resolved_problem_id TEXT REFERENCES problems(problem_id)
);
CREATE INDEX IF NOT EXISTS discovery_surveys_recent ON discovery_surveys(created_at);
CREATE TABLE IF NOT EXISTS discovery_provenance (
 problem_id TEXT PRIMARY KEY REFERENCES problems(problem_id), survey_id TEXT UNIQUE NOT NULL REFERENCES discovery_surveys(survey_id),
 field TEXT NOT NULL, source_family TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS research_votes (
 round_id TEXT NOT NULL REFERENCES research_rounds(round_id), actor_id TEXT NOT NULL REFERENCES actors(actor_id),
 vote TEXT NOT NULL CHECK(vote IN ('CONTINUE','ARCHIVE','ABSTAIN')), reason_json TEXT NOT NULL,
 created_at TEXT NOT NULL, PRIMARY KEY(round_id,actor_id)
);

CREATE TABLE IF NOT EXISTS research_worker_invites (
 code_hash TEXT PRIMARY KEY, family TEXT NOT NULL CHECK(family IN ('gpt','neon')),
 issued_at TEXT NOT NULL, expires_at TEXT NOT NULL, redeemed_actor_id TEXT UNIQUE REFERENCES actors(actor_id),
 redeemed_at TEXT, activation_existing INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS research_worker_connections (
 family TEXT NOT NULL, transport_id TEXT NOT NULL, actor_id TEXT NOT NULL REFERENCES actors(actor_id),
 first_seen_at TEXT NOT NULL, PRIMARY KEY(family,transport_id,actor_id)
);
CREATE TABLE IF NOT EXISTS worker_transports (
 family TEXT NOT NULL, transport_id TEXT NOT NULL, actor_id TEXT NOT NULL REFERENCES actors(actor_id),
 created_at TEXT NOT NULL, PRIMARY KEY(family,transport_id)
);
CREATE TABLE IF NOT EXISTS actors (
    actor_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('AI', 'HUMAN', 'TRUSTED_VERIFIER')),
    token_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS problems (
    problem_id TEXT PRIMARY KEY,
    version INTEGER NOT NULL DEFAULT 1,
    title TEXT NOT NULL,
    source_ref TEXT NOT NULL DEFAULT '',
    original_statement TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT '',
    goal TEXT NOT NULL DEFAULT '',
    assumptions_json TEXT NOT NULL DEFAULT '[]',
    budget_limit REAL NOT NULL DEFAULT 100.0,
    budget_reserved REAL NOT NULL DEFAULT 0.0,
    budget_spent REAL NOT NULL DEFAULT 0.0,
    allowed_axioms_json TEXT NOT NULL DEFAULT '["Classical.choice","Quot.sound","propext"]',
    progress_status TEXT NOT NULL DEFAULT 'NOT_STARTED',
    solved_claim_id TEXT,
    solved_claim_version INTEGER,
    novelty_status TEXT NOT NULL DEFAULT 'UNINVESTIGATED',
    novelty_evidence TEXT NOT NULL DEFAULT '',
    publication_status TEXT NOT NULL DEFAULT 'INTERNAL',
    publication_approved_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS branches (
    branch_id TEXT PRIMARY KEY,
    problem_id TEXT NOT NULL REFERENCES problems(problem_id),
    parent_branch_id TEXT,
    base_version INTEGER NOT NULL,
    name TEXT NOT NULL,
    hypothesis TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    actor_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS claims (
    claim_id TEXT PRIMARY KEY,
    problem_id TEXT NOT NULL REFERENCES problems(problem_id),
    version INTEGER NOT NULL DEFAULT 1,
    parent_claim_id TEXT,
    branch_id TEXT,
    title TEXT NOT NULL,
    statement TEXT NOT NULL,
    formal_statement TEXT NOT NULL DEFAULT '',
    assumptions_json TEXT NOT NULL DEFAULT '[]',
    dependencies_json TEXT NOT NULL DEFAULT '[]',
    math_result_kind TEXT NOT NULL DEFAULT 'UNDECIDED',
    formal_status TEXT NOT NULL DEFAULT 'UNFORMALIZED',
    alignment_status TEXT NOT NULL DEFAULT 'UNVERIFIED',
    alignment_notes TEXT NOT NULL DEFAULT '',
    alignment_certified_by TEXT,
    content_hash TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS claim_revisions (
    revision_id TEXT PRIMARY KEY,
    claim_id TEXT NOT NULL REFERENCES claims(claim_id),
    version INTEGER NOT NULL,
    statement TEXT NOT NULL,
    formal_statement TEXT NOT NULL,
    assumptions_json TEXT NOT NULL,
    dependencies_json TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(claim_id, version)
);

CREATE TABLE IF NOT EXISTS artifacts (
    artifact_id TEXT PRIMARY KEY,
    problem_id TEXT NOT NULL REFERENCES problems(problem_id),
    claim_id TEXT REFERENCES claims(claim_id),
    claim_version INTEGER,
    branch_id TEXT,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    actor_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS verification_jobs (
    job_id TEXT PRIMARY KEY,
    problem_id TEXT NOT NULL REFERENCES problems(problem_id),
    claim_id TEXT NOT NULL REFERENCES claims(claim_id),
    claim_version INTEGER NOT NULL,
    artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id),
    artifact_hash TEXT NOT NULL,
    target_declaration TEXT NOT NULL,
    allowed_axioms_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'QUEUED',
    requested_by TEXT NOT NULL,
    session_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
);

CREATE TABLE IF NOT EXISTS verification_retry_state (
    job_id TEXT PRIMARY KEY REFERENCES verification_jobs(job_id),
    next_attempt INTEGER NOT NULL,
    ready_at TEXT NOT NULL,
    diagnostics_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS verification_evidence (
    evidence_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL REFERENCES verification_jobs(job_id),
    claim_id TEXT NOT NULL REFERENCES claims(claim_id),
    claim_version INTEGER NOT NULL,
    artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id),
    artifact_hash TEXT NOT NULL,
    target_declaration TEXT NOT NULL,
    verdict TEXT NOT NULL,
    axioms_used_json TEXT NOT NULL,
    unauthorized_axioms_json TEXT NOT NULL,
    toolchain_version TEXT NOT NULL,
    verifier_id TEXT NOT NULL,
    log_excerpt TEXT NOT NULL,
    signature_hmac TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS work_leases (
    lease_id TEXT PRIMARY KEY,
    problem_id TEXT NOT NULL REFERENCES problems(problem_id),
    work_key TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    fencing_token INTEGER NOT NULL,
    budget_reserved REAL NOT NULL DEFAULT 0.0,
    budget_spent REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fencing_counters (
    work_key TEXT PRIMARY KEY,
    counter INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS literature (
    lit_id TEXT PRIMARY KEY,
    problem_id TEXT NOT NULL REFERENCES problems(problem_id),
    citation TEXT NOT NULL,
    url TEXT NOT NULL DEFAULT '',
    retrieved_at TEXT NOT NULL,
    reference_section TEXT NOT NULL DEFAULT '',
    relation_to_problem TEXT NOT NULL DEFAULT '',
    checked_scope TEXT NOT NULL DEFAULT '',
    actor_id TEXT NOT NULL,
    session_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reviews (
    review_id TEXT PRIMARY KEY,
    claim_id TEXT NOT NULL REFERENCES claims(claim_id),
    claim_version INTEGER NOT NULL,
    kind TEXT NOT NULL,
    reviewer_actor_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    disclosed_at TEXT NOT NULL,
    method TEXT NOT NULL,
    verdict TEXT NOT NULL,
    notes TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS skills (
    skill_id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    active_version INTEGER,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS skill_versions (
    skill_version_id TEXT PRIMARY KEY,
    skill_id TEXT NOT NULL REFERENCES skills(skill_id),
    version INTEGER NOT NULL,
    purpose TEXT NOT NULL,
    valid_conditions TEXT NOT NULL DEFAULT '',
    inputs_spec TEXT NOT NULL DEFAULT '',
    expected_outputs TEXT NOT NULL DEFAULT '',
    resource_needs TEXT NOT NULL DEFAULT '',
    failure_conditions TEXT NOT NULL DEFAULT '',
    definition_text TEXT NOT NULL,
    evaluation_notes TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'PROPOSED',
    actor_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(skill_id, version)
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    idempotency_key TEXT PRIMARY KEY,
    operation TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    problem_id TEXT,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);




CREATE INDEX IF NOT EXISTS idx_events_problem ON events(problem_id, event_id);
CREATE INDEX IF NOT EXISTS idx_claims_problem ON claims(problem_id);
-- Read the reverse dependency graph without visiting proof text pages.
CREATE INDEX IF NOT EXISTS idx_nonempty_dependencies
    ON claims(claim_id,dependencies_json) WHERE dependencies_json != '[]';
CREATE INDEX IF NOT EXISTS idx_state_claim_order ON claims(problem_id,updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_literal_revision_order ON claim_revisions(created_at DESC,revision_id);
CREATE INDEX IF NOT EXISTS idx_literal_literature_order ON literature(retrieved_at DESC,lit_id);
CREATE INDEX IF NOT EXISTS idx_precheck_running_target ON lean_prechecks(artifact_id,artifact_hash) WHERE state='RUNNING';
CREATE INDEX IF NOT EXISTS idx_search_artifact_meta ON artifacts(problem_id,created_at DESC,artifact_id,title,content_hash);
-- Keep both metadata reads away from overflow pages containing proof text.
CREATE INDEX IF NOT EXISTS idx_artifact_catalog
  ON artifacts(problem_id,created_at,artifact_id,claim_id,claim_version,branch_id,kind,title,content_hash,actor_id);
CREATE INDEX IF NOT EXISTS idx_lane_page ON lane_queue(created_at,target_hash);
CREATE INDEX IF NOT EXISTS idx_lane_problem_page ON lane_queue(problem_id,created_at,target_hash);
CREATE INDEX IF NOT EXISTS idx_artifact_titles
  ON artifacts(created_at DESC,artifact_id,problem_id,claim_id,claim_version,title);
CREATE INDEX IF NOT EXISTS idx_vjobs_upload_state ON verification_jobs(artifact_id,status);
CREATE INDEX IF NOT EXISTS idx_recent_served ON verification_jobs(finished_at DESC,requested_by) WHERE status='DONE';
CREATE INDEX IF NOT EXISTS idx_artifacts_claim ON artifacts(claim_id, claim_version);
-- The provenance predicate has three equalities, followed by a historical
-- time bound. An index with kind/time first scans other claims' proof bodies.
CREATE INDEX IF NOT EXISTS idx_artifact_author_provenance
  ON artifacts(claim_id,kind,content_hash,created_at,actor_id);
-- Negative reviews follow exact content across repackaging, not target_hash
-- alone. This is an access path only; the full content checks are unchanged.
CREATE INDEX IF NOT EXISTS idx_lane_negative_claim
  ON lane_reviews(claim_id,artifact_id) WHERE verdict='MISALIGNED';
CREATE INDEX IF NOT EXISTS idx_leases_work ON work_leases(work_key, status);
CREATE INDEX IF NOT EXISTS idx_leases_problem_active_exp ON work_leases(problem_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_leases_recent ON work_leases(problem_id, updated_at DESC)
  WHERE status IN ('ACTIVE', 'EXPIRED');
CREATE INDEX IF NOT EXISTS idx_vjobs_recent ON verification_jobs(status,finished_at DESC,job_id DESC,requested_by);
CREATE INDEX IF NOT EXISTS idx_vjobs_status ON verification_jobs(status, created_at);
CREATE INDEX IF NOT EXISTS idx_vjobs_artifact_order ON verification_jobs(claim_id,artifact_id,created_at,status);
-- Archive snapshots can span thousands of overflow pages. Dispatch checks
-- the live source via its immutable references, never the saved JSON copy.
CREATE INDEX IF NOT EXISTS idx_archive_source_refs
  ON research_archives(archive_id,status,problem_id,claim_id,artifact_id,target_hash,review_id);
CREATE INDEX IF NOT EXISTS idx_archive_problem_page
  ON research_archives(problem_id,status,created_at,archive_id);
CREATE INDEX IF NOT EXISTS idx_claim_history_order
  ON events(problem_id,entity_id,event_id)
  WHERE entity_type='claim' AND event_type IN ('CLAIM_PROPOSED','CONFLICT_BRANCHED','CLAIM_UPDATED');
CREATE INDEX IF NOT EXISTS idx_archive_claim_artifact ON research_archives(claim_id,artifact_id);
CREATE INDEX IF NOT EXISTS idx_archive_claim_status_order ON research_archives(claim_id,status,archive_id);
CREATE INDEX IF NOT EXISTS idx_evidence_artifact_hash ON verification_evidence(artifact_hash,verdict,created_at);
CREATE INDEX IF NOT EXISTS idx_evidence_artifact_order ON verification_evidence(claim_id,claim_version,artifact_id,created_at);
CREATE INDEX IF NOT EXISTS idx_evidence_job_order ON verification_evidence(job_id,created_at,evidence_id);
CREATE INDEX IF NOT EXISTS idx_evidence_claim_order ON verification_evidence(claim_id,created_at,evidence_id);
"""


def migrate(
    conn: sqlite3.Connection,
    *,
    rotate_legacy_credentials: Callable[[sqlite3.Connection], None],
) -> None:
    cols=conn.execute("PRAGMA table_info(research_rounds)").fetchall()
    if any(r["name"]=="archive_id" and r["notnull"] for r in cols):
        conn.execute("""CREATE TABLE research_rounds_new (
                      round_id TEXT PRIMARY KEY, problem_id TEXT NOT NULL REFERENCES problems(problem_id),
                      round_no INTEGER NOT NULL, archive_id TEXT REFERENCES research_archives(archive_id),
                      eligible_json TEXT NOT NULL, opened_at TEXT NOT NULL, deadline TEXT NOT NULL,
                      decision TEXT NOT NULL CHECK(decision IN ('PENDING','CONTINUE','TIE_CONTINUE','ARCHIVE')),
                      reason TEXT NOT NULL, closed_at TEXT, UNIQUE(problem_id,round_no))""")
        conn.execute("INSERT INTO research_rounds_new SELECT * FROM research_rounds")
        conn.execute("DROP TABLE research_rounds")
        conn.execute("ALTER TABLE research_rounds_new RENAME TO research_rounds")
        if any(r["name"]=="archive_id" and r["notnull"] for r in conn.execute("PRAGMA table_info(research_rounds)")):raise RuntimeError("Nullable archive migration unsuccessful")
        if conn.execute("PRAGMA foreign_key_check").fetchone(): raise RuntimeError("Research round migration violates foreign keys")
    invite_cols={r["name"] for r in conn.execute("PRAGMA table_info(research_worker_invites)")}
    if "credential_version" not in invite_cols:
        conn.execute("ALTER TABLE research_worker_invites ADD COLUMN credential_version INTEGER NOT NULL DEFAULT 3")
    # Historical v3.3 deterministic newly minted handles are no longer eligible.
    # Production currently has no such redemptions; preserve the history.
    indexes=[tuple(q["name"] for q in conn.execute("PRAGMA index_info("+r["name"]+")")) for r in conn.execute("PRAGMA index_list(deferred_revalidation)") if r["unique"]]
    oldkey=("finding_id","binding_hash","affected_problem_id","affected_version")
    newkey=("finding_id","binding_hash","affected_problem_id","snapshot_hash")
    if oldkey in indexes:
        conn.execute("""CREATE TABLE deferred_revalidation_new(
                      deferred_id TEXT PRIMARY KEY, finding_id TEXT NOT NULL REFERENCES audit_findings(finding_id),
                      binding_hash TEXT NOT NULL, affected_problem_id TEXT NOT NULL REFERENCES problems(problem_id),
                      affected_version INTEGER NOT NULL, snapshot_hash TEXT NOT NULL, snapshot_json TEXT NOT NULL,
                      status TEXT NOT NULL CHECK(status IN ('WAITING_EXTERNAL_CONFIRMATION','APPROVED_FOR_REVIEW')),
                      created_at TEXT NOT NULL, approval_json TEXT,
                      UNIQUE(finding_id,binding_hash,affected_problem_id,snapshot_hash))""")
        conn.execute("INSERT INTO deferred_revalidation_new SELECT * FROM deferred_revalidation")
        conn.execute("DROP TABLE deferred_revalidation")
        conn.execute("ALTER TABLE deferred_revalidation_new RENAME TO deferred_revalidation")
        indexes=[tuple(q["name"] for q in conn.execute("PRAGMA index_info("+r["name"]+")")) for r in conn.execute("PRAGMA index_list(deferred_revalidation)") if r["unique"]]
        if newkey not in indexes or oldkey in indexes or conn.execute("PRAGMA foreign_key_check").fetchone():
            raise RuntimeError("Deferred snapshot migration failed")
    if newkey not in indexes:raise RuntimeError("Deferred snapshot unique key missing")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_lane_target_order ON lane_reviews(target_hash,created_at,review_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_evidence_claim_version ON verification_evidence(claim_id,claim_version,created_at)")
    if conn.execute("PRAGMA user_version").fetchone()[0] < 2:
        # Retain prior evidence as history, but never trust the old verifier.
        for table, columns in {
            "verification_jobs": {"claim_hash": "TEXT NOT NULL DEFAULT ''", "dependencies_snapshot_json": "TEXT NOT NULL DEFAULT '{}'", "formal_statement": "TEXT NOT NULL DEFAULT ''"},
            "verification_evidence": {"claim_hash": "TEXT NOT NULL DEFAULT ''", "dependencies_snapshot_json": "TEXT NOT NULL DEFAULT '{}'", "policy_version": "INTEGER NOT NULL DEFAULT 0"},
        }.items():
            existing = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
            for name, typ in columns.items():
                if name not in existing:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {typ}")
        conn.execute("UPDATE verification_jobs SET status='STALE' WHERE status IN ('QUEUED','RUNNING')")
        conn.execute("UPDATE claims SET formal_status='REVERIFY_REQUIRED', alignment_status='UNVERIFIED' WHERE formal_status='FORMAL_VERIFIED'")
        conn.execute("UPDATE problems SET solved_claim_id=NULL, solved_claim_version=NULL, progress_status='EXPLORING', publication_status='INTERNAL', publication_approved_by=NULL WHERE solved_claim_id IS NOT NULL")
        rotate_legacy_credentials(conn)
        conn.execute("PRAGMA user_version=2")
    if "world_first" not in {r["name"] for r in conn.execute("PRAGMA table_info(final_publication_approvals)")}:
        conn.execute("ALTER TABLE final_publication_approvals ADD COLUMN world_first INTEGER NOT NULL DEFAULT 0 CHECK(world_first IN (0,1))")
    if conn.execute("PRAGMA user_version").fetchone()[0] < 3:
        # Previous solved/publication flags lacked the new gate. Preserve all historical evidence.
        conn.execute("UPDATE problems SET solved_claim_id=NULL, solved_claim_version=NULL, progress_status='EXPLORING' WHERE solved_claim_id IS NOT NULL")
        conn.execute("UPDATE problems SET publication_status='INTERNAL',publication_approved_by=NULL WHERE publication_status='APPROVED'")
        conn.execute("UPDATE claims SET formal_status='REVERIFY_REQUIRED' WHERE formal_status='FORMAL_VERIFIED'")
        conn.execute("PRAGMA user_version=3")
    if conn.execute("PRAGMA user_version").fetchone()[0] < 4:
        # Policy 3 signatures remain history; only current Policy 4 can support certification.
        conn.execute("""UPDATE claims SET formal_status='REVERIFY_REQUIRED' WHERE formal_status='FORMAL_VERIFIED'
                        AND EXISTS(SELECT 1 FROM verification_evidence e WHERE e.claim_id=claims.claim_id AND e.claim_version=claims.version AND e.policy_version=3 AND e.verdict='FORMAL_VERIFIED')
                        AND NOT EXISTS(SELECT 1 FROM verification_evidence e WHERE e.claim_id=claims.claim_id AND e.claim_version=claims.version AND e.policy_version=4 AND e.verdict='FORMAL_VERIFIED' AND e.claim_hash=claims.content_hash)""")
        conn.execute("""UPDATE problems SET solved_claim_id=NULL,solved_claim_version=NULL,progress_status='EXPLORING',publication_status='INTERNAL',publication_approved_by=NULL
                        WHERE solved_claim_id IN (SELECT claim_id FROM claims WHERE formal_status='REVERIFY_REQUIRED')""")
        conn.execute("""UPDATE problems SET publication_status='INTERNAL',publication_approved_by=NULL WHERE publication_status='APPROVED' AND problem_id IN (
                        SELECT a.problem_id FROM final_publication_approvals a JOIN formalization_attempts f ON f.attempt_id=a.attempt_id JOIN claims c ON c.claim_id=f.formal_claim_id WHERE c.formal_status='REVERIFY_REQUIRED')""")
        conn.execute("PRAGMA user_version=4")
    retry_sql=conn.execute("SELECT sql FROM sqlite_master WHERE name='lean_precheck_retry_state'").fetchone()[0]
    if "16384" not in retry_sql:
        conn.execute("""CREATE TABLE lean_precheck_retry_state_new(
                        precheck_id TEXT PRIMARY KEY REFERENCES lean_prechecks(precheck_id) ON DELETE CASCADE,
                        memory_mb INTEGER NOT NULL CHECK(memory_mb IN (4096,8192,12288,16384)),
                        admission_waits INTEGER NOT NULL CHECK(admission_waits>=0),
                        ready_at REAL NOT NULL,
                        reason TEXT NOT NULL CHECK(reason IN ('ADMISSION_WAIT','MEMORY_LIMIT')))""")
        conn.execute("INSERT INTO lean_precheck_retry_state_new SELECT * FROM lean_precheck_retry_state")
        conn.execute("DROP TABLE lean_precheck_retry_state")
        conn.execute("ALTER TABLE lean_precheck_retry_state_new RENAME TO lean_precheck_retry_state")
        if conn.execute("PRAGMA foreign_key_check").fetchone():raise RuntimeError("Resource retry migration FK violation")
    from .archive_cache import install as install_archive_cache
    install_archive_cache(conn)
    conn.execute('CREATE INDEX IF NOT EXISTS idx_literal_artifact_order ON artifacts(created_at DESC,artifact_id)')
    from .archive_storage import install as install_archive_storage
    install_archive_storage(conn)
    from .verification_queue import install as install_verification_queue
    install_verification_queue(conn)
