"""Semantic quorum for one exact mapping. Historical rows are not proof evidence."""
from .worker_identity import FAMILIES, family_of


def freeze_previous_policy(conn):
    # Called inside the exclusive schema migration transaction, before serving.
    # A restart never extends this set. No timestamp or caller-supplied policy.
    if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='alignment_v1_passes'").fetchone():
        return
    conn.execute("""CREATE TABLE alignment_v1_passes (
        alignment_id TEXT PRIMARY KEY, attempt_id TEXT NOT NULL, evidence_id TEXT NOT NULL,
        binding_hash TEXT NOT NULL, actor_id TEXT NOT NULL) WITHOUT ROWID""")
    conn.execute("""INSERT INTO alignment_v1_passes
        SELECT alignment_id,attempt_id,evidence_id,binding_hash,actor_id
        FROM formal_alignment_reviews WHERE verdict='PASS'""")


def reviewer_family(actor):
    # Bare transport principals are not individual researchers.
    return family_of(actor) if actor and actor not in FAMILIES else None


def decision(conn, reviews):
    passed = [r for r in reviews if r["verdict"] == "PASS"]
    missing = sorted(FAMILIES - {reviewer_family(r["actor_id"]) for r in passed})
    legacy = any(conn.execute("""
        SELECT 1 FROM alignment_v1_passes WHERE alignment_id=:alignment_id
        AND attempt_id=:attempt_id AND evidence_id=:evidence_id
        AND binding_hash=:binding_hash AND actor_id=:actor_id""", r).fetchone()
        for r in passed if reviewer_family(r["actor_id"]))
    return missing, legacy


def eligible(actor, attempt):
    return (actor not in attempt["excluded_reviewers"]
            and reviewer_family(actor) in attempt["missing_families"])
