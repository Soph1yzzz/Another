"""Exact, read-only event binding for post-migration formal jobs."""
from __future__ import annotations
import json
from .db import sha256_text, canonical_json
from .models import ConflictError, NotFoundError


def event(c, kind, id, typ):
    from .snapshot_reads import rows as read_rows
    rows = read_rows(c,
        "SELECT * FROM events WHERE entity_type=? AND entity_id=? AND event_type=? ORDER BY event_id LIMIT 2",
        (kind, id, typ),
    )
    return rows[0] if len(rows) == 1 else None


def digest(job):
    keys = (
        'problem_id', 'claim_id', 'claim_version', 'artifact_id', 'artifact_hash',
        'target_declaration', 'allowed_axioms_json', 'claim_hash',
        'formal_statement', 'dependencies_snapshot_json',
    )
    return sha256_text(canonical_json({k: job[k] for k in keys}))


def submission(c, x):
    e = event(c, 'finalization', x['attempt_id'], 'FORMALIZATION_SUBMITTED')
    if not e:
        return None
    try:
        p = json.loads(e['payload_json'])
        if not isinstance(p, dict) or p.get('source_hash') != x['source_hash'] or p.get('formal_hash') != x['formal_hash']:
            return None
        if e['actor_id'] != x['actor_id']:
            return None
        return e
    except (TypeError, ValueError, RecursionError):
        return None


def exact_job(svc, c, x, job):
    from . import research_cycle
    try:
        f, fh = research_cycle._target(svc, c, x['formal_claim_id'], x['formal_artifact_id'])
        if fh != x['formal_hash']:
            return False
        cl = f['claim']
        a = f['artifact']
        p = f['problem']
        return (
            job['problem_id'] == p['problem_id']
            and job['claim_id'] == x['formal_claim_id']
            and job['artifact_id'] == x['formal_artifact_id']
            and job['claim_version'] == cl['version']
            and job['claim_hash'] == cl['content_hash']
            and job['artifact_hash'] == a['content_hash']
            and job['formal_statement'] == cl['formal_statement']
            and json.loads(job['dependencies_snapshot_json']) == f['dependency_snapshot']
            and json.loads(job['allowed_axioms_json']) == json.loads(p['allowed_axioms_json'])
        )
    except (ConflictError, NotFoundError, ValueError, KeyError):
        return False


def declaration_matches(job):
    from .v4_composition import _formal_target
    try:return job['target_declaration']==_formal_target(job['formal_statement'])
    except (ValueError,KeyError,TypeError):return False


def submission_declaration(c, x, formal_statement):
    """Shared immutable submission gate for dispatch and verification."""
    from .v4_composition import _formal_target
    if submission(c, x) is None:
        raise ConflictError("Missing, ambiguous or mismatched formal submission event")
    try:
        return _formal_target(formal_statement)
    except (ValueError, TypeError) as e:
        raise ConflictError("Missing exact theorem declaration in formal_statement") from e


def choose(svc, c, job, after_attempt_id):
    from . import finalization
    rows = c.execute(
        "SELECT * FROM formalization_attempts WHERE formal_claim_id=? AND formal_artifact_id=? ORDER BY attempt_id",
        (job['claim_id'], job['artifact_id']),
    ).fetchall()
    if after_attempt_id is not None:
        rows = [x for x in rows if x['attempt_id'] == after_attempt_id]
    valid = []
    reason = "No matching attempt"
    for x in rows:
        try:
            declaration = submission_declaration(c,x,job['formal_statement'])
        except ConflictError as err:
            reason=str(err)
            continue
        e = submission(c, x)
        if not exact_job(svc, c, x, job) or declaration != job['target_declaration']:
            reason="Exact target, declaration or dependency pins disagree"
            continue
        try:
            finalization._attempt(svc, c, x['attempt_id'], check_order=False)
        except (ConflictError, NotFoundError, ValueError) as err:
            reason=str(err)
            continue
        valid.append((x, e))
    if len(valid) != 1:
        if after_attempt_id is not None:
            raise ConflictError('Exact formal submission unavailable: '+reason)
        return {'contract_rev': 1, 'purpose': 'EXPLORATION', 'job_digest': digest(job)}
    x, e = valid[0]
    return {
        'contract_rev': 1,
        'purpose': 'FORMAL',
        'attempt_id': x['attempt_id'],
        'archive_id': x['archive_id'],
        'submitted_event_id': e['event_id'],
        'source_hash': x['source_hash'],
        'formal_hash': x['formal_hash'],
        'job_digest': digest(job),
    }


def legacy_compatible(c, x, job, sub_event, req_event) -> bool:
    """Conservative compatibility for pre-migration jobs (D2 contract 4.1.6).

    Requires:
    - Unique prior submission for (formal_claim_id, formal_artifact_id) before req_event.
    - No missing/duplicate submission events on any attempt for the same target.
    - No clock/order inversion between created_at and event_id.
    - Legacy clock condition job.created_at >= x.created_at also holds.
    """
    if sub_event['event_id'] >= req_event['event_id'] or job['created_at'] < x['created_at']:
        return False
    prior = []
    for y in c.execute(
        "SELECT * FROM formalization_attempts WHERE formal_claim_id=? AND formal_artifact_id=?",
        (x['formal_claim_id'], x['formal_artifact_id']),
    ):
        ey = submission(c, y)
        if ey is None:
            # Missing or duplicate submission event makes legacy history ambiguous -> fail closed.
            return False
        if ey['event_id'] < req_event['event_id']:
            if job['created_at'] < y['created_at']:
                # Clock/order inversion -> do not auto-rescue.
                return False
            prior.append(y['attempt_id'])
        elif y['created_at'] <= job['created_at']:
            # Later event with earlier/equal timestamp -> clock/order inversion.
            return False
    return prior == [x['attempt_id']]


def _request(c, job, x=None):
    """Validate the order itself. Missing history cannot mean never submitted."""
    from . import v4_migration, snapshot_reads
    from .trust_evaluation import Incomplete
    q = event(c, 'verification_job', job['job_id'], 'VERIFICATION_REQUESTED')
    if not q or q['problem_id'] != job['problem_id'] or q['actor_id'] != job['requested_by']:
        raise Incomplete("Missing, ambiguous or mismatched verification request")
    try:
        p = json.loads(q['payload_json'])
    except (TypeError, ValueError, RecursionError) as exc:
        raise Incomplete("Malformed verification request") from exc
    if not isinstance(p, dict) or type(p.get('claim_version')) is not int or any(
            p.get(k) != job[k] for k in ('claim_id', 'claim_version', 'artifact_id', 'target_declaration')):
        raise Incomplete("Invalid verification request")
    b = p.get('v4_binding')
    if b is None and q['event_id'] <= v4_migration.legacy_highwater(c):
        return q, None
    if not isinstance(b, dict) or type(b.get('contract_rev')) is not int:
        raise Incomplete("Missing verification binding")
    expected = {'contract_rev': 1, 'purpose': 'EXPLORATION', 'job_digest': digest(job)}
    if b == expected:
        return q, b
    aid = b.get('attempt_id')
    if not isinstance(aid, str) or type(b.get('submitted_event_id')) is not int:
        raise Incomplete("Invalid formal verification binding")
    if x is None or x['attempt_id'] != aid:
        x = snapshot_reads.row(c, "SELECT * FROM formalization_attempts WHERE attempt_id=?", (aid,))
    e = submission(c, x) if x else None
    if (not e or e['event_id'] >= q['event_id'] or not declaration_matches(job)
            or x['formal_claim_id'] != job['claim_id'] or x['formal_artifact_id'] != job['artifact_id']):
        raise Incomplete("Verification order has no exact formal submission")
    expected.update(purpose='FORMAL', attempt_id=aid, archive_id=x['archive_id'],
                    submitted_event_id=e['event_id'], source_hash=x['source_hash'], formal_hash=x['formal_hash'])
    if b != expected:
        raise Incomplete("Formal verification request mismatch")
    return q, b


def matches(svc, c, x, job):
    try:
        q, b = _request(c, job, x)
        if b is not None:
            return b.get('attempt_id') == x['attempt_id'] and exact_job(svc, c, x, job)
        e = submission(c, x)
        return bool(e and exact_job(svc, c, x, job) and legacy_compatible(c, x, job, e, q))
    except (TypeError, ValueError, KeyError, ConflictError):
        return False


def same_binding(c, job, binding, *, required=False):
    try:
        return _request(c, job)[1] == binding
    except ConflictError:
        if required:
            raise
        return False


def latest(svc, c, x, work=None):
    from .trust_evaluation import Incomplete
    rows = c.execute(
        """SELECT j.* FROM verification_jobs j LEFT JOIN events e ON e.entity_id=j.job_id
           AND e.entity_type='verification_job' AND e.event_type='VERIFICATION_REQUESTED'
           WHERE j.claim_id=? AND j.artifact_id=? ORDER BY e.event_id IS NULL DESC, e.event_id DESC""",
        (x['formal_claim_id'], x['formal_artifact_id']),
    )
    for j in rows:
        if work is not None:
            work.add_candidate()
        q, b = _request(c, j, x)
        if b is not None:
            if b.get('attempt_id') != x['attempt_id']:
                continue
            if not exact_job(svc, c, x, j):
                raise Incomplete("Formal verification job differs from its submission")
        elif not matches(svc, c, x, j):
            continue
        return {'job_id': j['job_id'], 'status': j['status']}
    return None
