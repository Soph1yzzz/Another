"""Explicit additive D2 migration and operational state management.

Never invoked by HubDatabase._init_schema.
"""
from __future__ import annotations
import sqlite3
from .db import utc_now, sha256_text, canonical_json
from .models import ConflictError
from . import v4_trials, snapshot_reads

TABLES = {
    'v4_goal', 'v4_route', 'v4_input', 'v4_link', 'v4_note',
    'v4_failure_scope', 'v4_trial', 'v4_trial_ref', 'v4_offer',
    'v4_usage', 'v4_meta',
}
TRIGGERS = {
    f'v4_sync_{table}_{event}'
    for table in ('research_dispatch', 'finalization_dispatch')
    for event in ('insert', 'update', 'delete')
}
OPERATIONAL_MODES = ('ACTIVE', 'READ_ONLY', 'ORDER_ONLY')

# Optional for reads. Install only during the existing operator migration.
_RESOURCE_INDEX = """CREATE INDEX IF NOT EXISTS idx_v4_trial_recent_block
    ON v4_trial(closed_at)
    WHERE assignment_kind='FINAL' AND action='FORMALIZE_OR_RETRY' AND state='BLOCKED'"""


def statements(sql: str):
    buf = ''
    for line in sql.splitlines(keepends=True):
        buf += line
        if sqlite3.complete_statement(buf):
            yield buf
            buf = ''
    if buf.strip():
        raise ValueError('Incomplete schema')


def schema_fingerprint(conn) -> str:
    rows = snapshot_reads.metadata(conn,
        """SELECT type,name,sql FROM sqlite_master
           WHERE name GLOB 'v4_*' OR name GLOB 'idx_v4_*'
           ORDER BY type,name"""
    )
    return sha256_text(canonical_json([list(x) for x in rows]))


def migration_state(conn) -> dict:
    """Return validated v4 state or raise ConflictError on partial/corrupted state."""
    names = {
        r[0] for r in snapshot_reads.metadata(conn,
            "SELECT name FROM sqlite_master WHERE type='table' AND name GLOB 'v4_*'"
        )
    }
    if not names:
        # Also verify no orphaned v4 triggers/indexes exist on an unmigrated DB.
        stray = conn.execute(
            "SELECT name FROM sqlite_master WHERE type IN ('trigger','index') AND (name GLOB 'v4_*' OR name GLOB 'idx_v4_*') LIMIT 1"
        ).fetchone()
        if stray:
            raise ConflictError('Partial or orphaned D2 schema objects')
        return {'migrated': False, 'mode': 'UNMIGRATED', 'generation': 0, 'cursor': None}
    if names != TABLES:
        raise ConflictError('Partial or unexpected D2 schema')
    triggers = {
        r[0] for r in snapshot_reads.metadata(conn,
            "SELECT name FROM sqlite_master WHERE type='trigger' AND name GLOB 'v4_sync_*'"
        )
    }
    if not TRIGGERS <= triggers:
        raise ConflictError('D2 lease synchronization missing')
    row = snapshot_reads.row(conn,
        "SELECT schema_rev,mode,generation,cursor,source_digest FROM v4_meta WHERE component='core'", ()
    )
    if (
        not row
        or row[0] != 1
        or row[1] not in OPERATIONAL_MODES
        or type(row[2]) is not int
        or row[2] < 1
        or row[3] is None
        or not str(row[3]).isdigit()
        or row[4] != schema_fingerprint(conn)
    ):
        raise ConflictError('Invalid D2 migration metadata or schema')
    high = int(row[3])
    max_ev = snapshot_reads.row(conn, 'SELECT COALESCE(max(event_id),0) FROM events', ())[0]
    if high > max_ev:
        raise ConflictError('Event history lost')
    return {
        'migrated': True,
        'mode': row[1],
        'generation': row[2],
        'cursor': high,
    }


def validate(conn, *, require_active: bool = False) -> bool:
    try:
        st = migration_state(conn)
    except ConflictError as exc:
        raise RuntimeError(str(exc)) from exc
    if not st['migrated']:
        if require_active:
            raise RuntimeError('D2 migration required')
        return False
    return True


def legacy_highwater(conn) -> int:
    st = migration_state(conn)
    if not st['migrated'] or st['cursor'] is None:
        raise ConflictError('D2 migration required')
    return st['cursor']


def set_mode(db, mode: str) -> dict:
    """Operator transition between ACTIVE, READ_ONLY, and ORDER_ONLY.

    Always increments v4_meta.generation and clears archive_status_cache so
    stale cursors and advisory caches are invalidated atomically.
    Section 4.1 formal order checks remain enforced in all migrated modes.
    """
    if mode not in OPERATIONAL_MODES:
        raise ValueError(f'Unsupported v4 mode: {mode}')
    with db.write_tx() as conn:
        st = migration_state(conn)
        if not st['migrated']:
            raise ConflictError('D2 migration required')
        new_gen = st['generation'] + 1
        conn.execute(
            "UPDATE v4_meta SET mode=?, generation=?, updated_at=? WHERE component='core'",
            (mode, new_gen, utc_now()),
        )
        conn.execute("DELETE FROM archive_status_cache")
        return {'status': 'UPDATED', 'mode': mode, 'generation': new_gen, 'legacy_event_highwater': st['cursor']}


def audit_legacy_order_compatibility(svc) -> dict:
    """Inspect pre-migration formalization attempts against D2 section 4.1 legacy rules."""
    from . import v4_order
    with svc.db.read_tx() as conn:
        st = migration_state(conn)
        high = st['cursor'] if st['migrated'] else conn.execute('SELECT COALESCE(max(event_id),0) FROM events').fetchone()[0]
        attempts = conn.execute("SELECT * FROM formalization_attempts ORDER BY created_at, attempt_id").fetchall()
        ambiguous = []
        compatible = 0
        for x in attempts:
            sub = v4_order.submission(conn, x)
            if not sub:
                ambiguous.append({'attempt_id': x['attempt_id'], 'reason': 'MISSING_OR_DUPLICATE_SUBMISSION_EVENT'})
                continue
            jobs = conn.execute(
                "SELECT * FROM verification_jobs WHERE claim_id=? AND artifact_id=? ORDER BY created_at DESC, job_id DESC",
                (x['formal_claim_id'], x['formal_artifact_id']),
            ).fetchall()
            matched_legacy = False
            for j in jobs:
                q = v4_order.event(conn, 'verification_job', j['job_id'], 'VERIFICATION_REQUESTED')
                if not q:
                    ambiguous.append({'attempt_id':x['attempt_id'],'job_id':j['job_id'],'reason':'MISSING_OR_DUPLICATE_REQUEST_EVENT'})
                    continue
                if q['event_id'] <= high and j['created_at'] >= x['created_at']:
                    if v4_order.legacy_compatible(conn, x, j, sub, q):
                        matched_legacy = True
                    else:
                        ambiguous.append({'attempt_id': x['attempt_id'], 'job_id': j['job_id'], 'reason': 'LEGACY_AMBIGUOUS_OR_INVERTED'})
            if matched_legacy:
                compatible += 1
        return {
            'legacy_event_highwater': high,
            'total_attempts': len(attempts),
            'compatible_legacy_attempts': compatible,
            'ambiguous_or_missing': ambiguous,
            'clean_for_cutover': len(ambiguous) == 0,
        }


def migrate(db) -> dict:
    from . import v4_graph, v4_search
    with db.write_tx() as conn:
        names = {
            r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name GLOB 'v4_*'"
            )
        }
        if names:
            validate(conn, require_active=True)
            st = migration_state(conn)
            recent = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='index' AND tbl_name='v4_trial' "
                "AND name='idx_v4_trial_recent_block'"
            ).fetchone()
            if not recent or not v4_search.indexes_present(conn):
                if st['mode'] != 'ACTIVE':
                    raise RuntimeError('Index migration requires ACTIVE mode')
                if conn.execute("SELECT 1 FROM verification_jobs WHERE status IN ('QUEUED','RUNNING') LIMIT 1").fetchone() or conn.execute("SELECT 1 FROM lean_prechecks WHERE state IN ('QUEUED','RUNNING') LIMIT 1").fetchone():
                    raise RuntimeError('Index migration requires idle verifier queues')
                v4_search.install_indexes(conn)
                conn.execute(_RESOURCE_INDEX)
                conn.execute("UPDATE v4_meta SET generation=generation+1,source_digest=?,updated_at=? WHERE component='core'",(schema_fingerprint(conn),utc_now()))
                conn.execute("DELETE FROM archive_status_cache")
                validate(conn,require_active=True)
                return {'status':'INDEXES_UPDATED','mode':st['mode'],'generation':st['generation']+1}
            return {'status': 'ALREADY_MIGRATED', 'mode': st['mode'], 'generation': st['generation']}
        if (
            conn.execute("SELECT 1 FROM verification_jobs WHERE status IN ('QUEUED','RUNNING') LIMIT 1").fetchone()
            or conn.execute("SELECT 1 FROM lean_prechecks WHERE state IN ('QUEUED','RUNNING') LIMIT 1").fetchone()
        ):
            raise RuntimeError('Migration requires idle verifier queues')
        # Capture the legacy cutoff before any new D2 event. No old rows rewritten.
        high = conn.execute("SELECT COALESCE(max(event_id),0) FROM events").fetchone()[0]
        for sql in (v4_graph.SCHEMA, v4_trials.SCHEMA):
            for stmt in statements(sql):
                conn.execute(stmt)
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_v4_event_binding ON events(entity_type,entity_id,event_type,event_id)"
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_v4_strategy_problem_order ON strategy_outcomes(problem_id,created_at DESC,outcome_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_v4_artifact_problem_kind_order ON artifacts(problem_id,kind,created_at DESC,artifact_id)")
        v4_search.install_indexes(conn)
        conn.execute(_RESOURCE_INDEX)
        v4_trials.install_triggers(conn)
        # Scheduler caches have a different authoritative interpretation after migration.
        conn.execute("DELETE FROM archive_status_cache")
        # Bind only live original leases. No historical trial fabrication.
        actors = [
            r[0] for r in conn.execute(
                "SELECT actor_id FROM research_dispatch UNION SELECT actor_id FROM finalization_dispatch"
            )
        ]
        for actor in actors:
            v4_trials.sync_actor(conn, actor)
        conn.execute(
            "INSERT INTO v4_meta VALUES('core',1,'ACTIVE',1,?,?,?)",
            (str(high), schema_fingerprint(conn), utc_now()),
        )
        validate(conn, require_active=True)
        if conn.execute("PRAGMA foreign_key_check").fetchone():
            raise RuntimeError('D2 FK violation')
        return {'status': 'MIGRATED', 'legacy_event_highwater': high, 'tables': len(TABLES)}
