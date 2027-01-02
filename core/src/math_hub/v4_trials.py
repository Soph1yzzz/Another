"""Advisory ROOT accounting, tied to existing dispatch rows; never grants work authority."""
from __future__ import annotations
from datetime import datetime, timezone, timedelta
import json
import uuid
from .db import canonical_json, sha256_text, utc_now
from .models import ConflictError, NotFoundError, PermissionBoundaryError

SCHEMA = """
CREATE TABLE IF NOT EXISTS v4_meta (
 component TEXT PRIMARY KEY, schema_rev INTEGER NOT NULL, mode TEXT NOT NULL,
 generation INTEGER NOT NULL, cursor TEXT, source_digest TEXT, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS v4_trial (
 trial_id TEXT PRIMARY KEY, actor_id TEXT NOT NULL REFERENCES actors(actor_id),
 problem_id TEXT NOT NULL REFERENCES problems(problem_id), action TEXT NOT NULL,
 assignment_kind TEXT NOT NULL CHECK(assignment_kind IN ('RESEARCH','FINAL')),
 target_key TEXT NOT NULL, archive_id TEXT REFERENCES research_archives(archive_id), task_key TEXT,
 assigned_at TEXT NOT NULL, expires_at TEXT NOT NULL, generation INTEGER NOT NULL CHECK(generation>0),
 goal_id TEXT, goal_rev INTEGER, route_id TEXT, route_rev INTEGER,
 purpose TEXT NOT NULL, method_json TEXT, delta TEXT, basis_hash TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('ACTIVE','COMPLETED','BLOCKED','EXPIRED','SUPERSEDED','RELEASED')),
 state_rev INTEGER NOT NULL CHECK(state_rev>0), closed_at TEXT, prior_trial_id TEXT REFERENCES v4_trial(trial_id),
 UNIQUE(actor_id,generation),
 FOREIGN KEY(goal_id,goal_rev) REFERENCES v4_goal(goal_id,rev),
 FOREIGN KEY(route_id,route_rev) REFERENCES v4_route(route_id,rev),
 CHECK((goal_id IS NULL)=(goal_rev IS NULL)), CHECK((route_id IS NULL)=(route_rev IS NULL)),
 CHECK((assignment_kind='FINAL' AND archive_id IS NOT NULL AND task_key IS NOT NULL) OR
       (assignment_kind='RESEARCH' AND archive_id IS NULL AND task_key IS NULL)),
 CHECK((state='ACTIVE')=(closed_at IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_v4_trial_active ON v4_trial(actor_id) WHERE state='ACTIVE';
CREATE INDEX IF NOT EXISTS idx_v4_trial_actor ON v4_trial(actor_id,state,expires_at);
CREATE INDEX IF NOT EXISTS idx_v4_trial_archive ON v4_trial(archive_id,task_key,generation);
CREATE TABLE IF NOT EXISTS v4_trial_ref (
 trial_id TEXT NOT NULL REFERENCES v4_trial(trial_id), ref_kind TEXT NOT NULL
 CHECK(ref_kind IN ('artifact','strategy','attempt','job','precheck')), ref_id TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('RESULT','CITATION')), linked_at TEXT NOT NULL,
 PRIMARY KEY(trial_id,ref_kind,ref_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_v4_ref_owner ON v4_trial_ref(ref_kind,ref_id) WHERE role='RESULT';
CREATE INDEX IF NOT EXISTS idx_v4_ref_reverse ON v4_trial_ref(ref_kind,ref_id);
CREATE TABLE IF NOT EXISTS v4_offer (
 offer_id TEXT PRIMARY KEY, trial_id TEXT NOT NULL REFERENCES v4_trial(trial_id),
 actor_id TEXT NOT NULL REFERENCES actors(actor_id), problem_id TEXT NOT NULL REFERENCES problems(problem_id),
 problem_version INTEGER NOT NULL, round_ref TEXT NOT NULL, policy_version TEXT NOT NULL,
 snapshot_event_id INTEGER NOT NULL, eligible_digest TEXT NOT NULL, options_json TEXT NOT NULL,
 presented_at TEXT NOT NULL, choice TEXT, choice_source TEXT,
 UNIQUE(trial_id,policy_version)
);
CREATE INDEX IF NOT EXISTS idx_v4_offer_scope ON v4_offer(actor_id,problem_id,presented_at);
CREATE TABLE IF NOT EXISTS v4_usage (
 source_kind TEXT NOT NULL, source_id TEXT NOT NULL, metric TEXT NOT NULL, segment TEXT NOT NULL,
 trial_id TEXT REFERENCES v4_trial(trial_id), quantity REAL, unit TEXT NOT NULL,
 quality TEXT NOT NULL CHECK(quality IN ('OBSERVED','PARTIAL','PROXY','SELF_REPORTED','MISSING')),
 coverage_json TEXT NOT NULL, observed_at TEXT NOT NULL,
 PRIMARY KEY(source_kind,source_id,metric,segment),
 CHECK((quality='MISSING')=(quantity IS NULL)), CHECK(quantity IS NULL OR quantity>=0)
);
CREATE TABLE IF NOT EXISTS v4_failure_scope (
 outcome_id TEXT PRIMARY KEY REFERENCES strategy_outcomes(outcome_id),
 trial_id TEXT REFERENCES v4_trial(trial_id), goal_id TEXT, goal_rev INTEGER,
 subject_json TEXT NOT NULL, assumptions_json TEXT NOT NULL, method_json TEXT NOT NULL,
 domain_json TEXT NOT NULL, env_json TEXT NOT NULL, limits_json TEXT NOT NULL,
 basis_json TEXT NOT NULL, revisit_json TEXT NOT NULL, kind TEXT NOT NULL,
 scope_hash TEXT NOT NULL,
 FOREIGN KEY(goal_id,goal_rev) REFERENCES v4_goal(goal_id,rev),
 CHECK((goal_id IS NULL)=(goal_rev IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_v4_scope_hash ON v4_failure_scope(scope_hash,outcome_id);
"""

# SQL-level synchronization covers every existing dispatch deletion, including cleanup
# by another worker. No additional worker lock or calls to other service transactions.
NOW = "strftime('%Y-%m-%dT%H:%M:%f','now')||'000+00:00'"


def _parse_ts(value: str | float | int) -> datetime:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), timezone.utc)
    dt = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def state_info(conn) -> dict:
    from . import v4_migration
    return v4_migration.migration_state(conn)


def active(conn) -> bool:
    """True whenever D2 schema is migrated and section 4.1 order enforcement is active."""
    return state_info(conn)['migrated']


def advisory_readable(conn) -> bool:
    st = state_info(conn)
    return st['migrated'] and st['mode'] in ('ACTIVE', 'READ_ONLY')


def advisory_writable(conn) -> bool:
    st = state_info(conn)
    return st['migrated'] and st['mode'] == 'ACTIVE'


def sync_sql(actor):
    # Only one actor and indexed lookups. FINAL is authoritative if both exist.
    f = f"(SELECT archive_id FROM finalization_dispatch WHERE actor_id={actor} AND expires_at>({NOW}))"
    t = f"(SELECT task_key FROM finalization_dispatch WHERE actor_id={actor} AND expires_at>({NOW}))"
    r = f"(SELECT problem_id FROM research_dispatch WHERE actor_id={actor} AND expires_at>({NOW}))"
    match = f"""((assignment_kind='FINAL' AND archive_id={f} AND task_key={t}
          AND assigned_at=(SELECT assigned_at FROM finalization_dispatch WHERE actor_id={actor}))
          OR (assignment_kind='RESEARCH' AND {f} IS NULL AND problem_id={r}))"""
    return [
        f"""UPDATE v4_trial SET state=CASE WHEN expires_at<=({NOW}) THEN 'EXPIRED'
             WHEN {f} IS NOT NULL OR {r} IS NOT NULL THEN 'SUPERSEDED' ELSE 'RELEASED' END,
             state_rev=state_rev+1,closed_at=({NOW}) WHERE actor_id={actor} AND state='ACTIVE'
             AND (expires_at<=({NOW}) OR NOT COALESCE({match},0))""",
        f"""UPDATE v4_trial SET expires_at=CASE assignment_kind WHEN 'FINAL' THEN
            (SELECT expires_at FROM finalization_dispatch WHERE actor_id={actor})
            ELSE (SELECT expires_at FROM research_dispatch WHERE actor_id={actor}) END
            WHERE actor_id={actor} AND state='ACTIVE' AND COALESCE({match},0)""",
        f"""INSERT INTO v4_trial(trial_id,actor_id,problem_id,action,assignment_kind,target_key,archive_id,task_key,
             assigned_at,expires_at,generation,purpose,basis_hash,state,state_rev,prior_trial_id)
             SELECT 'trial_'||lower(hex(randomblob(16))),d.actor_id,a.problem_id,json_extract(d.task_key,'$[0]'),
             'FINAL',json_array(d.archive_id,d.task_key),d.archive_id,d.task_key,d.assigned_at,d.expires_at,
             COALESCE((SELECT max(generation) FROM v4_trial WHERE actor_id=d.actor_id),0)+1,
             'UNSPECIFIED', '', 'ACTIVE',1,
             (SELECT trial_id FROM v4_trial WHERE actor_id=d.actor_id ORDER BY generation DESC LIMIT 1)
             FROM finalization_dispatch d JOIN research_archives a ON a.archive_id=d.archive_id
             WHERE d.actor_id={actor} AND d.expires_at>({NOW}) AND NOT EXISTS
             (SELECT 1 FROM v4_trial WHERE actor_id=d.actor_id AND state='ACTIVE')""",
        f"""INSERT INTO v4_trial(trial_id,actor_id,problem_id,action,assignment_kind,target_key,
             assigned_at,expires_at,generation,purpose,basis_hash,state,state_rev,prior_trial_id)
             SELECT 'trial_'||lower(hex(randomblob(16))),d.actor_id,d.problem_id,'RESEARCH','RESEARCH',d.problem_id,
             ({NOW}),d.expires_at,COALESCE((SELECT max(generation) FROM v4_trial WHERE actor_id=d.actor_id),0)+1,
             'UNSPECIFIED','','ACTIVE',1,
             (SELECT trial_id FROM v4_trial WHERE actor_id=d.actor_id ORDER BY generation DESC LIMIT 1)
             FROM research_dispatch d WHERE d.actor_id={actor} AND d.expires_at>({NOW}) AND {f} IS NULL
             AND NOT EXISTS(SELECT 1 FROM v4_trial WHERE actor_id=d.actor_id AND state='ACTIVE')""",
    ]


def install_triggers(conn):
    for table in ('research_dispatch', 'finalization_dispatch'):
        for event, ref in (('INSERT', 'NEW'), ('UPDATE', 'NEW'), ('DELETE', 'OLD')):
            # Actor primary keys are not changed by legacy scheduler.
            statements = sync_sql(ref + '.actor_id')
            if event == 'UPDATE':
                statements = sync_sql('OLD.actor_id') + statements
            name = 'v4_sync_' + table + '_' + event.lower()
            conn.execute(
                f"CREATE TRIGGER IF NOT EXISTS {name} AFTER {event} ON {table} BEGIN "
                + ";".join(statements)
                + "; END"
            )


def sync_actor(conn, actor):
    # A SQL parameter appears repeatedly; use one indexed binding.
    for statement in sync_sql('?1'):
        conn.execute(statement, (actor,))


def ref_of(row):
    return {k: row[k] for k in ('trial_id', 'generation', 'state_rev')}


def record_usage(
    conn,
    *,
    source_kind: str,
    source_id: str,
    metric: str,
    segment: str,
    trial_id: str | None,
    quantity: float | None,
    unit: str,
    quality: str,
    coverage: dict,
) -> None:
    """Idempotently record usage without double-counting shared sources."""
    if not active(conn):
        return
    if quality not in ('OBSERVED', 'PARTIAL', 'PROXY', 'SELF_REPORTED', 'MISSING'):
        raise ValueError('Invalid usage quality')
    if (quality == 'MISSING') != (quantity is None):
        raise ValueError('MISSING quality requires quantity=None')
    if quantity is not None and quantity < 0:
        raise ValueError('Usage quantity must be non-negative')
    conn.execute(
        """INSERT OR IGNORE INTO v4_usage
           (source_kind,source_id,metric,segment,trial_id,quantity,unit,quality,coverage_json,observed_at)
           VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (
            source_kind,
            source_id,
            metric,
            segment,
            trial_id,
            quantity,
            unit,
            quality,
            canonical_json(coverage),
            utc_now(),
        ),
    )


def exact(conn, actor, ref, *, history=False):
    if not active(conn):
        raise ConflictError("v4 not migrated")
    if (
        not isinstance(ref, dict)
        or set(ref) != {'trial_id', 'generation', 'state_rev'}
        or not isinstance(ref['trial_id'], str)
        or any(type(ref[k]) is not int or ref[k] < 1 for k in ('generation', 'state_rev'))
    ):
        raise ValueError("Invalid trial_ref")
    row = conn.execute(
        "SELECT * FROM v4_trial WHERE trial_id=? AND actor_id=? AND generation=?",
        (ref['trial_id'], actor, ref['generation']),
    ).fetchone()
    if not row:
        raise NotFoundError("Trial unavailable")
    if history and row['state'] != 'ACTIVE' and ref['state_rev'] <= row['state_rev']:
        return row
    now_dt = datetime.now(timezone.utc)
    if row['state'] != 'ACTIVE' or row['state_rev'] != ref['state_rev'] or _parse_ts(row['expires_at']) <= now_dt:
        raise ConflictError("Trial is no longer active")
    now_iso = now_dt.isoformat()
    if row['assignment_kind'] == 'FINAL':
        valid = conn.execute(
            "SELECT 1 FROM finalization_dispatch WHERE actor_id=? AND archive_id=? AND task_key=? AND assigned_at=? AND expires_at>?",
            (actor, row['archive_id'], row['task_key'], row['assigned_at'], now_iso),
        ).fetchone()
    else:
        valid = conn.execute(
            """SELECT 1 FROM research_dispatch WHERE actor_id=? AND problem_id=? AND expires_at>?
               AND NOT EXISTS(SELECT 1 FROM finalization_dispatch WHERE actor_id=? AND expires_at>?)""",
            (actor, row['problem_id'], now_iso, actor, now_iso),
        ).fetchone()
    if not valid:
        raise ConflictError("Trial lease unavailable")
    return row


def _current_result_task(svc, conn, trial):
    """Recheck one pinned archive, without allocating work or consulting presence."""
    from . import finalization, scheduling
    actor = trial['actor_id']
    archive = finalization._archive_status(svc, conn, trial['archive_id'], scheduler=True)
    if archive.get('problem_id') != trial['problem_id']:
        return False
    # The original v4 formalization key contained only the action. Its archive
    # still pins the source and review; require a current formalization task.
    legacy = (trial['action'] == 'FORMALIZE_OR_RETRY'
              and trial['task_key'] == canonical_json(['FORMALIZE_OR_RETRY']))
    for task, eligible in scheduling._tasks(svc, conn, {actor}, prepared_archives=[archive]):
        if (actor in eligible and task['action'] == trial['action']
                and (legacy or scheduling._key(task) == trial['task_key'])):
            return True
    return False


def require_submission_trial(svc, conn, actor, ref, archive_id):
    # Called before inserting a NEW attempt. The insert itself advances the stage.
    t = exact(conn, actor, ref)
    if (t['assignment_kind'] != 'FINAL' or t['action'] != 'FORMALIZE_OR_RETRY'
            or t['archive_id'] != archive_id or not _current_result_task(svc, conn, t)):
        raise ConflictError("Formalization trial changed; obtain the current assignment")


def link_ref(conn, actor_id, trial_ref, ref_kind, ref_id, *, role='RESULT', svc=None):
    if role not in ('RESULT', 'CITATION'):
        raise ValueError("Invalid reference role")
    t = exact(conn, actor_id, trial_ref)
    sql = {
        'artifact': "SELECT actor_id,problem_id,created_at,NULL AS archive_id FROM artifacts WHERE artifact_id=?",
        'strategy': "SELECT actor_id,problem_id,created_at,NULL AS archive_id FROM strategy_outcomes WHERE outcome_id=?",
        'attempt': "SELECT f.actor_id,a.problem_id,f.created_at,f.archive_id FROM formalization_attempts f JOIN research_archives a USING(archive_id) WHERE f.attempt_id=?",
        'job': "SELECT requested_by actor_id,problem_id,created_at,NULL AS archive_id FROM verification_jobs WHERE job_id=?",
        'precheck': "SELECT p.actor_id,a.problem_id,p.created_at AS created_at,NULL AS archive_id FROM lean_prechecks p JOIN artifacts a USING(artifact_id) WHERE precheck_id=?",
    }.get(ref_kind)
    if not sql:
        raise ValueError("Unknown reference kind")
    r = conn.execute(sql, (ref_id,)).fetchone()
    if not r or r['actor_id'] != actor_id or r['problem_id'] != t['problem_id']:
        raise NotFoundError("Trial reference unavailable")
    # Allow <= 2ms tolerance between SQLite millisecond trigger timestamp and Python utc_now().
    if _parse_ts(r['created_at']) + timedelta(milliseconds=2) < _parse_ts(t['assigned_at']):
        raise ConflictError("Reference not in exact trial")
    if r['archive_id'] is not None and r['archive_id'] != t['archive_id']:
        raise ConflictError("Reference not in exact trial")
    if role == 'RESULT':
        if (ref_kind == 'artifact' and t['assignment_kind'] == 'FINAL'
                and t['action'] != 'SEMANTIC_ALIGNMENT'
                and (svc is None or not _current_result_task(svc, conn, t))):
            raise ConflictError("Trial stage or target changed; obtain the current assignment")
        if t['assignment_kind'] == 'FINAL' and t['action'] == 'SEMANTIC_ALIGNMENT' and ref_kind != 'strategy':
            # Strategy reports already require an attributed artifact in store_scope.
            # A live lease alone does not prove that its review is still actionable.
            from . import scheduling
            if (ref_kind != 'artifact' or svc is None
                    or scheduling._alignment_state(svc, conn, t) != 'LIVE'
                    or conn.execute("SELECT 1 FROM research_dispatch WHERE actor_id=? AND expires_at>?",
                                    (actor_id, datetime.now(timezone.utc).isoformat())).fetchone()):
                raise ConflictError("Alignment trial no longer actionable")
        owner = conn.execute(
            "SELECT trial_id FROM v4_trial_ref WHERE ref_kind=? AND ref_id=? AND role='RESULT'",
            (ref_kind, ref_id),
        ).fetchone()
        if owner and owner[0] != t['trial_id']:
            raise ConflictError("Result already attributed")
    conn.execute(
        "INSERT OR IGNORE INTO v4_trial_ref VALUES(?,?,?,?,?)",
        (t['trial_id'], ref_kind, ref_id, role, utc_now()),
    )
    return ref_of(t)


def link_artifact(conn, actor_id, trial_ref, artifact_id, *, svc=None):
    return link_ref(conn, actor_id, trial_ref, 'artifact', artifact_id, svc=svc)


def owner_trial_id(conn, ref_kind: str, ref_id: str) -> str | None:
    if not active(conn):
        return None
    row = conn.execute(
        "SELECT trial_id FROM v4_trial_ref WHERE ref_kind=? AND ref_id=? AND role='RESULT'",
        (ref_kind, ref_id),
    ).fetchone()
    return row[0] if row else None


def choose_trial(conn, actor_id, problem_id, change, *, svc=None, session_id='v4-advisory'):
    if not advisory_writable(conn):
        raise ConflictError("v4 plan writes are disabled in current operational mode")
    allowed = {'op', 'kind', 'local_id', 'trial_ref', 'purpose', 'method', 'delta', 'goal_ref', 'route_ref', 'offer_id', 'choice'}
    if set(change) - allowed:
        raise ValueError("Unknown trial choice field")
    t = exact(conn, actor_id, change.get('trial_ref'))
    if t['problem_id'] != problem_id:
        raise NotFoundError("Trial unavailable")
    purpose = change.get('purpose', 'UNSPECIFIED')
    delta = change.get('delta')
    method = change.get('method')
    if (
        not isinstance(purpose, str)
        or not 1 <= len(purpose) <= 500
        or (delta is not None and (not isinstance(delta, str) or len(delta) > 4000))
        or (method is not None and (not isinstance(method, dict) or len(canonical_json(method).encode()) > 8192))
    ):
        raise ValueError("Invalid trial choice")
    refs = []
    for key, table in [('goal_ref', 'v4_goal'), ('route_ref', 'v4_route')]:
        v = change.get(key)
        if v is None:
            refs.extend((None, None))
            continue
        idkey = key.split('_')[0] + '_id'
        if not isinstance(v, dict) or set(v) != {idkey, 'rev'} or type(v['rev']) is not int or v['rev'] < 1:
            raise ValueError("Invalid graph reference")
        sql = f"SELECT 1 FROM {table} WHERE {idkey}=? AND rev=?"
        if key == 'goal_ref':
            sql += " AND problem_id=?"
        else:
            sql += " AND EXISTS (SELECT 1 FROM v4_goal g WHERE g.goal_id=parent_goal_id AND g.rev=parent_rev AND g.problem_id=?)"
        if not conn.execute(sql, (v[idkey], v['rev'], problem_id)).fetchone():
            raise NotFoundError("Graph reference unavailable")
        refs.extend((v[idkey], v['rev']))
    digest = sha256_text(canonical_json({'purpose': purpose, 'delta': delta, 'method': method, 'refs': refs}))
    cur = conn.execute(
        """UPDATE v4_trial
           SET purpose=?,delta=?,method_json=?,goal_id=?,goal_rev=?,route_id=?,route_rev=?,basis_hash=?,state_rev=state_rev+1
           WHERE trial_id=? AND state_rev=? AND state='ACTIVE'""",
        (purpose, delta, canonical_json(method) if method else None, *refs, digest, t['trial_id'], t['state_rev']),
    )
    if cur.rowcount != 1:
        raise ConflictError("Trial state changed concurrently")
    if change.get('offer_id') is not None:
        offer = conn.execute(
            "SELECT * FROM v4_offer WHERE offer_id=? AND trial_id=? AND actor_id=?",
            (change['offer_id'], t['trial_id'], actor_id),
        ).fetchone()
        if not offer:
            raise NotFoundError("Offer unavailable")
        choice = change.get('choice', 'OTHER')
        if not isinstance(choice, str) or not 1 <= len(choice) <= 500:
            raise ValueError("Invalid choice")
        conn.execute(
            "UPDATE v4_offer SET choice=?,choice_source='SELF_REPORTED' WHERE offer_id=?",
            (choice, offer['offer_id']),
        )
        if svc is not None and not conn.execute(
            "SELECT 1 FROM events WHERE entity_type='v4_offer' AND entity_id=? AND event_type='V4_OFFER_CHOSEN'",
            (offer['offer_id'],),
        ).fetchone():
            svc.db.record_event(
                conn,
                problem_id=problem_id,
                entity_type='v4_offer',
                entity_id=offer['offer_id'],
                event_type='V4_OFFER_CHOSEN',
                payload={'trial_id': t['trial_id'], 'choice': choice},
                actor_id=actor_id,
                session_id=session_id,
            )
    return ref_of(conn.execute("SELECT * FROM v4_trial WHERE trial_id=?", (t['trial_id'],)).fetchone())


def response(svc, conn, actor, result, context='off', known_snapshot=None, received_offer_id=None):
    if context not in ('off', 'brief'):
        raise ValueError("Invalid context")
    if known_snapshot is not None and (type(known_snapshot) is not int or known_snapshot < 0):
        raise ValueError("Invalid known_snapshot")
    st = state_info(conn)
    if not st['migrated']:
        if context != 'off' or received_offer_id is not None:
            raise ConflictError("v4 not migrated")
        return result
    sync_actor(conn, actor)
    row = conn.execute("SELECT * FROM v4_trial WHERE actor_id=? AND state='ACTIVE'", (actor,)).fetchone()
    if received_offer_id is not None:
        old = conn.execute(
            "SELECT offer_id,problem_id FROM v4_offer WHERE offer_id=? AND actor_id=?",
            (received_offer_id, actor),
        ).fetchone()
        if not old:
            raise NotFoundError("Offer unavailable")
        if not conn.execute(
            "SELECT 1 FROM events WHERE entity_type='v4_offer' AND entity_id=? AND event_type='V4_OFFER_RECEIVED'",
            (received_offer_id,),
        ).fetchone():
            svc.db.record_event(
                conn,
                problem_id=old['problem_id'],
                entity_type='v4_offer',
                entity_id=received_offer_id,
                event_type='V4_OFFER_RECEIVED',
                payload={},
                actor_id=actor,
                session_id='v4-advisory',
            )
    if not row or result.get('problem_id') != row['problem_id']:
        return result
    action = result.get('action')
    if row['assignment_kind'] == 'RESEARCH':
        if row['action'] != 'RESEARCH' or action not in ('RESEARCH', 'PREFLIGHT'):
            return result
    else:
        from . import scheduling
        if (row['assignment_kind'] != 'FINAL' or action != row['action']
                or result.get('archive_id') != row['archive_id']
                or scheduling._key(result) != row['task_key']):
            return result
    ref = ref_of(row)
    exact(conn, actor, ref)
    result['trial_ref'] = ref
    if st['mode'] == 'ORDER_ONLY':
        if context == 'brief':
            result['research_context'] = {
                'advisory_only': True,
                'status': 'CONTEXT_UNAVAILABLE',
                'reason': 'Operational mode ORDER_ONLY',
            }
        return result
    if context != 'brief' or result.get('action') not in ('RESEARCH', 'FORMALIZE_OR_RETRY'):
        return result
    if (
        result.get('problem_id') != row['problem_id']
        or (result.get('action') == 'RESEARCH' and row['assignment_kind'] != 'RESEARCH')
        or (
            result.get('action') == 'FORMALIZE_OR_RETRY'
            and (row['assignment_kind'] != 'FINAL' or row['archive_id'] != result.get('archive_id'))
        )
    ):
        return result
    # Optional neutral choices, no score and zero automatic negative evidence by default.
    offer = conn.execute(
        "SELECT * FROM v4_offer WHERE trial_id=? AND policy_version='D2-neutral-1'",
        (row['trial_id'],),
    ).fetchone()
    if not offer:
        offer_id = 'offer_' + uuid.uuid4().hex
        version = conn.execute("SELECT version FROM problems WHERE problem_id=?", (row['problem_id'],)).fetchone()[0]
        snapshot = conn.execute("SELECT COALESCE(max(event_id),0) FROM events").fetchone()[0]
        options = (
            [{'purpose': 'FREE_EXPLORATION'}, {'purpose': 'ALTERNATIVE_ROUTE'}, {'purpose': 'COUNTEREXAMPLE'}]
            if result['action'] == 'RESEARCH'
            else [{'purpose': 'COMPOSE_VERIFIED_LEMMAS'}, {'purpose': 'ALTERNATIVE_FORMALIZATION'}]
        )
        round_row = conn.execute(
            "SELECT round_id FROM research_rounds WHERE problem_id=? ORDER BY round_no DESC LIMIT 1",
            (row['problem_id'],),
        ).fetchone()
        from . import team
        roster = sorted(team.active(conn, datetime.now(timezone.utc))) if team.enabled() else [actor]
        conn.execute(
            "INSERT INTO v4_offer VALUES(?,?,?,?,?,?,?,?,?,?,?,NULL,NULL)",
            (
                offer_id,
                row['trial_id'],
                actor,
                row['problem_id'],
                version,
                round_row[0] if round_row else str(row['generation']),
                'D2-neutral-1',
                snapshot,
                sha256_text(canonical_json(roster)),
                canonical_json(options),
                utc_now(),
            ),
        )
        svc.db.record_event(
            conn,
            problem_id=row['problem_id'],
            entity_type='v4_offer',
            entity_id=offer_id,
            event_type='V4_OFFER_PREPARED',
            payload={'trial_id': row['trial_id'], 'snapshot': snapshot},
            actor_id=actor,
            session_id='v4-advisory',
        )
        offer = conn.execute("SELECT * FROM v4_offer WHERE offer_id=?", (offer_id,)).fetchone()
    received = conn.execute(
        "SELECT 1 FROM events WHERE entity_type='v4_offer' AND entity_id=? AND event_type='V4_OFFER_RECEIVED'",
        (offer['offer_id'],),
    ).fetchone() is not None
    current_event = conn.execute("SELECT COALESCE(max(event_id),0) FROM events").fetchone()[0]
    # L0 duplicate suppression: only replace options with source reference when receipt is
    # explicitly confirmed AND known_snapshot is at least offer.snapshot_event_id.
    if received and known_snapshot is not None and known_snapshot >= offer['snapshot_event_id']:
        brief = {
            'offer_id': offer['offer_id'],
            'snapshot_event_id': current_event,
            'unchanged_since_snapshot': offer['snapshot_event_id'],
            'dedup_ref': {'problem_id': row['problem_id'], 'trial_id': row['trial_id']},
            'advisory_only': True,
        }
    else:
        brief = {
            'offer_id': offer['offer_id'],
            'snapshot_event_id': offer['snapshot_event_id'],
            'problem_version': offer['problem_version'],
            'options': json.loads(offer['options_json']),
            'advisory_only': True,
            'notice': 'Free choice; no inferred mathematical priority. Zero automatic negative evidence.',
        }
    encoded = canonical_json(brief).encode('utf-8')
    if len(encoded) <= 2048:
        result['research_context'] = brief
        record_usage(
            conn,
            source_kind='offer',
            source_id=offer['offer_id'],
            metric='l0_brief_bytes',
            segment='initial',
            trial_id=row['trial_id'],
            quantity=float(len(encoded)),
            unit='bytes',
            quality='OBSERVED',
            coverage={'policy_version': offer['policy_version']},
        )
    else:
        # L0 fallback when over 2 KiB: source reference only, never fail assignment.
        result['research_context'] = {
            'offer_id': offer['offer_id'],
            'snapshot_event_id': offer['snapshot_event_id'],
            'truncated_to_ref': True,
            'advisory_only': True,
        }
    return result


SCOPE_KEYS = {'schema_version', 'kind', 'subject', 'assumptions', 'method', 'domain', 'env', 'limits', 'basis', 'revisit', 'goal_ref'}
SCOPE_KINDS = {'COUNTEREXAMPLE', 'EXHAUSTED', 'METHOD_BARRIER', 'RESOURCE', 'ENVIRONMENT', 'INVALID_INPUT', 'UNKNOWN'}


def _blocked_until(conn, trial, at):
    # Exact archive + stage binding, not a problem-wide ban and not a claim verdict.
    # Count only earlier closed BLOCKED trials within a bounded recent window.
    n = len(conn.execute(
        """SELECT 1 FROM v4_trial
           WHERE actor_id=? AND archive_id=? AND task_key=? AND state='BLOCKED'
             AND trial_id<>? AND closed_at>=? AND closed_at<=?
           ORDER BY generation DESC LIMIT 3""",
        (trial["actor_id"], trial["archive_id"], trial["task_key"], trial["trial_id"],
         (at-timedelta(hours=2)).isoformat(), at.isoformat())
    ).fetchall())
    return at + timedelta(minutes=(10, 20, 40, 60)[n])


def store_scope(conn, outcome_id, actor, artifact, scope, trial_ref, close_as, outcome):
    if close_as not in (None, 'continue', 'blocked', 'completed'):
        raise ValueError("Invalid close_as")
    if trial_ref is not None:
        # Reconcile only the reporting actor before testing historical status.
        # Expired rows must not confer authority, even before scheduler cleanup.
        sync_actor(conn,actor)
    t = exact(conn, actor, trial_ref, history=True) if trial_ref is not None else None
    if t and t['problem_id'] != artifact['problem_id']:
        raise NotFoundError("Trial unavailable")
    if t and not conn.execute(
        "SELECT 1 FROM v4_trial_ref WHERE trial_id=? AND ref_kind='artifact' AND ref_id=? AND role='RESULT'",
        (t['trial_id'], artifact['artifact_id']),
    ).fetchone():
        raise ConflictError("Artifact not explicitly attributed to this trial")
    if scope is not None:
        if (
            not isinstance(scope, dict)
            or set(scope) - SCOPE_KEYS
            or scope.get('schema_version') != 1
            or scope.get('kind') not in SCOPE_KINDS
            or len(canonical_json(scope).encode('utf-8')) > 16384
        ):
            raise ValueError("Invalid failure scope")
        fields = ('subject', 'assumptions', 'method', 'domain', 'env', 'limits', 'basis', 'revisit')
        for k in fields:
            if k not in scope or not isinstance(scope[k], dict) or not scope[k]:
                raise ValueError("Scope requires typed object or explicit unknown: " + k)
        subject = scope['subject']
        if (
            subject.get('artifact_id') != artifact['artifact_id']
            or subject.get('artifact_hash') != artifact['content_hash']
            or subject.get('problem_id') != artifact['problem_id']
        ):
            raise ConflictError("Scope must pin exact artifact and problem")
        if artifact['claim_id'] and (
            subject.get('claim_id') != artifact['claim_id']
            or subject.get('claim_version') != artifact['claim_version']
        ):
            raise ConflictError("Scope claim version mismatch")
        g = scope.get('goal_ref')
        if g is not None and (
            not isinstance(g, dict)
            or set(g) != {'goal_id', 'rev'}
            or not conn.execute(
                "SELECT 1 FROM v4_goal WHERE goal_id=? AND rev=? AND problem_id=?",
                (g['goal_id'], g['rev'], artifact['problem_id']),
            ).fetchone()
        ):
            raise NotFoundError("Goal unavailable")
        conn.execute(
            "INSERT INTO v4_failure_scope VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                outcome_id,
                t['trial_id'] if t else None,
                g['goal_id'] if g else None,
                g['rev'] if g else None,
                *[canonical_json(scope[k]) for k in fields],
                scope['kind'],
                sha256_text(canonical_json(scope)),
            ),
        )
    released = False
    completed_closed = False
    if t and t['state']!='ACTIVE':
        # Prior explicit artifact attribution was already checked above.
        conn.execute("INSERT INTO v4_trial_ref VALUES(?,?,?,?,?)",(t['trial_id'],'strategy',outcome_id,'RESULT',utc_now()))
    if t and t['state'] == 'ACTIVE':
        link_ref(conn, actor, trial_ref, 'strategy', outcome_id)
        if close_as == 'blocked' and outcome in ('FAILED', 'PARTIAL', 'INCONCLUSIVE') and t['assignment_kind'] == 'FINAL' and t['action'] == 'FORMALIZE_OR_RETRY':
            at=datetime.now(timezone.utc)
            until=_blocked_until(conn,t,at)
            conn.execute(
                "INSERT INTO finalization_deferrals VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET until_at=max(until_at,excluded.until_at)",
                (t['archive_id'], actor, t['task_key'], until.isoformat()),
            )
            cur = conn.execute(
                "UPDATE v4_trial SET state='BLOCKED',closed_at=?,state_rev=state_rev+1 WHERE trial_id=? AND state='ACTIVE' AND state_rev=?",
                (utc_now(), t['trial_id'], t['state_rev']),
            )
            if cur.rowcount != 1:
                raise ConflictError("Trial changed")
            deleted = conn.execute(
                "DELETE FROM finalization_dispatch WHERE actor_id=? AND archive_id=? AND task_key=? AND assigned_at=?",
                (actor, t['archive_id'], t['task_key'], t['assigned_at']),
            )
            if deleted.rowcount != 1:
                raise ConflictError("Lease changed")
            released = True
        elif close_as == 'completed':
            # D2 Contract §4: 'completed' is reflected only when formal progression/completion is verified.
            if t['assignment_kind'] == 'FINAL':
                progressed = conn.execute(
                    """SELECT 1 FROM v4_trial_ref r
                       JOIN formalization_attempts f ON f.attempt_id=r.ref_id
                       WHERE r.trial_id=? AND r.ref_kind='attempt' AND r.role='RESULT' AND f.archive_id=? LIMIT 1""",
                    (t['trial_id'], t['archive_id']),
                ).fetchone() is not None
                if progressed:
                    cur = conn.execute(
                        "UPDATE v4_trial SET state='COMPLETED',closed_at=?,state_rev=state_rev+1 WHERE trial_id=? AND state='ACTIVE' AND state_rev=?",
                        (utc_now(), t['trial_id'], t['state_rev']),
                    )
                    if cur.rowcount == 1:
                        conn.execute(
                            "DELETE FROM finalization_dispatch WHERE actor_id=? AND archive_id=? AND task_key=? AND assigned_at=?",
                            (actor, t['archive_id'], t['task_key'], t['assigned_at']),
                        )
                        completed_closed = True
                        released = True
    return {
        'released': released,
        'completed_closed': completed_closed,
        'historical_only': bool(t and t['state'] != 'ACTIVE'),
        'expires_at': t['expires_at'] if t and not released else None,
    }
