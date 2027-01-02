"""Transactional advisory archive summaries; NEVER certification evidence."""
import hashlib
import json
from datetime import datetime,timezone,timedelta
from .db import canonical_json,utc_now
from .models import ConflictError,NotFoundError
from .trusted_profile import PROFILE_SHA256
from . import snapshot_reads


def install(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS archive_status_cache (
      archive_id TEXT PRIMARY KEY REFERENCES research_archives(archive_id) ON DELETE CASCADE,
      policy_key TEXT NOT NULL, computed_at TEXT NOT NULL, payload_json TEXT NOT NULL)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS archive_cache_dependencies (
      archive_id TEXT NOT NULL REFERENCES archive_status_cache(archive_id) ON DELETE CASCADE,
      problem_id TEXT NOT NULL, PRIMARY KEY(archive_id,problem_id))''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_archive_cache_dep_problem ON archive_cache_dependencies(problem_id,archive_id)')
    conn.execute('''CREATE TABLE IF NOT EXISTS archive_cache_claim_dependencies (
      archive_id TEXT NOT NULL REFERENCES archive_status_cache(archive_id) ON DELETE CASCADE,
      claim_id TEXT NOT NULL, PRIMARY KEY(archive_id,claim_id))''')
    conn.execute('''CREATE TABLE IF NOT EXISTS archive_cache_integrity (
      archive_id TEXT PRIMARY KEY REFERENCES archive_status_cache(archive_id) ON DELETE CASCADE,
      digest TEXT NOT NULL)''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_archive_cache_dep_claim ON archive_cache_claim_dependencies(claim_id,archive_id)')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_archive_status_order ON research_archives(status,created_at,archive_id)')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_archive_review_claim ON research_archives(review_id,claim_id)')
    conn.execute("""CREATE INDEX IF NOT EXISTS idx_claims_handoff ON claims(claim_id)
                    WHERE dependencies_json!='[]' OR parent_claim_id IS NOT NULL""")
    conn.execute('CREATE INDEX IF NOT EXISTS idx_claims_parent_lookup ON claims(parent_claim_id,claim_id)')
    # A newly attached child was not in the previous closure. Invalidate
    # the parent even before the child's first archive is created.
    for change in ('INSERT','UPDATE OF parent_claim_id'):
        action=change.split()[0].lower()
        conn.execute(f'''CREATE TRIGGER IF NOT EXISTS archive_cache_attach_{action}
            AFTER {change} ON claims WHEN NEW.parent_claim_id IS NOT NULL BEGIN
            DELETE FROM archive_status_cache WHERE archive_id IN
            (SELECT archive_id FROM archive_cache_claim_dependencies WHERE claim_id=NEW.parent_claim_id); END''')
    # Every input of the advisory evaluator, including cross-problem closure,
    # invalidates only summaries that depend upon its problem. UPDATE covers
    # both old and new ownership; raw SQL mutations also invalidate.
    direct=['problems','branches','claims','artifacts','research_archives','lane_reviews','lane_queue','verification_jobs','audit_targets','audit_findings']
    expressions={t:'{row}.problem_id' for t in direct}
    expressions.update({
        'claim_revisions':'(SELECT problem_id FROM claims WHERE claim_id={row}.claim_id)',
        'verification_evidence':'(SELECT problem_id FROM claims WHERE claim_id={row}.claim_id)',
        'artifact_attachments':'(SELECT problem_id FROM artifacts WHERE artifact_id={row}.artifact_id)',
        'final_lane_audits':'(SELECT problem_id FROM research_archives WHERE archive_id={row}.archive_id)',
        'formalization_attempts':'(SELECT problem_id FROM research_archives WHERE archive_id={row}.archive_id)',
        'formal_alignment_reviews':'(SELECT a.problem_id FROM formalization_attempts f JOIN research_archives a USING(archive_id) WHERE f.attempt_id={row}.attempt_id)',
    })
    # Unindexed/legacy entries retain problem-level invalidation.
    # Audit target/finding and branch changes remain conservative.
    exact={
        'claims':'{row}.claim_id',
        'claim_revisions':'{row}.claim_id',
        'artifacts':'{row}.claim_id',
        'verification_jobs':'{row}.claim_id',
        'verification_evidence':'{row}.claim_id',
        'lane_reviews':'{row}.claim_id',
        'lane_queue':'{row}.claim_id',
        'artifact_attachments':'(SELECT claim_id FROM artifacts WHERE artifact_id={row}.artifact_id)',
        'research_archives':'{row}.claim_id',
        'formalization_attempts':'(SELECT claim_id FROM research_archives WHERE archive_id={row}.archive_id)',
        'final_lane_audits':'(SELECT claim_id FROM research_archives WHERE archive_id={row}.archive_id)',
        'formal_alignment_reviews':'(SELECT a.claim_id FROM formalization_attempts f JOIN research_archives a USING(archive_id) WHERE f.attempt_id={row}.attempt_id)',
    }
    for table,expression in expressions.items():
        for action,rows in [('INSERT',['NEW']),('DELETE',['OLD']),('UPDATE',['OLD','NEW'])]:
            targets=','.join(expression.format(row=row) for row in rows)
            name=f'archive_cache_{table}_{action.lower()}'
            if table=='verification_evidence':
                conn.execute(f'DROP TRIGGER IF EXISTS {name}')
                name+='_v2'
            guard=''
            if table=='problems' and action=='UPDATE':
                # These four columns are bookkeeping only; neither _target,
                # source pins nor evidence/order evaluation consumes them.
                # Compare every other column in the installed schema.
                ignore={'budget_limit','budget_reserved','budget_spent','updated_at'}
                columns=[r[1] for r in conn.execute('PRAGMA table_info(problems)') if r[1] not in ignore]
                quoted=[chr(34)+c.replace(chr(34),chr(34)*2)+chr(34) for c in columns]
                guard='WHEN '+' OR '.join(f'OLD.{c} IS NOT NEW.{c}' for c in quoted)
                old_name=name
                name+='_v2'
                # Replace the legacy unconditional trigger once, transactionally.
                if conn.execute('SELECT 1 FROM sqlite_master WHERE type=? AND name=?',('trigger',old_name)).fetchone():
                    conn.execute(f'DROP TRIGGER {old_name}')
            predicate=f"archive_id IN (SELECT archive_id FROM archive_cache_dependencies WHERE problem_id IN ({targets}))"
            if table in exact:
                ids=','.join(exact[table].format(row=row) for row in rows)
                unknown=' OR '.join(f'({exact[table].format(row=row)} IS NULL)' for row in rows)
                if table=='artifacts':
                    unknown='0'
                if table=='artifact_attachments':
                    # A present claimless artifact is valid; a missing owner is not.
                    unknown=' OR '.join(f'NOT EXISTS (SELECT 1 FROM artifacts WHERE artifact_id={r}.artifact_id)' for r in rows)
                additional=''
                if table=='formalization_attempts':
                    formal_ids=','.join(f'{r}.formal_claim_id' for r in rows)
                    additional=f' OR archive_id IN (SELECT archive_id FROM archive_cache_claim_dependencies WHERE claim_id IN ({formal_ids}))'
                if table=='research_archives':
                    # An earlier draft of the same formal claim may have been
                    # submitted at another archive. Its source hash is checked
                    # even when that archive's source is outside this closure.
                    archives=','.join(f'{r}.archive_id' for r in rows)
                    additional=f''' OR archive_id IN (SELECT d.archive_id FROM archive_cache_claim_dependencies d
                        JOIN formalization_attempts f ON f.formal_claim_id=d.claim_id
                        WHERE f.archive_id IN ({archives}))'''
                    conn.execute(f'DROP TRIGGER IF EXISTS {name}_claim_v2')
                    name+='_trust02c2'
                if table=='verification_evidence':
                    # Latest-job diagnostics are queried by job_id, independently
                    # of the evidence row's declared claim.
                    jobs=','.join(f'{r}.job_id' for r in rows)
                    additional=f''' OR archive_id IN (SELECT d.archive_id FROM archive_cache_claim_dependencies d
                        JOIN verification_jobs j ON j.claim_id=d.claim_id WHERE j.job_id IN ({jobs}))'''
                if table=='lane_reviews':
                    # Archives also refer to the exact review ID.
                    reviews=','.join(f'{r}.review_id' for r in rows)
                    additional=f''' OR archive_id IN (SELECT d.archive_id FROM archive_cache_claim_dependencies d
                        JOIN research_archives a ON a.claim_id=d.claim_id WHERE a.review_id IN ({reviews}))'''
                # A negative mapping can now affect a different claim in the
                # same problem. Invalidate all consumers of that problem.
                if table in ('formal_alignment_reviews','final_lane_audits','lane_reviews'):
                    negative='MISALIGNED' if table=='lane_reviews' else 'REJECT'
                    changed=' OR '.join(f"{r}.verdict='{negative}'" for r in rows)
                    additional+=f' OR (({changed}) AND {predicate})'
                    conn.execute(f'DROP TRIGGER IF EXISTS {name}_claim_v2')
                    name+='_trust02'
                predicate=f'''({predicate} AND NOT EXISTS
                    (SELECT 1 FROM archive_cache_claim_dependencies d WHERE d.archive_id=archive_status_cache.archive_id))
                    OR archive_id IN (SELECT archive_id FROM archive_cache_claim_dependencies WHERE claim_id IN ({ids}))
                    OR ({unknown}) {additional}'''
                old_name=name
                name+='_claim_v2'
                conn.execute(f'DROP TRIGGER IF EXISTS {old_name}_claim_v1')
                if conn.execute("SELECT 1 FROM sqlite_master WHERE type='trigger' AND name=?",(old_name,)).fetchone():
                    conn.execute(f'DROP TRIGGER {old_name}')
            statement=f'''CREATE TRIGGER IF NOT EXISTS {name}
                AFTER {action} ON {table} {guard} BEGIN
                DELETE FROM archive_status_cache WHERE {predicate}; END'''
            if table=='problems' and action=='UPDATE':
                installed=conn.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?",(name,)).fetchone()
                if installed and installed[0]!=statement.replace(' IF NOT EXISTS','',1):
                    # Future schema columns must default to invalidating.
                    conn.execute(f'DROP TRIGGER {name}')
            conn.execute(statement)
    # Event order participates in bare historical dependency resolution and
    # exact formal submission binding. Do not let raw event repair or duplicate
    # insertion leave a positive or negative advisory result cached.
    kinds="('CLAIM_PROPOSED','CONFLICT_BRANCHED','CLAIM_UPDATED','FORMALIZATION_SUBMITTED','VERIFICATION_REQUESTED','RESULT_COMMITTED')"
    reviews="('FORMAL_ALIGNMENT_REVIEWED','FINAL_LANE_AUDIT','LANE_REVIEW_RECORDED')"
    for action,rows in [('INSERT',['NEW']),('DELETE',['OLD']),('UPDATE',['OLD','NEW'])]:
        # A review event alone can change vote validity or objection order.
        # Resolve both sides using the immutable review rows, even if the
        # event's own problem_id has been damaged. Dissent spans claims.
        changed=' OR '.join(f'{r}.event_type IN {reviews}' for r in rows)
        refs=','.join(f'{r}.entity_id' for r in rows)
        conn.execute(f'''CREATE TRIGGER IF NOT EXISTS archive_cache_review_events_{action.lower()}_v1
            AFTER {action} ON events WHEN {changed} BEGIN
            DELETE FROM archive_status_cache WHERE archive_id IN (
                SELECT d.archive_id FROM formal_alignment_reviews r JOIN formalization_attempts f USING(attempt_id)
                JOIN research_archives a ON a.archive_id=f.archive_id
                JOIN archive_cache_claim_dependencies d ON d.claim_id=a.claim_id
                WHERE r.alignment_id IN ({refs})
            ) OR archive_id IN (SELECT archive_id FROM archive_cache_dependencies WHERE problem_id IN (
                SELECT problem_id FROM lane_reviews WHERE review_id IN ({refs}) AND verdict='MISALIGNED'
                UNION ALL SELECT a.problem_id FROM final_lane_audits r JOIN research_archives a USING(archive_id)
                    WHERE r.audit_id IN ({refs}) AND r.verdict='REJECT'
                UNION ALL SELECT a.problem_id FROM formal_alignment_reviews r JOIN formalization_attempts f USING(attempt_id)
                    JOIN research_archives a ON a.archive_id=f.archive_id WHERE r.alignment_id IN ({refs}) AND r.verdict='REJECT'
            )); END''')
        relevant=' OR '.join(f'{r}.event_type IN {kinds}' for r in rows)
        ids=','.join(f'{r}.problem_id' for r in rows)
        unknown=' OR '.join(f'({r}.event_type IN {kinds} AND {r}.problem_id IS NULL)' for r in rows)
        def event_claim(r):
            return f'''CASE WHEN {r}.event_type IN ('CLAIM_PROPOSED','CONFLICT_BRANCHED','CLAIM_UPDATED') THEN {r}.entity_id
                WHEN {r}.event_type='RESULT_COMMITTED' THEN (SELECT claim_id FROM artifacts WHERE artifact_id={r}.entity_id)
                WHEN {r}.event_type='FORMALIZATION_SUBMITTED' THEN (SELECT a.claim_id FROM formalization_attempts f JOIN research_archives a USING(archive_id) WHERE f.attempt_id={r}.entity_id)
                WHEN {r}.event_type='VERIFICATION_REQUESTED' THEN (SELECT j.claim_id FROM verification_jobs j WHERE j.job_id={r}.entity_id) END'''
        claims=','.join(event_claim(r) for r in rows)
        # Present, unbound artifacts are legitimate. Missing owners or broken
        # bindings still invalidate everything. Check OLD and NEW independently.
        def unresolved_event(r):
            return f'''({r}.event_type IN {kinds} AND ({event_claim(r)}) IS NULL
                AND NOT ({r}.event_type='RESULT_COMMITTED' AND EXISTS (
                    SELECT 1 FROM artifacts a WHERE a.artifact_id={r}.entity_id
                      AND {r}.entity_type='artifact' AND a.problem_id={r}.problem_id
                      AND a.actor_id={r}.actor_id AND a.claim_id IS NULL AND a.claim_version IS NULL
                      AND CASE WHEN json_valid({r}.payload_json) THEN
                          json_type({r}.payload_json,'$.claim_id')='null'
                          AND json_type({r}.payload_json,'$.claim_version')='null'
                          AND json_extract({r}.payload_json,'$.kind')=a.kind
                          AND json_extract({r}.payload_json,'$.content_hash')=a.content_hash
                      END)))'''
        unresolved=' OR '.join(unresolved_event(r) for r in rows)
        formal_ids=','.join(f"CASE WHEN {r}.event_type='FORMALIZATION_SUBMITTED' THEN (SELECT formal_claim_id FROM formalization_attempts WHERE attempt_id={r}.entity_id) END" for r in rows)
        conn.execute(f'DROP TRIGGER IF EXISTS archive_cache_events_{action.lower()}_v2')
        conn.execute(f'DROP TRIGGER IF EXISTS archive_cache_events_{action.lower()}_v3')
        conn.execute(f'DROP TRIGGER IF EXISTS archive_cache_events_{action.lower()}_v4')
        old_name=f'archive_cache_events_{action.lower()}_v1'
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='trigger' AND name=?",(old_name,)).fetchone():
            conn.execute(f'DROP TRIGGER {old_name}')
        conn.execute(f'''CREATE TRIGGER IF NOT EXISTS archive_cache_events_{action.lower()}_v5
            AFTER {action} ON events WHEN {relevant} BEGIN
            DELETE FROM archive_status_cache WHERE ({unknown}) OR ({unresolved})
            OR archive_id IN (SELECT archive_id FROM archive_cache_claim_dependencies WHERE claim_id IN ({claims},{formal_ids}))
            OR (archive_id IN (SELECT archive_id FROM archive_cache_dependencies WHERE problem_id IN ({ids}))
              AND NOT EXISTS (SELECT 1 FROM archive_cache_claim_dependencies d WHERE d.archive_id=archive_status_cache.archive_id)); END''')


def policy_key(svc,conn=None):
    from .verifier import public_key_path
    from . import v4_migration
    try: key=public_key_path(svc.db).read_bytes()
    except OSError: key=b''
    v4_tag='unmigrated'
    if conn is not None:
        st=v4_migration.migration_state(conn)
        if st['migrated']:
            v4_tag=f"{st['mode']}:{st['generation']}:{st['cursor']}"
    else:
        with svc.db.read_tx() as c:
            st=v4_migration.migration_state(c)
            if st['migrated']:
                v4_tag=f"{st['mode']}:{st['generation']}:{st['cursor']}"
    return 'archive-advisory-n9b1:'+PROFILE_SHA256+':'+hashlib.sha256(key).hexdigest()+':'+v4_tag


def _valid_summary(value,archive_id):
    def string(v): return isinstance(v,str) and bool(v.strip())
    def strings(v): return isinstance(v,list) and all(string(x) for x in v)
    if not isinstance(value,dict) or value.get('archive_id')!=archive_id:
        return False
    if not all(string(value.get(k)) for k in ('problem_id','target_hash','review_hash')):
        return False
    status=value.get('status')
    if status=='WAITING_LANE_AUDIT':
        review=value.get('lane_review')
        return strings(value.get('excluded_auditors')) and isinstance(review,dict) and all(
            string(review.get(k)) for k in ('author_actor_id','reviewer_actor_id'))
    if status not in ('FORMALIZATION_QUEUE','FORMALLY_CERTIFIED'): return False
    if not strings(value.get("source_authors")): return False
    attempts=value.get("attempts")
    if not isinstance(attempts,list): return False
    for a in attempts:
        if not isinstance(a,dict) or not string(a.get('attempt_id')): return False
        if a.get('review_purpose') not in (None,'OWNER'): return False
        if 'reverify' in a and (a['reverify'] is not True or not string(a.get('target_declaration'))): return False
        if 'dual_ready' in a and type(a['dual_ready'])!=bool: return False
        state=a.get('status')
        if state not in ('WAITING_SEMANTIC_ALIGNMENT','WAITING_TRUSTED_VERIFICATION',
                         'WAITING_DEPENDENCY_VERIFICATION','WAITING_SOURCE_DEPENDENCY_CERTIFICATION','VERIFICATION_RETRY_REQUIRED',
                         'ALIGNMENT_REJECTED','FORMALLY_CERTIFIED','ON_HOLD','STALE'): return False
        if state=='WAITING_SOURCE_DEPENDENCY_CERTIFICATION':
            details=a.get('source_dependency_diagnostics')
            if not isinstance(details,list) or not details: return False
            for d in details:
                if not isinstance(d,dict) or d.get("state") not in ("PENDING","REJECTED","STALE","NO_SOURCE"): return False
                if not all(string(d.get(k)) for k in ("claim_id","hash","problem_id","reason","repair")): return False
                if type(d.get("version"))!=int or d["version"]<1: return False
        if state=='WAITING_SEMANTIC_ALIGNMENT' or (state=='FORMALLY_CERTIFIED' and a.get('missing_families')):
            if not strings(a.get('excluded_reviewers')) or not string(a.get('binding_hash')): return False
            if a.get('missing_families') not in (['gpt'],['neon'],['gpt','neon']): return False
        if 'requires_alignment' in a and not strings(a['requires_alignment']): return False
        if state=='WAITING_TRUSTED_VERIFICATION':
            if not all(string(a.get(k)) for k in ('formal_claim_id','formal_artifact_id')): return False
            if 'job' not in a: return False
            job=a['job']
            if job is not None and (not isinstance(job,dict) or not string(job.get('job_id'))
                                    or job.get('status') not in ('QUEUED','RUNNING','DONE','STALE')): return False
    return (status=='FORMALLY_CERTIFIED')==any(a['status']=='FORMALLY_CERTIFIED' for a in attempts)


_NOT_PREFETCHED=object()


def _valid_cache_time(value,cutoff):
    if not isinstance(value,str):
        return False
    try:
        stamp=datetime.fromisoformat(value)
        return stamp.tzinfo==timezone.utc and stamp.isoformat()==value and value>cutoff and stamp<=datetime.now(timezone.utc)
    except ValueError:
        return False


class PageReady(Exception):
    """A cache-only checkpoint. Not a dispatch plan."""
    cursor = None


class NextWarm:
    """Only bounded advisory rows; no writes until the snapshot fence."""
    def __init__(self):
        self.interval = None
        self.split_at = None
        self.resume = None
        self.changed = None
        self.check_after = 0.0
        self.rows = []
        self.left = 8 * 1024**2

    def append(self, row):
        size = len(row[3].encode()) + sum(len(k.encode()) + 64 for k in (*row[4], *row[5]))
        if size <= self.left:
            self.rows.append(row)
            self.left -= size
            if self.interval is not None:
                import time
                now = time.monotonic()
                if self.split_at is None:
                    self.split_at = now + self.interval
                if self.changed is not None and now >= self.check_after:
                    self.check_after = now + 0.10
                    if self.changed():
                        # Still go through the normal snapshot fence.
                        raise PageReady()
                if (now >= self.split_at or len(self.rows) >= 256
                        or self.left <= 6 * 1024**2):
                    raise PageReady()


def advisory_status(svc,conn,archive_id,*,trusted_cache=None,key=None,prefetched=_NOT_PREFETCHED,prefetched_at=None,prefetched_integrity=None,prepared=None):
    from . import finalization as f
    key=key or policy_key(svc,conn)
    cutoff=''
    if prefetched is _NOT_PREFETCHED:
        row=conn.execute("SELECT payload_json,computed_at FROM archive_status_cache WHERE archive_id=? AND policy_key=? AND typeof(computed_at)='text' AND computed_at>?",(archive_id,key,cutoff)).fetchone()
        prefetched=row['payload_json'] if row and _valid_cache_time(row['computed_at'],cutoff) else None
    elif not _valid_cache_time(prefetched_at,cutoff):
        prefetched=None
    if prefetched is not None:
        try:
            cached=json.loads(prefetched)
            if _valid_summary(cached,archive_id) and (_index_valid(conn,archive_id) if prefetched_integrity is None else prefetched_integrity):
                return cached
        except (ValueError,TypeError): pass
    value=f._archive_status(svc,conn,archive_id,advisory=True,scheduler=True,trusted_cache=trusted_cache)
    if value['status']=='BLOCKED_OR_STALE': return value
    # Cache only scheduler-required fields, never proof bodies/reviews/evidence.
    compact={k:value[k] for k in ('archive_id','problem_id','target_hash','review_hash','status','excluded_auditors','source_authors') if k in value}
    if 'lane_review' in value:
        compact['lane_review']={k:value['lane_review'][k] for k in ('author_actor_id','reviewer_actor_id')}
    if 'attempts' in value:
        compact['attempts']=[{k:a[k] for k in ('attempt_id','status','excluded_reviewers','binding_hash','missing_families','review_purpose','reverify','dual_ready','requires_alignment','alignment_count','job','formal_claim_id','formal_artifact_id','target_declaration','source_dependency_diagnostics') if k in a} for a in value['attempts']]
    # Per-person availability and the retry clock can change with no
    # archive mutation. Never persist routes which queried those inputs.
    # Incomplete/stale evidence cannot establish a durable absence either.
    if any(v.get("objection_warning") or v.get("reverify_reason") or
           v.get("retry_after") or v.get("reverify") or v.get("status")=="ON_HOLD"
           for v in value.get("attempts", ())):
        return compact
    snapshot = prepared is False
    if snapshot:
        from .snapshot_reads import next_rows
        scope = next_rows.get()
        prepared = scope[4].advisory if scope and scope[0] is conn else None
        if (prepared is None or len(prepared.rows) >= 1024 or not prepared.left):
            return compact
    # An incomplete closure is never published. Include all historical
    # references conservatively, independent of the authoritative trust budget.
    try:
        source=conn.execute("SELECT claim_id FROM research_archives WHERE archive_id=?",(archive_id,)).fetchone()[0]
        claims,deps=dependency_closure(conn,source)
        deps.add(value['problem_id'])
        # A still-present immutable artifact of an older formal version
        # is unusable independently of roster and clock. Require BOTH
        # exact IDs and the indexed claim. Revisions, moves or deletions
        # invalidate this entry via the existing old/new triggers.
        for attempt in value.get("attempts", ()):
            if attempt.get("status") != "STALE":
                continue
            old = conn.execute("""SELECT f.formal_claim_id FROM formalization_attempts f
                JOIN claims c ON c.claim_id=f.formal_claim_id
                JOIN artifacts a ON a.artifact_id=f.formal_artifact_id
                WHERE f.attempt_id=? AND f.archive_id=? AND a.claim_id=c.claim_id
                AND a.problem_id=c.problem_id AND typeof(a.claim_version)='integer'
                AND typeof(c.version)='integer' AND a.claim_version<c.version""",
                (attempt["attempt_id"],archive_id)).fetchone()
            if not old or old[0] not in claims:
                return compact
    except (ConflictError,NotFoundError,ValueError,TypeError,KeyError): return compact if snapshot else value
    payload=canonical_json(compact)
    if len(payload)>2*1024*1024: return compact if snapshot else value
    if prepared is not None:
        prepared.append((archive_id,key,utc_now(),payload,tuple(sorted(deps)),tuple(sorted(claims))))
    else:
        _publish(conn,[(archive_id,key,utc_now(),payload,tuple(sorted(deps)),tuple(sorted(claims)))])
    return compact


def dependency_closure(conn,source):
    # Bounded superset of possible claim-level reads, not proof authority.
    pending={source}
    # A dependency may itself be certified from a source archive. Track
    # descendants of these roots too, even if a root was already seen.
    descend={source}
    expanded=set()
    seen=set()
    problems=set()
    work=0
    while pending or descend:
        if descend:
            parent=descend.pop()
            if parent in expanded: continue
            if len(expanded)>=2048: raise ConflictError("Advisory descendant closure incomplete")
            expanded.add(parent)
            for (child,) in conn.execute("SELECT claim_id FROM claims WHERE parent_claim_id=? LIMIT ?",
                                         (parent,2049)):
                if child in expanded: continue
                descend.add(child)
                pending.add(child)
                if len(descend)+len(expanded)>2048: raise ConflictError("Advisory descendant limit")
            continue
        cid=pending.pop()
        if cid in seen: continue
        if len(seen)>=2048: raise ConflictError("Advisory closure claim limit")
        row=conn.execute("SELECT problem_id,parent_claim_id,dependencies_json,branch_id FROM claims WHERE claim_id=?",(cid,)).fetchone()
        if row is None: raise NotFoundError("Advisory closure missing claim")
        seen.add(cid);problems.add(row['problem_id'])
        if row['branch_id']:
            branch=conn.execute("SELECT problem_id FROM branches WHERE branch_id=?",(row['branch_id'],)).fetchone()
            if branch is None: raise NotFoundError("Advisory closure missing branch")
            problems.add(branch[0])
        if row['parent_claim_id']: pending.add(row['parent_claim_id'])
        def add_edges(raw):
            nonlocal work
            refs=json.loads(raw)
            if not isinstance(refs,list): raise ValueError("Invalid dependency list")
            for ref in refs:
                work+=1
                if work>16384: raise ConflictError("Advisory closure edge limit")
                if not isinstance(ref,str) or not ref: raise ValueError("Invalid dependency reference")
                dep=ref.split('@',1)[0]
                pending.add(dep)
                if dep not in expanded:
                    descend.add(dep)
                    if len(descend)+len(expanded)>2048: raise ConflictError("Advisory descendant limit")
        add_edges(row['dependencies_json'])
        for revision in conn.execute("SELECT dependencies_json FROM claim_revisions WHERE claim_id=?",(cid,)):
            work+=1
            if work>16384: raise ConflictError("Advisory closure history limit")
            add_edges(revision[0])
        for witness in conn.execute("SELECT f.formal_claim_id FROM research_archives a JOIN formalization_attempts f USING(archive_id) WHERE a.claim_id=?",(cid,)):
            work+=1
            if work>16384: raise ConflictError("Advisory closure witness limit")
            pending.add(witness[0])
        pending.difference_update(seen)
    # Objections can cross claim boundaries within the same problem.
    # Include their source/formal records and ancestors for invalidation
    # only. An incomplete advisory closure is never published.
    for pid in problems:
        for ids in snapshot_reads.recurring(conn, """SELECT claim_id,NULL FROM lane_reviews
                WHERE problem_id=? AND verdict='MISALIGNED'
            UNION ALL SELECT a.claim_id,NULL FROM final_lane_audits r
                JOIN research_archives a USING(archive_id) WHERE a.problem_id=? AND r.verdict='REJECT'
            UNION ALL SELECT a.claim_id,x.formal_claim_id FROM formal_alignment_reviews r
                JOIN formalization_attempts x USING(attempt_id) JOIN research_archives a USING(archive_id)
                WHERE a.problem_id=? AND r.verdict='REJECT'""",(pid,pid,pid)):
            work+=1
            if work>16384: raise ConflictError("Advisory objection limit")
            for cid in ids:
                while cid and cid not in seen:
                    if len(seen)>=2048: raise ConflictError("Advisory closure claim limit")
                    seen.add(cid)
                    record=snapshot_reads.row(conn, "SELECT parent_claim_id FROM claims WHERE claim_id=?",(cid,))
                    if not record: raise NotFoundError("Missing objection claim")
                    cid=record[0]
    return seen,problems


def _index_digest(deps,claims,archive_id,key,computed_at,payload):
    values=[archive_id,key,computed_at,payload,*deps,*claims]
    if not all(isinstance(x,str) for x in values): return None
    return hashlib.sha256(canonical_json([archive_id,key,computed_at,payload,sorted(deps),sorted(claims)]).encode()).hexdigest()


def _index_valid(conn,aid):
    row=conn.execute("SELECT i.digest,c.policy_key,c.computed_at,c.payload_json FROM archive_cache_integrity i JOIN archive_status_cache c USING(archive_id) WHERE archive_id=?",(aid,)).fetchone()
    if row is None: return False
    deps=[r[0] for r in conn.execute("SELECT problem_id FROM archive_cache_dependencies WHERE archive_id=?",(aid,))]
    claims=[r[0] for r in conn.execute("SELECT claim_id FROM archive_cache_claim_dependencies WHERE archive_id=?",(aid,))]
    return bool(claims and deps and row[0] is not None and row[0]==_index_digest(deps,claims,aid,*row[1:]))


def _same_index(conn, archive_id, deps, claims):
    # Compare the actual index rows, not their stored digest. Inputs here
    # have just been computed, even for an expired or damaged cache entry.
    problems = conn.execute("SELECT problem_id FROM archive_cache_dependencies WHERE archive_id=? ORDER BY problem_id LIMIT ?",
                            (archive_id,len(deps)+1))
    if tuple(r[0] for r in problems) != tuple(deps):
        return False
    links = conn.execute("SELECT claim_id FROM archive_cache_claim_dependencies WHERE archive_id=? ORDER BY claim_id LIMIT ?",
                         (archive_id,len(claims)+1))
    return tuple(r[0] for r in links) == tuple(claims)


def _publish(conn, rows):
    for archive_id,key,computed_at,payload,deps,claims in rows:
        if deps and claims and _same_index(conn, archive_id, deps, claims):
            # Avoid rewriting two bidirectional indexes when only the
            # timestamp, policy or advisory changed. Repair a missing digest.
            updated = conn.execute("""UPDATE archive_status_cache
                SET policy_key=?, computed_at=?, payload_json=? WHERE archive_id=?""",
                (key,computed_at,payload,archive_id))
            if updated.rowcount == 1:
                conn.execute("""INSERT INTO archive_cache_integrity VALUES (?,?)
                    ON CONFLICT(archive_id) DO UPDATE SET digest=excluded.digest""",
                    (archive_id,_index_digest(deps,claims,archive_id,key,computed_at,payload)))
                continue
        conn.execute('DELETE FROM archive_cache_integrity WHERE archive_id=?',(archive_id,))
        conn.execute('DELETE FROM archive_cache_claim_dependencies WHERE archive_id=?',(archive_id,))
        conn.execute('DELETE FROM archive_cache_dependencies WHERE archive_id=?',(archive_id,))
        conn.execute('DELETE FROM archive_status_cache WHERE archive_id=?',(archive_id,))
        conn.execute('INSERT INTO archive_status_cache VALUES (?,?,?,?)',(archive_id,key,computed_at,payload))
        conn.executemany('INSERT INTO archive_cache_dependencies VALUES (?,?)',[(archive_id,p) for p in deps])
        conn.executemany('INSERT INTO archive_cache_claim_dependencies VALUES (?,?)',[(archive_id,c) for c in claims])
        conn.execute('INSERT INTO archive_cache_integrity VALUES (?,?)',(archive_id,_index_digest(deps,claims,archive_id,key,computed_at,payload)))



def advisory_scan(svc,conn,*,trusted_cache=None,key=None,prepared=None):
    """Keyset pages avoid per-hit SQLite lookups and unbounded payload materialization."""
    yield from _walk(svc,conn,trusted_cache,key,prepared,None)


def refresh(svc, *, deadline, cursor=None):
    """One bounded out-of-band maintenance pass. No job, lease or receipt.

    Resume only after a version-fenced publish. A cursor is a hint to this
    pass, never evidence of completeness. Missing rows remain live reads.
    """
    from . import next_admission
    from .snapshot_reads import read_scope, read_budget, tune_page_cache, parse_scope
    import time
    count = batches = 0
    # Adapt the time slice to recent cost. Existing byte and count limits
    # are still enforced for every batch, even on the first costly record.
    seconds = 1.0
    def prepare(conn):
        pending = NextWarm()
        pending.interval = seconds
        pending.split_at = time.monotonic() + seconds
        with read_budget(conn, deadline), read_scope(conn, advisory=pending):
            tune_page_cache(conn)
            try:
                warm_tail(svc, conn, cursor, until=pending.split_at)
            except PageReady as cut:
                pending.resume = cut.cursor
        return pending

    def publish(conn, batch):
        if time.monotonic() >= deadline:
            raise ConflictError("Refresh deadline")
        policy = policy_key(svc,conn)
        if any(row[1] != policy for row in batch.rows):
            raise ConflictError("Changed archive policy")
        if batch.rows:
            _publish(conn, batch.rows)
        result.append(batch)

    # Keep a single idle connection across commits without pinning WAL.
    # End each read before acquiring a writer. Release admission per page.
    from contextlib import closing
    with closing(svc.db._connect()) as idle, parse_scope():
        idle.execute("PRAGMA data_version").fetchone()
        while time.monotonic() < deadline:
            result = []
            try:
                with next_admission.slot(svc.db, deadline):
                    tick = time.monotonic()
                    with svc.db.prepared_write_tx(prepare, publish, retries=1, require_prepared=True):
                        pass
            except ConflictError as exc:
                # Preserve the last committed position; None can mean start.
                # Only a normal return with no cursor can report completion.
                exc.refresh_progress = (count, batches, cursor)
                raise
            pending, = result
            count += len(pending.rows)
            batches += 1
            cursor = pending.resume
            if cursor is None:
                return count, batches, None
            elapsed = time.monotonic()-tick
            # Do not increase sync frequency under write contention.
            seconds = max(0.5, min(1.5, 0.75 * seconds + 0.25 * elapsed,
                                   (deadline-time.monotonic()) / 3))
    if cursor is None:
        exc=ConflictError("Refresh deadline before first page")
        exc.refresh_progress=(count,batches,None)
        raise exc
    return count, batches, cursor


def warm_tail(svc,conn,cursor, *, until=None):
    # A committed position may only skip work here. Never hand this
    # suffix to the scheduler; a new complete scan must still follow.
    import time
    for item in _walk(svc,conn,None,None,False,cursor):
        snapshot_reads.check_budget()
        if until is not None and time.monotonic() >= until:
            row=conn.execute("SELECT created_at,archive_id FROM research_archives WHERE archive_id=?",
                             (item['archive_id'],)).fetchone()
            if row:
                cut=PageReady()
                cut.cursor=tuple(row)
                raise cut


def _walk(svc,conn,trusted_cache,key,prepared,cursor):
    key=key or policy_key(svc,conn)
    cutoff=''
    while True:
        after='' if cursor is None else 'AND (a.created_at,a.archive_id)>(?,?)'
        args=(key,cutoff) if cursor is None else (key,cutoff,*cursor)
        rows=conn.execute(f"""SELECT a.archive_id,a.created_at,c.payload_json,c.computed_at,i.digest,
              CASE WHEN c.archive_id IS NOT NULL THEN
                (SELECT CASE WHEN count(*)=sum(typeof(problem_id)='text') THEN json_group_array(CASE WHEN typeof(problem_id)='text' THEN problem_id END) ELSE NULL END FROM archive_cache_dependencies d WHERE d.archive_id=c.archive_id) END AS deps,
              CASE WHEN c.archive_id IS NOT NULL THEN
                (SELECT CASE WHEN count(*)=sum(typeof(claim_id)='text') THEN json_group_array(CASE WHEN typeof(claim_id)='text' THEN claim_id END) ELSE NULL END FROM archive_cache_claim_dependencies d WHERE d.archive_id=c.archive_id) END AS claims
            FROM research_archives a LEFT JOIN archive_status_cache c
              ON c.archive_id=a.archive_id AND c.policy_key=? AND typeof(c.computed_at)='text' AND c.computed_at>?
            LEFT JOIN archive_cache_integrity i ON i.archive_id=c.archive_id
            WHERE a.status='ARCHIVED_CANDIDATE_NOT_CERTIFIED' {after}
            ORDER BY a.created_at,a.archive_id LIMIT 64""",args).fetchall()
        if not rows: break
        page_changes=conn.total_changes
        if prepared is False:
            from .snapshot_reads import warm_sources
            warm_sources(conn, (r["archive_id"] for r in rows if r["payload_json"] is None))
        for row in rows:
            # A generator consumer (or an earlier miss) can mutate this
            # connection between yields. Never reuse a prefetch after that.
            if conn.total_changes!=page_changes:
                yield advisory_status(svc,conn,row['archive_id'],trusted_cache=trusted_cache,key=key,prepared=prepared)
                continue
            valid=False
            if row['digest'] and row['deps'] and row['claims']:
                deps=json.loads(row['deps']);claims=json.loads(row['claims'])
                valid=bool(deps and claims and row['digest']==_index_digest(deps,claims,row['archive_id'],key,row['computed_at'],row['payload_json']))
            try:
                result=advisory_status(svc,conn,row['archive_id'],trusted_cache=trusted_cache,key=key,prefetched=row['payload_json'],prefetched_at=row['computed_at'],prefetched_integrity=valid,prepared=prepared)
            except PageReady as page:
                page.cursor=(row['created_at'],row['archive_id'])
                raise
            page_changes=conn.total_changes
            yield result
        cursor=(rows[-1]['created_at'],rows[-1]['archive_id'])


def prepare_scan(svc,conn,*,seconds=2.0,max_rows=512):
    import time
    deadline=time.monotonic()+seconds
    # Caller owns a read transaction. No writes, leases or authority escape
    # this snapshot. Invalid/uncomputable summaries retain the old slow path.
    rows=[]
    payload_bytes=0
    measured=0
    # Never retain all archive summaries or proof bodies in a Python list.
    # Partial warming is safe: misses still use the authoritative old path.
    for _ in advisory_scan(svc,conn,prepared=rows):
        while measured<len(rows):
            payload_bytes+=len(rows[measured][3].encode("utf-8"))+sum(len(x.encode("utf-8"))+64 for x in (*rows[measured][4],*rows[measured][5]))
            measured+=1
        if len(rows)>=max_rows or payload_bytes>=16*1024*1024 or time.monotonic()>=deadline:
            break
    return rows
