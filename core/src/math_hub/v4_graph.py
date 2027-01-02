"""Versioned advisory AND-OR graph with read-snapshot E/A/J derivation.

Never modifies formal proof status, certification gates, or work authority.
"""
from __future__ import annotations
import base64
import json
import time
import uuid
from .db import canonical_json, sha256_text, utc_now
from .models import ConflictError, NotFoundError, PermissionBoundaryError
from .trusted_profile import current_profile
from .trust_provenance import ProvenanceError, ProvenanceLimit

SCHEMA = """
CREATE TABLE IF NOT EXISTS v4_goal (
 goal_id TEXT NOT NULL, rev INTEGER NOT NULL CHECK(rev>0), problem_id TEXT NOT NULL REFERENCES problems(problem_id),
 problem_version INTEGER NOT NULL, problem_hash TEXT NOT NULL, problem_snapshot_json TEXT NOT NULL,
 scope_json TEXT NOT NULL, statement TEXT NOT NULL, formal_statement TEXT, goal_hash TEXT NOT NULL,
 author_id TEXT NOT NULL REFERENCES actors(actor_id), created_at TEXT NOT NULL, previous_rev INTEGER,
 PRIMARY KEY(goal_id,rev), FOREIGN KEY(goal_id,previous_rev) REFERENCES v4_goal(goal_id,rev)
);
CREATE INDEX IF NOT EXISTS idx_v4_goal_problem ON v4_goal(problem_id,goal_id,rev);
CREATE TABLE IF NOT EXISTS v4_route (
 route_id TEXT NOT NULL, rev INTEGER NOT NULL CHECK(rev>0), parent_goal_id TEXT NOT NULL, parent_rev INTEGER NOT NULL,
 direction_id TEXT REFERENCES research_directions(direction_id), rule_kind TEXT NOT NULL,
 inference_json TEXT NOT NULL, route_hash TEXT NOT NULL, author_id TEXT NOT NULL REFERENCES actors(actor_id),
 created_at TEXT NOT NULL, previous_rev INTEGER, PRIMARY KEY(route_id,rev),
 FOREIGN KEY(parent_goal_id,parent_rev) REFERENCES v4_goal(goal_id,rev),
 FOREIGN KEY(route_id,previous_rev) REFERENCES v4_route(route_id,rev)
);
CREATE INDEX IF NOT EXISTS idx_v4_route_parent ON v4_route(parent_goal_id,parent_rev,route_id,rev);
CREATE TABLE IF NOT EXISTS v4_input (
 route_id TEXT NOT NULL, route_rev INTEGER NOT NULL, ordinal INTEGER NOT NULL CHECK(ordinal>=0),
 goal_id TEXT NOT NULL, goal_rev INTEGER NOT NULL, role TEXT NOT NULL, substitution_json TEXT NOT NULL,
 side_conditions_json TEXT NOT NULL, PRIMARY KEY(route_id,route_rev,ordinal),
 FOREIGN KEY(route_id,route_rev) REFERENCES v4_route(route_id,rev),
 FOREIGN KEY(goal_id,goal_rev) REFERENCES v4_goal(goal_id,rev)
);
CREATE INDEX IF NOT EXISTS idx_v4_input_goal ON v4_input(goal_id,goal_rev,route_id,route_rev);
CREATE TABLE IF NOT EXISTS v4_link (
 link_id TEXT PRIMARY KEY, goal_id TEXT, goal_rev INTEGER, route_id TEXT, route_rev INTEGER,
 claim_id TEXT NOT NULL, claim_version INTEGER NOT NULL, claim_hash TEXT NOT NULL,
 artifact_id TEXT REFERENCES artifacts(artifact_id), artifact_hash TEXT,
 evidence_id TEXT REFERENCES verification_evidence(evidence_id), relation TEXT NOT NULL,
 locator_json TEXT NOT NULL, author_id TEXT NOT NULL REFERENCES actors(actor_id), created_at TEXT NOT NULL,
 FOREIGN KEY(goal_id,goal_rev) REFERENCES v4_goal(goal_id,rev),
 FOREIGN KEY(route_id,route_rev) REFERENCES v4_route(route_id,rev),
 FOREIGN KEY(claim_id,claim_version) REFERENCES claim_revisions(claim_id,version),
 CHECK((goal_id IS NULL)=(goal_rev IS NULL)), CHECK((route_id IS NULL)=(route_rev IS NULL)),
 CHECK((goal_id IS NULL)<>(route_id IS NULL)), CHECK((artifact_id IS NULL)=(artifact_hash IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_v4_link_goal ON v4_link(goal_id,goal_rev,link_id);
CREATE INDEX IF NOT EXISTS idx_v4_link_route ON v4_link(route_id,route_rev,link_id);
CREATE INDEX IF NOT EXISTS idx_v4_link_claim ON v4_link(claim_id,claim_version);
CREATE INDEX IF NOT EXISTS idx_v4_link_artifact ON v4_link(artifact_id);
CREATE TABLE IF NOT EXISTS v4_note (
 note_id TEXT PRIMARY KEY, goal_id TEXT, goal_rev INTEGER, route_id TEXT, route_rev INTEGER,
 link_id TEXT REFERENCES v4_link(link_id), outcome_id TEXT REFERENCES strategy_outcomes(outcome_id),
 source_set_hash TEXT, kind TEXT NOT NULL, parent_note_id TEXT REFERENCES v4_note(note_id),
 reason TEXT NOT NULL, refs_json TEXT NOT NULL, author_id TEXT NOT NULL REFERENCES actors(actor_id), created_at TEXT NOT NULL,
 FOREIGN KEY(goal_id,goal_rev) REFERENCES v4_goal(goal_id,rev),
 FOREIGN KEY(route_id,route_rev) REFERENCES v4_route(route_id,rev),
 CHECK((goal_id IS NULL)=(goal_rev IS NULL)), CHECK((route_id IS NULL)=(route_rev IS NULL)),
 CHECK((goal_id IS NOT NULL)+(route_id IS NOT NULL)+(link_id IS NOT NULL)+(outcome_id IS NOT NULL)+(source_set_hash IS NOT NULL)=1)
);
CREATE INDEX IF NOT EXISTS idx_v4_note_goal ON v4_note(goal_id,goal_rev,created_at,note_id);
CREATE INDEX IF NOT EXISTS idx_v4_note_route ON v4_note(route_id,route_rev,created_at,note_id);
CREATE INDEX IF NOT EXISTS idx_v4_note_link ON v4_note(link_id,created_at,note_id);
CREATE INDEX IF NOT EXISTS idx_v4_note_outcome ON v4_note(outcome_id,created_at,note_id);
CREATE INDEX IF NOT EXISTS idx_v4_note_parent ON v4_note(parent_note_id,kind);
"""

RULES = {'DIRECT', 'APPLY', 'CASES', 'INDUCTION', 'REDUCTION'}
RELATIONS = {'EXACT_CANDIDATE', 'SUFFICIENT', 'NECESSARY', 'CONDITIONAL', 'CONTRADICTS', 'RELATED'}
SATISFYING_RELATIONS = {'EXACT_CANDIDATE', 'SUFFICIENT'}
NOTES = {'PROPOSAL', 'OBJECTION', 'REPLY', 'WITHDRAW', 'PRIORITY', 'APPLY_REVIEW', 'JOIN_REVIEW'}
APPLY_VERDICTS = {'APPLICABLE', 'MISSING_CONDITION', 'INAPPLICABLE', 'UNKNOWN'}
JOIN_VERDICTS = {'REVIEWED', 'REJECTED'}


class ReadBudget:
    """Four independent read limits per D2 Contract §3 (B-02)."""
    def __init__(self, *, max_candidates=64, max_bytes=20 * 1024 * 1024, max_signatures=64, max_seconds=2.0):
        self.max_candidates = max_candidates
        self.max_bytes = max_bytes
        self.max_signatures = max_signatures
        self.deadline = time.monotonic() + max_seconds
        self.candidates = 0
        self.bytes_read = 0
        self.signatures = 0
        self.exceeded = False
        self.reason = None

    def check_time(self):
        if time.monotonic() > self.deadline:
            self.exceeded = True
            self.reason = 'TIME_BUDGET_EXCEEDED'
            raise TimeoutError(self.reason)

    def add_candidate(self, nbytes=0):
        self.check_time()
        self.candidates += 1
        self.bytes_read += nbytes
        if self.candidates > self.max_candidates:
            self.exceeded = True
            self.reason = 'CANDIDATE_BUDGET_EXCEEDED'
            raise TimeoutError(self.reason)
        if self.bytes_read > self.max_bytes:
            self.exceeded = True
            self.reason = 'BYTE_BUDGET_EXCEEDED'
            raise TimeoutError(self.reason)

    def add_bytes(self,nbytes):
        self.check_time()
        self.bytes_read+=nbytes
        if self.bytes_read>self.max_bytes:
            self.exceeded=True
            self.reason='BYTE_BUDGET_EXCEEDED'
            raise TimeoutError(self.reason)

    def add_signature(self):
        self.check_time()
        self.signatures += 1
        if self.signatures > self.max_signatures:
            self.exceeded = True
            self.reason = 'SIGNATURE_BUDGET_EXCEEDED'
            raise TimeoutError(self.reason)


def obj(v, allowed, required=(), name='object'):
    if not isinstance(v, dict) or set(v) - set(allowed) or set(required) - set(v):
        raise ValueError('Invalid ' + name + ' fields')
    return v


def text(v, name='text', limit=8000):
    if not isinstance(v, str) or not v.strip() or len(v.encode()) > limit:
        raise ValueError('Invalid ' + name)
    return v


def pos(v):
    if type(v) is not int or v < 1:
        raise ValueError('Invalid revision')
    return v


def uid(p):
    return p + '_' + uuid.uuid4().hex


def one(c, sql, args):
    r = c.execute(sql, args).fetchone()
    if r is None:
        raise NotFoundError('Plan reference unavailable')
    return dict(r)


def bounded(v, n=8192):
    s = canonical_json(v)
    if len(s.encode()) > n:
        raise ValueError('Plan record too large')
    return s


def strings(v):
    if not isinstance(v, list) or len(v) > 32:
        raise ValueError('Invalid text list')
    for a in v:
        text(a, limit=2048)
    return v


def scope(v):
    keys = {'schema_version', 'binders', 'domain', 'assumptions', 'definitions', 'bounds', 'unknown_reason'}
    obj(v, keys, keys, 'scope')
    if type(v['schema_version']) is not int or v['schema_version'] != 1:
        raise ValueError('Scope version')
    for k in ('domain', 'bounds', 'unknown_reason'):
        text(v[k], k, 2048)
    for k in ('assumptions', 'definitions'):
        strings(v[k])
    if not isinstance(v['binders'], list) or len(v['binders']) > 32:
        raise ValueError('Binders')
    for b in v['binders']:
        obj(b, {'name', 'type', 'quantifier'}, {'name', 'type', 'quantifier'}, 'binder')
        text(b['name'])
        text(b['type'])
        if b['quantifier'] not in ('FORALL', 'EXISTS', 'FREE', 'UNKNOWN'):
            raise ValueError('Quantifier')
    return bounded(v)


def _has_unknown_scope(scope_dict: dict) -> bool:
    if any(b.get('quantifier') == 'UNKNOWN' for b in scope_dict.get('binders', [])):
        return True
    ur = str(scope_dict.get('unknown_reason', '')).strip().lower()
    if ur not in ('none', 'n/a', 'なし', 'no'):
        return True
    def unknown(v):
        if isinstance(v,str):return v.strip().upper()=='UNKNOWN'
        if isinstance(v,list):return any(unknown(x) for x in v)
        if isinstance(v,dict):return any(unknown(x) for x in v.values())
        return False
    return unknown(scope_dict)


def reference(v, k, local):
    key = k + '_id'
    if isinstance(v, dict) and set(v) == {'local_id'}:
        v = local.get(v['local_id'])
        if not v or key not in v:
            raise ValueError('Invalid local reference')
        v = {key: v[key], 'rev': v['rev']}
    obj(v, {key, 'rev'}, {key, 'rev'}, k + ' reference')
    return text(v[key], key, 128), pos(v['rev'])


def goal(c, v, local, pid=None):
    g = one(c, 'SELECT * FROM v4_goal WHERE goal_id=? AND rev=?', reference(v, 'goal', local))
    if pid is not None and g['problem_id'] != pid:
        raise NotFoundError('Goal unavailable')
    return g


def route(c, v, local, pid=None):
    r = one(
        c,
        'SELECT r.*,g.problem_id FROM v4_route r JOIN v4_goal g ON g.goal_id=r.parent_goal_id AND g.rev=r.parent_rev WHERE r.route_id=? AND r.rev=?',
        reference(v, 'route', local),
    )
    if pid is not None and r['problem_id'] != pid:
        raise NotFoundError('Route unavailable')
    return r


def withdrawn(c, key, id, rev=None):
    clause = key + '=?'
    args = (id,)
    if key in ('goal_id', 'route_id'):
        clause += ' AND ' + key.split('_')[0] + '_rev=?'
        args += (rev,)
    return c.execute(
        "SELECT 1 FROM v4_note WHERE " + clause + " AND kind='WITHDRAW' AND parent_note_id IS NULL LIMIT 1",
        args,
    ).fetchone() is not None


def note_withdrawn(c, note_id: str) -> bool:
    return c.execute(
        "SELECT 1 FROM v4_note WHERE parent_note_id=? AND kind='WITHDRAW' LIMIT 1",
        (note_id,),
    ).fetchone() is not None


def version(c, kind, ch, actor, pid):
    key = kind + '_id'
    id = ch.get(key)
    prev = ch.get('expected_rev')
    if id is None:
        if prev is not None:
            raise ValueError('New record has expected revision')
        return uid(kind), 1, None
    pos(prev)
    old = one(c, f'SELECT * FROM v4_{kind} WHERE {key}=? ORDER BY rev DESC LIMIT 1', (id,))
    if old['author_id'] != actor:
        raise PermissionBoundaryError('Only author may revise')
    if old['rev'] != prev or withdrawn(c, key, id, prev):
        raise ConflictError('Revision unavailable')
    (goal if kind == 'goal' else route)(c, {key: id, 'rev': prev}, {}, pid)
    return id, prev + 1, prev


def new_goal(c, ch, actor, pid):
    obj(ch, {'op', 'local_id', 'goal_id', 'expected_rev', 'statement', 'formal_statement', 'scope'}, {'op', 'local_id', 'statement', 'scope'}, 'goal')
    id, rev, prev = version(c, 'goal', ch, actor, pid)
    p = one(c, 'SELECT problem_id,version,title,source_ref,original_statement,scope,goal,assumptions_json,allowed_axioms_json FROM problems WHERE problem_id=?', (pid,))
    s = scope(ch['scope'])
    stmt = text(ch['statement'], limit=16000)
    formal = ch.get('formal_statement')
    if formal is not None:
        text(formal, limit=16000)
    ph = sha256_text(canonical_json(p))
    h = sha256_text(canonical_json({'kind': 'goal', 'schema_version': 1, 'problem_hash': ph, 'scope': ch['scope'], 'statement': stmt, 'formal': formal}))
    c.execute('INSERT INTO v4_goal VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)', (id, rev, pid, p['version'], ph, canonical_json(p), s, stmt, formal, h, actor, utc_now(), prev))
    return {'goal_id': id, 'rev': rev, 'hash': h}


def new_route(c, ch, actor, pid, local):
    obj(ch, {'op', 'local_id', 'route_id', 'expected_rev', 'parent', 'direction_id', 'rule_kind', 'inference', 'inputs'}, {'op', 'local_id', 'parent', 'rule_kind', 'inference', 'inputs'}, 'route')
    id, rev, prev = version(c, 'route', ch, actor, pid)
    g = goal(c, ch['parent'], local, pid)
    kind = ch['rule_kind']
    if kind not in RULES:
        raise ValueError('Rule')
    inf = ch['inference']
    obj(inf, {'schema_version', 'explanation', 'unmet_conditions', 'case_coverage', 'induction_hypothesis', 'decrease', 'induction_principle'}, {'schema_version', 'explanation', 'unmet_conditions'}, 'inference')
    if inf['schema_version'] != 1 or type(inf['schema_version']) is not int:
        raise ValueError('Inference version')
    strings(inf['unmet_conditions'])
    for k in set(inf) - {'schema_version', 'unmet_conditions'}:
        text(inf[k])
    if kind == 'CASES' and 'case_coverage' not in inf:
        raise ValueError('Case coverage missing')
    if kind == 'INDUCTION' and not {'induction_hypothesis', 'decrease', 'induction_principle'} <= set(inf):
        raise ValueError('Induction scope missing')
    direction = ch.get('direction_id')
    if direction:
        one(c, 'SELECT 1 FROM research_directions WHERE direction_id=? AND problem_id=?', (direction, pid))
    ins = ch['inputs']
    if not isinstance(ins, list) or len(ins) > 32:
        raise ValueError('Inputs')
    args = []
    for i, x in enumerate(ins):
        obj(x, {'goal_ref', 'role', 'substitution', 'side_conditions'}, {'goal_ref', 'role', 'substitution', 'side_conditions'}, 'input')
        child = goal(c, x['goal_ref'], local, pid)
        if kind == 'INDUCTION' and (child['goal_id'], child['rev']) == (g['goal_id'], g['rev']):
            raise ValueError('Induction must use a local hypothesis')
        sub = x['substitution']
        if not isinstance(sub, dict) or len(sub) > 32:
            raise ValueError('Substitution')
        for k, v in sub.items():
            text(k, limit=128)
            text(v, limit=2048)
        args.append((i, child['goal_id'], child['rev'], text(x['role'], limit=256), bounded(sub), bounded(strings(x['side_conditions']))))
    h = sha256_text(canonical_json({'kind': 'route', 'schema_version': 1, 'parent': [g['goal_id'], g['rev']], 'rule': kind, 'inference': inf, 'inputs': args, 'direction_id': direction}))
    c.execute('INSERT INTO v4_route VALUES(?,?,?,?,?,?,?,?,?,?,?)', (id, rev, g['goal_id'], g['rev'], direction, kind, bounded(inf), h, actor, utc_now(), prev))
    c.executemany('INSERT INTO v4_input VALUES(?,?,?,?,?,?,?,?)', [(id, rev, *x) for x in args])
    return {'route_id': id, 'rev': rev, 'hash': h}


def new_link(c, ch, actor, pid, local):
    obj(ch, {'op', 'local_id', 'goal_ref', 'route_ref', 'claim_id', 'claim_version', 'claim_hash', 'artifact_id', 'artifact_hash', 'evidence_id', 'relation', 'locator'}, {'op', 'local_id', 'claim_id', 'claim_version', 'claim_hash', 'relation', 'locator'}, 'link')
    if (ch.get('goal_ref') is None) == (ch.get('route_ref') is None):
        raise ValueError('Exactly one target required')
    g = goal(c, ch['goal_ref'], local, pid) if ch.get('goal_ref') else None
    r = route(c, ch['route_ref'], local, pid) if ch.get('route_ref') else None
    rev = one(c, 'SELECT * FROM claim_revisions WHERE claim_id=? AND version=?', (ch['claim_id'], pos(ch['claim_version'])))
    if rev['content_hash'] != ch['claim_hash']:
        raise ConflictError('Claim hash mismatch')
    a = None
    if ch.get('artifact_id'):
        a = one(c, 'SELECT * FROM artifacts WHERE artifact_id=?', (ch['artifact_id'],))
        if a['claim_id'] != ch['claim_id'] or a['claim_version'] != ch['claim_version'] or a['content_hash'] != ch.get('artifact_hash'):
            raise ConflictError('Artifact mismatch')
    elif ch.get('artifact_hash') is not None or ch.get('evidence_id') is not None:
        raise ValueError('Artifact required')
    if ch.get('evidence_id'):
        e = one(c, 'SELECT * FROM verification_evidence WHERE evidence_id=?', (ch['evidence_id'],))
        if e['artifact_id'] != a['artifact_id'] or e['claim_id'] != ch['claim_id'] or e['claim_version'] != ch['claim_version']:
            raise ConflictError('Evidence mismatch')
    if ch['relation'] not in RELATIONS:
        raise ValueError('Relation')
    id = uid('link')
    c.execute(
        'INSERT INTO v4_link VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
        (
            id,
            g['goal_id'] if g else None,
            g['rev'] if g else None,
            r['route_id'] if r else None,
            r['rev'] if r else None,
            ch['claim_id'],
            ch['claim_version'],
            ch['claim_hash'],
            ch.get('artifact_id'),
            ch.get('artifact_hash'),
            ch.get('evidence_id'),
            ch['relation'],
            bounded(ch['locator']),
            actor,
            utc_now(),
        ),
    )
    return {'link_id': id}


def _resolve_id_or_local(val, id_key, local):
    if isinstance(val, dict) and set(val) == {'local_id'}:
        target = local.get(val['local_id'])
        if not target or id_key not in target:
            raise ValueError('Invalid local reference')
        return target[id_key]
    return text(val, id_key, 128)


def _link_authors(c, l):
    from .trust_provenance import authors
    return authors(c,l['claim_id'],l['claim_version'],l['artifact_id'])|{l['author_id']}


def _current_goal(c,g):
    problem=one(c,'SELECT problem_id,version,title,source_ref,original_statement,scope,goal,assumptions_json,allowed_axioms_json FROM problems WHERE problem_id=?',(g['problem_id'],))
    return (not withdrawn(c,'goal_id',g['goal_id'],g['rev'])
            and c.execute('SELECT max(rev) FROM v4_goal WHERE goal_id=?',(g['goal_id'],)).fetchone()[0]==g['rev']
            and problem['version']==g['problem_version']
            and sha256_text(canonical_json(problem))==g['problem_hash'])


def _current_route(c,r):
    return (not withdrawn(c,'route_id',r['route_id'],r['rev'])
            and c.execute('SELECT max(rev) FROM v4_route WHERE route_id=?',(r['route_id'],)).fetchone()[0]==r['rev'])


_APPLY_REQUIRED={'verdict','goal_ref','route_ref','ordinal','substitution','hypotheses','quantifiers','domain','evidence_id','artifact_hash','claim_hash'}
_APPLY_OPTIONAL={'side_condition_checks','definitions','counterexample','original_review_ids'}


def _apply_binding(c,l,refs,local,pid):
    obj(refs,_APPLY_REQUIRED|_APPLY_OPTIONAL,_APPLY_REQUIRED,'APPLY_REVIEW')
    if refs['verdict'] not in APPLY_VERDICTS: raise ValueError('Invalid application verdict')
    g=goal(c,refs['goal_ref'],local,pid)
    if (l['goal_id'],l['goal_rev'])!=(g['goal_id'],g['rev']):
        raise ConflictError('Application goal binding mismatch')
    if refs['claim_hash']!=l['claim_hash'] or refs['artifact_hash']!=l['artifact_hash']:
        raise ConflictError('Application hash mismatch')
    if l['evidence_id'] is not None and refs['evidence_id']!=l['evidence_id']:
        raise ConflictError('Application evidence mismatch')
    if refs['evidence_id'] is not None:
        e=one(c,'SELECT claim_id,claim_version,claim_hash,artifact_id,artifact_hash FROM verification_evidence WHERE evidence_id=?',(refs['evidence_id'],))
        if tuple(e[k] for k in ('claim_id','claim_version','claim_hash','artifact_id','artifact_hash'))!=tuple(l[k] for k in ('claim_id','claim_version','claim_hash','artifact_id','artifact_hash')):
            raise ConflictError('Application evidence identity mismatch')
    for k in ('hypotheses','quantifiers','domain'):text(refs[k],k,4000)
    if 'original_review_ids' in refs:strings(refs['original_review_ids'])
    out=dict(refs,goal_ref={'goal_id':g['goal_id'],'rev':g['rev']})
    checks=refs.get('side_condition_checks',{})
    if not isinstance(checks,dict):raise ValueError('Invalid side condition checks')
    for k,v in checks.items():text(k,limit=2048);text(v,limit=4000)
    if refs['route_ref'] is None:
        if l['relation']!='CONTRADICTS' or refs['ordinal'] is not None or refs['substitution']!={} or checks:
            raise ValueError('Standalone applicability is only for parent counterexamples')
        if refs['verdict']=='APPLICABLE':
            text(refs.get('definitions'),'definitions',4000)
            ce=refs.get('counterexample')
            obj(ce,{'instance','assumptions_satisfied','conclusion_negated'},{'instance','assumptions_satisfied','conclusion_negated'},'counterexample')
            for k in ce:text(ce[k],k,4000)
    else:
        r=route(c,refs['route_ref'],local,pid)
        ordinal=refs['ordinal']
        if type(ordinal) is not int or ordinal<0:raise ValueError('Invalid input ordinal')
        inp=one(c,'SELECT * FROM v4_input WHERE route_id=? AND route_rev=? AND ordinal=?',(r['route_id'],r['rev'],ordinal))
        if (inp['goal_id'],inp['goal_rev'])!=(g['goal_id'],g['rev']) or canonical_json(refs['substitution'])!=inp['substitution_json']:
            raise ConflictError('Application input binding mismatch')
        conditions=set(json.loads(inp['side_conditions_json']))
        if set(checks)-conditions:raise ValueError('Unknown side condition')
        if refs['verdict']=='APPLICABLE' and set(checks)!=conditions:
            raise ConflictError('Unchecked side conditions')
        if 'counterexample' in refs:raise ValueError('Use standalone counterexample review')
        out['route_ref']={'route_id':r['route_id'],'rev':r['rev']}
    return out


def _connection(c,r,ref):
    obj(ref,{'link_id','reason'},{'link_id','reason'},'connection basis')
    text(ref['reason'],'connection reason',4000)
    l=one(c,'SELECT * FROM v4_link WHERE link_id=?',(text(ref['link_id'],'link_id',128),))
    if (l['route_id'],l['route_rev'])!=(r['route_id'],r['rev']) or l['relation'] not in SATISFYING_RELATIONS or not l['artifact_id']:
        raise ConflictError('Connection basis must pin a route-specific artifact')
    return l


def new_note(c, ch, actor, pid, local):
    obj(ch, {'op', 'local_id', 'goal_ref', 'route_ref', 'link_id', 'outcome_id', 'kind', 'reason', 'refs', 'parent_note_id'}, {'op', 'local_id', 'kind', 'reason', 'refs'}, 'note')
    if ch['kind'] not in NOTES:
        raise ValueError('Note kind')
    keys = ('goal_ref', 'route_ref', 'link_id', 'outcome_id')
    if sum(ch.get(k) is not None for k in keys) != 1:
        raise ValueError('Exactly one note target')
    g = r = l = o = None
    if ch.get('goal_ref'):
        g = goal(c, ch['goal_ref'], local, pid)
    if ch.get('route_ref'):
        r = route(c, ch['route_ref'], local, pid)
    if ch.get('link_id'):
        lid = _resolve_id_or_local(ch['link_id'], 'link_id', local)
        l = one(c, 'SELECT * FROM v4_link WHERE link_id=?', (lid,))
        if l['goal_id']:
            goal(c, {'goal_id': l['goal_id'], 'rev': l['goal_rev']}, local, pid)
        else:
            route(c, {'route_id': l['route_id'], 'rev': l['route_rev']}, local, pid)
    if ch.get('outcome_id'):
        o = one(c, 'SELECT * FROM strategy_outcomes WHERE outcome_id=? AND problem_id=?', (ch['outcome_id'], pid))
    target = (
        g['goal_id'] if g else None,
        g['rev'] if g else None,
        r['route_id'] if r else None,
        r['rev'] if r else None,
        l['link_id'] if l else None,
        o['outcome_id'] if o else None,
        None,
    )
    parent = ch.get('parent_note_id')
    parent_note = None
    if parent:
        parent = _resolve_id_or_local(parent, 'note_id', local)
        parent_note = one(c, 'SELECT * FROM v4_note WHERE note_id=?', (parent,))
        if tuple(parent_note[k] for k in ('goal_id', 'goal_rev', 'route_id', 'route_rev', 'link_id', 'outcome_id', 'source_set_hash')) != target:
            raise ConflictError('Note target mismatch')
    # D2 Design §04: Only the author of a report or objection can withdraw it.
    if ch['kind'] == 'WITHDRAW':
        if parent_note is not None:
            if parent_note['author_id'] != actor:
                raise PermissionBoundaryError('Only note author can withdraw their note/objection')
        else:
            author = (g or r or l or o)
            if author.get('author_id', author.get('actor_id')) != actor:
                raise PermissionBoundaryError('Only target author can withdraw')
    refs = ch['refs']
    # Independent review bindings (D2 Contract §2.1, A-03, N-01/02).
    if ch['kind'] == 'APPLY_REVIEW':
        if not l or parent:raise ValueError('Application review requires original link')
        if actor in _link_authors(c,l):raise PermissionBoundaryError('Independent reviewer required')
        refs=_apply_binding(c,l,refs,local,pid)
    if ch['kind'] == 'JOIN_REVIEW':
        if not r or parent:raise ValueError('Join review requires route')
        if actor==r['author_id']:raise PermissionBoundaryError('Independent route review required')
        obj(refs,{'verdict','apply_review_ids','connection_basis','route_hash'},{'verdict','apply_review_ids','connection_basis'},'JOIN_REVIEW')
        if refs['verdict'] not in JOIN_VERDICTS:raise ValueError('Invalid join verdict')
        if 'route_hash' in refs and refs['route_hash']!=r['route_hash']:raise ConflictError('Route hash mismatch')
        aids=refs['apply_review_ids']
        if not isinstance(aids,list) or len(aids)>32:raise ValueError('Invalid apply_review_ids')
        ids=[];ordinals=[]
        for aid in aids:
            nid=_resolve_id_or_local(aid,'note_id',local)
            ar=one(c,"SELECT * FROM v4_note WHERE note_id=? AND kind='APPLY_REVIEW'",(nid,))
            if note_withdrawn(c,nid):raise ConflictError('Application review withdrawn')
            ap=json.loads(ar['refs_json'])
            if ap.get('route_ref')!={'route_id':r['route_id'],'rev':r['rev']} or ap.get('verdict')!='APPLICABLE':
                raise ConflictError('Application review belongs to another input')
            ids.append(nid);ordinals.append(ap.get('ordinal'))
        if len(ids)!=len(set(ids)):raise ValueError('Duplicate application reviews')
        if refs['verdict']=='REVIEWED':
            expected=[x[0] for x in c.execute('SELECT ordinal FROM v4_input WHERE route_id=? AND route_rev=? ORDER BY ordinal',(r['route_id'],r['rev']))]
            if not expected or sorted(ordinals)!=expected:raise ConflictError('Join requires one selected review per input')
        basis=refs['connection_basis']
        if not isinstance(basis,dict):raise ValueError('Connection basis required')
        if refs['verdict']=='REVIEWED' or 'link_id' in basis:
            l2=_connection(c,r,basis)
            if actor in _link_authors(c,l2):raise PermissionBoundaryError('Independent connection reviewer required')
        else:
            obj(basis,{'reason'},{'reason'},'rejection basis')
            text(basis['reason'])
        refs=dict(refs,apply_review_ids=ids,route_hash=r['route_hash'])
    id = uid('note')
    c.execute(
        'INSERT INTO v4_note VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
        (id, *target, ch['kind'], parent, text(ch['reason'], limit=8000), bounded(refs), actor, utc_now()),
    )
    return {'note_id': id}


def record_research_plan(svc, problem_id, idempotency_key, changes, actor_id, session_id=None):
    from . import v4_trials
    text(idempotency_key, limit=128)
    if not isinstance(changes, list) or not 1 <= len(changes) <= 16:
        raise ValueError('Batch size')
    bounded(changes, 65536)
    with svc.db.write_tx() as c:
        if not v4_trials.advisory_writable(c):
            raise ConflictError('D2 plan writes unavailable in current operational mode')
        one(c, 'SELECT 1 FROM problems WHERE problem_id=?', (problem_id,))
        digest = sha256_text(canonical_json({'problem_id': problem_id, 'changes': changes, 'actor_id': actor_id}))
        eid = 'plan_' + sha256_text(canonical_json([actor_id, idempotency_key]))
        prior = c.execute(
            "SELECT payload_json FROM events WHERE entity_type='v4_plan' AND entity_id=? AND event_type='PLAN_RECORDED'",
            (eid,),
        ).fetchone()
        if prior:
            p = json.loads(prior[0])
            if p['request_hash'] != digest:
                raise ConflictError('Idempotency key conflict')
            return p['result']
        local = {}
        handlers = {'goal_revision': new_goal, 'route_revision': new_route, 'link': new_link, 'note': new_note}
        for ch in changes:
            if not isinstance(ch, dict):
                raise ValueError('Change must be object')
            lid = text(ch.get('local_id'), limit=128)
            if lid in local:
                raise ValueError('Duplicate local id')
            op = ch.get('op')
            if op == 'choose_trial':
                payload = {k: v for k, v in ch.items() if k not in ('op', 'local_id')}
                for rk, id_k in (('goal_ref', 'goal_id'), ('route_ref', 'route_id')):
                    if isinstance(payload.get(rk), dict) and set(payload[rk]) == {'local_id'}:
                        tgt = local.get(payload[rk]['local_id'])
                        if not tgt or id_k not in tgt:
                            raise ValueError('Invalid local reference')
                        payload[rk] = {id_k: tgt[id_k], 'rev': tgt['rev']}
                res = v4_trials.choose_trial(c, actor_id, problem_id, payload, svc=svc, session_id=session_id or 'v4-advisory')
            elif op == 'goal_revision':
                res = new_goal(c, ch, actor_id, problem_id)
            elif op in handlers:
                res = handlers[op](c, ch, actor_id, problem_id, local)
            else:
                raise ValueError('Unknown operation')
            local[lid] = res
        result = {'advisory_only': True, 'results': local}
        svc.db.record_event(
            c,
            problem_id=problem_id,
            entity_type='v4_plan',
            entity_id=eid,
            event_type='PLAN_RECORDED',
            payload={'request_hash': digest, 'result': result},
            actor_id=actor_id,
            session_id=session_id,
        )
        return result


# ---------------------------------------------------------------------------
# Read-snapshot E / A / J derivation (Design §03, Contract §2.1)
# ---------------------------------------------------------------------------

def _unresolved_objections(c, where_sql, args, budget=None) -> list[dict]:
    rows = c.execute(
        f"""SELECT n.note_id FROM v4_note n
            WHERE {where_sql} AND n.kind='OBJECTION'
              AND NOT EXISTS (SELECT 1 FROM v4_note w WHERE w.parent_note_id=n.note_id AND w.kind='WITHDRAW')
            ORDER BY n.created_at, n.note_id""",
        args,
    )
    out=[]
    for r in rows:
        if budget is not None:budget.add_candidate()
        out.append(dict(r))
    return out


def _budgeted_target(svc,c,claim_id,artifact_id,budget):
    # Preflight body and attachment sizes, then use the existing exact target.
    row=c.execute("SELECT length(CAST(content AS BLOB)) FROM artifacts WHERE artifact_id=?",(artifact_id,)).fetchone()
    if row:budget.add_bytes(row[0])
    for a in c.execute("SELECT length(data) FROM artifact_attachments WHERE artifact_id=?",(artifact_id,)):
        budget.add_candidate(a[0])
    from . import research_cycle
    return research_cycle._target(svc,c,claim_id,artifact_id,budget=budget)


def derive_link_e(svc, c, link: dict, budget: ReadBudget, trusted_cache: dict) -> dict:
    """Derive Axis E (original evidence) at the current read snapshot."""
    from . import finalization, research_cycle
    budget.add_candidate()
    if withdrawn(c,'link_id',link['link_id']):return {'E':'STALE','reason':'LINK_WITHDRAWN'}
    claim = c.execute('SELECT * FROM claims WHERE claim_id=?', (link['claim_id'],)).fetchone()
    rev = c.execute('SELECT * FROM claim_revisions WHERE claim_id=? AND version=?', (link['claim_id'], link['claim_version'])).fetchone()
    if not claim or not rev:
        return {'E': 'UNKNOWN', 'reason': 'CLAIM_MISSING'}
    if rev['content_hash'] != link['claim_hash']:
        return {'E': 'INVALID', 'reason': 'CLAIM_HASH_MISMATCH'}
    is_current_claim = (claim['version'] == link['claim_version'] and claim['content_hash'] == link['claim_hash'])

    art = None
    if link['artifact_id']:
        size=c.execute('SELECT length(CAST(content AS BLOB)) FROM artifacts WHERE artifact_id=?',(link['artifact_id'],)).fetchone()
        if not size:return {'E':'UNKNOWN','reason':'ARTIFACT_MISSING'}
        budget.add_candidate(size[0])
        art = c.execute('SELECT * FROM artifacts WHERE artifact_id=?', (link['artifact_id'],)).fetchone()
        if art['content_hash'] != link['artifact_hash'] or sha256_text(art['content']) != link['artifact_hash']:
            return {'E': 'INVALID', 'reason': 'ARTIFACT_INTEGRITY_MISMATCH'}

    ev_row = None
    if link['evidence_id']:
        ev_row = c.execute('SELECT * FROM verification_evidence WHERE evidence_id=?', (link['evidence_id'],)).fetchone()
    elif art is not None:
        ev_row = c.execute(
            """SELECT * FROM verification_evidence
               WHERE claim_id=? AND claim_version=? AND artifact_id=? AND policy_version=4
               ORDER BY created_at DESC, evidence_id DESC LIMIT 1""",
            (link['claim_id'], link['claim_version'], link['artifact_id']),
        ).fetchone()

    if ev_row is not None:
        if any(ev_row[k]!=link[k] for k in ('claim_id','claim_version','claim_hash','artifact_id','artifact_hash')):
            return {'E':'INVALID','reason':'EVIDENCE_BINDING_MISMATCH'}
        budget.add_candidate()
        fmt = svc._format_evidence(dict(ev_row), c,budget=budget)
        if not fmt['signature_valid']:
            return {'E': 'INVALID', 'evidence_id': ev_row['evidence_id'], 'reason': 'INVALID_SIGNATURE'}
        if ev_row['verdict'] != 'FORMAL_VERIFIED' or json.loads(ev_row['unauthorized_axioms_json']):
            return {'E': 'INVALID', 'evidence_id': ev_row['evidence_id'], 'reason': 'VERDICT_OR_AXIOM_INVALID'}
        if not is_current_claim or not current_profile(ev_row['toolchain_version']) or fmt['effective_verdict'] != 'FORMAL_VERIFIED':
            return {'E': 'STALE', 'evidence_id': ev_row['evidence_id'], 'reason': 'STALE_CLAIM_OR_PROFILE'}
        trusted = finalization._trusted(svc, c, link['claim_id'], link['artifact_id'], cache=trusted_cache,budget=budget)
        if any(e['evidence_id'] == ev_row['evidence_id'] for e in trusted):
            return {'E': 'FORMAL_CURRENT', 'evidence_id': ev_row['evidence_id']}
        return {'E': 'STALE', 'evidence_id': ev_row['evidence_id'], 'reason': 'DEPENDENCY_NOT_TRUSTED'}

    # Check independent Lane review if no formal evidence.
    if art is not None and is_current_claim:
        try:
            _, th = _budgeted_target(svc,c,link['claim_id'],link['artifact_id'],budget)
            reviews = []
            for review in c.execute('SELECT review_id,verdict,reviewer_actor_id,author_actor_id FROM lane_reviews WHERE target_hash=? AND claim_id=? AND artifact_id=?', (th,link['claim_id'],link['artifact_id'])):
                budget.add_candidate()
                reviews.append(dict(review))
            authors=_link_authors(c,link)
            positive=sorted(r['review_id'] for r in reviews if r['verdict'] in ('ALIGNED','PASS') and r['reviewer_actor_id'] not in authors|{r['author_actor_id']})
            if positive and not any(r['verdict']=='MISALIGNED' for r in reviews):
                return {'E':'REVIEWED_ONLY','original_review_ids':positive}
        except (ConflictError, NotFoundError, ValueError):
            pass
    if not is_current_claim:
        return {'E': 'STALE', 'reason': 'CLAIM_REVISED'}
    return {'E': 'UNKNOWN'}


def derive_link_a(c, link: dict, e_info: dict, budget: ReadBudget, *, input_context=None) -> dict:
    """Derive Axis A (applicability) from independent APPLY_REVIEW and OBJECTION notes."""
    budget.check_time()
    # Unresolved objections directly on the link or on any APPLY_REVIEW of this link.
    link_objections = _unresolved_objections(c, 'n.link_id=?', (link['link_id'],),budget)
    if link_objections:
        return {
            'A': 'DISPUTED',
            'objection_ids': [x['note_id'] for x in link_objections],
            'apply_review_ids': [],
        }

    try:
        excluded = _link_authors(c,link)
    except (ProvenanceError, ProvenanceLimit):
        # Hold this link only. Keep reading any exact, unwithdrawn dissent.
        excluded = None

    reviews = c.execute(
        """SELECT n.* FROM v4_note n
           WHERE n.link_id=? AND n.kind='APPLY_REVIEW'
             AND NOT EXISTS (SELECT 1 FROM v4_note w WHERE w.parent_note_id=n.note_id AND w.kind='WITHDRAW')
           ORDER BY n.created_at, n.note_id""",
        (link['link_id'],),
    )

    valid_reviews = []
    verdicts = set()
    for r in reviews:
        budget.add_candidate()
        try:
            refs = json.loads(r['refs_json'])
        except (TypeError, ValueError):
            continue
        try:
            refs=_apply_binding(c,link,refs,{},None)
        except (ValueError,ConflictError,NotFoundError,TypeError,KeyError):
            continue
        if refs['verdict']=='APPLICABLE':
            if excluded is None or r['author_id'] in excluded:continue
        # An unpinned objection concerns this exact application, including
        # its route, ordinal and substitution. Later evidence cannot resolve
        # it. Positive reviews still require the currently selected evidence.
        unpinned_dissent = (refs['verdict'] in ('INAPPLICABLE','MISSING_CONDITION')
                            and refs['evidence_id'] is None and not refs.get('original_review_ids'))
        if not unpinned_dissent and refs['evidence_id']!=e_info.get('evidence_id'):continue
        if not unpinned_dissent and e_info['E']=='REVIEWED_ONLY':
            pins=refs.get('original_review_ids',[])
            if not pins or len(pins)!=len(set(pins)) or not set(pins)<=set(e_info['original_review_ids']):continue
        if input_context is None:
            if refs['route_ref'] is not None:continue
        else:
            if (refs['route_ref']!=input_context['route_ref'] or refs['ordinal']!=input_context['ordinal']
                    or refs['substitution']!=input_context['substitution']):continue
        valid_reviews.append(r['note_id'])
        verdicts.add(refs['verdict'])

    if excluded is None:
        return {'A': 'DISPUTED' if valid_reviews else 'UNREVIEWED',
                'objection_ids': [], 'apply_review_ids': valid_reviews, 'provenance_hold': True}
    if not valid_reviews:
        return {'A': 'UNREVIEWED', 'objection_ids': [], 'apply_review_ids': []}
    if len(verdicts) > 1:
        return {'A': 'DISPUTED', 'objection_ids': [], 'apply_review_ids': valid_reviews}
    return {'A': next(iter(verdicts)), 'objection_ids': [], 'apply_review_ids': valid_reviews}


def derive_goal_state(svc, c, g: dict, budget: ReadBudget, trusted_cache: dict, *, input_context=None) -> dict:
    """Derive link E/A states, objections, and G07 parent counterexample warning for a goal."""
    budget.add_candidate()
    current=_current_goal(c,g)
    scope_dict = json.loads(g['scope_json'])
    goal_objections = _unresolved_objections(c, 'n.goal_id=? AND n.goal_rev=?', (g['goal_id'], g['rev']),budget)
    links_rows = c.execute(
        'SELECT * FROM v4_link WHERE goal_id=? AND goal_rev=? ORDER BY created_at, link_id',
        (g['goal_id'], g['rev']),
    )
    evaluated_links = []
    satisfied_e = None
    counterexample_candidates = []
    counterexample_warning_all_routes = False

    for lr in links_rows:
        ld = dict(lr)
        e_info = derive_link_e(svc, c, ld, budget, trusted_cache)
        a_info = derive_link_a(c, ld, e_info, budget,input_context=input_context)
        entry = {
            'link_id': ld['link_id'],
            'claim_id': ld['claim_id'],
            'claim_version': ld['claim_version'],
            'artifact_id': ld['artifact_id'],
            'relation': ld['relation'],
            'E': e_info['E'],
            'A': a_info['A'],
            'apply_review_ids': a_info['apply_review_ids'],
            'objection_ids': a_info['objection_ids'],
        }
        if a_info.get('provenance_hold'):
            entry['provenance_hold'] = True
        if e_info.get('evidence_id'):
            entry['evidence_id'] = e_info['evidence_id']
        if e_info.get('original_review_ids'):
            entry['original_review_ids']=e_info['original_review_ids']
        evaluated_links.append(entry)

        if (
            ld['relation'] in SATISFYING_RELATIONS
            and e_info['E'] in ('FORMAL_CURRENT', 'REVIEWED_ONLY')
            and a_info['A'] == 'APPLICABLE'
            and not goal_objections
            and not a_info['objection_ids']
            and current
            and not _has_unknown_scope(scope_dict)
        ):
            if satisfied_e != 'FORMAL_CURRENT':
                satisfied_e = e_info['E']

        if ld['relation'] == 'CONTRADICTS':
            counterexample_candidates.append(entry)
            # D2 Design §03 rule 4 (G07): warn all routes ONLY when target has no UNKNOWN,
            # current formal or independent review exists, independent A=APPLICABLE, and zero objections.
            if (
                current and not _has_unknown_scope(scope_dict)
                and not goal_objections
                and not a_info['objection_ids']
                and e_info['E'] in ('FORMAL_CURRENT', 'REVIEWED_ONLY')
                and a_info['A'] == 'APPLICABLE'
            ):
                counterexample_warning_all_routes = True

    if not current:
        satisfied_e=None
        counterexample_warning_all_routes=False
    top_e = satisfied_e or (evaluated_links[0]['E'] if evaluated_links else 'UNKNOWN')
    top_a = 'DISPUTED' if goal_objections else (
        'APPLICABLE' if satisfied_e else (evaluated_links[0]['A'] if evaluated_links else 'UNREVIEWED')
    )
    return {
        'E': top_e,
        'A': top_a,
        'satisfied_by_link': satisfied_e is not None,
        'satisfied_e': satisfied_e,
        'has_unknown_scope': _has_unknown_scope(scope_dict),
        'goal_objection_ids': [x['note_id'] for x in goal_objections],
        'links': evaluated_links,
        'counterexample_candidates': counterexample_candidates,
        'counterexample_warning_all_routes': counterexample_warning_all_routes,
    }


def _has_cycle(c,key,visiting,budget,done):
    budget.check_time()
    if key in visiting:return True
    if key in done:return False
    budget.add_candidate()
    if len(visiting)>=64:raise TimeoutError('GRAPH_DEPTH_BUDGET_EXCEEDED')
    g=c.execute('SELECT * FROM v4_goal WHERE goal_id=? AND rev=?',key).fetchone()
    if not g or not _current_goal(c,dict(g)):return False
    for cr in c.execute('SELECT * FROM v4_route WHERE parent_goal_id=? AND parent_rev=?',key):
        budget.add_candidate()
        if not _current_route(c,dict(cr)):continue
        for ci in c.execute('SELECT goal_id,goal_rev FROM v4_input WHERE route_id=? AND route_rev=?',(cr['route_id'],cr['rev'])):
            if _has_cycle(c,(ci[0],ci[1]),visiting|{key},budget,done):return True
    done.add(key)
    return False


def derive_route_eaj(svc, c, r: dict, budget: ReadBudget, trusted_cache: dict) -> dict:
    """Derive E, A, J and display_status for a fixed route revision at read snapshot."""
    budget.add_candidate()
    inf = json.loads(r['inference_json'])
    inputs = [
        dict(x)
        for x in c.execute(
            'SELECT * FROM v4_input WHERE route_id=? AND route_rev=? ORDER BY ordinal',
            (r['route_id'], r['rev']),
        )
    ]
    parent_key = (r['parent_goal_id'], r['parent_rev'])
    input_summaries = []
    all_inputs_ready = len(inputs) > 0
    any_informal = False
    cycle_detected = False
    selected_by_ordinal = {}
    parent_g=c.execute('SELECT * FROM v4_goal WHERE goal_id=? AND rev=?',parent_key).fetchone()
    current=bool(parent_g and _current_goal(c,dict(parent_g)) and _current_route(c,r))
    all_current=current
    all_inputs_ready=all_inputs_ready and current and not _has_unknown_scope(json.loads(parent_g['scope_json'])) and not inf.get('unmet_conditions')
    done=set()

    for inp in inputs:
        ig = c.execute('SELECT * FROM v4_goal WHERE goal_id=? AND rev=?', (inp['goal_id'], inp['goal_rev'])).fetchone()
        if not ig:
            all_inputs_ready = False
            input_summaries.append({**inp, 'E': 'UNKNOWN', 'A': 'UNREVIEWED', 'ready': False})
            continue
        input_current=_current_goal(c,dict(ig))
        all_current=all_current and input_current
        ctx={'route_ref':{'route_id':r['route_id'],'rev':r['rev']},'ordinal':inp['ordinal'],'substitution':json.loads(inp['substitution_json'])}
        gs=derive_goal_state(svc,c,dict(ig),budget,trusted_cache,input_context=ctx)
        ready=bool(current and input_current and gs['satisfied_by_link'])
        best_e=gs['satisfied_e']
        selected_by_ordinal[inp['ordinal']]={nid for lk in gs['links']
            if lk['A']=='APPLICABLE' and lk['E'] in ('FORMAL_CURRENT','REVIEWED_ONLY') and lk['relation'] in SATISFYING_RELATIONS
            for nid in lk['apply_review_ids']} if ready else set()
        if not ready and _has_cycle(c,(inp['goal_id'],inp['goal_rev']),{parent_key},budget,done):
            cycle_detected=True
        if not ready:
            all_inputs_ready = False
        elif best_e == 'REVIEWED_ONLY':
            any_informal = True
        input_summaries.append({
            'ordinal': inp['ordinal'],
            'goal_id': inp['goal_id'],
            'goal_rev': inp['goal_rev'],
            'role': inp['role'],
            'substitution': json.loads(inp['substitution_json']),
            'side_conditions': json.loads(inp['side_conditions_json']),
            'E': best_e or gs['E'],
            'A': gs['A'] if input_current and current else 'UNREVIEWED',
            'ready': ready,
            'current':input_current and current,
            'apply_review_ids':sorted(selected_by_ordinal[inp['ordinal']]),
            'objection_ids': sorted(set(gs['goal_objection_ids'])|{nid for lk in gs['links'] for nid in lk['objection_ids']}),
        })

    route_objections = _unresolved_objections(c, 'n.route_id=? AND n.route_rev=?', (r['route_id'], r['rev']),budget)
    join_reviews = c.execute(
        """SELECT n.* FROM v4_note n
           WHERE n.route_id=? AND n.route_rev=? AND n.kind='JOIN_REVIEW'
             AND NOT EXISTS (SELECT 1 FROM v4_note w WHERE w.parent_note_id=n.note_id AND w.kind='WITHDRAW')
           ORDER BY n.created_at, n.note_id""",
        (r['route_id'], r['rev']),
    )

    if route_objections:
        j_state = 'DISPUTED'
    else:
        valid_j = []
        stale_j = False
        dissent_hold = False
        for jr in join_reviews:
            budget.add_candidate()
            try:
                jrefs = json.loads(jr['refs_json'])
            except (TypeError, ValueError):
                continue
            if not isinstance(jrefs, dict) or jrefs.get('verdict') not in JOIN_VERDICTS:
                continue
            if jrefs.get('route_hash') != r['route_hash']:
                stale_j = True
                continue
            if jrefs['verdict'] == 'REJECTED':
                # Rejection is an enduring dissent about this exact route.
                # Only its own pinned basis matters, not later related links.
                basis_ref=jrefs.get('connection_basis',{})
                try:
                    if 'link_id' in basis_ref:
                        # Recheck the pinned basis. A change of eligibility
                        # cannot withdraw a recorded rejection.
                        _link_authors(c,_connection(c,r,basis_ref))
                except (ValueError,ConflictError,NotFoundError,KeyError,TypeError):
                    dissent_hold=True;continue
                valid_j.append('REJECTED')
                continue
            if jr['author_id']==r['author_id']:
                continue
            pinned_aids=jrefs.get('apply_review_ids',[])
            if (not all_inputs_ready or len(pinned_aids)!=len(inputs) or len(set(pinned_aids))!=len(inputs)
                or any(len(set(pinned_aids)&selected_by_ordinal.get(i['ordinal'],set()))!=1 for i in inputs)):
                stale_j=True;continue
            try:
                basis=_connection(c,r,jrefs['connection_basis'])
                if jr['author_id'] in _link_authors(c,basis) or _unresolved_objections(c,'n.link_id=?',(basis['link_id'],),budget):
                    stale_j=True;continue
                basis_e=derive_link_e(svc,c,basis,budget,trusted_cache)
                if basis_e['E'] in ('STALE','INVALID') or (basis['evidence_id'] is not None and basis_e['E']!='FORMAL_CURRENT'):
                    stale_j=True;continue
                # J may independently review a natural-language connection artifact.
                # It is not E and cannot change the parent's formal state.
                from . import research_cycle
                _budgeted_target(svc,c,basis['claim_id'],basis['artifact_id'],budget)
            except (ValueError,ConflictError,NotFoundError,KeyError,TypeError):
                stale_j=True;continue
            valid_j.append('REVIEWED')

        if dissent_hold or ('REJECTED' in valid_j and 'REVIEWED' in valid_j):
            j_state = 'DISPUTED'
        elif 'REJECTED' in valid_j:
            j_state = 'REJECTED'
        elif 'REVIEWED' in valid_j:
            j_state = 'REVIEWED'
        elif stale_j:
            j_state = 'STALE'
        else:
            j_state = 'UNCHECKED'

    # Parent counterexample warning (read-only advisory)
    parent_g = c.execute('SELECT * FROM v4_goal WHERE goal_id=? AND rev=?', parent_key).fetchone()
    parent_gs = derive_goal_state(svc, c, dict(parent_g), budget, trusted_cache) if parent_g else {'counterexample_warning_all_routes': False}

    # Display status rule (D2 Design §03 rule 2): NEVER override J=REJECTED/DISPUTED/STALE/REVIEWED with CHECK_JOIN.
    if parent_gs.get('goal_objection_ids'):
        j_state='DISPUTED'
    elif not all_current and j_state not in ('REJECTED','DISPUTED'):
        j_state='STALE'
    if j_state != 'UNCHECKED':
        display_status = j_state
    elif len(inputs) == 0:
        display_status = 'OPEN_INPUTS'
    elif cycle_detected and not all_inputs_ready:
        display_status = 'CYCLE_DETECTED'
    elif inf.get('unmet_conditions'):
        display_status = 'OPEN_INPUTS'
    elif all_inputs_ready:
        display_status = 'CHECK_JOIN'
    else:
        display_status = 'OPEN_INPUTS'

    e_summary = 'FORMAL_CURRENT' if (all_inputs_ready and not any_informal) else ('REVIEWED_ONLY' if all_inputs_ready else ('UNKNOWN' if not input_summaries else input_summaries[0]['E']))
    a_summary = 'APPLICABLE' if all_inputs_ready else ('DISPUTED' if any(x['A'] == 'DISPUTED' for x in input_summaries) else 'UNREVIEWED')

    return {
        'route_id': r['route_id'],
        'rev': r['rev'],
        'parent_goal_id': r['parent_goal_id'],
        'parent_rev': r['parent_rev'],
        'rule_kind': r['rule_kind'],
        'inference': inf,
        'inputs': input_summaries,
        'E': e_summary,
        'A': a_summary,
        'J': j_state,
        'display_status': display_status,
        'informal_join_candidate': bool(display_status == 'CHECK_JOIN' and any_informal),
        'cycle_detected': cycle_detected,
        'objection_ids': [x['note_id'] for x in route_objections],
        'parent_counterexample_warning': parent_gs['counterexample_warning_all_routes'],
    }


# ---------------------------------------------------------------------------
# Graph cursor contract & L1 bounded view
# ---------------------------------------------------------------------------

def _encode_cursor(payload: dict) -> str:
    raw = canonical_json(payload).encode('utf-8')
    return base64.urlsafe_b64encode(raw).decode('ascii')


def _decode_cursor(token: str) -> dict:
    try:
        raw = base64.urlsafe_b64decode(token.encode('ascii'))
        data = json.loads(raw.decode('utf-8'))
        if not isinstance(data, dict):
            raise ValueError('Invalid cursor')
        return data
    except Exception as exc:
        raise ConflictError('Invalid or corrupted cursor; re-query') from exc


def graph_view(svc, problem_id, graph, limit=20, offset=0):
    from . import v4_trials
    from .v4_read import advisory_snapshot
    import sqlite3
    obj(graph, {'goal_ref', 'route_ref', 'depth', 'cursor', 'snapshot_event_id', 'view'})
    if type(limit) is not int or not 1 <= limit <= 50 or type(offset) is not int or not 0 <= offset <= 100000:
        raise ValueError('Pagination')
    depth = graph.get('depth', 1)
    if type(depth) is not int or depth != 1:
        raise ValueError('Initial graph view depth must be 1')

    with advisory_snapshot(svc.db) as c:
        st = v4_trials.state_info(c)
        if not st['migrated'] or st['mode'] == 'ORDER_ONLY':
            raise ConflictError('D2 graph view unavailable in current operational mode')
        high = c.execute('SELECT COALESCE(max(event_id),0) FROM events').fetchone()[0]
        if graph.get('snapshot_event_id') is not None and graph['snapshot_event_id'] != high:
            raise ConflictError('Snapshot changed')

        query_fingerprint = sha256_text(canonical_json({
            'problem_id': problem_id,
            'goal_ref': graph.get('goal_ref'),
            'route_ref': graph.get('route_ref'),
            'depth': depth,
            'view': graph.get('view'),
        }))
        after_key = None
        if graph.get('cursor') is not None:
            cur_data = _decode_cursor(graph['cursor'])
            if cur_data.get('generation') != st['generation'] or cur_data.get('query_hash') != query_fingerprint or cur_data.get('snapshot_event_id')!=high:
                raise ConflictError('Stale or mismatched graph cursor; re-query')
            after_key = cur_data.get('last_key')
            # Older keyset cursors have no absolute position. Continue by key only.
            offset = cur_data.get('offset')
            if offset is not None and (type(offset) is not int or offset < 0):
                raise ConflictError('Invalid graph cursor')

        budget = ReadBudget()
        trusted_cache = {}
        records = []
        budget_exceeded = False
        budget_reason = None
        has_more = False

        try:
            if graph.get('route_ref'):
                r = route(c, graph['route_ref'], {}, problem_id)
                if graph.get('goal_ref') and reference(graph['goal_ref'], 'goal', {}) != (r['parent_goal_id'], r['parent_rev']):
                    raise ConflictError('Route does not belong to this goal revision')
                records.append(derive_route_eaj(svc, c, r, budget, trusted_cache))
            elif graph.get('goal_ref'):
                g = goal(c, graph['goal_ref'], {}, problem_id)
                gs = derive_goal_state(svc, c, g, budget, trusted_cache)
                if after_key is not None:
                    child_routes=c.execute(
                        'SELECT * FROM v4_route WHERE parent_goal_id=? AND parent_rev=? AND (route_id,rev)>(?,?) ORDER BY route_id,rev LIMIT ?',
                        (g['goal_id'],g['rev'],after_key[0],after_key[1],limit+1)).fetchall()
                else:
                    child_routes=c.execute(
                        'SELECT * FROM v4_route WHERE parent_goal_id=? AND parent_rev=? ORDER BY route_id,rev LIMIT ? OFFSET ?',
                        (g['goal_id'],g['rev'],limit+1,offset)).fetchall()
                has_more = len(child_routes) > limit
                route_views = [derive_route_eaj(svc, c, dict(cr), budget, trusted_cache) for cr in child_routes[:limit]]
                records.append({
                    'goal_id': g['goal_id'],
                    'rev': g['rev'],
                    'statement': g['statement'],
                    'scope': json.loads(g['scope_json']),
                    'current': _current_goal(c,g),
                    'E': gs['E'],
                    'A': gs['A'],
                    'J': route_views[0]['J'] if route_views else 'UNCHECKED',
                    'links': gs['links'],
                    'objection_ids': gs['goal_objection_ids'],
                    'counterexample_candidates': gs['counterexample_candidates'],
                    'counterexample_warning_all_routes': gs['counterexample_warning_all_routes'],
                    'routes': route_views,
                })
            else:
                if after_key is not None:
                    rows = c.execute(
                        """SELECT * FROM v4_goal
                           WHERE problem_id=? AND (goal_id > ? OR (goal_id = ? AND rev > ?))
                           ORDER BY goal_id, rev LIMIT ?""",
                        (problem_id, after_key[0], after_key[0], after_key[1], limit + 1),
                    ).fetchall()
                else:
                    rows = c.execute(
                        'SELECT * FROM v4_goal WHERE problem_id=? ORDER BY goal_id, rev LIMIT ? OFFSET ?',
                        (problem_id, limit + 1, offset),
                    ).fetchall()
                has_more = len(rows) > limit
                for x in rows[:limit]:
                    gd = dict(x)
                    gs = derive_goal_state(svc, c, gd, budget, trusted_cache)
                    records.append({
                        'goal_id': gd['goal_id'],
                        'rev': gd['rev'],
                        'statement': gd['statement'][:500],
                        'E': gs['E'],
                        'A': gs['A'],
                        'J': 'UNCHECKED',
                        'objection_ids': gs['goal_objection_ids'],
                        'counterexample_warning_all_routes': gs['counterexample_warning_all_routes'],
                    })
        except TimeoutError as exc:
            budget_exceeded = True
            budget_reason = str(exc)
        except sqlite3.OperationalError as exc:
            if 'interrupt' not in str(exc).lower():raise
            budget_exceeded=True
            budget_reason='TIME_BUDGET_EXCEEDED'
        if budget_exceeded:
            records=[]
            has_more=True

        # Enforce L1 response cap (8 KiB UTF-8) at record boundaries.
        out = []
        for rec in records:
            if len(canonical_json(out + [rec]).encode('utf-8')) > 7400:
                has_more = True
                break
            out.append(rec)
        if not out and records:
            # Single record larger than L1 cap -> return exact reference only (never truncate semantics).
            first = records[0]
            out.append({
                'truncated_to_ref': True,
                **{k: first[k] for k in ('goal_id', 'route_id', 'rev', 'E', 'A', 'J', 'display_status') if k in first},
            })

        next_cursor = None
        position = None
        if graph.get('goal_ref') and not graph.get('route_ref') and records:
            # Page the routes inside the goal record. If the full projection
            # exceeds L1, return exact route refs, preserving continuation.
            rec=records[0]
            if not out or out[0].get('truncated_to_ref'):
                compact={k:rec[k] for k in ('goal_id','rev','current','counterexample_warning_all_routes')}
                compact['truncated_to_ref']=True
                compact['routes']=[{k:rv[k] for k in ('route_id','rev')} for rv in rec['routes']]
                out=[compact]
                has_more=len(child_routes)>limit
            if has_more and out[0]['routes']:
                if offset is not None:
                    position = offset + len(out[0]['routes'])
                last=out[0]['routes'][-1]
                next_cursor=_encode_cursor({'generation':st['generation'],'query_hash':query_fingerprint,'snapshot_event_id':high,'last_key':[last['route_id'],last['rev']],'offset':position})
        if has_more and out and 'goal_id' in out[-1] and 'rev' in out[-1] and not graph.get('goal_ref') and not graph.get('route_ref'):
            if offset is not None:
                position = offset + len(out)
            next_cursor = _encode_cursor({
                'offset': position,
                'generation': st['generation'],
                'query_hash': query_fingerprint,
                'snapshot_event_id': high,
                'last_key': [out[-1]['goal_id'], out[-1]['rev']],
            })

        resp = {
            'advisory_only': True,
            'snapshot_event_id': high,
            'generation': st['generation'],
            'records': out,
            'has_more': has_more,
            'truncated': len(out) < len(records) or any(r.get('truncated_to_ref') for r in out),
            'next_cursor': next_cursor,
            'next_offset': position if position is not None and position <= 100000 else None,
            'notice': 'Advisory E/A/J derived at read snapshot; never replaces formal certification gates.',
        }
        if budget_exceeded:
            resp['status'] = 'UNKNOWN'
            resp['budget_exceeded'] = True
            resp['budget_reason'] = budget_reason
        return resp
