"""Read-only trust rules. Inputs are facts from one transaction, never advisory flags."""
from dataclasses import dataclass
from hashlib import sha256
from .db import canonical_json, sha256_text
from .models import ConflictError
from .semantic_quorum import reviewer_family, FAMILIES

POLICY = 'trust-core-v0.2'


class Rejected(ConflictError):
    """An affirmative, target-specific denial, distinct from a failed lookup."""


class Incomplete(ConflictError):
    """Missing facts or a work limit. Never authorizes a destructive transition."""


class WorkLimit(Incomplete):
    """An exhausted evaluation cannot authorize or revoke a decision."""


@dataclass(frozen=True)
class Result:
    verdict: str
    complete: bool
    reason: str

    @property
    def allowed(self):
        return self.complete and self.verdict == 'SATISFIED'


def decision(*, denied=None, unknown=None, waiting=None):
    if denied:
        return Result('REJECTED', True, denied)
    if unknown:
        return Result('UNDETERMINED', False, unknown)
    if waiting:
        return Result('UNDETERMINED', True, waiting)
    return Result('SATISFIED', True, 'OK')


def snapshot(issues):
    return dict(policy=POLICY, count=len(issues), last_event_id=issues[-1]['event_id'] if issues else 0,
                digest=sha256_text(canonical_json([[q['event_id'],q['id'],q['level']] for q in issues])))


def answer(issues, supplied, responses, *, expected=None):
    if expected is None:
        expected = snapshot(issues)
    if not issues and supplied is None and responses is None:
        return None
    if canonical_json(supplied) != canonical_json(expected):
        raise ConflictError('Objection set changed; retrieve exact target again')
    if not isinstance(responses,list) or len(canonical_json(responses).encode()) > 512*1024:
        raise ConflictError('Missing or oversized objection responses')
    # 1-based inclusive ranges in the order returned by the fixed snapshot.
    start = 1
    for row in responses:
        if (not isinstance(row,dict) or set(row)!={'first','last','finding'}
                or type(row['first']) is not int or type(row['last']) is not int
                or row['first']!=start or not start<=row['last']<=len(issues)
                or not isinstance(row['finding'],str) or not row['finding'].strip()
                or len(row['finding'])>16000):
            raise ConflictError('Uncovered or invalid objection range')
        start = row['last'] + 1
    if start != len(issues)+1:
        raise ConflictError('Every applicable objection requires a response')
    return dict(objection_set=expected, responses=responses)


def quorum(votes, issues, fixed=None):
    """Linear sweep after ordering. Never combine two epochs or two bindings."""
    current = {}
    pair = owner = pinned = None
    visible = set()
    epoch = []
    snapshot_cache = None
    # Same canonical JSON array as snapshot(). Only hash each prefix once.
    prefix = sha256(b'[')
    items = sorted([(v['event_id'],v) for v in votes]+[(q['event_id'],q) for q in issues],key=lambda t:t[0])
    prior = 0
    history = []
    for order, row in items:
        if order <= prior:
            raise Incomplete('Ambiguous event order')
        prior = order
        if 'level' in row:
            if history:
                prefix.update(b',')
            prefix.update(canonical_json([order,row['id'],row['level']]).encode('utf-8'))
            history.append(row)
            snapshot_cache = None
            current.clear()
            epoch.clear()
            if row['level'] == 'F1':
                pair = None
            if row['level'] in ('F1','F2'):
                owner = pinned = None
            continue
        family = reviewer_family(row['actor_id'])
        if not family or row['verdict'] != 'PASS':
            continue
        recorded = row.get('response')
        if recorded is None:
            if history:
                continue
        else:
            if snapshot_cache is None:
                digest = prefix.copy()
                digest.update(b']')
                snapshot_cache = dict(policy=POLICY,count=len(history),
                                      last_event_id=history[-1]['event_id'] if history else 0,
                                      digest=digest.hexdigest())
            if recorded['objection_set'] != snapshot_cache:
                continue
            try:
                answer(history,recorded['objection_set'],recorded['responses'],expected=snapshot_cache)
            except (ConflictError,ValueError,TypeError,RecursionError) as exc:
                raise Incomplete('Invalid recorded objection response') from exc
        ident = row['alignment_id']
        epoch.append(ident)
        current.setdefault(family,ident)
        if FAMILIES <= current.keys():
            combo = [current[k] for k in sorted(FAMILIES)]
            pair = pair or combo
            owner = owner or combo
            visible.update(epoch)
            epoch.clear()
        if fixed and ident in fixed:
            if len(fixed)==2 and set(fixed)<=visible and all(
                    any(v['alignment_id']==i and v['event_id']> (history[-1]['event_id'] if history else 0)
                        and reviewer_family(v['actor_id'])==fam for v in votes)
                    for fam,i in zip(sorted(FAMILIES),fixed)):
                pinned = fixed
    missing = sorted(FAMILIES-current.keys())
    return dict(pair=pair, owner_pair=pinned if fixed is not None else owner, visible=visible,
                missing=[] if pair else missing, owner_missing=[] if owner else missing)
