"""Read-only HubDep advisory composition profile and commit_result composition_check.

Shares trusted_modules.resolve_public with the trusted verifier.
Never performs Lean typechecking, never touches signing keys, and never certifies.
"""
from __future__ import annotations
import json
import re
import time
import sqlite3
from .v4_read import advisory_snapshot
from .db import canonical_json, sha256_text
from .models import ConflictError, NotFoundError
from .trusted_modules import resolve_public, resolve_public_modules, imported_modules
from .trusted_profile import PROFILE_SHA256, current_profile
from .verifier import _prepare_lean, verify_ed25519, public_key_path


_LIVE_KEY=object()


class _CompositionBudget:
    """Four independent read limits per D2 Contract §3 (B-02): 64 rows, 20 MiB, 64 sigs, 2s."""
    def __init__(self, *, max_candidates=64, max_bytes=20 * 1024 * 1024, max_signatures=64, max_seconds=2.0, public_key_bytes=_LIVE_KEY):
        self.max_candidates = max_candidates
        self.max_bytes = max_bytes
        self.max_signatures = max_signatures
        self.deadline = time.monotonic() + max_seconds
        self.candidates = 0
        self.bytes_read = 0
        self.signatures = 0
        self.reason = None
        self.public_key_bytes=public_key_bytes

    def check_time(self):
        if time.monotonic() > self.deadline:
            self.reason = 'TIME_BUDGET_EXCEEDED'
            raise TimeoutError(self.reason)

    def add_candidate(self,nbytes=0):
        self.check_time()
        self.candidates+=1
        self.bytes_read+=nbytes
        if self.candidates > self.max_candidates:
            self.reason = 'CANDIDATE_BUDGET_EXCEEDED'
            raise TimeoutError(self.reason)
        if self.bytes_read > self.max_bytes:
            self.reason = 'BYTE_BUDGET_EXCEEDED'
            raise TimeoutError(self.reason)

    def row_budget(self,row):
        self.add_candidate(int(row['content_size']) if 'content_size' in row.keys() else len(row['content'].encode('utf-8')))

    def verify_sig(self, db, row) -> bool:
        self.check_time()
        self.signatures += 1
        if self.signatures > self.max_signatures:
            self.reason = 'SIGNATURE_BUDGET_EXCEEDED'
            raise TimeoutError(self.reason)
        if self.public_key_bytes is _LIVE_KEY:
            return verify_ed25519(public_key_path(db), row)
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from .verifier import evidence_payload
        try:
            Ed25519PublicKey.from_public_bytes(self.public_key_bytes).verify(bytes.fromhex(row["signature_hmac"]),evidence_payload(row))
            return True
        except Exception:
            return False


def _classify_resolver_error(msg: str) -> str:
    low = msg.lower()
    if 'cyclic' in low:
        return 'CYCLE'
    if 'exceeds 32 modules' in low or 'source size limit' in low:
        return 'CLOSURE_LIMIT'
    if 'ambiguous module evidence' in low:
        return 'AMBIGUOUS_SOURCE'
    if 'lacks current signed evidence' in low:
        return 'NO_CURRENT_EVIDENCE'
    return 'UNRESOLVED'


def _inspect_candidate(svc, conn, ref: dict, allowed_axioms: set[str], budget: _CompositionBudget, expected_revs: dict | None) -> tuple[dict, list[str]]:
    """Inspect a single candidate using the exact same eligibility criteria as resolve_public."""
    diags = []
    a = conn.execute(
        """SELECT a.artifact_id, a.claim_id, a.claim_version, a.kind, a.content_hash, length(CAST(a.content AS BLOB)) AS content_size,
                  cl.version, cl.content_hash AS claim_hash, cl.formal_statement, cl.formal_status,
                  cl.problem_id, cl.dependencies_json
           FROM artifacts a JOIN claims cl USING(claim_id)
           WHERE a.artifact_id=? AND a.claim_id=?""",
        (ref['artifact_id'], ref['claim_id']),
    ).fetchone()
    if not a:
        return {'claim_id': ref['claim_id'], 'artifact_id': ref['artifact_id'], 'status': 'STALE_REF'}, ['STALE_REF']
    if a['kind'] != 'lean_proof':
        budget.add_candidate()
        return {'claim_id': a['claim_id'], 'artifact_id': a['artifact_id'],
                'eligible': False, 'status': 'NOT_LEAN_PROOF'}, ['NOT_LEAN_PROOF']
    budget.row_budget(a)

    body=conn.execute('SELECT content FROM artifacts WHERE artifact_id=?',(a['artifact_id'],)).fetchone()[0]
    if sha256_text(body) != a['content_hash']:
        diags.append('BODY_CHANGED')
    if a['version'] != a['claim_version'] or any(k in ref and ref[k] != a[k] for k in ('version', 'claim_hash', 'content_hash')):
        diags.append('STALE_REF')
    if expected_revs is not None and a['claim_id'] in expected_revs:
        exp = expected_revs[a['claim_id']]
        if isinstance(exp, int) and exp != a['version']:
            diags.append('PIN_CONFLICT')
        elif isinstance(exp, dict) and (exp.get('version') != a['version'] or ('hash' in exp and exp['hash'] != a['claim_hash'])):
            diags.append('PIN_CONFLICT')

    entry = {
        'claim_id': a['claim_id'],
        'claim_ref': f"{a['claim_id']}@{a['version']}",
        'version': a['version'],
        'claim_hash': a['claim_hash'],
        'artifact_id': a['artifact_id'],
        'content_hash': a['content_hash'],
        'import_line': 'import HubDep_' + a['content_hash'],
        'formal_statement_present': bool((a['formal_statement'] or '').strip()),
        'direct_dependencies': json.loads(a['dependencies_json'] or '[]'),
        'profile_sha256': PROFILE_SHA256,
        'eligible': False,
        'status': 'NO_CURRENT_EVIDENCE',
    }
    if diags:
        entry['status'] = diags[0]
        return entry, diags

    # Construct only a provisional exact snapshot for this candidate. The
    # real parent, if present, is resolved separately using its actual pins.
    try:
        pins=svc._dependency_snapshot(conn,a['claim_id'],a['problem_id'],budget=budget)
        for cid,pin in pins.items():
            budget.check_time()
            current=conn.execute('SELECT version,content_hash FROM claims WHERE claim_id=?',(cid,)).fetchone()
            if not current or {'version':current['version'],'hash':current['content_hash']}!=pin:
                raise ConflictError('Dependency changed')
        pins[a['claim_id']]={'version':a['version'],'hash':a['claim_hash']}
        resolved=resolve_public_modules(conn,['HubDep_'+a['content_hash']],pins,allowed_axioms,_prepare_lean,lambda e:budget.verify_sig(svc.db,e),budget=budget.row_budget)
        selected=conn.execute('SELECT * FROM verification_evidence WHERE evidence_id=?',(resolved[-1]['evidence_id'],)).fetchone()
        if selected['claim_id']!=a['claim_id'] or selected['claim_hash']!=a['claim_hash']:
            raise ConflictError('Different exact claim selected')
    except (ConflictError,NotFoundError,ValueError) as exc:
        reason='STALE_REF' if isinstance(exc,ConflictError) else _classify_resolver_error(str(exc))
        entry['evidence_status']=reason
        entry['status']='UNVERIFIED_CANDIDATE' if reason=='NO_CURRENT_EVIDENCE' else reason
        return entry,[reason,str(exc)[:500]]

    entry['signed_artifact_id'] = selected['artifact_id']
    if selected['artifact_id'] != a['artifact_id']:
        entry.update(status='SIGNED_ARTIFACT_DIFFERS')
        entry.pop('import_line',None)
        return entry, ['SIGNED_ARTIFACT_DIFFERS', 'Use the exact signed artifact_id as the reference']
    if 'evidence_id' in ref and ref['evidence_id'] != selected['evidence_id']:
        diags.append('PREFERRED_EVIDENCE_DIFFERS')
        entry['requested_evidence_id'] = ref['evidence_id']

    dep_snap = json.loads(selected['dependencies_snapshot_json'] or '{}')
    entry.update({
        'eligible': True,
        'status': 'ELIGIBLE_CANDIDATE',
        'evidence_id': selected['evidence_id'],
        'target_declaration': selected['target_declaration'],
        'axioms_used': json.loads(selected['axioms_used_json']),
        'signature_valid': True,
        'profile_current': True,
        'transitive_dependency_count': len(dep_snap),
        'dependency_pins':pins,
        'module_pins':[{k:m[k] for k in ('name','evidence_id','cache_key')} for m in resolved],
    })
    return entry, diags


def _formal_target(formal_statement):
    m=re.fullmatch(r"(?:theorem|lemma)\s+([A-Za-z_][A-Za-z0-9_.']*)\s*(.+)"," ".join((formal_statement or "").split()))
    if not m or ':' not in m.group(2):raise ValueError('Missing exact theorem declaration')
    return m.group(1)


def _current_pins(conn,pins,budget):
    for cid,pin in pins.items():
        budget.check_time()
        current=conn.execute('SELECT version,content_hash FROM claims WHERE claim_id=?',(cid,)).fetchone()
        if not current or {'version':current['version'],'hash':current['content_hash']}!=pin:
            raise ConflictError('Dependency changed')


def _candidate_snapshot(cands):
    pins={};modules={}
    for x in cands:
        for k,v in x['dependency_pins'].items():
            if k in pins and pins[k]!=v:raise ConflictError('Conflicting dependency revisions')
            pins[k]=v
        for m in x['module_pins']:
            if m['name'] in modules and modules[m['name']]!=m:raise ConflictError('Ambiguous module evidence')
            modules[m['name']]=m
    return pins,[modules[k] for k in sorted(modules)]


def _plan_digest(problem_row: dict, parent_hash: str | None, refs: list[dict], deps: dict, modules: list[dict]) -> str:
    norm_refs = sorted(
        [{'claim_id': r['claim_id'], 'artifact_id': r['artifact_id']} for r in refs],
        key=lambda x: (x['claim_id'], x['artifact_id']),
    )
    return sha256_text(canonical_json({
        'problem_id': problem_row['problem_id'],
        'problem_version': problem_row['version'],
        'allowed_axioms': json.loads(problem_row['allowed_axioms_json']),
        'parent_hash': parent_hash,
        'refs': norm_refs,
        'deps': deps,
        'modules': modules,
        'profile': PROFILE_SHA256,
    }))


def composition_profile(svc, claim_id, artifact_id, composition, *, budget_override=None):
    from . import v4_trials
    allowed_keys = {'destination_problem_id', 'additional_refs', 'expected_revisions', 'parent_claim_id', 'parent_version', 'parent_artifact_id'}
    if not isinstance(composition, dict) or set(composition) - allowed_keys:
        raise ValueError('Invalid composition')
    dest = composition.get('destination_problem_id')
    extra = composition.get('additional_refs', [])
    if not isinstance(dest, str) or not isinstance(extra, list) or len(extra) > 7:
        raise ValueError('At most 8 direct references including first')
    refs = [{'claim_id': claim_id, 'artifact_id': artifact_id}, *extra]
    ref_keys = {'claim_id', 'artifact_id', 'version', 'claim_hash', 'content_hash', 'evidence_id'}
    if any(
        not isinstance(x, dict) or set(x) - ref_keys or not all(isinstance(x.get(k), str) for k in ('claim_id', 'artifact_id'))
        for x in refs
    ):
        raise ValueError('Exact reference required')
    parentkeys = ('parent_claim_id', 'parent_version', 'parent_artifact_id')
    has_parent = all(k in composition for k in parentkeys)
    if not has_parent and any(k in composition for k in parentkeys):
        raise ValueError('Parent triple required')
    expected_revs = composition.get('expected_revisions')
    if expected_revs is not None:
        if not isinstance(expected_revs,dict) or len(expected_revs)>64:
            raise ValueError('expected_revisions must be a bounded object')
        for cid,pin in expected_revs.items():
            if not isinstance(cid,str) or not cid:raise ValueError('Invalid expected claim ID')
            if type(pin) is int and pin>=1:continue
            if (not isinstance(pin,dict) or set(pin)-{'version','hash'} or type(pin.get('version')) is not int or pin['version']<1
                    or ('hash' in pin and (not isinstance(pin['hash'],str) or not re.fullmatch('[0-9a-f]{64}',pin['hash'])))):
                raise ValueError('Invalid expected revision')

    budget = budget_override or _CompositionBudget()
    out = {
        'advisory_only': True,
        'lean_typecheck_performed': False,
        'typecheck_stage': 'NOT_PERFORMED',
        'status': 'CANDIDATES_ONLY',
        'candidates': [],
        'dependencies': [],
        'import_lines': [],
        'unmet_conditions': [],
        'diagnostics': [],
    }
    try:
        with advisory_snapshot(svc.db) as c:
            if not v4_trials.advisory_readable(c):
                raise ConflictError('D2 composition advisory unavailable in current operational mode')
            p = c.execute('SELECT problem_id,version,allowed_axioms_json FROM problems WHERE problem_id=?', (dest,)).fetchone()
            if not p:
                raise NotFoundError('Destination unavailable')
            allowed_axioms = set(json.loads(p['allowed_axioms_json']))

            for ref in refs:
                cand, cdiags = _inspect_candidate(svc, c, ref, allowed_axioms, budget, expected_revs)
                out['candidates'].append(cand)
                out['diagnostics'].extend(cdiags)

            eligible_cands = [x for x in out['candidates'] if x.get('eligible')]
            ineligible_cands = [x for x in out['candidates'] if not x.get('eligible')]
            # Never emit ineligible candidates as ready-to-use import lines.
            if not ineligible_cands:
                out['dependencies'] = [x['claim_ref'] for x in eligible_cands]
                out['import_lines'] = [x['import_line'] for x in eligible_cands]
            else:
                out['unmet_conditions'].append('One or more candidates lack current eligible evidence')

            if not has_parent:
                out['status'] = 'CANDIDATES_ONLY'
                if not ineligible_cands:
                    deps_map,mods_meta=_candidate_snapshot(eligible_cands)
                    out['plan_digest'] = _plan_digest(dict(p), None, refs, deps_map, mods_meta)
                return _cap_l2(out)

            if ineligible_cands:
                out['status'] = ineligible_cands[0]['status']
                return _cap_l2(out)

            a = c.execute(
                """SELECT a.artifact_id,a.claim_id,a.claim_version,a.kind,a.content_hash,length(CAST(a.content AS BLOB)) AS content_size,cl.version, cl.formal_statement, cl.problem_id AS parent_problem
                   FROM artifacts a JOIN claims cl USING(claim_id)
                   WHERE a.artifact_id=? AND a.claim_id=?""",
                (composition['parent_artifact_id'], composition['parent_claim_id']),
            ).fetchone()
            if (
                not a
                or a['version'] != composition['parent_version']
                or a['claim_version'] != a['version']
                or a['parent_problem'] != dest
            ):
                out['status'] = 'STALE_REF'
                out['diagnostics'].append('STALE_REF')
                return _cap_l2(out)

            if a["kind"]!="lean_proof":
                out.update(status="NOT_LEAN_PROOF",import_lines=[],dependencies=[],diagnostics=["NOT_LEAN_PROOF"])
                return _cap_l2(out)
            budget.row_budget(a)
            a=dict(a)
            a['content']=c.execute('SELECT content FROM artifacts WHERE artifact_id=?',(a['artifact_id'],)).fetchone()[0]
            if sha256_text(a['content'])!=a['content_hash']:
                out.update(status='STALE_REF',import_lines=[],dependencies=[],diagnostics=['BODY_CHANGED'])
                return _cap_l2(out)
            deps = svc._dependency_snapshot(c, a['claim_id'], dest,budget=budget)
            _current_pins(c,deps,budget)
            decl=_formal_target(a['formal_statement'])
            if any(deps.get(x['claim_id']) != {'version': x['version'], 'hash': x['claim_hash']} for x in eligible_cands):
                out['status'] = 'PIN_CONFLICT'
                out['diagnostics'].append('PIN_CONFLICT')
                return _cap_l2(out)

            job = {
                'dependencies_snapshot_json': canonical_json(deps),
                'allowed_axioms_json': p['allowed_axioms_json'],
                'target_declaration': decl,
                'formal_statement': a['formal_statement'],
            }
            policy, _, _ = _prepare_lean(a['content'], job['target_declaration'], job['formal_statement'], permitted_modules=None)
            actual_imports = imported_modules(policy)
            expected_imports = ['HubDep_' + x['content_hash'] for x in eligible_cands]
            if set(actual_imports) != set(expected_imports):
                out['status'] = 'IMPORT_MISMATCH'
                out['diagnostics'].append('IMPORT_MISMATCH')
                out['expected_import_lines'] = ['import ' + n for n in expected_imports]
                out['actual_import_lines'] = ['import ' + n for n in actual_imports]
                return _cap_l2(out)

            modules = resolve_public(
                c,
                job,
                a['content'],
                _prepare_lean,
                lambda row: budget.verify_sig(svc.db, row),
                budget=budget.row_budget,
            )
            selected = [{k: m[k] for k in ('name', 'evidence_id', 'target_declaration', 'axioms', 'cache_key')} for m in modules]
            out.update(
                status='TYPE_UNCHECKED',
                dependencies=deps,
                modules=selected,
                import_lines=['import ' + n for n in actual_imports],
                plan_digest=_plan_digest(dict(p), a['content_hash'], refs, deps, selected),
            )
            return _cap_l2(out)
    except sqlite3.OperationalError as exc:
        if 'interrupt' not in str(exc).lower():raise
        out.update(status='UNKNOWN',import_lines=[],dependencies=[],diagnostics=['TIME_BUDGET_EXCEEDED'])
        return _cap_l2(out)
    except TimeoutError as exc:
        out.update(status='UNKNOWN', import_lines=[], dependencies=[], diagnostics=out['diagnostics'] + [str(exc) or 'BUDGET_EXCEEDED'])
        return _cap_l2(out)
    except (ValueError, ConflictError) as exc:
        code = _classify_resolver_error(str(exc))
        out.update(status=code, import_lines=[], dependencies=[], diagnostics=out['diagnostics'] + [code, str(exc)[:500]])
        return _cap_l2(out)


def validate_commit_check(composition_check):
    if not isinstance(composition_check, dict) or set(composition_check) - {'plan_digest', 'refs', 'target_declaration'}:
        raise ValueError('Invalid composition_check')
    plan_digest = composition_check.get('plan_digest')
    refs = composition_check.get('refs')
    if not isinstance(plan_digest, str) or not plan_digest.strip() or not isinstance(refs, list) or not 1 <= len(refs) <= 8:
        raise ValueError('composition_check requires plan_digest and 1-8 refs')
    if any(not isinstance(r, dict) or set(r) - {'claim_id', 'artifact_id', 'version', 'claim_hash', 'content_hash', 'evidence_id'} or not all(isinstance(r.get(k), str) for k in ('claim_id', 'artifact_id')) for r in refs):
        raise ValueError('Invalid composition_check ref')


def verify_commit_composition(svc, conn, *, problem_id: str, claim_id: str | None, claim_version: int | None, artifact_id: str, content: str, content_hash: str, composition_check: dict, kind: str | None = None, budget_override=None) -> dict:
    """Compute bounded advisory diagnosis on an exact observed input.

    Never deletes or rolls back the committed artifact on failure. Never trusts plan_digest alone.
    """
    validate_commit_check(composition_check)
    plan_digest=composition_check["plan_digest"]
    refs=composition_check["refs"]

    checked_at = conn.execute('SELECT COALESCE(max(event_id),0) FROM events').fetchone()[0]
    base = {
        'advisory_only': True,
        'lean_typecheck_performed': False,
        'checked_at_event_id': checked_at,
        'plan_digest_submitted': plan_digest,
    }
    if kind is not None and kind!="lean_proof":
        return {**base,"status":"NOT_LEAN_PROOF","diagnostics":["NOT_LEAN_PROOF"]}
    if claim_id is None or claim_version is None:
        return {**base, 'status': 'NOT_CHECKED', 'diagnostics': ['Artifact has no bound claim_id']}

    budget = budget_override or _CompositionBudget()
    try:
        p = conn.execute('SELECT problem_id,version,allowed_axioms_json FROM problems WHERE problem_id=?', (problem_id,)).fetchone()
        cl = conn.execute('SELECT formal_statement FROM claims WHERE claim_id=?', (claim_id,)).fetchone()
        if not p or not cl:
            return {**base, 'status': 'STALE_PLAN', 'diagnostics': ['Problem or claim unavailable']}
        allowed_axioms = set(json.loads(p['allowed_axioms_json']))

        cands = []
        diags = []
        for r in refs:
            c_entry, c_diags = _inspect_candidate(svc, conn, r, allowed_axioms, budget, None)
            cands.append(c_entry)
            diags.extend(c_diags)
        if any(not x.get('eligible') for x in cands):
            bad = next(x['status'] for x in cands if not x.get('eligible'))
            return {**base, 'status': 'STALE_PLAN', 'reason': bad, 'diagnostics': diags}

        deps=svc._dependency_snapshot(conn,claim_id,problem_id,budget=budget)
        _current_pins(conn,deps,budget)
        if any(deps.get(x['claim_id'])!={'version':x['version'],'hash':x['claim_hash']} for x in cands):
            return {**base,'status':'STALE_PLAN','diagnostics':['PIN_CONFLICT']}
        try:
            target_decl=_formal_target(cl['formal_statement'])
        except ValueError:
            return {**base,'status':'NOT_CHECKED','diagnostics':['MISSING_DECLARATION_BINDING']}
        if composition_check.get('target_declaration') not in (None,target_decl):
            return {**base,'status':'STALE_PLAN','diagnostics':['TARGET_DECLARATION_MISMATCH']}
        budget.add_candidate(len(content.encode('utf-8')))
        policy,_,_=_prepare_lean(content,target_decl,cl['formal_statement'],permitted_modules=None)
        actual_imports=imported_modules(policy)
        expected_imports=['HubDep_'+x['content_hash'] for x in cands]
        if set(actual_imports)!=set(expected_imports):
            return {**base,'status':'IMPORT_MISMATCH','diagnostics':['IMPORT_MISMATCH'],
                    'expected_import_lines':['import '+n for n in expected_imports],
                    'actual_import_lines':['import '+n for n in actual_imports]}
        job={'dependencies_snapshot_json':canonical_json(deps),'allowed_axioms_json':p['allowed_axioms_json'],
             'target_declaration':target_decl,'formal_statement':cl['formal_statement']}
        modules=resolve_public(conn,job,content,_prepare_lean,lambda row:budget.verify_sig(svc.db,row),budget=budget.row_budget)
        selected=[{k:m[k] for k in ('name','evidence_id','target_declaration','axioms','cache_key')} for m in modules]
        current_digest=_plan_digest(dict(p),content_hash,refs,deps,selected)
        cand_deps,cand_mods=_candidate_snapshot(cands)
        cand_digest=_plan_digest(dict(p),None,refs,cand_deps,cand_mods)
        actual_pins=sorted([{k:m[k] for k in ('name','evidence_id','cache_key')} for m in modules],key=lambda x:x['name'])
        match_candidate=plan_digest==cand_digest and cand_mods==actual_pins and all(deps.get(k)==v for k,v in cand_deps.items())
        matched=plan_digest==current_digest or match_candidate
        return {**base,'status':'MATCHED_ADVISORY' if matched else 'STALE_PLAN',
                'current_plan_digest':current_digest,'resolved_modules':selected,
                'diagnostics':[] if matched else ['PLAN_DIGEST_CHANGED']}
    except TimeoutError as exc:
        return {**base, 'status': 'NOT_CHECKED', 'diagnostics': [str(exc) or 'BUDGET_EXCEEDED']}
    except (ValueError, ConflictError, NotFoundError) as exc:
        code = _classify_resolver_error(str(exc))
        return {**base, 'status': code, 'diagnostics': [code, str(exc)[:500]]}


def _cap_l2(out: dict) -> dict:
    if len(canonical_json(out).encode('utf-8')) <= 24576:
        return out
    trimmed = dict(out)
    trimmed['truncated'] = True
    if 'candidates' in trimmed:
        trimmed['candidates'] = [
            {k: c[k] for k in ('claim_id', 'version', 'artifact_id', 'signed_artifact_id', 'content_hash', 'status', 'eligible') if k in c}
            for c in trimmed['candidates']
        ]
    if len(canonical_json(trimmed).encode('utf-8'))<=24576:return trimmed
    return {'advisory_only':True,'lean_typecheck_performed':False,'status':'UNKNOWN','truncated':True,
            'diagnostics':['L2_RESPONSE_BUDGET_EXCEEDED'],'candidates':[{k:c[k] for k in ('claim_id','artifact_id') if k in c} for c in out.get('candidates',[])]}
