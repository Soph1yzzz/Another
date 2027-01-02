"""Exact Owner decisions. No fallback to an alternative path during revalidation."""
import json
import sqlite3
from .db import canonical_json, sha256_text
from .models import HubError, CertificationError
from .trust_evaluation import POLICY, Incomplete, Rejected, decision

EVENT={'publish':'PUBLICATION_APPROVED','solve':'PROBLEM_SOLVED_CERTIFIED'}
REVOKE={'publish':'PUBLICATION_REVOKED','solve':'SOLUTION_REVOKED'}
NOVEL={'POTENTIALLY_NOVEL','OPEN_PROBLEM_SOLUTION_CANDIDATE'}
WORLD='POTENTIALLY_NOVEL_WITHIN_SCOPE'


def _modules(svc,conn,e,formal,work,prior):
    from .trusted_modules import resolve_public
    from .verifier import _prepare_lean,verify_ed25519,public_key_path
    job=dict(conn.execute('SELECT * FROM verification_jobs WHERE job_id=?',(e['job_id'],)).fetchone())
    job['formal_statement']=formal['claim']['formal_statement']
    def valid(row):
        work.add_signature()
        return verify_ed25519(public_key_path(svc.db),row)
    def charge(row):
        work.add_candidate()
        work.add_bytes(row['content_size'])
    modules=resolve_public(conn,job,formal['artifact']['content'],_prepare_lean,valid,budget=charge,fixed=prior)
    return {m['name']:m['evidence_id'] for m in modules}


def build(svc,conn,pid,purpose,actor,attempt,world=False,*,fixed=None):
    from . import finalization as f, novelty, adversarial
    svc._require_human(conn,actor)
    if purpose not in EVENT or not attempt or type(world)!=bool or (purpose=='solve' and world):
        raise CertificationError('Explicit decision target required')
    work=f._Evaluation()
    work.owner=True
    if fixed:
        work.pinned={node['source_id']:node for node in fixed['nodes']}
    v=f._evaluate(svc,conn,attempt,trusted_cache=work)
    if not v.get('owner_ready'):
        raise Incomplete('Current dual reviewed routes required; no DIRECT or unanswered F2')
    selected={x[0]['attempt_id']:x for (aid,bh),x in work.selected.items() if work.routes.get(x[2]['claim']['claim_id'])==aid}
    selected[attempt]=work.selected[(attempt,v['binding_hash'])]
    root=selected[attempt]
    if root[1]['problem_id']!=pid:
        raise CertificationError('Wrong approval problem')
    if purpose=='solve':
        claim=conn.execute('SELECT * FROM claims WHERE claim_id=?',(v['formal_claim_id'],)).fetchone()
        if (adversarial.source(conn,pid) or claim['alignment_status']!='SUFFICIENT'
                or claim['math_result_kind'] not in ('PROOF_CANDIDATE','COUNTEREXAMPLE_CANDIDATE')
                or claim['formal_status']!='FORMAL_VERIFIED'):
            raise CertificationError('Resolution gate incomplete')
    nodes={}
    stack=[attempt]
    while stack:
        aid=stack.pop()
        if aid in nodes:
            continue
        x,a,t,formal,e,pair=selected[aid]
        cid=t['claim']['claim_id']
        deps=t['dependency_snapshot']
        edges={d:work.routes[d] for d in deps}
        stack.extend(edges.values())
        prior=work.pinned[cid]['modules'] if fixed else None
        modules=_modules(svc,conn,e,formal,work,prior)
        nodes[aid]=dict(attempt_id=aid,problem_id=a['problem_id'],problem_version=t['problem']['version'],
            archive_id=a['archive_id'],source_id=cid,source_version=t['claim']['version'],
            source_hash=x['source_hash'],source_artifact=a['artifact_id'],formal_id=x['formal_claim_id'],
            formal_version=formal['claim']['version'],formal_hash=x['formal_hash'],
            formal_artifact=x['formal_artifact_id'],evidence_id=e['evidence_id'],
            binding_hash=f._binding(x,e),pair=pair,audit_id=x['audit_id'],review_id=a['review_id'],
            dependencies=deps,edges=edges,formal_dependencies=formal['dependency_snapshot'],modules=modules)
    basis=dict(policy=POLICY,problem_id=pid,purpose=purpose,actor=actor,attempt=attempt,
               binding_hash=v['binding_hash'],world_first=world,nodes=[nodes[k] for k in sorted(nodes)])
    if world:
        status=conn.execute("SELECT novelty_status FROM problems WHERE problem_id=?",(pid,)).fetchone()[0]
        n=novelty.assessment(conn,root[0]['source_hash'])
        if status!=WORLD or n['status']!='REVIEWED' or n['classification'] not in NOVEL:
            raise CertificationError('World-first conditions not satisfied')
        basis['novelty']=dict(report=n['report']['report_id'],classification=n['classification'],
            reviews=sorted(r['review_id'] for r in n['reviews']))
        if fixed:
            old=fixed['novelty']
            if not set(old['reviews'])<=set(basis['novelty']['reviews']):
                raise Incomplete('Fixed novelty review unavailable')
            basis['novelty']['reviews']=old['reviews']
    data=canonical_json(basis)
    if len(data.encode())>16*1024*1024:
        raise Incomplete('Owner basis size limit')
    return dict(basis=basis,basis_sha256=sha256_text(data))


def prepare(svc,conn,pid,purpose,actor,attempt,world=False):
    try:
        return build(svc,conn,pid,purpose,actor,attempt,world)
    except (HubError,KeyError,ValueError,TypeError) as exc:
        raise CertificationError('Cannot establish exact Owner basis') from exc


def save(svc,conn,proposal,expected,payload):
    basis=proposal['basis']
    digest=proposal['basis_sha256']
    if not expected or digest!=expected:
        raise CertificationError('Missing or stale expected_basis_hash; preview the exact decision')
    purpose=basis['purpose']
    pid=basis['problem_id']
    eid=svc.db.record_event(conn,problem_id=pid,entity_type='problem',entity_id=pid,
        event_type=EVENT[purpose],actor_id=basis['actor'],session_id='human-cli',
        payload=dict(payload,basis_sha256=digest,purpose=purpose,attempt_id=basis['attempt'],
                     binding_hash=basis['binding_hash']))
    conn.execute('INSERT INTO approval_basis VALUES (?,?,?,?)',(eid,purpose,digest,canonical_json(basis)))


class MissingBasis(Incomplete):
    """Recorded decisions without a usable receipt require Owner attention."""


def _load(conn,pid,purpose):
    row=conn.execute("""SELECT e.event_id,e.event_type,e.actor_id,e.payload_json,b.basis_json,b.basis_sha256,b.purpose
        FROM events e LEFT JOIN approval_basis b USING(event_id)
        WHERE e.problem_id=? AND e.entity_type='problem' AND e.entity_id=? AND e.event_type IN (?,?)
        ORDER BY e.event_id DESC LIMIT 1""",(pid,pid,EVENT[purpose],REVOKE[purpose])).fetchone()
    if not row or row['purpose']!=purpose or row['event_type']!=EVENT[purpose]:
        raise MissingBasis('Missing current Owner decision')
    basis=json.loads(row['basis_json'])
    msg=json.loads(row['payload_json'])
    if (row['basis_sha256']!=sha256_text(row['basis_json']) or msg.get('basis_sha256')!=row['basis_sha256']
            or basis['actor']!=row['actor_id'] or basis['problem_id']!=pid or basis['purpose']!=purpose
            or msg.get('attempt_id')!=basis['attempt'] or msg.get('binding_hash')!=basis['binding_hash']
            or msg.get('purpose')!=purpose or basis['policy']!=POLICY):
        raise Incomplete('Inconsistent approval basis')
    return row['event_id'],basis


def _history(conn,eid,basis):
    """Only facts sufficient for permanent invalidation may raise Rejected."""
    from .finalization import _Evaluation
    from .trust_objections import issues
    budget=_Evaluation()
    # A transient withdrawal is permanent for this decision, including unread parents.
    from .models import AlignmentStatus, NoveltyStatus
    from .novelty import CLASSES
    ids={n[k+'_id']:(n['problem_id'],n[k+'_version']) for n in basis['nodes'] for k in ('source','formal')}
    root=next(n for n in basis['nodes'] if n['attempt_id']==basis['attempt'])
    # The selected claims may live in different problems. Index by exact
    # entity, never just the root problem. Keep transient withdrawals.
    for cid in sorted(ids):
        for event in conn.execute("""SELECT event_type,payload_json,entity_type,problem_id,actor_id FROM events
                WHERE entity_id=? AND event_type IN ('CLAIM_UPDATED','ALIGNMENT_CERTIFIED')
                AND event_id>?""",(cid,eid)):
            budget.add_candidate()
            pid,version=ids[cid]
            if event['entity_type']!='claim' or event['problem_id']!=pid:
                raise Incomplete('Wrong claim history scope')
            data=json.loads(event['payload_json'])
            if event['event_type']=='CLAIM_UPDATED':
                new=data['version']
                if type(new)!=int or new<=version or not conn.execute("""SELECT 1 FROM claim_revisions
                        WHERE claim_id=? AND version=? AND actor_id=?""",(cid,new,event['actor_id'])).fetchone():
                    raise Incomplete('Unconfirmed revision')
                raise Rejected('Selected claim changed or withdrawn')
            if type(data['claim_version'])!=int or data['claim_version']!=version:
                raise Incomplete('Wrong alignment version')
            if not conn.execute("SELECT 1 FROM actors WHERE actor_id=? AND role='HUMAN'",(event['actor_id'],)).fetchone():
                raise Incomplete('Unknown alignment authority')
            if AlignmentStatus(data['alignment_status']).value!='SUFFICIENT':
                raise Rejected('Selected claim changed or withdrawn')
    if basis['world_first']:
        for event in conn.execute("""SELECT payload_json,entity_type,problem_id,actor_id FROM events WHERE entity_id=?
                AND event_type='NOVELTY_UPDATED' AND event_id>?""",(basis['problem_id'],eid)):
            budget.add_candidate()
            if event[1]!='problem' or event[2]!=basis['problem_id'] or not conn.execute(
                    "SELECT 1 FROM actors WHERE actor_id=? AND role='HUMAN'",(event[3],)).fetchone():
                raise Incomplete('Unconfirmed novelty authority')
            if NoveltyStatus(json.loads(event[0])['novelty_status']).value!=WORLD:
                raise Rejected('Owner novelty withdrawn')
        # Reviews emitted by novelty.review are scoped to the report problem.
        # Include unscoped historical events. Validate the target hash as well.
        for event in conn.execute("""SELECT payload_json,entity_type,entity_id,actor_id FROM events WHERE
                (problem_id=? OR problem_id IS NULL) AND event_type='NOVELTY_REVIEW'
                AND event_id>?""",(basis['problem_id'],eid)):
            budget.add_candidate()
            msg=json.loads(event[0])
            if msg['classification'] not in CLASSES or not isinstance(msg['target_hash'],str):
                raise Incomplete('Unknown novelty review')
            if msg['target_hash']==root['source_hash'] and msg['classification']!=basis['novelty']['classification']:
                actual=conn.execute("""SELECT r.actor_id,r.findings_json,p.target_hash,p.problem_id,r.report_id
                    FROM novelty_reviews r JOIN novelty_reports p USING(report_id)
                    WHERE r.review_id=?""",(event[2],)).fetchone()
                if (event[1]!='novelty' or not actual or actual[0]!=event[3]
                        or json.loads(actual[1])['classification']!=msg['classification']
                        or tuple(actual)[2:]!=(root['source_hash'],basis['problem_id'],basis['novelty']['report'])):
                    raise Incomplete('Unconfirmed novelty conflict')
                raise Rejected('Independent novelty conflict')
    for n in basis['nodes']:
        for cid,pin in n['formal_dependencies'].items():
            row=conn.execute('SELECT version FROM claims WHERE claim_id=?',(cid,)).fetchone()
            if row and row[0]>pin['version']:
                raise Rejected('Formal dependency revised')
        applicable=issues(conn,n['problem_id'],n['source_artifact'],n['formal_artifact'],work=budget)
        if any(q['event_id']>eid and q['level'] in ('F1','F2') for q in applicable):
            raise Rejected('Unanswered objection after decision')
    return root


def inspect(svc,conn,pid,purpose):
    try:
        eid,basis=_load(conn,pid,purpose)
        root=_history(conn,eid,basis)
        p=conn.execute('SELECT * FROM problems WHERE problem_id=?',(pid,)).fetchone()
        if purpose=='publish':
            pub=conn.execute('SELECT * FROM final_publication_approvals WHERE problem_id=?',(pid,)).fetchone()
            if (not pub or p['publication_status']!='APPROVED' or p['publication_approved_by']!=basis['actor']
                    or (pub['actor_id'],pub['attempt_id'],pub['binding_hash'],pub['world_first'])!=
                    (basis['actor'],basis['attempt'],basis['binding_hash'],int(basis['world_first']))):
                raise Incomplete('Publication mismatch')
        elif (p['solved_claim_id'],p['solved_claim_version'])!=(root['formal_id'],root['formal_version']):
            raise Incomplete('Resolution mismatch')
        fresh=build(svc,conn,pid,purpose,basis['actor'],basis['attempt'],basis['world_first'],fixed=basis)
        if canonical_json(fresh['basis'])!=canonical_json(basis):
            raise Incomplete('Basis changed')
        return decision(),basis
    except Rejected as exc:
        return decision(denied=str(exc)),None
    except MissingBasis:
        return decision(unknown='MISSING_BASIS'),None
    except sqlite3.Error as exc:
        if getattr(exc,"sqlite_errorcode",None)==sqlite3.SQLITE_INTERRUPT:
            raise
        return decision(unknown='DATABASE_UNAVAILABLE'),None
    except (HubError,ValueError,TypeError,KeyError,IndexError,StopIteration,AttributeError,OSError,RecursionError) as exc:
        from .finalization import _TrustLimit
        reason='WORK_LIMIT' if isinstance(exc,_TrustLimit) else 'BASIS_UNCONFIRMED'
        return decision(unknown=reason),None


def revoke(svc,conn,pid,purpose,reason):
    if purpose=='solve':
        changed=conn.execute("""UPDATE problems SET solved_claim_id=NULL,solved_claim_version=NULL,
            progress_status='EXPLORING' WHERE problem_id=? AND solved_claim_id IS NOT NULL""",(pid,))
    else:
        changed=conn.execute("""UPDATE problems SET publication_status='INTERNAL',publication_approved_by=NULL
            WHERE problem_id=? AND publication_status='APPROVED'""",(pid,))
    if changed.rowcount:
        previous=conn.execute('SELECT MAX(event_id) FROM events WHERE problem_id=? AND event_type=?',(pid,EVENT[purpose])).fetchone()[0]
        svc.db.record_event(conn,problem_id=pid,entity_type='problem',entity_id=pid,event_type=REVOKE[purpose],
            actor_id='system',session_id='trust-reconciliation',payload=dict(reason=reason,decision_event_id=previous))


def rejected_decisions(svc,conn,pid):
    p=conn.execute("SELECT solved_claim_id,publication_status FROM problems WHERE problem_id=?",(pid,)).fetchone()
    for purpose,active in (('solve',p[0] is not None),('publish',p[1]=='APPROVED')):
        if active:
            result,_=inspect(svc,conn,pid,purpose)
            if result.verdict=='REJECTED':
                yield purpose,result.reason


def reconcile(svc,conn,pid):
    for purpose,reason in rejected_decisions(svc,conn,pid):
        revoke(svc,conn,pid,purpose,reason)



# Advisory progress only. Never use this row to grant an approval.
def prepare_sweep(svc, conn, focus, deadline=None):
    import time
    from .snapshot_reads import read_budget, BudgetExpired
    state=conn.execute("SELECT through_id,ceiling FROM trust_sweep WHERE singleton=1").fetchone()
    lo,hi=tuple(state) if state else (0,0)
    if not (isinstance(lo,int) and isinstance(hi,int) and 0<=lo<hi):
        lo=0
        hi=conn.execute("SELECT coalesce(max(event_id),0) FROM approval_basis").fetchone()[0]
    if not hi:
        return None
    # Freeze the end of this pass, so new approvals cannot delay a revisit.
    rows=conn.execute("""SELECT b.event_id,b.purpose,e.problem_id,b.basis_sha256
        FROM approval_basis b LEFT JOIN events e USING(event_id)
        WHERE b.event_id>? AND b.event_id<=? ORDER BY b.event_id LIMIT 2""",(lo,hi)).fetchall()
    denied=[]
    for eid,purpose,pid,digest in rows:
        if not pid or pid==focus or purpose not in EVENT:
            continue
        saved=conn.execute("SELECT solved_claim_id,publication_status FROM problems WHERE problem_id=?",(pid,)).fetchone()
        if not saved or not (saved[0] is not None if purpose=="solve" else saved[1]=="APPROVED"):
            continue
        if not _current(conn,pid,purpose,eid,digest):
            continue
        # An optional visit may consume at most 5% of remaining preparation
        # time. A local deadline defers this item until the next pass.
        if deadline is None:
            result,_=inspect(svc,conn,pid,purpose)
        else:
            now=time.monotonic()
            try:
                with read_budget(conn,now+(deadline-now)*0.05):
                    result,_=inspect(svc,conn,pid,purpose)
            except BudgetExpired:
                continue
        if result.verdict=="REJECTED":
            denied.append((pid,purpose,eid,digest))
    return (rows[-1][0] if rows else hi),hi,denied


def _current(conn,pid,purpose,eid,digest):
    row=conn.execute("""SELECT e.event_id,b.basis_sha256 FROM events e LEFT JOIN approval_basis b USING(event_id)
        WHERE e.problem_id=? AND e.entity_type='problem' AND e.entity_id=? AND e.event_type IN (?,?)
        ORDER BY e.event_id DESC LIMIT 1""",(pid,pid,EVENT[purpose],REVOKE[purpose])).fetchone()
    return row is not None and tuple(row)==(eid,digest)


def apply_sweep(svc,conn,plan):
    if plan is None:
        return
    through,hi,denied=plan
    for pid,purpose,eid,digest in denied:
        if _current(conn,pid,purpose,eid,digest):
            result,_=inspect(svc,conn,pid,purpose)
            if result.verdict=="REJECTED":
                revoke(svc,conn,pid,purpose,result.reason)
    conn.execute("""INSERT INTO trust_sweep VALUES(1,?,?) ON CONFLICT(singleton)
        DO UPDATE SET through_id=excluded.through_id,ceiling=excluded.ceiling
        WHERE through_id!=excluded.through_id OR ceiling!=excluded.ceiling""",(through,hi))
