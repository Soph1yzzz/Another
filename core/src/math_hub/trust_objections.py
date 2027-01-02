"""Classify preserved negative facts. This module only reads the caller's snapshot."""
import json
import sys
import re
from .db import canonical_json, sha256_text
from .trust_evaluation import Rejected, Incomplete, WorkLimit
from .trusted_profile import PROFILE_SHA256


def _record(raw):
    try:
        body=json.loads(raw)
    except (ValueError,TypeError,RecursionError) as exc:
        raise Incomplete("Invalid review record") from exc
    if not isinstance(body,dict):
        raise Incomplete("Invalid review record")
    return body


def event(conn, kind, ident, actor, verdict, field=None, expected=None):
    rows = conn.execute("""SELECT event_id,actor_id,payload_json FROM events
          WHERE entity_id=? AND event_type=? LIMIT 2""",(ident,kind)).fetchall()
    if len(rows)!=1 or rows[0]['actor_id']!=actor:
        raise Incomplete('Missing or ambiguous review event')
    body=_record(rows[0]['payload_json'])
    if body.get('verdict')!=verdict or (field and body.get(field)!=expected):
        raise Incomplete('Inconsistent review event')
    return rows[0]['event_id']


def _lineage(conn,cid):
    result=set()
    while cid:
        if cid in result or len(result)>=4096:
            raise Incomplete('Invalid branch provenance')
        result.add(cid)
        parent=conn.execute('SELECT parent_claim_id FROM claims WHERE claim_id=?',(cid,)).fetchone()
        if not parent:
            raise Incomplete('Missing parent')
        cid=parent[0]
    return result


def _base_fact(conn, aid, work):
    row=conn.execute("""SELECT a.claim_id,a.claim_version,a.kind,a.content_hash AS body,
        a.metadata_json,a.content,r.statement,r.assumptions_json,r.formal_statement,
        r.content_hash,c.version,c.math_result_kind,c.problem_id,p.version AS problem_version
        FROM artifacts a JOIN claim_revisions r ON r.claim_id=a.claim_id AND r.version=a.claim_version
        JOIN claims c ON c.claim_id=r.claim_id JOIN problems p ON p.problem_id=c.problem_id
        WHERE a.artifact_id=? AND a.problem_id=c.problem_id""",(aid,)).fetchone()
    if not row or not isinstance(row['content'],str):
        raise Incomplete('Missing objection target')
    size=len(row['content'].encode())
    if work is not None:
        work.add_bytes(size)
    if sha256_text(row['content'])!=row['body']:
        raise Incomplete('Damaged objection target')
    kind=row['math_result_kind'] if row['version']==row['claim_version'] else None
    if kind is None:
        for change in conn.execute("""SELECT payload_json FROM events WHERE entity_type='claim'
              AND entity_id=? AND event_type IN ('CLAIM_PROPOSED','CLAIM_UPDATED','CONFLICT_BRANCHED')""",
              (row['claim_id'],)):
            data=json.loads(change[0])
            if data.get('version')==row['claim_version']:
                kind=data.get('math_result_kind')
                break
    attachment=tuple(sorted((a['sha256'],a['size_bytes']) for a in
                           json.loads(row['metadata_json']).get('attachments_v1',[])))
    formal=' '.join(row['formal_statement'].split())
    tail=re.sub(r"^(?:lemma|theorem)\s+[A-Za-z_][A-Za-z0-9_.']*\s*","",formal)
    # No lexical gate on a rejected draft. Import identity is relevant only
    # to semantic objections with the same T and S, never to Lane identity.
    return dict(body_bytes=size, aid=aid, cid=row['claim_id'], v=row['claim_version'], kind=kind,
                content=(row['content_hash'],row['kind'],row['body'],attachment),
                s=(row['statement'],canonical_json(json.loads(row['assumptions_json']))),
                t=(row['problem_id'],row['problem_version'],tail) if formal else None,
                formal=row['kind']=='lean_proof', lineage=_lineage(conn,row['claim_id']))


def _fact(conn, aid, work):
    # Reuse validated immutable fields only. The imports thunk and its
    # charge must belong to the current evaluation, never an earlier one.
    from .snapshot_reads import next_rows
    scope = next_rows.get()
    cache = scope[4] if scope and scope[0] is conn else None
    memo = cache.facts if cache else None
    if memo is not None and aid in memo:
        base = memo[aid]
        if work is not None:
            work.add_bytes(base['body_bytes'])
    else:
        base = _base_fact(conn, aid, work)
        if memo is not None and len(memo) < 2048:
            size = 1024 + sum(map(sys.getsizeof, base['s']))
            if base['t']:
                size += sum(map(sys.getsizeof, base['t']))
            size += 192 * (len(base['lineage']) + len(base['content'][3]))
            if cache.fact_bytes + size <= 16 * 1024**2:
                memo[aid] = base
                cache.fact_bytes += size
    digest=base['content'][2]
    def imports():
        from .verifier import _mask_comments
        text=conn.execute('SELECT content FROM artifacts WHERE artifact_id=?',(aid,)).fetchone()
        if not text or not isinstance(text[0],str):
            raise Incomplete('Missing import source')
        if work is not None:
            work.add_bytes(len(text[0].encode()))
        if sha256_text(text[0])!=digest:
            raise Incomplete('Missing import source')
        try:
            lean=_mask_comments(text[0])
        except ValueError as exc:
            raise Incomplete('Unknown import set') from exc
        return sorted({name for line in lean.splitlines()
                       if re.match(r'^\s*import\s',line) for name in line.split()[1:]}),PROFILE_SHA256
    return dict(base, i=imports)


def _equal(left,right):
    if left['content']!=right['content']:
        return False
    if (left['cid'],left['v'])==(right['cid'],right['v']):
        return True
    if None in (left['kind'],right['kind']):
        raise Incomplete('Unknown historical result kind')
    return left['kind']==right['kind']


def _related(a,b):
    return bool(a['lineage'] & b['lineage'] or a['s']==b['s'] or (a['t'] and a['t']==b['t']))


def _imports(fact):
    if not fact['formal']:
        raise Incomplete('Not a formal proof')
    if callable(fact['i']):
        fact['i']=fact['i']()
    return fact['i']


def _same_t(a,b):
    if not a['t'] or a['t']!=b['t']:
        return False
    # The public schema does not pin the historical problem version on
    # artifacts. Never infer a shared later problem version from today's row.
    if a['t'][1]!=1:
        raise Incomplete('Historical problem version unavailable')
    return True


def classify(source, formal, prior, proof):
    """None for an inapplicable role is different from an unreadable record."""
    if proof is None:  # Single Lane/audit target. Never require a missing counterpart.
        if _equal(source,prior):
            raise Rejected('Conflicting Lane review; revise')
        if formal and prior['formal']:
            if _equal(formal,prior):
                return 'F1'
            if _same_t(prior,formal):
                return 'F2'
        return 'W' if _related(source,prior) or (formal and _related(formal,prior)) else None
    if formal and source['content']==prior['content'] and formal['content']==proof['content']:
        if _equal(source,prior) and _equal(formal,proof):
            raise Rejected('Semantic rejection requires a revised formal target')
    if formal and _same_t(formal,proof):
        return 'F1' if source['s']==prior['s'] and _imports(formal)==_imports(proof) else 'F2'
    if _related(source,prior) or _related(formal or source,proof):
        return 'W'


def issues(conn, pid, source_id, formal_id=None, *, work=None, lane_only=False):
    from .snapshot_reads import recurring
    rows=recurring(conn, """SELECT 'LANE_REVIEW_RECORDED',review_id,reviewer_actor_id,artifact_id,
                         NULL,target_hash,NULL FROM lane_reviews WHERE problem_id=? AND verdict='MISALIGNED'
        UNION ALL SELECT 'FINAL_LANE_AUDIT',r.audit_id,r.actor_id,a.artifact_id,NULL,r.target_hash,NULL
            FROM final_lane_audits r JOIN research_archives a USING(archive_id)
            WHERE a.problem_id=? AND r.verdict='REJECT'
        UNION ALL SELECT 'FORMAL_ALIGNMENT_REVIEWED',r.alignment_id,r.actor_id,a.artifact_id,
                         x.formal_artifact_id,r.binding_hash,r.evidence_id
            FROM formal_alignment_reviews r JOIN formalization_attempts x USING(attempt_id)
            JOIN research_archives a ON a.archive_id=x.archive_id
            WHERE a.problem_id=? AND r.verdict='REJECT' AND ?=0""",(pid,pid,pid,int(lane_only)))
    # One evaluation and one unchanged transaction only. Never cache a
    # verdict, an error, a signed payload or the full source text.
    facts={}
    if work is not None and hasattr(work,'objection_facts') and conn.in_transaction:
        stamp=(conn,conn.total_changes)
        if work.fact_stamp!=stamp:
            work.fact_stamp=stamp
            work.objection_facts.clear()
        facts=work.objection_facts
    # Damage is local to this invocation. Continue looking for independent
    # definite denials. Never turn a budget failure into a cached absence.
    damaged=set()
    def fact(aid):
        if aid in damaged:
            raise Incomplete("Damaged objection target")
        if aid not in facts:
            try:
                facts[aid]=_fact(conn,aid,work)
            except WorkLimit:
                raise
            except (Incomplete,ValueError,KeyError,TypeError,AttributeError,RecursionError) as exc:
                damaged.add(aid)
                raise Incomplete("Damaged objection target") from exc
        return facts[aid]
    def classify_row(kind,ident,actor,art,proof,target,ev):
        if lane_only:
            if _equal(fact(source_id),fact(art)):
                raise Rejected('Conflicting Lane review; revise')
            return
        level=classify(fact(source_id),fact(formal_id) if formal_id else None,
                       fact(art),fact(proof) if proof else None)
        if not level:
            return
        order=event(conn,kind,ident,actor,'MISALIGNED' if kind=='LANE_REVIEW_RECORDED' else 'REJECT',
                    'binding_hash' if proof else 'target_hash',target)
        if proof and level in ('F1','F2'):
            profile=conn.execute("SELECT toolchain_version FROM verification_evidence WHERE evidence_id=?",(ev,)).fetchone()
            if not profile or 'profile-sha256=' not in profile[0]:
                raise Incomplete('Missing historical verification profile')
            if not profile[0].endswith('profile-sha256='+PROFILE_SHA256):
                level='F2'
        return dict(level=level,id=ident,event_id=order,kind=kind,artifact_id=art,formal_artifact_id=proof)

    out=[]
    unknown=False
    for row in rows:
        if work is not None:
            work.add_candidate()
        try:
            issue=classify_row(*row)
        except WorkLimit:
            raise
        except (Incomplete,ValueError,KeyError,TypeError,AttributeError):
            # A different row can still prove a direct denial. Never use
            # a partial list for a positive decision or an answer snapshot.
            unknown=True
            continue
        if issue:
            out.append(issue)
    if unknown:
        raise Incomplete('Unconfirmed objection record')
    return sorted(out,key=lambda q:q['event_id'])


def detail(conn,issue):
    # Only a negative review already classified for this exact target can be read.
    table,key,negative={
        'LANE_REVIEW_RECORDED': ('lane_reviews','review_id','MISALIGNED'),
        'FINAL_LANE_AUDIT': ('final_lane_audits','audit_id','REJECT'),
        'FORMAL_ALIGNMENT_REVIEWED': ('formal_alignment_reviews','alignment_id','REJECT'),
    }[issue['kind']]
    row=conn.execute(f"SELECT checks_json FROM {table} WHERE {key}=? AND verdict=?",
                     (issue['id'],negative)).fetchone()
    if not row:
        raise Incomplete("Missing objection findings")
    return dict(id=issue['id'],checks=json.loads(row[0]))


def votes(conn, attempt, evidence, binding, excluded, required):
    rows=conn.execute("""SELECT * FROM formal_alignment_reviews
                  WHERE attempt_id=? AND evidence_id=? AND binding_hash=?""",(attempt,evidence,binding))
    result=[]
    for row in rows:
        if row['verdict']=='REJECT':
            # Detect denials before any present-day author exclusion.
            raise Rejected('Semantic rejection requires a revised formal target')
        if row['actor_id'] in excluded:
            continue
        order=event(conn,'FORMAL_ALIGNMENT_REVIEWED',row['alignment_id'],row['actor_id'],
                    row['verdict'],'binding_hash',binding)
        findings=_record(row['checks_json'])
        response=findings.pop('_trust_v02',None)
        from .finalization import _checks
        try:
            _checks(findings,required,row['verdict'])
        except ValueError as exc:
            raise Incomplete("Invalid recorded alignment checks") from exc
        if response is not None and (not isinstance(response,dict)
                                     or not {'objection_set','responses'}<=response.keys()):
            raise Incomplete('Malformed objection response')
        result.append(dict(row,event_id=order,response=response))
    return result
