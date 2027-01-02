import sys,json,pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as Key
from math_hub import formal_node as fn,verifier as v, trusted_profile as profile
from test_v38_scheduling import hub,as_
from test_exclusive_resources import candidate
from unittest.mock import Mock

def create(hub,actor=0,invalid=False,wait=True,broken=False):
    header="theorem sample (n : Nat) : ({n} : Finset Nat).card = 1"
    source="import Mathlib\n"+header+" := by exact Finset.card_singleton n"
    if broken: source="import Mathlib\n"+header+" := by exact True.intro"
    if broken=="named": source="import Mathlib\n"+header+" := by exact nonexistentLabConstant"
    if invalid: header=header.replace(" = 1"," = 2")
    who=as_(actor)
    p=hub.register_problem(title="lab",original_statement="Finite",source_ref="test",idempotency_key="test",**who)["problem_id"]
    c=hub.propose_claim(problem_id=p,title="Finite",statement="Finite",formal_statement=header,math_result_kind="PROOF_CANDIDATE",**who)["claim_id"]
    a=hub.commit_result(problem_id=p,claim_id=c,kind="lean_proof",title="Lean",content=source,**who)["artifact_id"]
    job=hub.request_verification(problem_id=p,claim_id=c,artifact_id=a,target_declaration="sample",**who)["job_id"]
    # Add the post-migration order record to the synthetic, unmigrated fixture.
    from math_hub import v4_order
    with hub.db.write_tx() as c:
        row=c.execute("select * from verification_jobs where job_id=?",(job,)).fetchone()
        b=dict(contract_rev=1,purpose="EXPLORATION",job_digest=v4_order.digest(row))
        c.execute("update events set payload_json=json_set(payload_json,'$.v4_binding',json(?)) where entity_id=?",(json.dumps(b),job))
    key=Key.generate()
    f=v.private_key_path(hub.db)
    f.parent.mkdir(exist_ok=True)
    f.write_bytes(key.private_bytes_raw())
    v.public_key_path(hub.db).write_bytes(key.public_key().public_bytes_raw())
    if wait:
        with hub.db.write_tx() as c:
            h=[dict(resource_kind="ADMISSION_WAIT",admission_waits=1,memory_mb=8192,next_memory_mb=8192)]
            c.execute("INSERT INTO verification_retry_state VALUES (?,0,?,?)",(job,"2020-01-01",json.dumps(h)))
    return v.TrustedLeanVerifier(hub.db,secret=b"test"),job

def fake(key,req,mode="ok"):
    r=dict(tag=fn.TAG,request=fn.digest(req),axioms=["propext"],version=f"Lean (version {profile.LEAN_VERSION}, commit {profile.LEAN_COMMIT}, Release) profile-sha256="+fn.PROFILE_SHA256)
    if mode in ("request","version","tag"):r[mode]="invalid"
    if mode=="extra":r["claim_id"]="bad"
    if mode=="native":r["axioms"]=["native_native"]
    if mode=="sorry":r["axioms"]=["sorryAx"]
    if mode=="dupe":r["axioms"]=["propext","propext"]
    if mode=="incorrect":r["axioms"]=["other"]
    if mode=="otherkey":key=Key.generate()
    e=fn.encoded(dict(receipt=r,signature=key.sign(fn.encoded(r)).hex()))
    if mode=="lost":raise TimeoutError
    if mode=="long":return e+b" "*9000
    if mode=="torn":return e[:-2]
    if mode=="tamper":return e.replace(b"propext",b"other")
    return e

import types
from pathlib import Path
from math_hub import formal_route as route, v4_order
from math_hub.draft_ledger import DispatchLog
def configure(w,j,tmp_path,monkeypatch,key,mode="active",boot="current",runner="a"*64):
    monkeypatch.setenv('ANOTHER_FORMAL_HOST', 'example.invalid')
    monkeypatch.setattr(Path,'home',classmethod(lambda cls:tmp_path))
    profile=tmp_path/'.ssh/AnotherFormal'
    profile.mkdir(parents=True)
    scope=DispatchLog.operator_dir(w.db.db_path)
    scope.mkdir(parents=True)
    log=DispatchLog(scope)
    with log.open() as c,c:c.execute("CREATE TABLE hints(actor,aid,state)")
    with w.db.read_tx() as c:actor=c.execute('select requested_by from verification_jobs where job_id=?',(j,)).fetchone()[0]
    (scope/'policy.json').write_bytes(fn.encoded(dict(actors=[actor],private_boot=boot)))
    for name in ('identity','known_hosts'):(profile/name).touch()
    cfg=dict(operation='submitted-lean-verification',db=scope.name,mode=mode,actors=[actor],public=key.hex(),runner=runner,boot=boot)
    (profile/'owner.json').write_bytes(fn.encoded(cfg))
    return profile,scope,cfg,log


from concurrent.futures import ThreadPoolExecutor

def advance_to_wait(w, job, index, monkeypatch, cause='CPU_OR_WALL_LIMIT'):
    """Generate retry state via the real state machine; only local Lean is simulated."""
    budgets = v._verification_budgets(w.timeout_sec)
    assert budgets == [120, 300, 600]
    timeouts = [v.LeanRunResult(124,'','','test',timed_out=True,resource_kind=cause)
                for _ in range(index)]
    wait = v.LeanRunResult(127,'','','test',unavailable=True,resource_kind='ADMISSION_WAIT')
    with monkeypatch.context() as m:
        mock = Mock(side_effect=timeouts+[wait])
        m.setattr(v,'_lean_runner_once',mock)
        for i in range(index+1):
            result = w.process_next_job(resource_filter='normal')
            assert result['job_id']==job and result['verdict']=='RETRY_QUEUED',result
            assert mock.call_args.args[2]==budgets[i]
            assert result['next_memory_mb']==8192
            assert result['reason']==('RESOURCE_TIMEOUT' if i<index else 'RESOURCE_ADMISSION')
    with w.db.write_tx() as c:
        r = c.execute('SELECT * FROM verification_retry_state WHERE job_id=?',(job,)).fetchone()
        assert r['next_attempt']==index
        h = json.loads(r['diagnostics_json'])
        assert h[-1]['budget_seconds']==budgets[index]
        # Only fast-forward the synthetic admission backoff.
        c.execute("UPDATE verification_retry_state SET ready_at='2020-01-01' WHERE job_id=?",(job,))
    return h


def run_slot(w, pool, node):
    return w.process_next_job(resource_filter='normal',formal_node_endpoint=node,node_pool=pool)


@pytest.mark.parametrize('index',[0,1,2])
@pytest.mark.parametrize('case',['success','negative','wrong_budget','refuse','loss','revoked','wrong_index','wrong_history','corrupt'])
def test_transport(hub,index,case,monkeypatch,tmp_path):
    w,j = create(hub,index%2,wait=False)
    hist=advance_to_wait(w,j,index,monkeypatch,'HEARTBEAT_LIMIT' if index==1 else 'CPU_OR_WALL_LIMIT')
    k=Key.generate()
    f,_,_,_=configure(w,j,tmp_path,monkeypatch,k.public_key().public_bytes_raw())
    sent=[]
    target=[120,300,600][index]
    def send(_,packet,budget,host):
        assert host == "example.invalid"
        payload=json.loads(packet)
        assert budget==payload['timeout']==target and payload['memory_mb']==8192
        sent.append(packet)
        with w.db.read_tx() as c:
            r=c.execute('select * from verification_retry_state').fetchone()
            assert r['ready_at']==fn.HELD and r['next_attempt']==index
            assert json.loads(r['diagnostics_json'])[:-1]==hist
        if case=='revoked':(f/'STOP').touch()
        if case=='wrong_budget':
            payload['timeout']=600 if target!=600 else 120
            return fake(k,fn.encoded(payload))
        if case in ('wrong_index','wrong_history'):
            with w.db.write_tx() as c:
                if case=='wrong_index':c.execute('update verification_retry_state set next_attempt=(next_attempt+1)%3')
                else:c.execute("update verification_retry_state set diagnostics_json=json_set(diagnostics_json,'$[0].budget_seconds',25)")
        if case in ('refuse','negative'):
            info={'finished':'LOCAL_ONLY','reason':'CPU_OR_WALL_LIMIT'} if case=='refuse' else dict(finished="CANDIDATE_ERROR",line=3,column=7,version=json.loads(fake(k,packet))['receipt']['version'])
            body=dict(tag=fn.TAG,request=fn.digest(packet),**info)
            return fn.encoded(dict(receipt=body,signature=k.sign(fn.encoded(body)).hex()))
        return fake(k,packet,{'loss':'lost','corrupt':'tamper'}.get(case,'ok'))
    monkeypatch.setattr(route,'_send',send)
    monkeypatch.setattr(route,'_idle',lambda _:True)
    local=Mock(side_effect=AssertionError("unexpected local execution"))
    monkeypatch.setattr(v,'_lean_runner_once',local)
    with ThreadPoolExecutor(2) as pool:
        slot=route.Slot(pool,w,lambda:False)
        assert slot.advance() is None and slot.future is not None
        slot.future.result(12)
        result=slot.advance()
        expected={'success':'FORMAL_VERIFIED','negative':'FAILED','refuse':'LOCAL_ONLY'}.get(case,'NODE_HOLD')
        assert result['verdict']==expected and result['job_id']==j
        assert slot.advance() is None and slot.future is None
    assert len(sent)==1 and not local.called
    with w.db.read_tx() as c:
        rows=c.execute('select * from verification_evidence').fetchall()
        r=c.execute('select * from verification_retry_state').fetchone()
        if case in ('negative','success'):
            assert len(rows)==1 and r is None
            assert rows[0]['policy_version']==4 and rows[0]['verdict']==expected
            assert v.verify_ed25519(v.public_key_path(w.db),dict(rows[0]))
        else:
            assert not rows and (r['ready_at']==fn.HELD)==(case!='refuse')
            if case=='refuse':
                assert r['next_attempt']==index and json.loads(r['diagnostics_json'])[-1]['node_reason']=='CPU_OR_WALL_LIMIT'
    if case=='refuse':
        local.side_effect=None
        local.return_value=v.LeanRunResult(0,"'sample' does not depend on any axioms","","test")
        assert w.process_next_job(resource_filter='normal')['verdict']=='FORMAL_VERIFIED'
        assert local.call_count==1 and local.call_args.args[2]==target and len(sent)==1
    if expected=='NODE_HOLD':
        assert w.process_next_job(resource_filter='normal') is None and not local.called


@pytest.mark.parametrize("case",['wrong','missing','late','index','local','replay','large','pre_send','pre_claim','negative_index','stopped','unapproved','automatic','nonstandard','other_stage'])
def test_selection(hub,monkeypatch,case):
    w,j=create(hub,1,wait=False)
    h=advance_to_wait(w,j,1,monkeypatch)
    key=Key.generate()
    send=Mock(side_effect=AssertionError('not eligible'))
    node=fn.Endpoint(key.public_key().public_bytes_raw(),'test','runner',lambda *_:case!='unapproved',send,lambda:True)
    if case=='nonstandard':w.timeout_sec=119
    if case=='large':h[-1].update(memory_mb=12288,next_memory_mb=12288)
    if case=='local':h[0]['local_only']='old'
    if case=='replay':h[0]['node_request']='old'
    if case=='wrong':h[-1]['budget_seconds']=600
    if case=='missing':del h[-1]['budget_seconds']
    if case=='other_stage':h[-1]['resource_kind']='MEMORY_LIMIT'
    with w.db.write_tx() as c:
        c.execute("update verification_retry_state set diagnostics_json=?",(json.dumps(h),))
        if case=='automatic':c.execute("update events set payload_json=json_set(payload_json,'$.automatic',1) where entity_id=?",(j,))
        if case=='late':c.execute("update verification_retry_state set ready_at='2099-01-01'")
        if case=='index':c.execute("update verification_retry_state set next_attempt=3")
        if case=='negative_index':c.execute("update verification_retry_state set next_attempt=-1")
    def change():
        with w.db.write_tx() as c:c.execute("update verification_retry_state set next_attempt=2")
    if case=='pre_send':
        original=fn.packet
        def wrap(*a):
            change()
            return original(*a)
        monkeypatch.setattr(fn,'packet',wrap)
    if case=='pre_claim':
        original=fn.candidate
        def wrap(*a):
            result=original(*a)
            assert result
            change()
            return result
        monkeypatch.setattr(fn,'candidate',wrap)
    with ThreadPoolExecutor(1) as pool:
        res=w.process_next_job(resource_filter='normal',formal_node_endpoint=node,node_pool=pool,stop_requested=lambda:case=='stopped')
        if case=='pre_send':assert res.result(10)['verdict']=='NOT_SENT'
        else:assert res is None
    assert not send.called
    with w.db.read_tx() as c:
        assert c.execute('select status from verification_jobs').fetchone()[0]=='QUEUED'
        assert not c.execute('select * from verification_evidence').fetchall()
        if case in ('pre_send','pre_claim'):assert c.execute("select next_attempt from verification_retry_state").fetchone()[0]==2

@pytest.mark.parametrize("host", ["", "-bad", "a b", "user@example.invalid"])
def test_closed_by_default(hub, tmp_path, monkeypatch, host):
    w, j = create(hub)
    configure(w, j, tmp_path, monkeypatch, Key.generate().public_key().public_bytes_raw())
    monkeypatch.setenv("ANOTHER_FORMAL_HOST", host)
    assert route.endpoint(w.db, lambda: False) is None
