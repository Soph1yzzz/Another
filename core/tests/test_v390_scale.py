"""Staged scale-up: exact dependency priority, advisory cache, real flock leases."""
import os,sys,subprocess,json
from pathlib import Path
import pytest
from math_hub import verifier as v, finalization as f, research_cycle as r, archive_cache as ac
from test_v38_scheduling import hub,archive,as_,assign
from test_v384 import make_job


def add_job(hub,p,title,dependencies=None):
    c=hub.propose_claim(problem_id=p,title=title,statement='True',formal_statement='theorem t : True',math_result_kind='PROOF_CANDIDATE',dependencies=dependencies,**as_(0))['claim_id']
    a=hub.commit_result(problem_id=p,claim_id=c,kind='lean_proof',title=title,content='theorem t : True := trivial',**as_(0))['artifact_id']
    return c,a,hub.request_verification(problem_id=p,claim_id=c,artifact_id=a,target_declaration='t',**as_(0))['job_id']


@pytest.mark.parametrize('aged',[False,True])
def test_dependency_priority_and_fairness(hub,monkeypatch,aged):
    _,old=make_job(hub)
    p=hub.read_verification(job_id=old)['job']['problem_id']
    dep,_,blocker=add_job(hub,p,'blocker')
    add_job(hub,p,'dependent',[dep])
    if aged:
        with hub.db.write_tx() as c: c.execute("UPDATE verification_jobs SET created_at='2000-01-01T00:00:00+00:00' WHERE job_id=?",(old,))
    monkeypatch.setattr(v,'_lean_runner_once',lambda *a,**k:v.LeanRunResult(1,'','test failure','test'))
    result=v.TrustedLeanVerifier(hub.db,secret=b'test').process_next_job()
    assert result['job_id']==(old if aged else blocker)


def test_incremental_advisory_cache_and_cross_problem_invalidation(hub,monkeypatch):
    p,aid,_=archive(hub,1)
    peer,other,_=archive(hub,2)
    with hub.db.read_tx() as conn:
        dep=conn.execute('SELECT claim_id FROM research_archives WHERE archive_id=?',(other,)).fetchone()[0]
    claim,artifact,_=add_job(hub,p,'formal',[dep+'@1'])
    target=f.get_finalization_target(hub,aid)
    f.submit_formalization(hub,archive_id=aid,expected_target_hash=target['target_hash'],formal_claim_id=claim,formal_artifact_id=artifact,expected_formal_hash=r.get_lane_target(hub,claim,artifact)['target_hash'],**as_(0))
    called=[]
    real=f._archive_status
    def counted(*a,**kw):
        called.append(a[2]); return real(*a,**kw)
    monkeypatch.setattr(f,'_archive_status',counted)
    with hub.db.write_tx() as conn:
        first=ac.advisory_status(hub,conn,aid)
        assert ac.advisory_status(hub,conn,aid)==first
        ac.advisory_status(hub,conn,other)
    assert called==[aid,other]
    with hub.db.write_tx() as conn:
        conn.execute("UPDATE claims SET content_hash='changed' WHERE claim_id=?",(dep,))
        assert not conn.execute('SELECT 1 FROM archive_status_cache WHERE archive_id=?',(aid,)).fetchone()
        ac.advisory_status(hub,conn,aid)
    assert called[-1]==aid
    # Authoritative paths never consume cached content.
    with hub.db.write_tx() as conn:
        conn.execute("UPDATE archive_status_cache SET payload_json='{\"status\":\"FORMALLY_CERTIFIED\"}' WHERE archive_id=?",(aid,))
    assert f.get_finalization_target(hub,aid)['status']!='FORMALLY_CERTIFIED'


def test_running_dependency_blocks_only_exact_downstream(hub,monkeypatch):
    from math_hub.db import utc_now
    _,other=make_job(hub)
    p=hub.read_verification(job_id=other)['job']['problem_id']
    dep,_,blocker=add_job(hub,p,'blocker')
    _,_,child=add_job(hub,p,'child',[dep])
    with hub.db.write_tx() as c:
        assert c.execute("SELECT claim_id FROM verification_job_dependencies WHERE job_id=?",(child,)).fetchone()[0]==dep
        c.execute("UPDATE verification_jobs SET status='RUNNING',started_at=? WHERE job_id=?",(utc_now(),blocker))
        c.execute("UPDATE verification_jobs SET created_at='2000-01-01T00:00:00+00:00' WHERE job_id=?",(child,))
    monkeypatch.setattr(v,'_lean_runner_once',lambda *a,**k:v.LeanRunResult(1,'','test failure','test'))
    worker=v.TrustedLeanVerifier(hub.db,secret=b'test')
    assert worker.process_next_job()['job_id']==other
    assert worker.process_next_job() is None
    with hub.db.write_tx() as c:
        assert c.execute("SELECT status FROM verification_jobs WHERE job_id=?",(child,)).fetchone()[0]=='QUEUED'
        c.execute("UPDATE verification_jobs SET status='DONE',finished_at=? WHERE job_id=?",(utc_now(),blocker))
    assert worker.process_next_job()['job_id']==child
    with hub.db.read_tx() as c:
        assert c.execute("SELECT count(*) FROM verification_job_dependencies").fetchone()[0]==0


def test_batched_advisory_scan_1000_cached_rows(hub):
    from math_hub.db import utc_now
    _,aid,_=archive(hub,1)
    with hub.db.write_tx() as c:
        original=ac.advisory_status(hub,c,aid)
        key=ac.policy_key(hub)
        c.executemany("""INSERT INTO research_archives
            SELECT ?,problem_id,claim_id,artifact_id,?,status,snapshot_json,review_id,actor_id,created_at
            FROM research_archives WHERE archive_id=?""",
            [(f'synthetic-{i:04}',f'hash-{i:04}',aid) for i in range(999)])
        # These are intentionally synthetic advisory rows, not proofs.
        # Populate the same complete dependency and integrity records that
        # production cache publication now requires.
        source=c.execute("SELECT claim_id FROM research_archives WHERE archive_id=?",(aid,)).fetchone()[0]
        claims,deps=ac.dependency_closure(c,source)
        ac._publish(c,[(f'synthetic-{i:04}',key,utc_now(),json.dumps({**original,'archive_id':f'synthetic-{i:04}','target_hash':f'hash-{i:04}'}),tuple(sorted(deps)),tuple(sorted(claims))) for i in range(999)])
        # Synthetic archive inserts correctly invalidate the original summary.
        ac.advisory_status(hub,c,aid,key=key)
        queries=[]
        c.set_trace_callback(queries.append)
        found=list(ac.advisory_scan(hub,c,key=key))
        c.set_trace_callback(None)
        assert len(found)==1000
        assert len({a['archive_id'] for a in found})==1000
        assert len(queries)<=20


def test_dependency_index_legacy_backfill_and_exact_update(hub):
    from math_hub.verification_queue import install
    _,first=make_job(hub)
    p=hub.read_verification(job_id=first)['job']['problem_id']
    dep,_,_=add_job(hub,p,'blocker')
    _,_,child=add_job(hub,p,'child',[dep])
    with hub.db.write_tx() as c:
        expected=tuple(c.execute('SELECT claim_id,version,claim_hash FROM verification_job_dependencies WHERE job_id=?',(child,)).fetchone())
        c.execute('DROP TRIGGER verification_dep_insert')
        c.execute('DROP TRIGGER verification_dep_update')
        c.execute('DROP TRIGGER verification_dep_delete')
        c.execute('DROP TABLE verification_job_dependencies')
        install(c)
        assert tuple(c.execute('SELECT claim_id,version,claim_hash FROM verification_job_dependencies WHERE job_id=?',(child,)).fetchone())==expected
        snapshot={dep:{'version':expected[1]+1,'hash':'changed'}}
        c.execute('UPDATE verification_jobs SET dependencies_snapshot_json=? WHERE job_id=?',(json.dumps(snapshot),child))
        assert tuple(c.execute('SELECT claim_id,version,claim_hash FROM verification_job_dependencies WHERE job_id=?',(child,)).fetchone())==(dep,expected[1]+1,'changed')
        c.execute("UPDATE verification_jobs SET status='STALE' WHERE job_id=?",(child,))
        assert not c.execute('SELECT 1 FROM verification_job_dependencies WHERE job_id=?',(child,)).fetchone()
        c.execute("UPDATE verification_jobs SET status='QUEUED' WHERE job_id=?",(child,))
        assert c.execute('SELECT 1 FROM verification_job_dependencies WHERE job_id=?',(child,)).fetchone()
    import sqlite3
    with sqlite3.connect(hub.db.db_path) as c:
        c.execute('PRAGMA foreign_keys=OFF')
        c.execute('DELETE FROM verification_jobs WHERE job_id=?',(child,))
        assert not c.execute('SELECT 1 FROM verification_job_dependencies WHERE job_id=?',(child,)).fetchone()


@pytest.mark.parametrize('audit,missing',[(True,'attempts'),(False,'excluded_auditors'),(False,'lane_review')])
def test_corrupted_advisory_summary_is_cache_miss(hub,monkeypatch,audit,missing):
    _,aid,_=archive(hub,1,audit=audit)
    monkeypatch.setenv('MATH_HUB_TEAM_MODE','1')
    with hub.db.write_tx() as c:
        original=ac.advisory_status(hub,c,aid)
        corrupt=dict(original)
        del corrupt[missing]
        c.execute('UPDATE archive_status_cache SET payload_json=? WHERE archive_id=?',(json.dumps(corrupt),aid))
        assert ac.advisory_status(hub,c,aid)==original
        c.execute('UPDATE archive_status_cache SET payload_json=? WHERE archive_id=?',(json.dumps(corrupt),aid))
    result=assign(hub,2 if not audit else 0)
    assert result and result['archive_id']==aid


def test_linux_reservation_capacity_and_crash_lifetime():
    helper=Path(__file__).resolve().parents[1]/'src'/'math_hub'
    if os.name=='nt':
        cmd=['wsl','-d','Ubuntu','--exec','python3']
        helper='/mnt/'+str(helper)[0].lower()+str(helper)[2:].replace('\\','/')
    else: cmd=[sys.executable]
    code='''import os,sys,tempfile,subprocess,fcntl,time
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from resource_reservations import reserve,reserve_maintenance
from isolated_lean import verified_snapshot
import isolated_lean as m
from unittest.mock import patch
from types import SimpleNamespace
mount=Path('/opt/another-verifier')/m.PROFILE_SHA256
for opts in ('ro,nodev','ro,nosuid'):
    info=f'1 0 7:0 / {mount} {opts} - squashfs /dev/loop0 ro'
    with patch.object(Path,'exists',return_value=True), patch.object(Path,'resolve',lambda p:p), patch.object(Path,'stat',return_value=SimpleNamespace(st_uid=0,st_mode=0o755)), patch.object(Path,'read_text',return_value=info):
        try: verified_snapshot(mount)
        except RuntimeError as e: assert 'read-only SquashFS' in str(e)
        else: raise AssertionError('missing mount flag accepted')
with tempfile.TemporaryDirectory() as tmp:
    p=Path(tmp)
    # Actual fadvise on disposable data must leave proof bytes/digests intact.
    target=p/'sample'
    target.write_bytes(b'proof'*1024)
    before=m.digest(target)
    assert m.digest(target,discard_cache=True)==before
    assert target.read_bytes()==b'proof'*1024
    with patch.object(m,'linux_cache_mb',return_value=2048), patch.object(m,'reserve_maintenance',return_value=None):
        assert m.reclaim_profile_cache(p)['status']=='SKIPPED_BUSY'
    with patch.object(m,'linux_cache_mb',return_value=None):
        assert m.reclaim_profile_cache(p)['status']=='SKIPPED_LOW_OR_UNKNOWN_CACHE'
    assert verified_snapshot(p/'absent') is None
    try: verified_snapshot(p)
    except RuntimeError: pass
    else: raise AssertionError('non-mounted snapshot accepted')
    high=lambda:20000
    # Maintenance must not require a Lean-sized RAM budget.
    assert reserve(p,4096,1,lambda:3072) is None
    slots=reserve_maintenance(p)
    assert slots is not None and reserve(p,4096,2,high) is None
    for fd in slots: os.close(fd)
    import hashlib,json
    library=p/'library'; library.mkdir()
    (library/'sample').write_bytes(b'proof')
    manifest=json.dumps({'roots':{'library':{'sample':['file',5,'unused']}}}).encode()
    with patch.object(m,'linux_cache_mb',return_value=2048), patch.object(m,'linux_available_mb',return_value=3072), patch.object(m,'PROFILE_SHA256',hashlib.sha256(manifest).hexdigest()), patch.object(Path,'read_bytes',return_value=manifest), patch.object(m,'verified_snapshot',return_value=None):
        busy=reserve(p,4096,2,high)
        assert m.reclaim_profile_cache(p)['status']=='SKIPPED_BUSY'
        os.close(busy)
        assert m.reclaim_profile_cache(p)['status']=='ADVISED'
        assert m.reclaim_profile_cache(p)['status']=='SKIPPED_COOLDOWN'
    # Timestamp is shared by a separate process, not only Python globals.
    child=subprocess.run([sys.executable,'-c',
      "import sys,os; sys.path.insert(0,sys.argv[1]); from resource_reservations import reserve_maintenance,begin_cache_advice; slots=reserve_maintenance(sys.argv[2]); assert slots is not None; assert not begin_cache_advice(sys.argv[2]); [os.close(fd) for fd in slots]",sys.argv[1],str(p)],check=True,timeout=5)
    coordinator=p/'.another-verifier-reservation-coordinator.lock'
    holder=subprocess.Popen([sys.executable,'-c',
        "import os,fcntl,sys,time; f=os.open(sys.argv[1],os.O_CREAT|os.O_RDWR,0o600); fcntl.flock(f,fcntl.LOCK_EX); print('held',flush=True); time.sleep(0.12)",
        str(coordinator)],stdout=subprocess.PIPE,text=True)
    assert holder.stdout.readline().strip()=='held'
    lease=reserve(p,4096,2,high)
    holder.wait(timeout=5)
    assert lease is not None
    os.close(lease)
    a=reserve(p,4096,2,high)
    assert a is not None and reserve(p,8192,2,lambda:10000) is None
    b=reserve(p,4096,2,high)
    assert b is not None and reserve(p,4096,2,high) is None
    os.close(b)
    child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(3)'],pass_fds=(a,))
    os.close(a)
    assert reserve(p,4096,1,high) is None
    child.terminate(); child.wait(timeout=5)
    serial=reserve(p,4096,1,high)
    assert serial is not None and reserve(p,4096,2,high) is None
    os.close(serial)
    assert reserve(p,12288,2,lambda:10000) is None
'''
    subprocess.run(cmd+['-c',code,str(helper)],check=True,timeout=30)
