"""Adaptive resource admission, persistent tiers and bounded telemetry."""
from pathlib import Path
import os,sys,subprocess
import pytest
from math_hub import verifier as v, another
from math_hub.memory_budget import windows_admission,linux_admission,validate_memory_tier,linux_available_mb
from test_v38_scheduling import hub,as_
from test_v384 import make_job

def test_admission_reserves_host_and_guest():
    assert windows_admission(4096,2048)
    assert not windows_admission(8192,6143)
    assert windows_admission(8192,6144)
    assert not windows_admission(12288,10239)
    assert linux_admission(12288,13312)
    assert not linux_admission(12288,13311)
    assert not linux_admission(4096,None)
    assert validate_memory_tier(16384)==16384
    for value in (True,0,32768,4096.0):
        with pytest.raises(ValueError): validate_memory_tier(value)


def test_cache_pressure_and_host_admission_remains_authoritative(monkeypatch):
    from math_hub.memory_budget import cache_pressure
    assert cache_pressure(4096,2500)
    assert cache_pressure(12288,8000)
    assert cache_pressure(4096,10000,2)
    assert not cache_pressure(4096,8000)
    assert not cache_pressure(4096,None)
    monkeypatch.setenv('MATH_HUB_WSL_CACHE_ADVICE','1')
    monkeypatch.setattr(v,'_detect_backend',lambda:'wsl')
    monkeypatch.setattr(v,'windows_available_mb',lambda:1000)
    monkeypatch.setattr(v,'_wsl_cache_advice',lambda cmd,before:{'stage':'wsl_cache_advice','status':'ADVISED'})
    monkeypatch.setattr(v.subprocess,'run',lambda *a,**kw:pytest.fail('admission bypassed'))
    result=v._lean_runner_once('theorem t : True := trivial','t',formal_statement='theorem t : True')
    assert result.resource_kind=='ADMISSION_WAIT'
    assert result.diagnostics[0]['stage']=='wsl_cache_advice'


def test_cache_advice_preserved_on_sandbox_failure(monkeypatch):
    monkeypatch.setenv('MATH_HUB_WSL_CACHE_ADVICE','1')
    monkeypatch.setenv('MATH_HUB_VERIFIER_PARALLEL','1')
    monkeypatch.setattr(v,'_detect_backend',lambda:'wsl')
    monkeypatch.setattr(v,'windows_available_mb',lambda:2500)
    monkeypatch.setattr(v,'_wsl_cache_advice',lambda cmd,before:{'stage':'wsl_cache_advice','status':'ADVISED'})
    monkeypatch.setattr(v.subprocess,'run',lambda *a,**kw:subprocess.CompletedProcess([],1,'','failure'))
    result=v._lean_runner_once('theorem t : True := trivial','t',formal_statement='theorem t : True')
    assert result.unavailable and [d['stage'] for d in result.diagnostics]==['wsl_cache_advice','sandbox']


def test_cache_advice_busy_short_cooldown(monkeypatch):
    import json
    now=[1000]
    monkeypatch.setattr(v.time,'monotonic',lambda:now[0])
    monkeypatch.setattr(v,'_last_cache_advice',-float('inf'))
    monkeypatch.setattr(v,'_cache_advice_delay',10)
    monkeypatch.setattr(v,'windows_available_mb',lambda:2500)
    calls=[]
    def run(*a,**kw):
        calls.append(1)
        return subprocess.CompletedProcess([],0,json.dumps({'status':'SKIPPED_BUSY' if len(calls)==1 else 'ADVISED'}),'')
    monkeypatch.setattr(v.subprocess,'run',run)
    assert v._wsl_cache_advice([],2500)['status']=='SKIPPED_BUSY'
    now[0]+=5
    assert v._wsl_cache_advice([],2500)['status']=='SKIPPED_COOLDOWN'
    now[0]+=6
    assert v._wsl_cache_advice([],2500)['status']=='ADVISED'
    now[0]+=11
    assert v._wsl_cache_advice([],2500)['status']=='SKIPPED_COOLDOWN'

@pytest.mark.parametrize("failure",["/proc/meminfo","/proc/self/cgroup","memory.max","memory.current"])
def test_linux_admission_unreadable_memory_fails_closed(monkeypatch,failure):
    def read(path,*args,**kwargs):
        name=path.as_posix()
        if name.endswith(failure): raise PermissionError("restricted")
        if name.endswith("/proc/meminfo"): return "MemAvailable: 16777216 kB\n"
        if name.endswith("/proc/self/cgroup"): return "0::/test\n"
        if name.endswith("memory.max"): return str(8*1024**3)
        if name.endswith("memory.current"): return str(1*1024**3)
        raise AssertionError(name)
    monkeypatch.setattr(Path,"read_text",read)
    assert linux_available_mb() is None
    assert not linux_admission(4096,linux_available_mb())

def test_linux_cgroup_finite_limit_requires_current(monkeypatch):
    def read(path,*args,**kwargs):
        name=path.as_posix()
        if name.endswith("/proc/meminfo"): return "MemAvailable: 16777216 kB\n"
        if name.endswith("/proc/self/cgroup"): return "0::/test\n"
        if name.endswith("memory.max"): return str(8*1024**3)
        raise FileNotFoundError(name)
    monkeypatch.setattr(Path,"read_text",read)
    assert linux_available_mb() is None

def test_memory_escalation_persists_and_respects_time_budget(hub,monkeypatch):
    c,j=make_job(hub)
    calls=[]
    def run(source,target,budget,formal,**kwargs):
        memory=kwargs.get("memory_mb",4096)
        calls.append((source,target,budget,formal,memory))
        if memory<12288:
            return v.LeanRunResult(137,"","memory","test",unavailable=True,resource_kind="MEMORY_LIMIT")
        return v.LeanRunResult(0,"'t' does not depend on any axioms","","test")
    monkeypatch.setattr(v,"_lean_runner_once",run)
    for expected in (8192,12288):
        result=v.TrustedLeanVerifier(hub.db,secret=b"test").process_next_job()
        assert result["verdict"]=="RETRY_QUEUED" and result["next_memory_mb"]==expected
        assert result["next_budget_seconds"]==120
        state=hub.read_verification(job_id=j)["retry_state"]
        assert state["next_memory_mb"]==expected
        assert not hub.read_verification(job_id=j)["evidence"]
    assert v.TrustedLeanVerifier(hub.db,secret=b"test").process_next_job()["verdict"]=="FORMAL_VERIFIED"
    assert [x[-1] for x in calls]==[4096,8192,12288]
    assert len(set(x[:-1] for x in calls))==1

def test_admission_does_not_consume_memory_tier_and_is_bounded(hub,monkeypatch):
    c,j=make_job(hub)
    monkeypatch.setattr(v,"MAX_ADMISSION_WAITS",3)
    calls=[]
    def run(*args,**kwargs):
        calls.append(kwargs.get("memory_mb",4096))
        if len(calls)==1: return v.LeanRunResult(137,"","memory","test",unavailable=True,resource_kind="MEMORY_LIMIT")
        return v.LeanRunResult(127,"","busy","test",unavailable=True,resource_kind="ADMISSION_WAIT")
    monkeypatch.setattr(v,"_lean_runner_once",run)
    w=v.TrustedLeanVerifier(hub.db,secret=b"test")
    assert w.process_next_job()["next_memory_mb"]==8192
    for n in (1,2):
        out=w.process_next_job()
        assert out["reason"]=="RESOURCE_ADMISSION" and out["next_memory_mb"]==8192
        assert w.process_next_job() is None
        snapshot=hub.read_verification(job_id=j)["retry_state"]
        assert snapshot["admission_waits"]==n
        assert another.get_research_health(hub)["verification_queue"]["admission_waiting_count"]==1
        with hub.db.write_tx() as conn: conn.execute("UPDATE verification_retry_state SET ready_at='2000-01-01T00:00:00+00:00'")
    assert w.process_next_job()["verdict"]=="UNVERIFIABLE"
    assert calls==[4096,8192,8192,8192] and w.process_next_job() is None

def test_exhausted_memory_cap(hub,monkeypatch):
    _,j=make_job(hub)
    monkeypatch.setattr(v,"_lean_runner_once",lambda *a,**k:v.LeanRunResult(137,"","memory","test",unavailable=True,resource_kind="MEMORY_LIMIT"))
    w=v.TrustedLeanVerifier(hub.db,secret=b"test")
    assert w.process_next_job()["next_memory_mb"]==8192
    assert w.process_next_job()["next_memory_mb"]==12288
    assert w.process_next_job()["verdict"]=="UNVERIFIABLE"
    assert w.process_next_job() is None

def test_guard_slot_and_output_limit():
    helper=Path(__file__).resolve().parents[1]/"src"/"math_hub"
    if os.name=="nt":
        cmd=["wsl","-d","Ubuntu","--exec","python3"]
        helper="/mnt/"+str(helper)[0].lower()+str(helper)[2:].replace("\\","/")
    else: cmd=[sys.executable]
    script="""import os,sys,tempfile
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import isolated_lean as m
from isolated_lean import acquire_verifier_slot,run_with_rss_guard,resource_kind
with tempfile.TemporaryDirectory() as tmp:
    p=Path(tmp)
    slot=acquire_verifier_slot(p)
    assert slot is not None and acquire_verifier_slot(p) is None
    os.close(slot)
    slot=acquire_verifier_slot(p)
    assert slot is not None
    os.close(slot)
    result,metric=run_with_rss_guard([sys.executable,'-c','print("x"*5000000)'],p,4096)
    assert result.returncode!=0 and metric['output_limit_exceeded']
    assert len(result.stdout)<4200000
    assert resource_kind(result,metric)=='OUTPUT_LIMIT'
    assert resource_kind(result,{**metric,'rss_limit_exceeded':True})=='OUTPUT_LIMIT'
    # A child launched by a non-main thread must count toward the process RSS.
    import threading,time,subprocess
    from queue import Queue
    q=Queue()
    stop=threading.Event()
    def launch():
        proc=subprocess.Popen([sys.executable,'-c','import time; a=bytearray(16*1024*1024); time.sleep(20)'])
        q.put(proc)
        try: stop.wait(10)
        finally: proc.terminate(); proc.wait(timeout=5)
    thread=threading.Thread(target=launch)
    old_rss=m.process_tree_rss_kib(os.getpid())
    thread.start()
    try:
        proc=q.get(timeout=5)
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            if m.process_tree_rss_kib(os.getpid())>=old_rss+12*1024: break
            time.sleep(0.05)
        else: raise AssertionError('non-main thread child RSS was not counted')
    finally:
        stop.set(); thread.join(timeout=6)
    m.process_tree_rss_kib=lambda _:(8192+1024)*1024
    result,metric=run_with_rss_guard([sys.executable,'-c','import time; time.sleep(5)'],p,8192)
    assert result.returncode!=0 and metric['rss_limit_exceeded']
    assert resource_kind(result,metric)=='MEMORY_LIMIT'
    # Verify actual CLI construction without allocating 12 GiB.
    m.isolate=lambda *a:None
    captured=[]
    m.os.execve=lambda executable,args,env:captured.append(args)
    old=os.getcwd()
    try:
        for memory in (4096,8192,12288,16384):
            m.child(p,p,'candidate',120,[],memory_mb=memory)
            assert '--memory='+str(memory) in captured[-1] and '--trust=0' in captured[-1]
    finally: os.chdir(old)
"""
    subprocess.run(cmd+["-c",script,str(helper)],check=True,timeout=30)

def test_read_verification_pagination(hub,monkeypatch):
    c,j=make_job(hub)
    for args in ({"limit":0},{"limit":True},{"offset":-1},{"offset":False}):
        with pytest.raises(ValueError): hub.read_verification(job_id=j,**args)
    with pytest.raises(ValueError): hub.read_verification(job_id=j,claim_id=c)
    assert hub.read_verification(claim_id=c,limit=1)["evidence_count"]==0
    monkeypatch.setattr(v,"_lean_runner_once",lambda *a,**k:v.LeanRunResult(1,"","error: rejected","test"))
    w=v.TrustedLeanVerifier(hub.db,secret=b"test")
    original=hub.read_verification(job_id=j)["job"]
    assert w.process_next_job()["verdict"]=="FAILED"
    for _ in range(2):
        hub.request_verification(problem_id=original["problem_id"],claim_id=c,artifact_id=original["artifact_id"],target_declaration="t",**as_(0))
        assert w.process_next_job()["verdict"]=="FAILED"
    ids=[]
    for offset in range(3):
        page=hub.read_verification(claim_id=c,limit=1,offset=offset)
        assert page["evidence_count"]==3
        ids.append(page["evidence"][0]["evidence_id"])
        assert page["next_offset"]==(offset+1 if offset<2 else None)
    assert len(set(ids))==3
