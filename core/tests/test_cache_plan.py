"""Cache advice is advisory. No change to proof qualification or admission."""
from pathlib import Path
from itertools import product
import hashlib
import json
import subprocess
import importlib
import pytest
from math_hub import verifier as v
from math_hub import memory_budget as budget


def test_every_admission_boundary_unchanged():
    for tier in (*budget.MEMORY_TIERS,16384):
        for ram in (None,*range(0,18000)):
            allowed = ram is not None and ram>=2048+max(0,tier-4096)
            assert budget.windows_admission(tier,ram)==allowed
            target=budget.selective_advice_mb(tier,ram)
            if tier==8192 and ram is not None and 3072<=ram<6144:
                assert target==6144+512-ram
            else:
                assert target is None
            assert budget.selective_advice_mb(tier,ram,2) is None


def test_minimum_pages_and_file_count():
    mb=1024**2
    for capacities in product(range(1,5),repeat=3):
        roots={"a":{str(i):["file",n*mb,"x"] for i,n in enumerate(capacities)}}
        roots["a"]["unused"]=["link","bad"]
        for target in range(1,13):
            plan=budget.cache_page_plan(roots,target,mb)
            amount=min(sum(capacities),target)
            optimum=min(sum(x>0 for x in option) for option in
                        product(*(range(n+1) for n in capacities)) if sum(option)==amount)
            assert sum(plan.values())==amount*mb
            assert len(plan)==optimum
            assert all(0<size<=capacities[int(rel)]*mb for (_,rel),size in plan.items())
    for x in (0,-1,True,16385,1.25):
        with pytest.raises(ValueError):
            budget.cache_page_plan({},x,4096)


def test_page_alignment_and_ties():
    roots={"tc":{"zero":["file",0,""],"a":["file",524289,""],"b":["file",524289,""]}}
    plan=budget.cache_page_plan(roots,1,4096)
    assert list(plan.values())==[129*4096,127*4096]
    assert plan==budget.cache_page_plan(roots,1,4096)


def test_reported_release_never_grants_admission(monkeypatch):
    monkeypatch.setenv("MATH_HUB_WSL_CACHE_ADVICE","1")
    monkeypatch.setenv("MATH_HUB_VERIFIER_PARALLEL","1")
    monkeypatch.setattr(v,"_detect_backend",lambda:"wsl")
    monkeypatch.setattr(v,"windows_available_mb",lambda:4300)
    def advice(cmd,before,*,target_mb):
        assert target_mb==2356
        return dict(stage="wsl_cache_advice",status="ADVISED",target_mb=target_mb,
                    host_available_after_mb=32000,advised_bytes=9999999999)
    monkeypatch.setattr(v,"_wsl_cache_advice",advice)
    monkeypatch.setattr(v.subprocess,"run",lambda *a,**kw:pytest.fail("not admitted"))
    r=v._lean_runner_once("theorem t : True := trivial","t",formal_statement="theorem t : True",memory_mb=8192)
    assert r.resource_kind=="ADMISSION_WAIT"


def test_partial_then_cooldown_then_legacy_fallback(monkeypatch):
    now=[1000.]
    args=[]
    def run(cmd,**kw):
        args.append(cmd)
        res={"status":"ADVISED","advised_files":1}
        if len(cmd)>1:res["target_mb"]=int(cmd[-1])
        return subprocess.CompletedProcess(cmd,0,json.dumps(res),"")
    monkeypatch.setattr(v.subprocess,"run",run)
    monkeypatch.setattr(v.time,"monotonic",lambda:now[0])
    monkeypatch.setattr(v,"_last_cache_advice",-float("inf"))
    monkeypatch.setattr(v,"_cache_advice_delay",10)
    monkeypatch.setattr(v,"_partial_unmet_until",0.)
    monkeypatch.setattr(v,"windows_available_mb",lambda:4500)
    assert v._wsl_cache_advice([],4300,target_mb=2356)["target_mb"]==2356
    now[0]+=30
    assert v._wsl_cache_advice([],4300,target_mb=2356)["status"]=="SKIPPED_COOLDOWN"
    now[0]+=31
    assert v._wsl_cache_advice([],4300,target_mb=2356)["full_fallback"]
    assert args==[["--reclaim-profile-cache","2356"],["--reclaim-profile-cache"]]


def test_all_files_checked_even_outside_advice_plan(tmp_path,monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1]/"src/math_hub"))
    m=importlib.import_module("isolated_lean")
    folder=".elan/toolchains/"+m.VERSION
    tc=tmp_path/folder
    tc.mkdir(parents=True)
    spec={}
    for name,body in (("large",b"q"*2097152),("small",b"abc")):
        (tc/name).write_bytes(body)
        spec[name]=["file",len(body),hashlib.sha256(body).hexdigest()]
    raw=json.dumps(dict(lean_version=m.LEAN_VERSION,lean_commit=m.LEAN_COMMIT,
                        mathlib_commit=m.MATHLIB_COMMIT,roots={folder:spec})).encode()
    f=tmp_path/"trusted_environment.json"
    f.write_bytes(raw)
    monkeypatch.setattr(m,"__file__",str(tmp_path/"isolated_lean.py"))
    monkeypatch.setattr(m,"PROFILE_SHA256",hashlib.sha256(raw).hexdigest())
    monkeypatch.setattr(m.os,"sysconf",lambda *_:4096,raising=False)
    seen=[]
    monkeypatch.setattr(m,"_discard_file_cache",lambda fd,n:seen.append(n))
    assert m.verify_profile(tmp_path,discard_cache=True,advice_mb=1)[0]==tc
    assert seen==[1048576]
    for name in ("small","large"):
        p=tc/name
        orig=p.read_bytes()
        p.write_bytes(b"x"+orig[1:])
        with pytest.raises(RuntimeError,match="file mismatch"):
            m.verify_profile(tmp_path,discard_cache=True,advice_mb=1)
        p.write_bytes(orig)
    f.write_bytes(raw+b" ")
    with pytest.raises(RuntimeError,match="manifest hash mismatch"):
        m.verify_profile(tmp_path,discard_cache=True,advice_mb=1)

def test_serial_steady_range_only_for_approved_tier():
    for tier in (4096,12288,16384):
        assert budget.steady_advice_mb(tier,17000) is None
    assert budget.steady_advice_mb(8192,17000,2) is None
    assert budget.steady_advice_mb(8192,None) is None
    assert budget.steady_advice_mb(8192,6143) is None
    assert budget.steady_advice_mb(8192,6144)==8704
    assert budget.steady_advice_mb(8192,17408)==5376
    assert budget.steady_advice_mb(8192,18432)==4608
    assert budget.steady_advice_mb(8192,20992)==2048
    assert budget.steady_advice_mb(8192,23040) is None
    assert budget.steady_advice_mb(8192,24000) is None


def test_real_gate_then_budgeted_pass(monkeypatch):
    monkeypatch.setattr(v,"_detect_backend",lambda:"wsl")
    monkeypatch.setenv("MATH_HUB_WSL_CACHE_ADVICE","1")
    monkeypatch.setenv("MATH_HUB_VERIFIER_PARALLEL","1")
    monkeypatch.setattr(v,"windows_available_mb",lambda:17000)
    received=[]
    def run(cmd,**kw):
        received.append(json.loads(kw["input"]))
        return subprocess.CompletedProcess(cmd,0,json.dumps(dict(exit_code=0,stdout="",stderr="",toolchain_version="fixture")),"")
    monkeypatch.setattr(v,"_run_lean",run)
    def attempt(tier):
        v._lean_runner_once("theorem t : True := trivial","t",formal_statement="theorem t : True",memory_mb=tier)
    monkeypatch.setattr(v,"_partial_unmet_until",999999999.)
    attempt(8192)
    assert v._partial_unmet_until==0
    attempt(4096)
    monkeypatch.setenv("MATH_HUB_WSL_CACHE_ADVICE","0")
    attempt(8192)
    assert received[0]["advice_mb"]==5376
    assert received[0]["discard_profile_cache"] is True
    assert all("advice_mb" not in r and not r["discard_profile_cache"] for r in received[1:])
    assert [r["memory_mb"] for r in received]==[8192,4096,8192]
    assert all(r["timeout"]==120 and r["max_parallel"]==1 for r in received)


def test_short_wait_stops_on_recovery_or_drop(monkeypatch):
    delays=[]
    monkeypatch.setattr(v.time,"sleep",delays.append)
    vals=iter([10173,10241,9596,None])
    monkeypatch.setattr(v,"windows_available_mb",lambda:next(vals))
    assert v._settle_headroom(10007,8192,1)==10241
    assert len(delays)==2
    assert v._settle_headroom(10007,8192,1)==9596
    assert v._settle_headroom(10007,8192,1) is None
    assert v._settle_headroom(10007,8192,2)==10007
    assert v._settle_headroom(10007,4096,1)==10007
    assert v._settle_headroom(10007,12288,1)==10007
    assert v._settle_headroom(9716,8192,1)==9716
    assert len(delays)==4
    delays.clear()
    monkeypatch.setattr(v,"windows_available_mb",lambda:9996)
    assert v._settle_headroom(9996,8192,1)==9996
    assert sum(delays)==5
