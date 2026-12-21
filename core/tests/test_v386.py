"""Regression coverage for the staging-only scalability fixes."""
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_v38_scheduling import hub, archive, as_
from math_hub import finalization as f, research_cycle as r
from math_hub import verifier as v
from math_hub.db import canonical_json, sha256_text
from math_hub.trusted_modules import ModuleCache
from math_hub.models import NotFoundError


def formal_attempt(hub,p,aid,n,content=None,dependencies=()):
    q=f.get_finalization_target(hub,aid)
    c=hub.propose_claim(problem_id=p,title=f"Formal {n}",statement="True",
        formal_statement=f"theorem t{n} : True",math_result_kind="PROOF_CANDIDATE",dependencies=list(dependencies),**as_(0))["claim_id"]
    a=hub.commit_result(problem_id=p,claim_id=c,kind="lean_proof",title=f"proof {n}",
        content=content or f"theorem t{n} : True := trivial",**as_(0))["artifact_id"]
    attempt=f.submit_formalization(hub,archive_id=aid,expected_target_hash=q["target_hash"],
        formal_claim_id=c,formal_artifact_id=a,expected_formal_hash=r.get_lane_target(hub,c,a)["target_hash"],**as_(0))["attempt_id"]
    return c,a,attempt


def test_attempt_pages_are_bounded(hub):
    p,aid,_=archive(hub,1)
    ids=[]
    for n in range(25):
        c,a,i=formal_attempt(hub,p,aid,n,content=f"theorem t{n} : True := trivial\n-- "+"x"*60000)
        ids.append(i)
    q=f.get_finalization_target(hub,aid)
    assert q["attempt_count"]==25 and len(q["attempts"])==10 and q["next_attempt_offset"]==10
    assert len(canonical_json(q))<100000
    assert q["attempts"][0]["attempt_id"]==ids[-1]
    all_ids=[]
    for offset in (0,10,20):
        page=f.get_finalization_target(hub,aid,attempt_offset=offset)
        all_ids.extend(x["attempt_id"] for x in page["attempts"])
    assert all_ids==ids[::-1]
    exact=f.get_finalization_target(hub,aid,attempt_id=ids[0])
    assert exact["selected_attempt"]["formal_target"]["artifact"]["content"].endswith("x"*60000)
    assert all("formal_target" not in x for x in exact["attempts"])
    assert len(f.list_finalization_queue(hub,p)[0]["attempts"])==10
    with pytest.raises(ValueError,match="attempt_limit"): f.get_finalization_target(hub,aid,attempt_limit=51)


def test_audit_error_names_bad_fields():
    with pytest.raises(ValueError,match="missing=scope_quantifiers"):
        f._checks({k:"finding" for k in f.AUDIT_CHECKS if k!="scope_quantifiers"},f.AUDIT_CHECKS,"PASS")
    with pytest.raises(ValueError,match="checks.proof_gaps"):
        f._checks({k:(" " if k=="proof_gaps" else "finding") for k in f.AUDIT_CHECKS},f.AUDIT_CHECKS,"PASS")

def test_strict_pagination_and_attempt_lookup(hub):
    _,aid,_=archive(hub,1,audit=False)
    for args in ({"attempt_id":""},{"attempt_id": False},{"attempt_limit":0},{"attempt_limit":True},{"attempt_offset":-1}):
        with pytest.raises(ValueError): f.get_finalization_target(hub,aid,**args)
    with pytest.raises(NotFoundError): f.get_finalization_target(hub,aid,attempt_id="formal_missing")
    for args in ({"limit":-1},{"limit":True},{"limit":None},{"offset":-1},{"offset":False}):
        with pytest.raises(ValueError): f.list_finalization_queue(hub,**args)

def test_dependency_pending_does_not_mask_proof_failure(hub,monkeypatch):
    from test_v38_scheduling import assign
    p,aid,_=archive(hub,1)
    dep=hub.propose_claim(problem_id=p,title="Dependency",statement="True",formal_statement="theorem dep : True",math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    da=hub.commit_result(problem_id=p,claim_id=dep,kind="lean_proof",title="Dependency",content="theorem dep : True := trivial",**as_(0))["artifact_id"]
    c,a,i=formal_attempt(hub,p,aid,1,content="theorem t1 : True := bad",dependencies=[dep])
    hub.request_verification(problem_id=p,claim_id=c,artifact_id=a,target_declaration="t1",**as_(0))
    hub.register_actor(actor_id="trusted-lean4-verifier",display_name="Verifier",role="TRUSTED_VERIFIER",auth_token="trusted")
    monkeypatch.setattr(v,"_lean_runner_once",lambda *args,**kwargs:v.LeanRunResult(1,"","error: unknown identifier bad","test"))
    assert v.TrustedLeanVerifier(hub.db,secret=b"test").process_next_job()["verdict"]=="FAILED"
    hub.request_verification(problem_id=p,claim_id=dep,artifact_id=da,target_declaration="dep",**as_(0))
    q=f.get_finalization_target(hub,aid,attempt_id=i)["selected_attempt"]
    assert q["status"]=="VERIFICATION_RETRY_REQUIRED" and q["last_verdict"]=="FAILED"
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    assert assign(hub,1)["action"]=="FORMALIZE_OR_RETRY"


def test_identical_verification_is_deduplicated(hub):
    p,aid,_=archive(hub,1)
    c,a,_=formal_attempt(hub,p,aid,1)
    first=hub.request_verification(problem_id=p,claim_id=c,artifact_id=a,target_declaration="t1",**as_(0))
    second=hub.request_verification(problem_id=p,claim_id=c,artifact_id=a,target_declaration="t1",**as_(1))
    assert second["deduplicated"] and first["job_id"]==second["job_id"]
    with hub.db.read_tx() as conn: assert conn.execute("SELECT count(*) FROM verification_jobs").fetchone()[0]==1


def test_memory_exception_and_log_tail(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1]/"src"/"math_hub"))
    from isolated_lean import resource_kind
    p=SimpleNamespace(returncode=-11,stdout="",stderr="libc++abi: lean::memory_exception: excessive memory consumption detected at 'interpreter'")
    metric={"wall_seconds":116,"wall_limit_seconds":120,"cpu_seconds":87,"cpu_limit_seconds":240}
    assert resource_kind(p,metric)=="MEMORY_LIMIT"
    spoof=SimpleNamespace(returncode=1,stdout='type mismatch: "error: (kernel) excessive memory consumption detected"',stderr="")
    assert resource_kind(spoof,metric) is None
    kernel=SimpleNamespace(returncode=1,stdout="Candidate.lean:1:2: error: (kernel) excessive memory consumption detected",stderr="")
    assert resource_kind(kernel,metric)=="MEMORY_LIMIT"
    excerpt=v._diagnostic_excerpt("warning: "+"x"*9000+"\nerror: important proof failure\n"+"y"*2000+"\nlast line", [{"resource_kind":"MEMORY_LIMIT"}])
    assert len(excerpt)<=4000 and "important proof failure" in excerpt and "last line" in excerpt and "MEMORY_LIMIT" in excerpt


def test_transient_sandbox_retry_is_bounded(hub,monkeypatch):
    p,aid,_=archive(hub,1)
    c,a,_=formal_attempt(hub,p,aid,1)
    j=hub.request_verification(problem_id=p,claim_id=c,artifact_id=a,target_declaration="t1",**as_(0))
    hub.register_actor(actor_id="trusted-lean4-verifier",display_name="Verifier",role="TRUSTED_VERIFIER",auth_token="trusted")
    monkeypatch.setattr(v,"_lean_runner_once",lambda *args,**kwargs:v.LeanRunResult(127,"","unshare: sigprocmask unblock failed: Invalid argument","unavailable",unavailable=True))
    worker=v.TrustedLeanVerifier(hub.db,secret=b"test")
    assert worker.process_next_job()["reason"]=="SANDBOX_TRANSIENT"
    assert worker.process_next_job() is None
    with hub.db.write_tx() as conn: conn.execute("UPDATE verification_retry_state SET ready_at='2000-01-01T00:00:00+00:00'")
    assert worker.process_next_job()["verdict"]=="UNVERIFIABLE"
    assert worker.process_next_job() is None


def test_module_attestation_fails_closed(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key=Ed25519PrivateKey.generate()
    cache=ModuleCache(SimpleNamespace(db_path=tmp_path/"test.db"),key)
    name="HubDep_"+"a"*64
    k="b"*64
    hashes={name+".olean":"c"*64}
    cache.attest([{"name":name,"cache_key":k}],[{"cache_key":k,"hashes":hashes}])
    assert cache.read_attestation(name,k)==hashes
    file=cache.directory/(k+".json")
    doc=json.loads(file.read_text(encoding="utf-8"))
    doc["hashes"][name+".olean"]="d"*64
    file.write_text(json.dumps(doc),encoding="utf-8")
    assert cache.read_attestation(name,k) is None
    with pytest.raises(ValueError,match="signed declared HubDep"):
        v._prepare_lean(f"import {name}\ntheorem t : True := trivial","t","theorem t : True")
    with pytest.raises(ValueError,match="pinned"):
        v._prepare_lean("import Arbitrary\ntheorem t : True := trivial","t","theorem t : True")

def test_module_cache_filesystem_hardening():
    import os,subprocess
    helper=Path(__file__).resolve().parents[1]/"src"/"math_hub"
    if os.name=="nt":
        cmd=["wsl","-d","Ubuntu","--exec","python3"]
        helper="/mnt/"+str(helper)[0].lower()+str(helper)[2:].replace("\\","/")
    else:
        cmd=[sys.executable]
    script="""import sys,tempfile
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from isolated_lean import copy_module,publish_cache,private_cache_root,cache_has_capacity,record_verified_module
with tempfile.TemporaryDirectory() as tmp:
    home=Path(tmp)
    root=private_cache_root(home,'a'*64)
    src=home/'src';src.mkdir()
    dst=home/'dst';dst.mkdir()
    name='HubDep_'+'b'*64
    file=src/(name+'.olean')
    file.write_bytes(b'valid')
    hashes=copy_module(src,dst,name)
    key='c'*64
    publish_cache(root,key,src,name,hashes)
    assert (root/key/(name+'.olean')).read_bytes()==b'valid'
    try: publish_cache(root,key,src,name,hashes)
    except OSError: pass
    else: raise AssertionError('nonempty immutable cache was overwritten')
    cache_file=root/key/(name+'.olean')
    assert record_verified_module(root,key,src,name,hashes)=='matched'
    cache_file.write_bytes(b'tamper')
    try: record_verified_module(root,key,src,name,hashes)
    except RuntimeError: pass
    else: raise AssertionError('mismatched bytes accepted')
    assert cache_file.read_bytes()==b'tamper'
    cache_file.unlink();cache_file.symlink_to(file)
    retry=home/'retry';retry.mkdir()
    try: copy_module(root/key,retry,name,hashes)
    except OSError: pass
    else: raise AssertionError('symlink accepted')
    for i in range(256): (root/format(i,'064x')).mkdir()
    assert cache_has_capacity(root,'d'*64,1)
    assert not cache_has_capacity(root,'d'*64,2*1024**3+1)
    assert record_verified_module(root,'d'*64,src,name,hashes)=='published'
    for i in range(256,1022): (root/format(i,'064x')).mkdir()
    assert not cache_has_capacity(root,'e'*64,1)
    assert record_verified_module(root,'d'*64,src,name,hashes)=='matched'
    assert record_verified_module(root,'e'*64,src,name,hashes)=='capacity'
"""
    subprocess.run(cmd+["-c",script,str(helper)],check=True,timeout=30)


def test_real_pinned_module_reuse(hub):
    # A real, small isolated kernel check. Never reads the production DB.
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
    from provision_verifier_key import provision
    provision(Path(hub.db.db_path).parent)
    hub.register_actor(actor_id="trusted-lean4-verifier",display_name="Verifier",role="TRUSTED_VERIFIER",auth_token="trusted")
    p,aid,_=archive(hub,1)
    dep_source="theorem t1 : True := trivial"
    dep,art,_=formal_attempt(hub,p,aid,1,content=dep_source)
    hub.request_verification(problem_id=p,claim_id=dep,artifact_id=art,target_declaration="t1",**as_(0))
    worker=v.TrustedLeanVerifier(hub.db,secret=b"test")
    first=worker.process_next_job()
    assert first["verdict"]=="FORMAL_VERIFIED",first
    name="HubDep_"+sha256_text(dep_source)
    for i in (2,3):
        c,a,_=formal_attempt(hub,p,aid,i,content=f"import {name}\ntheorem t{i} : True := t1",dependencies=[dep])
        j=hub.request_verification(problem_id=p,claim_id=c,artifact_id=a,target_declaration=f"t{i}",**as_(0))
        result=worker.process_next_job()
        assert result["verdict"]=="FORMAL_VERIFIED",result
        log=hub.read_verification(job_id=j["job_id"])["evidence"][0]["log_excerpt"]
        if i==3: assert "trusted_module_cache_hit" in log
    # Sabotage only this disposable DB's cache namespace: an existing cache key
    # replaced by a regular file must never invalidate a sound Lean proof.
    import os, subprocess
    cache=ModuleCache(hub.db,worker.signing_key)
    key=next(cache.directory.glob("*.json")).stem
    sabotage="""from pathlib import Path
import sys
root=Path.home()/'.another-trusted-modules-v1'/sys.argv[1]
entry=root/sys.argv[2]
entry.rename(root/(sys.argv[2]+'.test-backup'))
entry.write_text('collision')
"""
    cmd=["wsl","-d","Ubuntu","--exec","python3"] if os.name=="nt" else [sys.executable]
    subprocess.run(cmd+["-c",sabotage,cache.namespace,key],check=True)
    c,a,_=formal_attempt(hub,p,aid,4,content=f"import {name}\ntheorem t4 : True := t1",dependencies=[dep])
    j=hub.request_verification(problem_id=p,claim_id=c,artifact_id=a,target_declaration="t4",**as_(0))
    result=worker.process_next_job()
    assert result["verdict"]=="FORMAL_VERIFIED",result
    assert "trusted_module_cache_write_unavailable" in hub.read_verification(job_id=j["job_id"])["evidence"][0]["log_excerpt"]
    c,a,_=formal_attempt(hub,p,aid,5,content=f"import {name}\ntheorem t5 : True := t1")
    hub.request_verification(problem_id=p,claim_id=c,artifact_id=a,target_declaration="t5",**as_(0))
    assert worker.process_next_job()["verdict"]=="FAILED"


@pytest.mark.parametrize("invalid",[None,"SANDBOX_UNAVAILABLE","TIMEOUT"])
def test_host_never_attests_invalid_run(hub,monkeypatch,invalid):
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
    from provision_verifier_key import provision
    from math_hub.trusted_profile import LEAN_VERSION,LEAN_COMMIT,PROFILE_SHA256
    provision(Path(hub.db.db_path).parent)
    hub.register_actor(actor_id="trusted-lean4-verifier",display_name="Verifier",role="TRUSTED_VERIFIER",auth_token="trusted")
    p,aid,_=archive(hub,1)
    name="HubDep_"+"f"*64
    claim,artifact,_=formal_attempt(hub,p,aid,2,content=f"import {name}\ntheorem t2 : True := trivial")
    worker=v.TrustedLeanVerifier(hub.db,secret=b"test")
    job=hub.request_verification(problem_id=p,claim_id=claim,artifact_id=artifact,target_declaration="t2",**as_(0))
    key="a"*64
    modules=[{"cache_key":key,"name":name}]
    hashes={name+".olean":"b"*64}
    monkeypatch.setattr(ModuleCache,"resolve",lambda *args:modules)
    identity=f"Lean (version {LEAN_VERSION}, commit {LEAN_COMMIT}, Release); profile-sha256={PROFILE_SHA256}"
    reported=v.LeanRunResult(1 if invalid else 0,"'t2' does not depend on any axioms","",identity,
        timed_out=invalid=="TIMEOUT",unavailable=invalid=="SANDBOX_UNAVAILABLE",
        resource_kind=invalid,module_cache=[{"cache_key":key,"hashes":hashes}])
    monkeypatch.setattr(v,"_lean_runner_once",lambda *a,**kw:reported)
    monkeypatch.setattr(v,"_verification_budgets",lambda _: [120])
    result=worker.process_next_job()
    cache=ModuleCache(hub.db,worker.signing_key)
    assert result["verdict"]==("UNVERIFIABLE" if invalid else "FORMAL_VERIFIED")
    assert cache.read_attestation(name,key)==(None if invalid else hashes)
    evidence=hub.read_verification(job_id=job["job_id"])["evidence"][0]
    assert evidence["policy_version"]==4 and evidence["signature_valid"]
