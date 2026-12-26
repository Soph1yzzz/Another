import json
import pytest
from math_hub import verifier as v, prechecks, memory_budget
from test_exclusive_resources import run, pre
from test_v38_scheduling import hub, as_


def submit(hub, n=777):
    actor = as_(0)
    p=hub.register_problem(title="import test",original_statement="True",source_ref="test",idempotency_key="io3"+str(n),**actor)["problem_id"]
    c=hub.propose_claim(problem_id=p,title="True",statement="True",formal_statement="theorem t : True",math_result_kind="PROOF_CANDIDATE",**actor)["claim_id"]
    a=hub.commit_result(problem_id=p,claim_id=c,kind="lean_proof",title="Lean",content="import Mathlib\ntheorem t : True := trivial",**actor)["artifact_id"]
    return dict(problem_id=p,claim_id=c,artifact_id=a,target_declaration="t",**actor)


@pytest.mark.parametrize("s,mb",[
    ("import Mathlib",8192),
    ("/- nest /- comment -/ -/\nimport Mathlib -- comment",8192),
    ("import Init Mathlib",8192),
    ("-- import Mathlib\nimport Mathlib.Data.Nat.Basic",4096),
    ("def x := \"import Mathlib\"",4096),
    ("import MathlibX",4096),
    ("/- import Mathlib",4096),
])
def test_tier(s,mb):
    assert v._first_memory_tier(s,None)==mb
    assert v._first_memory_tier(s,"light")==mb
    with memory_budget.stage_parallelism(2):
        assert v._first_memory_tier(s,None)==mb


def test_heavy_and_retry(hub,monkeypatch):
    seen=[]
    def runner(*args,**kw):
        seen.append(kw.get("memory_mb",4096))
        return run("MEMORY_LIMIT" if len(seen)==1 else None)
    monkeypatch.setattr(v,"_lean_runner_once",runner)
    q=submit(hub)
    hub.request_verification(**q)
    w=v.TrustedLeanVerifier(hub.db,secret=b"test")
    assert w.process_next_job()["next_memory_mb"]==12288
    assert w.process_next_job()["verdict"]=="FORMAL_VERIFIED"
    assert seen==[8192,12288]
    prechecks.request_lean_precheck(hub,**pre(q))
    assert prechecks.process_next(hub.db)["state"]=="CHECK_COMPLETED"
    assert seen[-1]==8192


def test_diagnostics(tmp_path,monkeypatch):
    from types import SimpleNamespace
    import time
    monkeypatch.setattr(v,"__file__",str(tmp_path/"src/math_hub/verifier.py"))
    db=SimpleNamespace(db_path=tmp_path/"data/research_hub.db")
    res=run("MEMORY_LIMIT")
    res.diagnostics=[{"mode":"full_hash","profile_wall_seconds":1.2,"peak_tree_rss_kib":1024},
                     {"stage":"dependency_scratch","storage":"tmpfs","path":"private-path"}]
    v._observe_attempt(db,"verify","private-id",1,2,time.monotonic(),4096,res,"memory")
    record=next((tmp_path/"data/diagnostics/lean").glob("*.jsonl")).read_text()
    assert "private-id" not in record and "private-path" not in record
    row=json.loads(record)
    assert row["dependency_tmpfs"] is True
    assert (row["retry"],row["hash_ms"],row["ready_to_start_ms"])==("memory",1200,1000)

def test_admission_respects_selected_tier(hub,monkeypatch):
    calls=[]
    def runner(*args,**kw):
        calls.append(kw.get("memory_mb",4096))
        return run("ADMISSION_WAIT" if len(calls)==1 else None)
    monkeypatch.setattr(v,"_lean_runner_once",runner)
    q=submit(hub)
    hub.request_verification(**q)
    w=v.TrustedLeanVerifier(hub.db,secret=b"test")
    assert w.process_next_job()["reason"]=="RESOURCE_ADMISSION"
    assert w.process_next_job(resource_filter="light") is None
    with hub.db.write_tx() as c:
        c.execute("update verification_retry_state set ready_at='2000-01-01T00:00:00+00:00'")
    assert w.process_next_job(resource_filter="normal")["verdict"]=="FORMAL_VERIFIED"
    assert calls==[8192,8192]


def test_own_ready_avoids_archive_scan(hub,monkeypatch):
    from math_hub import research_cycle as rc,archive_cache
    from test_exclusive_resources import candidate
    q=candidate(hub,104)
    target={k:q[k] for k in ("claim_id","artifact_id")}
    h=rc.get_lane_target(hub,**target)["target_hash"]
    rc.request_lane_review(hub,**target,expected_target_hash=h,disposition="PROOF_CANDIDATE",**as_(0))
    rc.record_lane_review(hub,**target,expected_target_hash=h,verdict="ALIGNED",checks={k:"checked" for k in rc.CHECKS},**as_(1))
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    monkeypatch.setattr(archive_cache,"prepare_scan",lambda *a,**k:pytest.fail("unnecessary scan"))
    actual=rc.next_research_problem(hub,**as_(0))
    assert actual["action"]=="ARCHIVE_READY" and actual["target_hash"]==h
