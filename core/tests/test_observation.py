"""Synthetic observability tests. No live DB, user credentials or submissions."""
import hashlib
import json
import sqlite3
import time
import threading
from types import SimpleNamespace
from pathlib import Path

import pytest
from math_hub import observe,queue_observe,host_observe,tx_observe,another,prechecks,verifier as v
from math_hub.db import HubDatabase
from math_hub.service import ResearchHubService
from test_auto_lean import case
from test_exclusive_resources import pre,run
from test_v38_scheduling import hub,as_


def test_full_hash_reader(tmp_path,monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1]/"src/math_hub"))
    import isolated_lean as m
    f=tmp_path/"blob"
    for value in (b"",b"a",b"test"*500000):
        f.write_bytes(value)
        stats=[]
        assert m.digest(f,cost=stats)==m.digest(f)==hashlib.sha256(value).hexdigest()
        assert stats[0]==len(value) and 0<=stats[1]<=stats[2]
    with pytest.raises(FileNotFoundError):
        m.digest(tmp_path/"absent",cost=[])


def test_snapshot_is_read_only_and_exact(case):
    svc,args=case
    prechecks.request_lean_precheck(svc,**pre(args))
    job=svc.request_verification(**args)
    with svc.db.read_tx() as c:
        before=c.execute("PRAGMA data_version").fetchone()[0]
        snap=queue_observe.snapshot(svc.db.db_path)
        assert before==c.execute("PRAGMA data_version").fetchone()[0]
    assert snap["verify_count"]==snap["precheck_count"]==1
    assert snap["rows"][0]["ref"]==observe.token(job["job_id"])
    assert snap["rows"][1]["gates"]==["formal_grace"]
    assert args["actor_id"] not in json.dumps(snap)
    with svc.db.write_tx() as c:
        c.execute("UPDATE verification_jobs SET status='RUNNING'")
        c.execute("UPDATE lean_prechecks SET created_at=created_at-800")
    assert queue_observe.snapshot(svc.db.db_path)["rows"][1]["gates"]==["formal_running"]
    with svc.db.write_tx() as c:
        c.execute("UPDATE verification_jobs SET status='QUEUED'")
        c.execute("UPDATE lean_prechecks SET state='RUNNING',started_at=?",(time.time(),))
    assert queue_observe.snapshot(svc.db.db_path)["rows"][0]["gates"]==["precheck"]


def test_sink_failure_and_budget(tmp_path,monkeypatch):
    blocked=tmp_path/"no"
    blocked.write_bytes(b"file")
    sink=observe.Sink(blocked)
    sink.submit("trace",{"n":4})
    sink.thread.start()
    sink.close()
    assert sink.errors>=1 and not sink.thread.is_alive()
    monkeypatch.setattr(observe,"MAX_TOTAL",1)
    sink=observe.Sink(tmp_path/"cap")
    sink.submit("trace",{"n":4})
    sink.thread.start()
    sink.close()
    assert sink.full==1 and sink.written==0


def test_stuck_disk_never_blocks_caller(tmp_path,monkeypatch):
    sink=observe.Sink(tmp_path)
    started=threading.Event()
    release=threading.Event()
    def stall(*a):
        started.set()
        release.wait(10)
    monkeypatch.setattr(sink,"_append",stall)
    sink.thread.start()
    try:
        sink.submit("trace",{})
        assert started.wait(3)
        for _ in range(600):sink.submit("trace",{})
        assert sink.q.qsize()==512 and sink.loss==88
    finally:
        release.set()
        sink.stop.set()
        sink.thread.join(5)


def test_attempt_allowlist(tmp_path,monkeypatch):
    monkeypatch.setattr(v,"__file__",str(tmp_path/"src/math_hub/verifier.py"))
    db=SimpleNamespace(db_path=tmp_path/"data/research_hub.db")
    result=run()
    result._profile_cost={"files":4,"bytes":19,"bad":"secret","before":{"Cached":200,"key":"secret"},"cpu_ns":"secret"}
    v._observe_attempt(db,"verify","secret",1,2,time.monotonic(),4096,result,None)
    raw=next((tmp_path/"data/diagnostics/lean").glob("*.jsonl")).read_text()
    assert "secret" not in raw
    assert json.loads(raw)["profile"]==dict(files=4,bytes=19,before={"Cached":200})
    assert not result.diagnostics


def test_trace_has_no_content_or_bound_values(tmp_path,monkeypatch):
    root=tmp_path/"data/diagnostics"
    sink=observe.Sink(root)
    monkeypatch.setattr(observe,"ROOT",root)
    monkeypatch.setattr(observe,"_sink",sink)
    monkeypatch.setattr(tx_observe,"_ROOT",tmp_path)
    monkeypatch.setattr(tx_observe,"_LOG",root/"tx")
    db=HubDatabase(tmp_path/"data/research_hub.db")
    svc=ResearchHubService(db,verifier_secret=b"synthetic")
    sink.thread.start()
    try:
        with tx_observe.trace_dispatch({"another/call_ref":"12345678:1"},"search_research_knowledge",db.db_path):
            assert another.search_research_knowledge(svc,query="never-persist-this")["results"]==[]
            with db.write_tx() as c:
                c.execute("SELECT ?",("never-persist-this",))
        sink.q.join()
    finally:
        sink.close()
    text="".join(p.read_text() for p in (root/"tx").glob("*.jsonl"))
    assert "never-persist-this" not in text
    rows=[json.loads(line) for line in text.splitlines()]
    assert any("search_sql_ms" in r and r["call_ref"]=="12345678:1" for r in rows)
    assert any(r.get("lock_windows") and "execute_us" in r for r in rows)
    assert not sink.errors


def test_host_deltas_and_pid_reuse(monkeypatch):
    s=host_observe.Sampler()
    assert host_observe._family("private-name.exe")=="other"
    def take(created,n):
        monkeypatch.setattr(host_observe,"processes",lambda:iter([((1,created),("wsl",1024,n,n,n,n)),None]))
        return s.sample()
    assert take(10,50)["top"][0]["faults"] is None
    assert take(10,60)["top"][0]["read_bytes"]==10
    assert take(20,88)["top"][0]["read_bytes"] is None


def test_dispatch_preserves_exception_under_storage_error(tmp_path,monkeypatch):
    monkeypatch.setattr(tx_observe,"_ROOT",tmp_path)
    monkeypatch.setattr(tx_observe,"_LOG",tmp_path/"data/diagnostics/tx")
    monkeypatch.setattr(observe,"ROOT",tmp_path/"data/diagnostics")
    monkeypatch.setattr(observe,"_sink",SimpleNamespace(submit=lambda *args:1/0))
    with pytest.raises(sqlite3.OperationalError,match="original"):
        with tx_observe.trace_dispatch({"another/call_ref":"12345678:1"},"commit_result",tmp_path/"data/research_hub.db"):
            raise sqlite3.OperationalError("original")


def test_profile_points_timing_is_bounded_and_sanitized(tmp_path,monkeypatch):
    monkeypatch.setattr(v,"__file__",str(tmp_path/"src/math_hub/verifier.py"))
    db=SimpleNamespace(db_path=tmp_path/"data/research_hub.db")
    result=run()
    point=[100,42,200,33,None,700,2]
    result._profile_cost={"progress":[["secret"]*7,point,[-1]*7]+[point]*60}
    result.diagnostics.extend([
        {"stage":"wsl_cache_advice","trigger":"post_run","status":"ADVISED","advised_files":64},
        {"stage":"candidate","module":"secret","cpu_seconds":1.2,"wall_seconds":4,"stderr":"secret"},
        {"stage":"secret","cpu_seconds":12}])
    v._observe_attempt(db,"verify","secret",1,2,time.monotonic(),8192,result,None)
    raw=next((tmp_path/"data/diagnostics/lean").glob("*.jsonl")).read_text()
    assert "secret" not in raw
    row=json.loads(raw)
    assert row["profile"]["progress"]==[point]*46
    assert row["advice_trigger"]=="post_run"
    assert row["lean_steps"]==[dict(stage="candidate",cpu_seconds=1.2,wall_seconds=4)]


def test_slowest_sql_site_retained_without_values(tmp_path,monkeypatch):
    monkeypatch.setattr(tx_observe,"_LOG",tmp_path)
    import sqlite3
    c=sqlite3.connect(":memory:",factory=tx_observe.Timed)
    c._begin()
    for line in range(48):
        c._mark("SELECT",time.perf_counter()-0.00001,line)
    c.create_function("wait_local",1,lambda _:time.sleep(.04))
    c.execute("SELECT wait_local(?)",("secret",))
    c.close()
    raw=next(tmp_path.glob("timing-*.jsonl")).read_text()
    assert "secret" not in raw and "wait_local" not in raw
    record=json.loads(raw)
    assert record["execute_omitted"] and record["slow_sites_us"][0][3]>=30000
