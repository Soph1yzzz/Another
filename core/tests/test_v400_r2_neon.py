"""Regression for Neon's real spill/rollback and interrupted publication."""
from contextlib import closing
from pathlib import Path
import hashlib, os, sqlite3, subprocess, sys, time
import pytest
from math_hub import another, v4_ngram as r2
from test_v400_r2 import hub, evidence_data, build, search

def test_neon_real_spill_budget_failure(hub,evidence_data,monkeypatch):
    base=build(hub)
    file,generation=r2.published(base)
    before=hashlib.sha256(file.read_bytes()).hexdigest()
    with hub.db.write_tx() as c:
        rows=[("neon%04d"%i," ".join(hashlib.sha256(f"{i}:{j}".encode()).hexdigest()[:16] for j in range(120))) for i in range(300)]
        c.executemany("""INSERT INTO strategy_outcomes SELECT ?,problem_id,artifact_id,artifact_hash,strategy,outcome,?,limitations,transferable,actor_id,'2031' FROM strategy_outcomes WHERE outcome_id='s0001'""",rows)
    with monkeypatch.context() as m:
        m.setattr(r2,"DISK_BUDGET_BYTES",16*1024*1024)
        with closing(hub.db._connect()) as c:
            with pytest.raises(r2.Unavailable,match="INDEX_DISK_BUDGET"):
                r2.refresh(c)
    # Unlike the old implementation, the rolled-back published file remains
    # usable even when SQLite had spilled pages and changed its mtime.
    assert r2.published(base)==(file,generation)
    assert hashlib.sha256(file.read_bytes()).hexdigest()==before
    assert not r2.pending_path(base).exists()
    partial=search(hub)
    assert partial.get("index_reason")=="DELTA_LIMIT"
    with closing(hub.db._connect()) as c:
        assert r2.refresh(c)==generation
    assert [x["outcome_id"] for x in search(hub)["results"]]==["s0000","s0005"]
    assert search(hub)["search_mode"]=="INDEXED_EXACT"

def test_neon_publication_interrupted_after_commit(hub,evidence_data,monkeypatch):
    base=build(hub)
    file,generation=r2.published(base)
    with hub.db.write_tx() as c:
        c.execute("UPDATE strategy_outcomes SET findings='newneedle' WHERE outcome_id='s0196'")
    actual=r2.atomic_json
    def stop(target,payload):
        if target==base:raise PermissionError("injected publication interruption")
        return actual(target,payload)
    with monkeypatch.context() as m,closing(hub.db._connect()) as c:
        m.setattr(r2,"atomic_json",stop)
        with pytest.raises(PermissionError):r2.refresh(c)
    assert r2.pending_path(base).exists()
    with closing(hub.db._connect()) as c:
        assert r2.refresh(c)==generation
    assert not r2.pending_path(base).exists()
    assert r2.published(base)==(file,generation)
    assert [x["outcome_id"] for x in search(hub,"newneedle")["results"]]==["s0196"]

def test_neon_process_exit_after_commit(hub,evidence_data):
    base=build(hub);file,generation=r2.published(base)
    with hub.db.write_tx() as c:
        c.execute("UPDATE strategy_outcomes SET findings='crashneedle' WHERE outcome_id='s0196'")
    child="""import os,sys,sqlite3
from math_hub import v4_ngram as r
c=sqlite3.connect(sys.argv[1],isolation_level=None)
base=r.path(c)
orig=r.atomic_json
def crash(target,payload):
    if target==base:os._exit(73)
    orig(target,payload)
r.atomic_json=crash
r.refresh(c)
"""
    env=dict(os.environ,PYTHONPATH=str(Path(r2.__file__).resolve().parents[1]))
    x=subprocess.run([sys.executable,"-B","-c",child,str(hub.db.db_path)],env=env,timeout=30)
    assert x.returncode==73 and r2.pending_path(base).exists()
    with closing(hub.db._connect()) as c:
        assert r2.refresh(c)==generation
    assert not r2.pending_path(base).exists()
    assert [x["outcome_id"] for x in search(hub,"crashneedle")["results"]]==["s0196"]

def test_neon_recovery_does_not_accept_unexpected_state(hub,evidence_data,monkeypatch):
    base=build(hub);file,generation=r2.published(base)
    with hub.db.write_tx() as c:c.execute("UPDATE strategy_outcomes SET findings='recheck' WHERE outcome_id='s0196'")
    actual=r2.atomic_json
    def stop(target,payload):
        if target==base:raise PermissionError("injected interruption")
        return actual(target,payload)
    with monkeypatch.context() as m,closing(hub.db._connect()) as c:
        m.setattr(r2,"atomic_json",stop)
        with pytest.raises(PermissionError):r2.refresh(c)
    with sqlite3.connect(file) as d:
        d.execute("UPDATE search_meta SET value='[]' WHERE name='state'")
    with closing(hub.db._connect()) as c:
        with pytest.raises(r2.Unavailable):r2.refresh(c)
    assert r2.pending_path(base).exists()
    assert search(hub)["status"]=="UNKNOWN"

def test_neon_lock_release_and_retry(hub,evidence_data):
    base=build(hub);file,generation=r2.published(base)
    with hub.db.write_tx() as c:c.execute("UPDATE strategy_outcomes SET findings='lockneedle' WHERE outcome_id='s0196'")
    with closing(sqlite3.connect(file,timeout=.05,isolation_level=None)) as reader:
        reader.execute("BEGIN")
        reader.execute("SELECT count(*) FROM search_document").fetchone()
        with closing(hub.db._connect()) as c:
            with pytest.raises(sqlite3.OperationalError) as exc:r2.refresh(c)
        assert exc.value.sqlite_errorcode in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED)
        reader.rollback()
    with closing(hub.db._connect()) as c:
        assert r2.refresh(c)==generation
    assert [x["outcome_id"] for x in search(hub,"lockneedle")["results"]]==["s0196"]
