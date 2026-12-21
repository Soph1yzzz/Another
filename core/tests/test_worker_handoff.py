from concurrent.futures import ThreadPoolExecutor
from threading import Event
import json
import subprocess
import sys
import os
from pathlib import Path
import pytest
from math_hub import worker_identity as wi, mcp_server as mcp
from math_hub.worker_handoff import force_handoff
from math_hub.models import PermissionBoundaryError, ConflictError
from test_team_audit import h


def test_handoff_retains_committed_work_and_identity(h):
    svc, ids, work, problem = h
    artifact = work(0, "commit_result", problem_id=problem, kind="note", title="Handoff checkpoint", content="Large body " * 1000)
    lease = work(0, "reserve_work", problem_id=problem, work_key="handoff-test")
    before = work(0, "get_research_identity")
    bundle = force_handoff(svc.db, ids[0])
    assert bundle["researcher_id"] == ids[0]
    assert bundle["handoff_artifacts"][0]["artifact_id"] == artifact["artifact_id"]
    assert bundle["active_leases"][0]["lease_id"] == lease["lease_id"]
    assert "Large body" not in json.dumps(bundle)
    def fresh(name, **args):
        return mcp.dispatch_tool(svc, name, {**args, "worker_handle": bundle["worker_handle"]}, actor_id="gpt", auth_token="gpt", session_id="replacement")
    assert fresh("get_research_identity") == before
    with pytest.raises(PermissionBoundaryError):
        work(0, "commit_result", problem_id=problem, kind="note", title="stale", content="stale")
    assert work(1, "get_research_identity")["worker_id"] == ids[1]
    fresh("commit_result", problem_id=problem, kind="note", title="continued", content="new", lease_id=lease["lease_id"], fencing_token=lease["fencing_token"])
    with svc.db.read_tx() as c:
        assert not c.execute("SELECT 1 FROM events WHERE payload_json LIKE ?", ("%"+bundle["worker_handle"]+"%",)).fetchone()


def test_handoff_drains_inflight_write(h, monkeypatch):
    svc, ids, work, problem = h
    entered, release, started = Event(), Event(), Event()
    original = mcp._dispatch_tool
    def delayed(*args, **kwargs):
        if args[1] == "commit_result":
            entered.set()
            assert release.wait(8)
        return original(*args, **kwargs)
    monkeypatch.setattr(mcp, "_dispatch_tool", delayed)
    def rotate():
        started.set()
        return force_handoff(svc.db, ids[0])
    with ThreadPoolExecutor(2) as pool:
        writing = pool.submit(work, 0, "commit_result", problem_id=problem, kind="note", title="inflight", content="committed before rotate")
        try:
            assert entered.wait(5)
            # A busy worker is not revoked on a timeout; peers stay independent.
            with pytest.raises(ConflictError):
                with wi.worker_operation(svc.db, ids[0], timeout=0.1):
                    pytest.fail("lock acquired while request in flight")
            assert work(1, "get_research_identity")["worker_id"] == ids[1]
            rotating = pool.submit(rotate)
            assert started.wait(3)
            assert not rotating.done()
        finally:
            release.set()
        result = writing.result(timeout=8)
        bundle = rotating.result(timeout=8)
    assert result["artifact_id"] in [r["artifact_id"] for r in bundle["recent_artifacts"]]
    with pytest.raises(PermissionBoundaryError):
        work(0, "get_research_identity")


def test_handoff_persist_failure_rolls_back(h):
    svc, ids, work, _ = h
    def fail(_):
        raise OSError("Simulated disk failure")
    with pytest.raises(OSError):
        force_handoff(svc.db, ids[0], persist=fail)
    assert work(0, "get_research_identity")["worker_id"] == ids[0]


def test_operator_prepare_is_idempotent_and_crash_safe(h,tmp_path,monkeypatch):
    import importlib.util
    path=Path(__file__).resolve().parents[1]/"scripts"/"admin_worker_handoff.py"
    spec=importlib.util.spec_from_file_location("admin_handoff_test",path)
    admin=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(admin)
    svc,ids,work,_=h
    monkeypatch.setattr(admin,"directory",lambda:tmp_path/"private")
    monkeypatch.setattr(admin,"default_db_path",lambda:svc.db.db_path)
    # DPAPI encryption/decryption is not required to test storage/fencing.
    monkeypatch.setattr(admin,"dpapi",lambda data,decrypt=False:data)
    actor=ids[0]
    admin.prepare(actor,svc.db)
    first=admin.load(actor)
    admin.prepare(actor,svc.db)
    assert admin.load(actor)==first
    assert wi.authenticate(svc,"gpt",first["worker_handle"])[0]==actor
    assert len(list(admin.directory().glob("*.dpapi")))==1
    def fail_after_store(bundle):
        admin.store(bundle)
        raise OSError("simulated failure before DB commit")
    with pytest.raises(OSError):
        force_handoff(svc.db,actor,persist=fail_after_store)
    assert admin.load(actor)==first
    assert len(list(admin.directory().glob("*.dpapi")))==2
    assert wi.authenticate(svc,"gpt",first["worker_handle"])[0]==actor


def test_worker_fence_between_processes(h):
    svc, ids, work, _ = h
    code = """
import sys
from math_hub.db import HubDatabase
from math_hub.worker_identity import worker_operation
from math_hub.models import ConflictError
try:
    with worker_operation(HubDatabase(sys.argv[1]), sys.argv[2], timeout=0.2):
        print('ACQUIRED')
except ConflictError:
    print('BLOCKED')
"""
    def child(actor):
        return subprocess.run([sys.executable, "-c", code, str(svc.db.db_path), actor], capture_output=True, text=True, check=True, timeout=10).stdout.strip()
    with wi.worker_operation(svc.db, ids[0]):
        assert child(ids[0]) == "BLOCKED"
        assert child(ids[1]) == "ACQUIRED"
    assert child(ids[0]) == "ACQUIRED"


def test_operator_cli_private_prompt(h, tmp_path):
    svc, ids, work, _ = h
    script = Path(__file__).resolve().parents[1] / "scripts" / "force_worker_handoff.py"
    output = tmp_path / "private-handoff.txt"
    cmd = [sys.executable, str(script), "--actor-id", ids[0], "--confirm-id", ids[0], "--sessions-stopped", "--output", str(output)]
    env = {**os.environ, "MATH_HUB_DB": str(svc.db.db_path), "MATH_HUB_WORKER_VAULT_DIR": str(tmp_path / "vault")}
    first = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=20, check=True)
    bundle = json.loads(output.read_text(encoding="utf-8").split("\n\n", 1)[1])
    secret = bundle["worker_handle"]
    assert secret not in first.stdout + first.stderr
    assert wi.authenticate(svc, "gpt", secret)[0] == ids[0]
    with pytest.raises(PermissionBoundaryError):
        work(0, "get_research_identity")
    assert subprocess.run(cmd, env=env, capture_output=True, timeout=20).returncode != 0
    assert wi.authenticate(svc, "gpt", secret)[0] == ids[0]


def test_operator_cli_failed_handoff_removes_empty_file(h,tmp_path):
    svc,ids,work,_=h
    script=Path(__file__).resolve().parents[1]/"scripts"/"force_worker_handoff.py"
    output=tmp_path/"failed-handoff.txt"
    unknown="gpt-"+"0"*32
    cmd=[sys.executable,str(script),"--actor-id",unknown,"--confirm-id",unknown,"--sessions-stopped","--output",str(output)]
    env={**os.environ,"MATH_HUB_DB":str(svc.db.db_path),"MATH_HUB_WORKER_VAULT_DIR":str(tmp_path/"vault")}
    assert subprocess.run(cmd,env=env,capture_output=True,timeout=20).returncode!=0
    assert not output.exists()
