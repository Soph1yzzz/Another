"""Phase 1 regression coverage: all databases and escrow directories are temporary."""
import os
import sys
import json
import subprocess
from pathlib import Path
import pytest
from math_hub import worker_identity as wi, worker_vault as vault
from math_hub.db import HubDatabase
from math_hub.service import ResearchHubService
from math_hub.models import PermissionBoundaryError
from math_hub.mcp_server import dispatch_tool
from math_hub.worker_handoff import force_handoff
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import admin_worker_handoff as admin


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("MATH_HUB_TEAM_MODE", "1")
    monkeypatch.setenv("MATH_HUB_WORKER_VAULT_REQUIRED", "1")
    monkeypatch.setenv("MATH_HUB_WORKER_VAULT_DIR", str(tmp_path / "escrow"))
    svc = ResearchHubService(HubDatabase(tmp_path / "test.db"), verifier_secret=b"test")
    for f in ("gpt", "neon"):
        svc.register_actor(actor_id=f, display_name=f, role="AI", auth_token=f)
    monkeypatch.setattr(admin, "default_db_path", lambda: svc.db.db_path)
    # Only storage/fencing tests use this reversible test codec. Windows
    # encryption is separately exercised with real current-user DPAPI below.
    if os.name != "nt":
        codec = lambda data, decrypt=False: data[::-1]
        monkeypatch.setattr(vault, "dpapi", codec)
        monkeypatch.setattr(admin, "dpapi", codec)
    return svc


def issue(svc):
    invite = wi.issue_invite(svc.db, "gpt")
    return invite, wi.join(svc, "gpt", invite_code=invite)


def current(svc, actor):
    with svc.db.read_tx() as c:
        return vault.load(actor, c)


def hash_of(svc, actor):
    with svc.db.read_tx() as c:
        return c.execute("SELECT token_hash FROM actors WHERE actor_id=?", (actor,)).fetchone()[0]


def test_issue_encrypted_before_return_and_replay(isolated):
    svc = isolated
    invite, ws = issue(svc)
    actor, handle = ws["worker_id"], ws["worker_handle"]
    assert current(svc, actor)["worker_handle"] == handle
    path = vault.target_path(actor, vault.digest(handle), vault.directory())
    assert handle.encode() not in path.read_bytes()
    original = path.read_bytes()
    again = wi.join(svc, "gpt", invite_code=invite, existing_worker_handle=handle)
    assert again["worker_id"] == actor
    assert path.read_bytes() == original
    with pytest.raises(PermissionBoundaryError):
        wi.join(svc, "gpt", invite_code=invite)
    assert len(list(vault.directory().glob("*.dpapi"))) == 1


def test_vault_outage_rolls_back_enrollment_and_rotation(isolated, monkeypatch):
    svc = isolated
    _, ws = issue(svc)
    actor, old = ws["worker_id"], ws["worker_handle"]
    invite = wi.issue_invite(svc.db, "gpt")
    with monkeypatch.context() as m:
        def fail(*args, **kwargs):
            raise OSError("synthetic disk failure")
        m.setattr(vault, "dpapi", fail)
        with pytest.raises(vault.VaultError):
            wi.join(svc, "gpt", invite_code=invite)
        with pytest.raises(vault.VaultError):
            wi.rotate_worker_handle(svc.db, actor)
        with pytest.raises(vault.VaultError):
            force_handoff(svc.db, actor)
        assert hash_of(svc, actor) == vault.digest(old)
        assert wi.authenticate(svc, "gpt", old)[0] == actor
    assert current(svc, actor)["worker_handle"] == old
    new = wi.join(svc, "gpt", invite_code=invite)
    assert new["worker_id"] != actor
    with svc.db.read_tx() as c:
        assert c.execute("SELECT count(*) FROM research_worker_invites WHERE redeemed_actor_id IS NOT NULL").fetchone()[0] == 2
        assert c.execute("SELECT count(*) FROM events WHERE event_type='WORKER_CREDENTIAL_ROTATED'").fetchone()[0] == 0


def test_backfill_authenticated_existing_handle_no_rotation(isolated, monkeypatch):
    svc = isolated
    with monkeypatch.context() as m:
        m.delenv("MATH_HUB_WORKER_VAULT_REQUIRED")
        _, ws = issue(svc)
    actor, handle = ws["worker_id"], ws["worker_handle"]
    assert admin.status(actor) == "HANDOFF_MISSING"
    with pytest.raises(PermissionBoundaryError):
        wi.authenticate(svc, "gpt", "gpt." + "0"*64)
    assert admin.status(actor) == "HANDOFF_MISSING"
    assert wi.authenticate(svc, "gpt", handle, transport="fresh")[0] == actor
    assert current(svc, actor)["worker_handle"] == handle
    assert hash_of(svc, actor) == vault.digest(handle)
    with svc.db.read_tx() as c:
        assert c.execute("SELECT count(*) FROM events WHERE event_type='WORKER_CREDENTIAL_ROTATED'").fetchone()[0] == 0


def test_outage_during_backfill_does_not_revoke(isolated, monkeypatch, capsys):
    svc = isolated
    with monkeypatch.context() as m:
        m.delenv("MATH_HUB_WORKER_VAULT_REQUIRED")
        _, ws = issue(svc)
    def fail(*args, **kwargs):
        raise vault.VaultError("synthetic failure")
    with monkeypatch.context() as m:
        m.setattr(vault, "store", fail)
        for _ in range(2):
            assert wi.authenticate(svc, "gpt", ws["worker_handle"])[0] == ws["worker_id"]
    stderr = capsys.readouterr().err
    assert stderr.count("WORKER_VAULT_BACKFILL_FAILED") == 1
    assert ws["worker_handle"] not in stderr
    assert wi.authenticate(svc, "gpt", ws["worker_handle"])[0] == ws["worker_id"]
    assert admin.status(ws["worker_id"]) == "CURRENT"


def test_status_and_prepare_do_not_rotate_unreadable_generation(isolated):
    svc = isolated
    _, ws = issue(svc)
    actor, handle = ws["worker_id"], ws["worker_handle"]
    path = vault.target_path(actor, vault.digest(handle), vault.directory())
    path.write_bytes(b"corrupt-test-data")
    assert admin.status(actor) == "HANDOFF_UNREADABLE"
    with pytest.raises(vault.HandoffUnavailable) as exc:
        admin.prepare(actor, svc.db)
    assert exc.value.reason_code == "HANDOFF_UNREADABLE"
    assert hash_of(svc, actor) == vault.digest(handle)
    assert wi.authenticate(svc, "gpt", handle)[0] == actor
    assert path.read_bytes() == b"corrupt-test-data"


def test_stale_missing_and_idempotent_prepare(isolated, monkeypatch):
    svc = isolated
    _, ws = issue(svc)
    actor, old = ws["worker_id"], ws["worker_handle"]
    with monkeypatch.context() as m:
        m.delenv("MATH_HUB_WORKER_VAULT_REQUIRED")
        lost = wi.rotate_worker_handle(svc.db, actor)
    assert admin.status(actor) == "HANDOFF_STALE"
    admin.prepare(actor, svc.db)
    first = current(svc, actor)
    assert first["worker_handle"] not in (old, lost)
    admin.prepare(actor, svc.db)
    assert current(svc, actor) == first
    assert admin.status(actor) == "CURRENT"
    assert admin.status("gpt-"+"0"*32) == "ACTOR_UNKNOWN"


def test_operator_import_exact_current_handle_only(isolated, monkeypatch):
    svc = isolated
    with monkeypatch.context() as m:
        m.delenv("MATH_HUB_WORKER_VAULT_REQUIRED")
        _, a = issue(svc)
        _, b = issue(svc)
    with pytest.raises(vault.HandoffUnavailable):
        admin.import_current(a["worker_id"], b["worker_handle"], svc.db)
    assert admin.status(a["worker_id"]) == "HANDOFF_MISSING"
    admin.import_current(a["worker_id"], a["worker_handle"], svc.db)
    assert current(svc, a["worker_id"])["worker_handle"] == a["worker_handle"]
    assert hash_of(svc, a["worker_id"]) == vault.digest(a["worker_handle"])
    assert admin.status(b["worker_id"]) == "HANDOFF_MISSING"


def test_distinct_auth_errors_preserve_identity(isolated):
    svc = isolated
    _, ws = issue(svc)
    def call(name, args, token="gpt"):
        return dispatch_tool(svc, name, args, actor_id="gpt", auth_token=token, session_id="reconnect")
    for name, args, token, code in [
        ("commit_result", {}, "gpt", "WORKER_HANDLE_MISSING"),
        ("get_research_identity", {"worker_handle":"invalid"}, "gpt", "WORKER_HANDLE_INVALID"),
        ("get_research_identity", {"worker_handle":"gpt."+"0"*64}, "gpt", "WORKER_HANDLE_REJECTED"),
        ("get_research_identity", {}, "incorrect", "FAMILY_AUTH_REJECTED"),
    ]:
        with pytest.raises(PermissionBoundaryError) as exc:
            call(name, args, token)
        assert exc.value.reason_code == code
    assert call("get_research_identity", {})["auth_status"] == "WORKER_HANDLE_MISSING"
    result = call("get_research_identity", {"worker_handle":ws["worker_handle"]})
    assert result["worker_id"] == ws["worker_id"] and result["chat_scoped"]


@pytest.mark.skipif(os.name != "nt", reason="Windows DPAPI launcher integration")
def test_stdio_preserves_error_code_and_escrows_new_identity(tmp_path, monkeypatch):
    root = tmp_path / "instance"
    credentials = root / "data" / "client_credentials"
    credentials.mkdir(parents=True)
    (credentials / "gpt.token").write_text("synthetic-family-token", encoding="utf-8")
    (root / "data" / ".verifier_secret").write_text("synthetic-verifier-secret", encoding="utf-8")
    db = HubDatabase(root / "data" / "research_hub.db")
    svc = ResearchHubService(db, verifier_secret=b"synthetic-verifier-secret")
    svc.register_actor(actor_id="gpt", display_name="gpt", role="AI", auth_token="synthetic-family-token")
    from math_hub.v4_migration import migrate
    migrate(db)
    invite = wi.issue_invite(db, "gpt")
    monkeypatch.setenv("MATH_HUB_WORKER_VAULT_DIR", str(tmp_path / "vault"))
    monkeypatch.delenv("MATH_HUB_WORKER_VAULT_REQUIRED", raising=False)
    repo = Path(__file__).resolve().parents[2]
    # Do not inherit unrelated connector credentials in a test subprocess.
    names = ("SystemRoot", "PATH", "LOCALAPPDATA", "APPDATA", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "TEMP", "TMP", "COMSPEC")
    env = {name: os.environ[name] for name in names if name in os.environ}
    env.update(PYTHONPATH=str(repo / "core" / "src"), MATH_HUB_WORKER_VAULT_DIR=str(tmp_path / "vault"))
    requests = [
        {"jsonrpc":"2.0","id":1,"method":"initialize","params":{}},
        {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"join_research","arguments":{"invite_code":invite}}},
        {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"commit_result","arguments":{}}},
        {"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_research_identity","arguments":{"worker_handle":"wrong"}}},
    ]
    proc = subprocess.run(
        [sys.executable, "-u", str(repo / "gateway" / "stdio_gpt.py"), "gpt", str(root)],
        input="".join(json.dumps(r)+"\n" for r in requests), encoding="utf-8",
        env=env, capture_output=True, timeout=20,
    )
    assert proc.returncode == 0, proc.stderr[-1000:]
    responses = {r["id"]:r["result"] for r in map(json.loads, proc.stdout.splitlines())}
    joined = json.loads(responses[2]["content"][0]["text"])
    assert not responses[2]["isError"]
    assert current(svc, joined["worker_id"])["worker_handle"] == joined["worker_handle"]
    assert joined["worker_handle"] not in proc.stderr
    for i, code in [(3,"WORKER_HANDLE_MISSING"), (4,"WORKER_HANDLE_INVALID")]:
        assert responses[i]["isError"]
        assert json.loads(responses[i]["content"][0]["text"])["code"] == code


def test_auth_read_consolidation_no_stale_credentials(isolated, monkeypatch):
    from contextlib import contextmanager
    svc=isolated
    _,ws=issue(svc)
    actor,handle=ws["worker_id"],ws["worker_handle"]
    assert wi.authenticate(svc,"gpt",handle,transport="same")[0]==actor
    actual=svc.db.read_tx
    reads=[]
    @contextmanager
    def counted():
        reads.append(1)
        with actual() as c:
            yield c
    monkeypatch.setattr(svc.db,"read_tx",counted)
    assert wi.authenticate(svc,"gpt",handle,transport="same")[0]==actor
    assert len(reads)==1
    reads.clear()
    new=wi.rotate_worker_handle(svc.db,actor)
    with pytest.raises(PermissionBoundaryError) as error:
        wi.authenticate(svc,"gpt",handle,transport="same")
    assert error.value.reason_code=="WORKER_HANDLE_REJECTED"
    assert wi.authenticate(svc,"gpt",new,transport="same")[0]==actor
