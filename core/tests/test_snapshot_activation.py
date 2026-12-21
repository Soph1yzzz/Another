"""Operator-only activation: mock mounts, never touch the live verifier."""
import importlib.util
from pathlib import Path
import pytest


@pytest.fixture
def activation(tmp_path, monkeypatch):
    path=Path(__file__).resolve().parents[1]/"scripts"/"provision_immutable_snapshot.py"
    spec=importlib.util.spec_from_file_location("snapshot_activation_test",path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    image=tmp_path/"profile.squashfs"
    image.write_bytes(b"synthetic")
    mount=tmp_path/"mount"
    calls=[]
    monkeypatch.setattr(module,"protected_directory",lambda p:None)
    monkeypatch.setattr(module,"protected_image",lambda p:None)
    monkeypatch.setattr(module,"mount_entries",lambda p:[])
    monkeypatch.setattr(module.subprocess,"run",lambda cmd,**kw:calls.append(cmd[0]))
    monkeypatch.setattr(module,"verify_profile",lambda p:calls.append("full_profile"))
    def check(p):
        calls.append("mount_binding")
        return ("toolchain",[])
    monkeypatch.setattr(module,"verified_snapshot",check)
    monkeypatch.setattr(module,"revoke_permission",lambda p:None)
    monkeypatch.setattr(module,"record_permission",lambda p,identity:None)
    monkeypatch.setattr(module,"snapshot_identity",lambda p:{"test":True})
    return module,image,mount,calls


def test_activation_checks_exact_profile(activation):
    m,image,mount,calls=activation
    result=m.activate_snapshot(image,mount)
    assert result["status"]=="MOUNTED_VERIFIED"
    assert result["full_profile_seconds"]>=0 and result["snapshot_check_seconds"]>=0
    assert calls==["mount","mount_binding","full_profile","mount_binding"]


def test_profile_mismatch_unmounts_only_own_mount(activation,monkeypatch):
    m,image,mount,calls=activation
    def fail(p):
        raise RuntimeError("wrong profile")
    monkeypatch.setattr(m,"verify_profile",fail)
    with pytest.raises(RuntimeError,match="wrong profile"):
        m.activate_snapshot(image,mount)
    assert calls==["mount","mount_binding","umount"]
    assert image.read_bytes()==b"synthetic"


def test_existing_mount_never_replaced_on_failure(activation,monkeypatch):
    m,image,mount,calls=activation
    mount.mkdir()
    monkeypatch.setattr(m,"mount_entries",lambda p:[p])
    def fail(p):
        raise RuntimeError("wrong binding")
    monkeypatch.setattr(m,"verified_snapshot",fail)
    with pytest.raises(RuntimeError,match="wrong binding"):
        m.activate_snapshot(image,mount)
    assert calls==[]


def test_nonempty_mountpoint_rejected(activation):
    m,image,mount,calls=activation
    mount.mkdir()
    (mount/"unexpected").write_text("keep")
    with pytest.raises(RuntimeError,match="empty"):
        m.activate_snapshot(image,mount)
    assert calls==[]

def test_existing_missing_binding_cannot_pass(activation,monkeypatch):
    m,image,mount,calls=activation
    mount.mkdir()
    monkeypatch.setattr(m,"mount_entries",lambda p:[p])
    monkeypatch.setattr(m,"verified_snapshot",lambda p:None)
    with pytest.raises(RuntimeError,match="missing"):
        m.activate_snapshot(image,mount)
    assert calls==[]

def test_cleanup_failure_preserves_original_error(activation,monkeypatch):
    m,image,mount,calls=activation
    def fail(p): raise ValueError("original profile failure")
    def run(cmd,**kw):
        if cmd[0]=="umount": raise OSError("busy")
    monkeypatch.setattr(m,"verify_profile",fail)
    monkeypatch.setattr(m.subprocess,"run",run)
    with pytest.raises(RuntimeError,match="unmount also failed") as e:
        m.activate_snapshot(image,mount)
    assert isinstance(e.value.__cause__,ValueError)

def test_runtime_requires_verity_activation(activation):
    import isolated_lean
    _,_,mount,_=activation
    assert isolated_lean.active_snapshot(mount) is None
    mount.mkdir()
    with pytest.raises((RuntimeError,OSError)):
        isolated_lean.active_snapshot(mount)
