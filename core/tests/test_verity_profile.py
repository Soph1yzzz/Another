"""Trust contract tests; real Linux mount/corruption tests are separate."""
import importlib.util
import json
from pathlib import Path
import sys
import pytest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"/"math_hub"))
import verity_profile as vp

@pytest.fixture
def record(tmp_path,monkeypatch):
    mount=tmp_path/("a"*64)
    mount.mkdir()
    row={"schema":2,"profile":"a"*64,"root_hash":"b"*64,"salt":"c"*64,
         "blocks":16,"uuid":"ANOTHER-VERITY-"+"b"*64+"-"+"d"*32,"boot":"boot","mount":"mount"}
    path=vp.activation_path(mount)
    path.write_text(json.dumps(row))
    monkeypatch.setattr(vp,"protected_dir",lambda p:None)
    monkeypatch.setattr(vp,"protected_file",lambda p,**kw:[1,2,p.stat().st_size,0,0])
    monkeypatch.setattr(vp,"binding",lambda *a:dict(row))
    return mount,row,path

def test_exact_record_and_changed_binding(record,monkeypatch):
    mount,row,path=record
    assert vp.active_binding(mount,mount.name)==row
    monkeypatch.setattr(vp,"binding",lambda *a:{**row,"boot":"new boot"})
    with pytest.raises(RuntimeError,match="changed"):vp.active_binding(mount,mount.name)

def test_missing_or_orphan_record_not_fast_path(record):
    mount,row,path=record
    path.unlink()
    with pytest.raises((RuntimeError,OSError)):vp.active_binding(mount,mount.name)
    mount.rmdir()
    assert vp.active_binding(mount,mount.name) is None
    path.write_text(json.dumps(row))
    with pytest.raises(RuntimeError,match="Orphan"):vp.active_binding(mount,mount.name)

def test_type_mismatch_rejected(record):
    mount,row,path=record
    path.write_text(json.dumps({**row,"blocks":True}))
    with pytest.raises(RuntimeError):vp.active_binding(mount,mount.name)

def test_exact_table_no_corruption_bypass(monkeypatch):
    script=ROOT/"scripts"/"provision_verity_snapshot.py"
    spec=importlib.util.spec_from_file_location("verity_provision_test",script)
    p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)
    monkeypatch.setattr(p,"dev_number",lambda d:{"data":"7:0","hash":"7:1"}[d])
    meta={"blocks":16,"root_hash":"b"*64,"salt":"c"*64}
    table=p.table_for(meta,"data","hash")
    assert table.split()==["0","128","verity","1","7:0","7:1","4096","4096","16","0","sha256","b"*64,"c"*64]
    monkeypatch.setattr(p,"run",lambda *args:table+" 1 ignore_corruption")
    with pytest.raises(RuntimeError,match="table"):p.check_table("mapping",table)
    monkeypatch.setattr(p,"run",lambda *args:table if args[1]=="table" else "0 128 verity C")
    with pytest.raises(RuntimeError,match="corruption"):p.check_table("mapping",table)

def test_recovery_record_blocks_fallback(record):
    mount,row,path=record
    path.unlink();mount.rmdir()
    vp.recovery_path(mount).write_text(json.dumps(row))
    with pytest.raises(RuntimeError,match="recovery"):vp.active_binding(mount,mount.name)

def test_qualification_require_survives_python_optimization():
    import ast
    path=ROOT/"scripts"/"qualify_verity_profile.py"
    tree=ast.parse(path.read_text(encoding="utf-8"))
    require=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="require")
    ns={}
    exec(compile(ast.Module(body=[require],type_ignores=[]),str(path),"exec",optimize=2),ns)
    with pytest.raises(RuntimeError,match="failure"):ns["require"](False,"failure")
    # Acceptance paths cannot disappear under python -O.
    assert not any(isinstance(n,ast.Assert) for n in ast.walk(tree))
    tree=ast.parse((ROOT/"scripts"/"qualify_verity_synthetic.py").read_text(encoding="utf-8"))
    assert not any(isinstance(n,ast.Assert) for n in ast.walk(tree))


@pytest.mark.parametrize("opt",[[],["-O"]])
def test_fixture_and_cases_at_entry_point(opt):
    import subprocess
    program="""
from pathlib import Path
import sys
sys.path.insert(0,sys.argv[1])
import qualify_verity_profile as q
from isolated_lean import LEAN_VERSION,LEAN_COMMIT,PROFILE_SHA256
cases,_=q.load_cases(Path(sys.argv[1])/'verity_qualification_cases.json')
for case in cases:
    ok=case['success']
    events=[('version',0),('candidate',0),('expected',0),('checker',0 if ok else 1)]
    if ok:events.append(('replay',0))
    row={'exit_code':0 if ok else 1,'timed_out':False,'unavailable':False,'mode':'verity',
         'diagnostics':[{'stage':'trusted_environment','mode':'dm_verity_snapshot'}]+[{'stage':s,'exit_code':c} for s,c in events],
         'toolchain_version':f'Lean (version {LEAN_VERSION}, commit {LEAN_COMMIT}, Release); profile-sha256={PROFILE_SHA256}',
         'stdout':f"'{case['name']}' does not depend on any axioms" if ok else '',
         'stderr':'' if ok else 'Check.lean:8:0: error: Target theorem type differs from registered formal statement'}
    q.validate_case(row,case)
    mutants=[dict(row,diagnostics=row['diagnostics'][:-1]),dict(row,unavailable=True),
             dict(row,stdout='bad axiom report') if ok else dict(row,stderr='Candidate.lean:1:1: error: another error')]
    for mutant in mutants:
        try:q.validate_case(mutant,case)
        except RuntimeError:pass
        else:raise RuntimeError('Invalid result accepted')
"""
    subprocess.run([sys.executable,"-B",*opt,"-c",program,str(ROOT/"scripts")],check=True)


def test_exact_same_paths_but_changed_binding_is_rejected(monkeypatch,tmp_path):
    import isolated_lean as lean
    initial=({"boot":"same","uuid":"one"},(tmp_path/".elan"/"toolchains"/"lean",[]))
    changed=({"boot":"same","uuid":"two"},initial[1])
    observed=iter([initial,changed])
    monkeypatch.setattr(lean,"active_snapshot_state",lambda:next(observed))
    scans=[]
    monkeypatch.setattr(lean,"verify_profile",lambda root,**kw:scans.append((root,kw)))
    monkeypatch.setattr(lean,"linux_cache_mb",lambda:123)
    with pytest.raises(RuntimeError,match="changed during verification"):
        lean.validate_snapshot_outcome(initial,failed=True,discard_cache=True)
    assert scans==[(tmp_path,{"discard_cache":True})]
    monkeypatch.setattr(lean,"active_snapshot_state",lambda:changed)
    with pytest.raises(RuntimeError,match="binding changed"):
        lean.validate_snapshot_outcome(initial,failed=False)


def test_work_error_preserved_if_cleanup_also_fails(monkeypatch,tmp_path):
    sys.path.insert(0,str(ROOT/"scripts"))
    import qualify_verity_profile as q
    def fail(message):
        raise RuntimeError(message)
    monkeypatch.setattr(q,"deactivate",lambda _:fail("cleanup error"))
    with pytest.raises(RuntimeError,match="work error") as exc:
        q.mounted_casework(tmp_path,lambda:fail("work error"))
    assert "cleanup error" in exc.value.__notes__[0]

def test_image_builder_uses_bounded_supported_compressor(monkeypatch,tmp_path):
    sys.path.insert(0,str(ROOT/"scripts"))
    import provision_verity_snapshot as p
    commands=[]
    monkeypatch.setattr(p,"run",lambda *args:commands.append(args))
    p.make_image(tmp_path/"source",tmp_path/"image")
    args=commands[0]
    assert args[args.index("-comp")+1]=="lz4"
    assert args[args.index("-mem")+1]=="128M"
    assert "-exit-on-error" in args
    assert "-noappend" in args


def test_build_checks_compressor_before_profile_copy(monkeypatch,tmp_path):
    sys.path.insert(0,str(ROOT/"scripts"))
    import provision_verity_snapshot as p
    monkeypatch.setattr(p.vp,"protected_dir",lambda _:None)
    def rejected(_):raise RuntimeError("unsupported compression")
    monkeypatch.setattr(p,"compression_preflight",rejected)
    monkeypatch.setattr(p.lean,"verify_profile",lambda *a,**k:pytest.fail("Full profile scan ran before preflight"))
    with pytest.raises(RuntimeError,match="unsupported compression"):
        p.build(tmp_path/("a"*64),tmp_path/"home",runtime_user="fixture")


def test_full_hash_runtime_never_selects_snapshot(monkeypatch):
    import isolated_lean as lean
    observed=[]
    monkeypatch.setattr(lean,"require_full_hash_profile",lambda:observed.append(True))
    monkeypatch.setattr(vp,"active_binding",lambda *a:pytest.fail("unqualified runtime attempted fast path"))
    assert lean.active_snapshot_state() is None and observed==[True]
    def reject():raise RuntimeError("snapshot state present")
    monkeypatch.setattr(lean,"require_full_hash_profile",reject)
    with pytest.raises(RuntimeError,match="snapshot state present"):lean.active_snapshot_state()


@pytest.mark.parametrize("suffix",["",".verity-active.json",".verity-recovery.json"])
def test_full_hash_gate_rejects_all_snapshot_states(tmp_path,monkeypatch,suffix):
    import isolated_lean as lean
    monkeypatch.setattr(vp,"protected_dir",lambda p:None)
    mount=tmp_path/"profile"
    lean.require_full_hash_profile(mount)
    path=Path(str(mount)+suffix)
    path.write_text("even an invalid record")
    with pytest.raises(RuntimeError,match="snapshot state present"):lean.require_full_hash_profile(mount)


def test_full_hash_gate_fails_closed_on_unreadable_path(tmp_path,monkeypatch):
    import isolated_lean as lean
    monkeypatch.setattr(vp,"protected_dir",lambda p:None)
    mount=tmp_path/"profile"
    original=Path.lstat
    def denied(p):
        if p==mount:raise PermissionError("cannot inspect")
        return original(p)
    monkeypatch.setattr(Path,"lstat",denied)
    with pytest.raises(PermissionError):lean.require_full_hash_profile(mount)


def test_startup_requires_exact_positive_receipt(monkeypatch):
    import subprocess
    from math_hub import verifier
    monkeypatch.setattr(verifier,"_detect_backend",lambda:"linux")
    calls=[]
    def probe(*a,**kw):
        calls.append(a[0])
        return subprocess.CompletedProcess(a[0],0,"FULL_HASH_ONLY\n","")
    monkeypatch.setattr(verifier.subprocess,"run",probe)
    verifier.require_full_hash_startup()
    assert calls[0][-1]=="--require-full-hash"
    for rc,out in [(0,""),(1,"FULL_HASH_ONLY"),(0,"dm_verity_snapshot")]:
        monkeypatch.setattr(verifier.subprocess,"run",lambda *a,**kw:subprocess.CompletedProcess(a,rc,out,"refused"))
        with pytest.raises(RuntimeError,match="startup refused"):verifier.require_full_hash_startup()


def test_cli_refuses_before_database_access(monkeypatch):
    from math_hub import cli,verifier
    def reject():raise RuntimeError("snapshot present")
    monkeypatch.setattr(verifier,"require_full_hash_startup",reject)
    monkeypatch.setattr(cli,"HubDatabase",lambda *a:pytest.fail("DB accessed before release gate"))
    monkeypatch.setattr(sys,"argv",["math-hub","run-verifier","--once"])
    with pytest.raises(SystemExit) as exc:cli.main()
    assert exc.value.code==78
    monkeypatch.setattr(sys,"argv",["math-hub","run-verifier","--parallel","2"])
    with pytest.raises(SystemExit) as exc:cli.main()
    assert exc.value.code==2
