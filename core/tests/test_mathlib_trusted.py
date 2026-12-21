import pytest
from math_hub.verifier import default_lean_runner,parse_print_axioms
from math_hub.trusted_profile import current_profile, PROFILE_SHA256, LEAN_COMMIT
from math_hub.models import STANDARD_ALLOWED_AXIOMS

def test_mathlib_finset_and_linarith():
    proof = """import Mathlib.Data.Finset.Card
import Mathlib.Tactic.Linarith
theorem hub_finset (n : Nat) : (Finset.card ({n} : Finset Nat)) = 1 := by simp
theorem hub_linear (a b : Int) (h : a <= b) : a + 7 <= b + 7 := by linarith
"""
    r=default_lean_runner(proof,"hub_finset",formal_statement="theorem hub_finset (n : Nat) : (Finset.card ({n} : Finset Nat)) = 1",timeout_sec=120)
    assert r.exit_code==0 and not r.unavailable,r
    assert current_profile(r.toolchain_version)
    assert set(parse_print_axioms(r.stdout,"hub_finset")) <= set(STANDARD_ALLOWED_AXIOMS)
    # leanchecker replay also checks hub_linear, which uses linarith.
def test_unapproved_import_and_module_header_rejected():
    for source in ("import Evil\ntheorem a : True := trivial","public import Mathlib\ntheorem a : True := trivial","module\nimport Mathlib\ntheorem a : True := trivial"):
        r=default_lean_runner(source,"a",formal_statement="theorem a : True")
        assert r.exit_code!=0 and not r.unavailable
def test_signed_profile_exact():
    prefix=f"Lean (version 4.36.0, commit {LEAN_COMMIT}, Release); profile-sha256="
    assert current_profile(prefix+PROFILE_SHA256)
    assert not current_profile(prefix+"0"*64)
    assert not current_profile(prefix.replace("4.36.0","4.14.0")+PROFILE_SHA256)
def test_manifest_pins_and_detects_tampering(tmp_path,monkeypatch):
    import hashlib,json,sys,importlib
    from pathlib import Path
    # Use an isolated synthetic profile. Never edit real trusted artifacts.
    root=Path(__file__).resolve().parents[1]/"src"/"math_hub"
    monkeypatch.syspath_prepend(str(root))
    m=importlib.import_module("isolated_lean")
    home=tmp_path/"home"; tc=home/".elan/toolchains"/m.VERSION; tc.mkdir(parents=True)
    f=tc/"sample.olean"; f.write_bytes(b"trusted")
    profile={"lean_version":m.LEAN_VERSION,"lean_commit":m.LEAN_COMMIT,"mathlib_commit":m.MATHLIB_COMMIT,
             "roots":{str(tc.relative_to(home)).replace("\\","/"):{"sample.olean":["file",7,hashlib.sha256(b"trusted").hexdigest()]}}}
    raw=json.dumps(profile).encode()
    manifest=tmp_path/"trusted_environment.json";manifest.write_bytes(raw)
    monkeypatch.setattr(m,"__file__",str(tmp_path/"isolated_lean.py"))
    monkeypatch.setattr(m,"PROFILE_SHA256",hashlib.sha256(raw).hexdigest())
    monkeypatch.setattr(Path,"home",classmethod(lambda cls: home))
    assert m.verify_profile()[0]==tc
    f.write_bytes(b"changed")
    with pytest.raises(RuntimeError,match="file mismatch"):m.verify_profile()
    f.write_bytes(b"trusted")
    (tc/"extra.olean").write_bytes(b"unapproved")
    with pytest.raises(RuntimeError,match="file mismatch"):m.verify_profile()
