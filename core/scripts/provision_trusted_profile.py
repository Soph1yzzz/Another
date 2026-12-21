"""Generate pinned verifier profile from an explicitly provisioned toolchain."""
import hashlib,json,os,subprocess,sys
from pathlib import Path
VERSION="4.36.0"
LEAN_COMMIT="611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9"
MATHLIB_COMMIT="fc4f59e577feb1a4956671bc04ac18aaaf8cd842"
def sha(path):
    with path.open("rb") as f:
        h=hashlib.sha256()
        for chunk in iter(lambda:f.read(4*1024*1024),b""): h.update(chunk)
        return h.hexdigest()
def tree(root):
    entries={}
    for p in sorted(root.rglob("*")):
        rel=p.relative_to(root).as_posix()
        if p.is_symlink():
            if not p.resolve().is_relative_to(root): raise RuntimeError("External symlink: "+str(p))
            entries[rel]=["link",os.readlink(p)]
        elif p.is_file(): entries[rel]=["file",p.stat().st_size,sha(p)]
        elif not p.is_dir(): raise RuntimeError("Unexpected special file: "+str(p))
    return entries
def cmd(*args,cwd=None):
    return subprocess.check_output(args,cwd=cwd,text=True).strip()
home=Path.home()
tc=home/".elan/toolchains/leanprover--lean4---v4.36.0"
m=home/"another-v3-trusted/mathlib4"
assert cmd(str(tc/"bin/lean"),"--githash")==LEAN_COMMIT
assert cmd("git","rev-parse","HEAD",cwd=m)==MATHLIB_COMMIT
assert not cmd("git","status","--porcelain","--untracked-files=no",cwd=m)
lock=json.loads((m/"lake-manifest.json").read_text())
roots=[tc]
for pkg in lock["packages"]:
    p=m/".lake/packages"/pkg["name"]
    assert cmd("git","rev-parse","HEAD",cwd=p)==pkg["rev"],pkg
    assert not cmd("git","status","--porcelain","--untracked-files=no",cwd=p),pkg
    lib=p/".lake/build/lib/lean"
    if lib.is_dir(): roots.append(lib)
roots.append(m/".lake/build/lib/lean")
assert (roots[-1]/"Mathlib.olean").is_file()
trees={}
for root in roots:
    print("Hashing",root,flush=True)
    trees[str(root.relative_to(home))]=tree(root)
out={"lean_version":VERSION,"lean_commit":LEAN_COMMIT,"mathlib_commit":MATHLIB_COMMIT,"lake_manifest_sha256":sha(m/"lake-manifest.json"),"dependencies":{p["name"]:p["rev"] for p in lock["packages"]},"roots":trees}
dest=Path(sys.argv[1])
raw=json.dumps(out,sort_keys=True,separators=(",",":")).encode()
dest.write_bytes(raw)
digest=hashlib.sha256(raw).hexdigest()
(dest.parent/"trusted_profile.py").write_text('LEAN_VERSION = "'+VERSION+'"\nLEAN_COMMIT = "'+LEAN_COMMIT+'"\nMATHLIB_COMMIT = "'+MATHLIB_COMMIT+'"\nPROFILE_SHA256 = "'+digest+'"\n\ndef current_profile(version):\n    return ("version "+LEAN_VERSION+",") in version and ("commit "+LEAN_COMMIT+",") in version and version.endswith("profile-sha256="+PROFILE_SHA256)\n',encoding="utf-8")
print("PROFILE",digest,"files",sum(len(x) for x in trees.values()),flush=True)
