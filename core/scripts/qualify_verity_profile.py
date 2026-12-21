"""Real-profile qualification in a private mount namespace.

Run as root with all verifiers stopped. Builds a staged image under a new
operator-owned path, never the production mount. The unprivileged test
wrapper changes only the test mount path (no sandbox or budget overrides).
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import uuid
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/"src"/"math_hub"))
import isolated_lean as lean
import verity_profile as vp
from provision_verity_snapshot import build,deactivate,mount_qualified,parse_metadata,COMPRESSION,BUILD_MEMORY
CASES_LF_SHA256="76b4b9f255a411c78a53cb1cb8c63bd547ecd6d5ad7a6f020f454aa3e3716d40"
CASES=(("qual_ok",True),("qual_bad",False),("qual_mathlib",True))
TYPE_ERROR=re.compile(r"Check\.lean:[0-9]+:[0-9]+: error: Target theorem type differs from registered formal statement")

def require(condition,message):
    if not condition:raise RuntimeError(message)


def load_cases(path):
    raw=path.read_bytes()
    canonical=raw.replace(b"\r\n",b"\n")
    require(hashlib.sha256(canonical).hexdigest()==CASES_LF_SHA256,"Fixture digest does not match the audited cases")
    cases=json.loads(canonical)
    require([(c["name"],c["success"]) for c in cases]==list(CASES),"Unexpected qualification case set")
    return cases,hashlib.sha256(raw).hexdigest()


def validate_case(row,case):
    require(row["unavailable"] is False and row["timed_out"] is False,"Qualification infrastructure failure")
    require(lean.LEAN_VERSION+", " in row["toolchain_version"] and lean.LEAN_COMMIT+"," in row["toolchain_version"]
        and row["toolchain_version"].endswith("profile-sha256="+lean.PROFILE_SHA256),"Qualification toolchain mismatch")
    diagnostics=row["diagnostics"]
    mode="dm_verity_snapshot" if row["mode"]=="verity" else "full_hash"
    require(diagnostics and diagnostics[0]["stage"]=="trusted_environment" and diagnostics[0]["mode"]==mode,"Qualification mode mismatch")
    events=[(d["stage"],d["exit_code"]) for d in diagnostics[1:] if "exit_code" in d]
    expected=[("version",0),("candidate",0),("expected",0),("checker",0 if case["success"] else 1)]
    if case["success"]:expected.append(("replay",0))
    require(events==expected,"Qualification failed at the wrong stage")
    if case["success"]:
        require(row["exit_code"]==0 and row["stdout"].strip()==f"'{case['name']}' does not depend on any axioms"
                and not row["stderr"].strip(),"Positive qualification axiom/replay result mismatch")
    else:
        errors=[line for line in row["stderr"].splitlines() if ": error:" in line]
        require(row["exit_code"]==1 and len(errors)==1 and TYPE_ERROR.fullmatch(errors[0])
                and row["stdout"]=="","Negative qualification did not reject the intended theorem type")


def verify_source(candidate):
    require(re.fullmatch(r"[0-9a-f]{40}",candidate),"Exact Git SHA required")
    # Allow a clean Windows CRLF checkout when inspected by Git inside WSL.
    git=["git","-c",f"safe.directory={root.parent}","-c","core.autocrlf=true","-C",str(root.parent)]
    def query(*args):
        return subprocess.run([*git,*args],check=True,text=True,capture_output=True,
                              env={**os.environ,"GIT_OPTIONAL_LOCKS":"0"}).stdout.strip()
    require(query("rev-parse","HEAD")==candidate,"Wrong candidate HEAD")
    require(not query("status","--porcelain","--untracked-files=normal","--","core"),"Candidate core checkout changed")


def require_private_namespace():
    require(os.stat("/proc/self/ns/mnt").st_ino!=os.stat("/proc/1/ns/mnt").st_ino,"Private mount namespace required")
    require(not any(token.startswith(("shared:","master:")) for line in Path("/proc/self/mountinfo").read_text().splitlines()
                    for token in line.split(" - ",1)[0].split()[6:]),"Private mount propagation required")


def mounted_casework(mount, action):
    try:result=action()
    except BaseException as original:
        try:deactivate(mount)
        except Exception as exc:original.add_note("Qualification cleanup incomplete: "+repr(exc))
        raise
    deactivate(mount)
    return result


def main():
    import pwd
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases",type=Path,default=Path(__file__).with_name("verity_qualification_cases.json"))
    parser.add_argument("--candidate",required=True)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--source-user",required=True)
    parser.add_argument("--verifiers-stopped",action="store_true",required=True)
    args=parser.parse_args()
    if os.geteuid()!=0:parser.error("Root required")
    require_private_namespace()
    verify_source(args.candidate)
    user=pwd.getpwnam(args.source_user)
    require(user.pw_uid!=0,"Actual non-root verifier account required")
    home=Path(user.pw_dir).resolve(strict=True)
    cases,cases_sha=load_cases(args.cases)
    result={"candidate":args.candidate,"profile":lean.PROFILE_SHA256,"runs":[],"status":"INCOMPLETE",
            "uid":user.pw_uid,"gid":user.pw_gid,"runtime_user":user.pw_name,
            "settings":{"mount_namespace":"private","source":"trusted_profile","compression":COMPRESSION,"compressor_memory":BUILD_MEMORY,
                        "python_optimize":sys.flags.optimize,
                        "cases":{c["name"]:{k:c["request"][k] for k in ("timeout","memory_mb","max_parallel","discard_profile_cache")} for c in cases}},
            "cases_sha256":cases_sha,"cases_lf_sha256":CASES_LF_SHA256}
    # Atomic reservation prevents overwrite, even for simultaneous qualification attempts.
    with args.output.open("x",encoding="utf-8") as fout:json.dump(result,fout)
    base=Path("/opt")/("another-verity-qualification-"+uuid.uuid4().hex)
    base.mkdir(mode=0o755)
    vp.protected_dir(base)
    mount=base/lean.PROFILE_SHA256
    result["base"]=str(base)
    def save():
        # Result is not a root authorization. Windows-mounted output may not
        # support directory fsync; atomic rename in the same directory.
        with tempfile.NamedTemporaryFile(mode="w",encoding="utf-8",dir=args.output.parent,delete=False) as out:
            tmp=Path(out.name)
            try:
                json.dump(result,out,indent=2)
                out.flush()
                os.fsync(out.fileno())
                out.close()
                os.replace(tmp,args.output)
            finally:
                out.close()
                tmp.unlink(missing_ok=True)
    def run_case(case,mode,phase="initial"):
        # Imported actual staged runner, with explicit isolated mount only.
        code=("import sys; from pathlib import Path; sys.path.insert(0,sys.argv[1]); "
              "import isolated_lean as m; actual=m.active_snapshot_state; "
              "m.active_snapshot_state=lambda:actual(Path(sys.argv[2])); m.main()")
        path=mount if mode=="verity" else base/"absent-test-mount"
        started=time.monotonic()
        proc=subprocess.run(["runuser","-u",user.pw_name,"--","python3","-B","-c",code,
                             str(root/"src"/"math_hub"),str(path)],
                             input=json.dumps(case["request"]),encoding="utf-8",capture_output=True,timeout=900)
        if proc.returncode:raise RuntimeError("Actual Lean helper failed: "+proc.stderr[-4000:])
        res=json.loads(proc.stdout)
        row={"name":case["name"],"mode":mode,"phase":phase,"wall_seconds":time.monotonic()-started,
             "exit_code":res["exit_code"],"unavailable":res.get("unavailable"),"timed_out":res.get("timed_out"),
             "toolchain_version":res.get("toolchain_version"),"diagnostics":res.get("diagnostics"),
             "stdout":res.get("stdout"),"stderr":res.get("stderr")}
        result["runs"].append(row);save()
        print("LEAN",case["name"],mode,row["exit_code"],round(row["wall_seconds"],3),flush=True)
        validate_case(row,case)
        return row
    save()
    print("BUILD",base,flush=True)
    started=time.monotonic()
    info=build(mount,home,runtime_user=user.pw_name)
    def initial_cases():
        result["build_wall_seconds"]=time.monotonic()-started
        result["qualification"]=info
        result["image_bytes"]=vp.image_paths(mount)[0].stat().st_size
        result["tree_bytes"]=vp.image_paths(mount)[1].stat().st_size
        save();print("QUALIFIED",json.dumps(result["qualification"]),flush=True)
        for case in cases:
            fast=run_case(case,"verity")
            normal=run_case(case,"full_hash")
            require(fast["exit_code"]==normal["exit_code"] and fast["toolchain_version"]==normal["toolchain_version"] and fast["stdout"]==normal["stdout"] and fast["stderr"]==normal["stderr"],"Modes disagree")
        initial={r["name"]:r for r in result["runs"] if r["mode"]=="full_hash"}
        require(len(initial)==3 and len(result["runs"])==6,"Missing initial cases")
        return initial
    initial=mounted_casework(mount,initial_cases)
    # Recreate mapping from persisted root-hash metadata, full requalification.
    info=mount_qualified(mount,parse_metadata(mount),runtime_user=user.pw_name)
    def remount_cases():
        result["remount"]=info
        require(lean.active_snapshot(mount) is not None,"Remount not active")
        for case in cases:
            again=run_case(case,"verity","remount")
            before=initial[case["name"]]
            require(all(again[k]==before[k] for k in ("exit_code","toolchain_version","stdout","stderr")),"Remount outcome differs")
    mounted_casework(mount,remount_cases)
    require(len(result["runs"])==9 and not mount.exists() and not vp.activation_path(mount).exists() and not vp.recovery_path(mount).exists(),"Incomplete qualification cleanup")
    verify_source(args.candidate)
    result["equivalence"]="PASS";result["status"]="PASS";save()
    print("PASS full real Lean profile verification and remount",flush=True)
if __name__=="__main__":main()
