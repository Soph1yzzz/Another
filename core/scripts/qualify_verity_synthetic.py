"""Root-only disposable Linux test; use unshare --mount --propagation private."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/"src"/"math_hub"))
import isolated_lean as lean
import verity_profile as vp
from provision_verity_snapshot import format_tree, mount_qualified, deactivate, run, table_for, DM, LOOP, check_table

def require(condition,message):
    if not condition:raise RuntimeError(message)

def main():
    require(os.geteuid()==0,"Root required")
    with tempfile.TemporaryDirectory(prefix="another-verity-test-",dir="/run") as tmp:
        base=Path(tmp);base.chmod(0o755)
        tree=base/"source";tree.mkdir()
        rel=".elan/toolchains/"+lean.VERSION
        tc=tree/rel;tc.mkdir(parents=True)
        raw=b"".join(hashlib.sha256(str(i).encode()).digest() for i in range(2048))
        (tc/"sample").write_bytes(raw);(tc/"sample").chmod(0o600);tc.chmod(0o700)
        manifest=json.dumps({"lean_version":lean.LEAN_VERSION,"lean_commit":lean.LEAN_COMMIT,
           "mathlib_commit":lean.MATHLIB_COMMIT,"roots":{rel:{"sample":["file",len(raw),hashlib.sha256(raw).hexdigest()]}}}).encode()
        (base/"trusted_environment.json").write_bytes(manifest)
        lean.__file__=str(base/"isolated_lean.py")
        lean.PROFILE_SHA256=hashlib.sha256(manifest).hexdigest()
        marker=tree/".verified-profile";marker.write_text(lean.PROFILE_SHA256+"\n");marker.chmod(0o444)
        mount=base/lean.PROFILE_SHA256
        image,hash_tree=vp.image_paths(mount)
        import provision_verity_snapshot as provision
        import pwd
        user=pwd.getpwuid(1000).pw_name
        provision.normalize_modes(tree)
        # Synthetic profile deliberately contains no Lean binary. Exercise
        # normalization and the unprivileged content scan, not a fake Lean import.
        def probe(mount,user):
            code="import sys; from pathlib import Path; sys.path.insert(0,sys.argv[1]); import isolated_lean as m; m.__file__=sys.argv[2]; m.PROFILE_SHA256=sys.argv[3]; m.verify_profile(Path(sys.argv[4]))"
            run("runuser","-u",user,"--","python3","-c",code,str(root/"src"/"math_hub"),lean.__file__,lean.PROFILE_SHA256,mount)
        provision.runtime_probe=probe
        provision.compression_preflight(base)
        provision.make_image(tree,image)
        meta=format_tree(image,hash_tree,lean.PROFILE_SHA256)
        result=mount_qualified(mount,meta,runtime_user=user)
        try:
            require(lean.active_snapshot(mount)[0]==mount/rel,"Wrong root")
            # Runtime must work as ordinary WSL user, not just root.
            import pwd
            user=pwd.getpwuid(1000).pw_name
            code="import sys; from pathlib import Path; sys.path.insert(0,sys.argv[1]); import isolated_lean as m; m.__file__=sys.argv[2]; m.PROFILE_SHA256=sys.argv[3]; sys.exit(0 if m.active_snapshot(Path(sys.argv[4])) is not None else 1)"
            run("runuser","-u",user,"--","python3","-c",code,str(root/"src"/"math_hub"),lean.__file__,lean.PROFILE_SHA256,mount)
            record=vp.activation_path(mount)
            saved=record.read_bytes()
            record.unlink()
            try:lean.active_snapshot(mount)
            except (RuntimeError,OSError):pass
            else:raise AssertionError("Unapproved mount accepted")
            record.write_bytes(saved);record.chmod(0o444)
            require(lean.active_snapshot(mount) is not None,"Activation lost")
            try:mount_qualified(mount,meta,runtime_user=user)
            except RuntimeError:pass
            else:raise RuntimeError("Duplicate mount accepted")
            require(record.read_bytes()==saved,"Duplicate request erased activation")
            provision.health_check(mount)
            print("PASS actual verity SquashFS and unprivileged runtime",result,flush=True)
        finally:deactivate(mount)
        require(lean.active_snapshot(mount) is None,"Full hash fallback unavailable")
        # Test actual corruption in a disposable image before creating a
        # new mapping (no cache ambiguity). Kernel must return EIO.
        data=base/"raw-data";data.write_bytes(b"X"*1048576)
        hashes=base/"raw-tree"
        meta=format_tree(data,hashes,lean.PROFILE_SHA256)
        data.chmod(0o600)
        with data.open("r+b",buffering=0) as f:
            f.seek(4096);f.write(b"Y"*4096);os.fsync(f.fileno())
        data.chmod(0o400)
        loops=[];name="another-corruption-test-"+uuid.uuid4().hex;created=False
        try:
            for file in (data,hashes):loops.append(run(LOOP,"--find","--show","--read-only",file))
            table=table_for(meta,*loops)
            run(DM,"create",name,"--readonly","--table",table);created=True
            run(DM,"mknodes",name)
            # Udev may probe the bad block before this read. A C status
            # is expected and must not prevent the EIO test.
            require(run(DM,"table",name).split()==table.split(),"Wrong dm table")
            dev=Path("/dev/mapper")/name
            fd=os.open(dev,os.O_RDONLY)
            try:
                try:os.pread(fd,4096,4096)
                except OSError as exc:
                    require(exc.errno==5,str(exc))
                    print("PASS kernel rejects corrupted data block with EIO",flush=True)
                else:raise AssertionError("Corrupt block returned data")
            finally:os.close(fd)
            require(run(DM,"status",name).split()[-1]=="C","Corruption status missing")
        finally:
            if created:run(DM,"remove","--retry",name)
            for loop in reversed(loops):run(LOOP,"--detach",loop)

if __name__=="__main__":main()
