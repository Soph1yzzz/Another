"""Offline root-only installation/qualification of a dm-verity SquashFS.

Never invoke from MCP. Stop all verifiers before mounting/unmounting or
requalifying. No automatic replacement of an existing image or mapping.
The source tree is authenticated against the pinned profile before building,
and the complete mounted profile is checked through the verity device.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"/"math_hub"))
import isolated_lean as lean
import verity_profile as vp

BLOCK=4096
BASE=Path("/opt/another-verifier")
VERITY="/usr/sbin/veritysetup"
DM="/usr/sbin/dmsetup"
LOOP="/usr/sbin/losetup"
COMPRESSION="lz4"
BUILD_MEMORY="128M"


def run(*args):
    return subprocess.run([str(x) for x in args],check=True,capture_output=True,text=True,env={**os.environ,"LC_ALL":"C"}).stdout.strip()


def sync_dir(path):
    fd=os.open(path,os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)


def revoke(mount):
    vp.protected_dir(mount.parent)
    vp.activation_path(mount).unlink(missing_ok=True)
    sync_dir(mount.parent)


def atomic_record(path,value,mode=0o444):
    with tempfile.NamedTemporaryFile(mode="w",dir=path.parent,prefix=".verity-record-",delete=False) as f:
        temp=Path(f.name)
        try:
            json.dump(value,f,sort_keys=True)
            f.flush()
            os.fchmod(f.fileno(),mode)
            os.fsync(f.fileno())
            os.replace(temp,path)
            sync_dir(path.parent)
        finally:temp.unlink(missing_ok=True)


def metadata_path(mount):
    return mount.parent/(mount.name+".verity.json")


def parse_metadata(mount):
    path=metadata_path(mount)
    if not 0<vp.protected_file(path)[2]<=4096:raise RuntimeError("Invalid verity metadata")
    meta=json.loads(path.read_text())
    if (set(meta)!={"profile","root_hash","salt","blocks"} or meta["profile"]!=mount.name
        or not vp.HEX64.fullmatch(meta["root_hash"]) or not vp.HEX64.fullmatch(meta["salt"])
        or type(meta["blocks"]) is not int or meta["blocks"]<=0):
        raise RuntimeError("Invalid verity metadata")
    data,tree=vp.image_paths(mount)
    if vp.protected_file(data)[2]!=meta["blocks"]*BLOCK or not vp.protected_file(tree)[2]:
        raise RuntimeError("Invalid image size")
    return meta


def format_tree(data,tree,profile):
    # SquashFS is block-padded by mksquashfs. Refuse partial final blocks.
    size=data.stat().st_size
    if size<=0 or size%BLOCK:raise RuntimeError("Image is not block aligned")
    tree.touch(exist_ok=False)
    output=run(VERITY,"format","--format=1","--no-superblock","--hash=sha256","--data-block-size=4096","--hash-block-size=4096",data,tree)
    def field(key):
        m=re.search(r"^"+re.escape(key)+r":\s*(\S+)",output,re.MULTILINE)
        if not m:raise RuntimeError("Unexpected veritysetup format output")
        return m[1]
    meta={"profile":profile,"root_hash":field("Root hash"),"salt":field("Salt"),"blocks":int(field("Data blocks"))}
    if (meta["blocks"]*BLOCK!=size or not vp.HEX64.fullmatch(meta["root_hash"]) or not vp.HEX64.fullmatch(meta["salt"])):
        raise RuntimeError("Invalid veritysetup result")
    for file in (data,tree):
        file.chmod(0o400)
        with file.open("rb") as f:os.fsync(f.fileno())
    return meta


def mounted(mount):
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields=line.split(" - ",1)[0].split()
        name=Path(re.sub(r"\\([0-7]{3})",lambda m:chr(int(m[1],8)),fields[4]))
        if name==mount or mount in name.parents:return True
    return False


def dev_number(dev):
    st=Path(dev).stat()
    if not stat.S_ISBLK(st.st_mode):raise RuntimeError("Not a block device")
    return str(os.major(st.st_rdev))+":"+str(os.minor(st.st_rdev))


def table_for(meta,data_dev,hash_dev):
    # Exact single read-only verity target. No ignore_corruption, no
    # check_at_most_once, no FEC, no bypass options. EIO on corruption.
    return f"0 {meta['blocks']*8} verity 1 {dev_number(data_dev)} {dev_number(hash_dev)} 4096 4096 {meta['blocks']} 0 sha256 {meta['root_hash']} {meta['salt']}"


def exact_dm(name,ident):
    fields=run(DM,"info","-c","--noheadings","--separator",":","-o","major,minor",name)
    match=re.fullmatch(r"([0-9]+)\s*:\s*([0-9]+)",fields)
    if not match:raise RuntimeError("Unknown cleanup mapping")
    number=":".join(match.groups())
    node=(Path("/sys/dev/block")/number).resolve()
    if (not re.fullmatch(r"dm-[0-9]+",node.name)
        or vp.text(node/"dm"/"name")!=name or vp.text(node/"dm"/"uuid")!=ident):
        raise RuntimeError("Cleanup mapping identity changed")
    return number


def detach_loop(loop,backing):
    if not re.fullmatch(r"/dev/loop[0-9]+",str(loop)):raise RuntimeError("Unknown cleanup loop")
    node=Path("/sys/class/block")/Path(loop).name
    if (vp.text(node/"loop"/"backing_file")!=str(backing) or vp.text(node/"ro")!="1"
        or vp.text(node/"loop"/"offset")!="0" or vp.text(node/"loop"/"sizelimit")!="0"):
        raise RuntimeError("Cleanup loop identity changed")
    run(LOOP,"--detach",loop)


def unmount_exact(mount,number):
    records=[]
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        left,right=line.split(" - ",1);fields=left.split()
        target=Path(re.sub(r"\\([0-7]{3})",lambda m:chr(int(m[1],8)),fields[4]))
        if target==mount or mount in target.parents:records.append((target,fields[2],right.split()[0]))
    if records!=[(mount,number,"squashfs")]:raise RuntimeError("Cleanup mount identity changed")
    run("umount",mount)


def check_table(name,table):
    if run(DM,"table",name).split()!=table.split():
        raise RuntimeError("Unexpected kernel verity table")
    status=run(DM,"status",name).split()
    if len(status)!=4 or status[2:]!=["verity","V"]:
        raise RuntimeError("Verity device reports corruption or unexpected status")


def make_image(source,image):
    # Bound compressor-owned cache; OS page cache is separate.
    run("mksquashfs",source,image,"-noappend","-all-root","-processors","2",
        "-mem",BUILD_MEMORY,"-comp",COMPRESSION,"-exit-on-error","-no-progress")


def compression_preflight(parent):
    """Exercise the actual kernel decoder before copying the full profile.

    Disposable loop-only mount, never a verifier authorization. Keep the
    exact backing file if cleanup fails rather than removing a live image.
    """
    vp.protected_dir(parent)
    base=Path(tempfile.mkdtemp(prefix=".compression-preflight-",dir=parent))
    source=base/"source";source.mkdir()
    image=base/"sample.squashfs"
    mount=base/"mount";mount.mkdir()
    payload=b"Another compression preflight\n"*8192
    (source/"sample").write_bytes(payload)
    loop=None;attached=False;mounted_ok=False
    try:
        make_image(source,image)
        if image.stat().st_size>=len(payload):raise RuntimeError("Preflight image did not compress")
        image.chmod(0o400)
        loop=run(LOOP,"--find","--show","--read-only",image)
        attached=True
        if not re.fullmatch(r"/dev/loop[0-9]+",loop):raise RuntimeError("Unexpected preflight loop")
        number=dev_number(loop)
        run("mount","-t","squashfs","-o","ro,nodev,nosuid",loop,mount)
        mounted_ok=True
        if (mount/"sample").read_bytes()!=payload:raise RuntimeError("Compression preflight content mismatch")
    finally:
        original=sys.exception()
        try:
            if mounted_ok:unmount_exact(mount,number)
            if attached:detach_loop(loop,image)
            shutil.rmtree(base)
        except Exception as exc:
            if original is None:raise
            original.add_note("Compression preflight cleanup incomplete: "+repr(exc))


def copy_profile_file(source,destination):
    result=shutil.copy2(source,destination)
    try:
        with open(source,"rb") as f:lean._discard_file_cache(f.fileno())
    except OSError:pass
    return result


def normalize_modes(staging):
    for root,dirs,files in os.walk(staging,followlinks=False):
        for name in [*dirs,*files]:
            p=Path(root)/name
            mode=p.lstat().st_mode
            if stat.S_ISLNK(mode):continue
            if stat.S_ISDIR(mode):p.chmod(0o555)
            elif stat.S_ISREG(mode):p.chmod(0o555 if mode&stat.S_IXUSR else 0o444)
            else:raise RuntimeError("Unexpected staging file type")
    staging.chmod(0o555)


def restore_cleanup_modes(staging):
    """Allow removal of private staging entries without CAP_DAC_OVERRIDE."""
    if staging.is_symlink():
        raise RuntimeError("Staging root redirected")
    for root,_,_ in os.walk(staging,followlinks=False):
        Path(root).chmod(0o700)


def runtime_probe(mount,user):
    import pwd
    account=pwd.getpwnam(user)
    if account.pw_uid==0:raise RuntimeError("Non-root runtime account required")
    # Root hash checks do not demonstrate access by the actual verifier UID.
    # Run the pinned manifest scan under that account.
    code=("import sys; from pathlib import Path; sys.path.insert(0,sys.argv[1]); "
          "import isolated_lean as m; m.verify_profile(Path(sys.argv[2]))")
    run("runuser","-u",user,"--","python3","-c",code,str(Path(lean.__file__).parent),mount)
    roots=[mount/name for name in json.loads(Path(lean.__file__).with_name("trusted_environment.json").read_bytes())["roots"]]
    toolchain=mount/".elan"/"toolchains"/lean.VERSION
    libs=[p for p in roots if p!=toolchain]
    with tempfile.TemporaryDirectory(prefix="another-verity-probe-") as tmp:
        work=Path(tmp)
        os.chown(work,account.pw_uid,account.pw_gid)
        source=work/"Candidate.lean"
        source.write_text("import Mathlib.Data.Finset.Basic\nimport Mathlib.Data.Finset.Card\ntheorem probe (s : Finset Nat) : s.card = s.card := rfl\n")
        os.chown(source,account.pw_uid,account.pw_gid)
        run("runuser","-u",user,"--","timeout","120","unshare","--user","--map-root-user","--net","--pid","--fork","--kill-child","--mount-proc","python3",Path(lean.__file__).resolve(),"--child",toolchain,work,"candidate","120",json.dumps([str(x) for x in libs]),"Candidate","4096")


def mount_qualified(mount,meta,*,runtime_user):
    """Mount a new mapping only; publish only after full check."""
    vp.protected_dir(mount.parent)
    if mounted(mount) or os.path.lexists(vp.activation_path(mount)) or os.path.lexists(vp.recovery_path(mount)):
        raise RuntimeError("Existing active/recovery state; inspect offline, never revoke on duplicate")
    if not mount.exists():mount.mkdir(mode=0o755)
    vp.protected_dir(mount)
    if any(mount.iterdir()):raise RuntimeError("Mountpoint is not empty")
    data,tree=vp.image_paths(mount)
    vp.protected_file(data);vp.protected_file(tree)
    nonce=uuid.uuid4().hex
    name="another-verity-"+nonce
    ident="ANOTHER-VERITY-"+meta["root_hash"]+"-"+nonce
    loops=[];created=False;is_mounted=False
    try:
        for file in (data,tree):
            loop=run(LOOP,"--find","--show","--read-only",file)
            if not re.fullmatch(r"/dev/loop[0-9]+",loop):raise RuntimeError("Unexpected loop name")
            loops.append(loop)
        table=table_for(meta,*loops)
        run(DM,"create",name,"--readonly","--uuid",ident,"--table",table)
        created=True
        check_table(name,table)
        dev=Path("/dev/mapper")/name
        if not dev.exists():run(DM,"mknodes",name)
        run("mount","-t","squashfs","-o","ro,nodev,nosuid",dev,mount)
        is_mounted=True
        before=vp.binding(mount,meta["profile"],meta["root_hash"],meta["salt"],meta["blocks"],ident)
        # Record an exact cleanup identity before any lengthy qualification.
        # This is not an execution permission.
        atomic_record(vp.recovery_path(mount),before)
        started=time.monotonic()
        lean.verify_profile(mount)
        runtime_probe(mount,runtime_user)
        full=time.monotonic()-started
        check_table(name,table)
        after=vp.binding(mount,meta["profile"],meta["root_hash"],meta["salt"],meta["blocks"],ident)
        if before!=after:raise RuntimeError("Verity binding changed during qualification")
        atomic_record(vp.activation_path(mount),after)
        vp.recovery_path(mount).unlink()
        sync_dir(mount.parent)
        start=time.monotonic()
        if lean.active_snapshot(mount) is None:raise RuntimeError("Runtime binding not accepted")
        return {"status":"QUALIFIED_VERITY_SNAPSHOT","full_profile_seconds":full,"binding_seconds":time.monotonic()-start,"dm_name":name,"loops":loops}
    except BaseException as original:
        errors=[]
        if is_mounted and "before" in locals():
            try:atomic_record(vp.recovery_path(mount),before)
            except Exception as exc:errors.append("save recovery: "+str(exc))
        try:revoke(mount)
        except Exception as exc:errors.append("revoke: "+str(exc))
        try:
            if created:
                number=exact_dm(name,ident)
                if is_mounted:unmount_exact(mount,number)
                if exact_dm(name,ident)!=number:raise RuntimeError("Cleanup mapping changed after unmount")
                run(DM,"remove","--retry",name)
            for loop,backing in reversed(list(zip(loops,(data,tree)))):
                detach_loop(loop,backing)
        except Exception as exc:errors.append(str(exc))
        if not errors:
            try:
                if mount.exists() and not mounted(mount) and not any(mount.iterdir()):mount.rmdir()
                vp.recovery_path(mount).unlink(missing_ok=True)
                sync_dir(mount.parent)
            except Exception as exc:errors.append(str(exc))
        if errors:original.add_note("Cleanup incomplete: "+str(errors)+f"; inspect exact mapping {name}, loops {loops}, mount {mount}")
        raise


def build(mount,home,*,runtime_user):
    vp.protected_dir(mount.parent)
    data,tree=vp.image_paths(mount);meta_path=metadata_path(mount)
    if any(os.path.lexists(p) for p in (data,tree,meta_path,mount,vp.activation_path(mount),vp.recovery_path(mount))):
        raise RuntimeError("Existing snapshot files: never overwrite")
    compression_preflight(mount.parent)
    tools,libs=lean.verify_profile(home,discard_cache=True)
    with tempfile.TemporaryDirectory(prefix=".verity-build-",dir=mount.parent) as tmp:
        tmp=Path(tmp);staging=tmp/"tree";staging.mkdir()
        for source in [tools,*libs]:
            dest=staging/source.relative_to(home)
            dest.parent.mkdir(parents=True,exist_ok=True)
            shutil.copytree(source,dest,symlinks=True,copy_function=copy_profile_file)
        lean.verify_profile(staging,discard_cache=True)
        marker=staging/".verified-profile"
        marker.write_text(lean.PROFILE_SHA256+"\n");marker.chmod(0o444)
        image=tmp/"profile.squashfs";hash_tree=tmp/"profile.hash"
        try:
            normalize_modes(staging)
            make_image(staging,image)
        except BaseException as original:
            try:restore_cleanup_modes(staging)
            except Exception as exc:original.add_note("Cannot restore staging directory permissions: "+str(exc))
            raise
        else:restore_cleanup_modes(staging)
        meta=format_tree(image,hash_tree,lean.PROFILE_SHA256)
        os.rename(image,data);os.rename(hash_tree,tree);sync_dir(mount.parent)
        atomic_record(meta_path,meta)
    return mount_qualified(mount,parse_metadata(mount),runtime_user=runtime_user)


def exact_record(mount,path):
    vp.protected_dir(mount.parent)
    size=vp.protected_file(path)[2]
    if not 0<size<=16384:raise RuntimeError("Invalid recovery record")
    saved=json.loads(path.read_text())
    current=vp.binding(mount,lean.PROFILE_SHA256,saved["root_hash"],saved["salt"],saved["blocks"],saved["uuid"])
    if current!=saved:raise RuntimeError("Recovery binding changed; inspect manually")
    return saved


def quarantine(mount,saved):
    # The separate cleanup identity cannot authorize execution.
    try:atomic_record(vp.recovery_path(mount),saved)
    except BaseException as original:
        try:revoke(mount)
        except Exception as exc:original.add_note("Could not revoke activation record: "+str(exc))
        raise
    else:revoke(mount)


def health_check(mount):
    saved=vp.active_binding(mount,lean.PROFILE_SHA256)
    if saved is None:raise RuntimeError("No active verity snapshot")
    data,tree=vp.image_paths(mount)
    table=f"0 {saved['blocks']*8} verity 1 {saved['slaves'][str(data)][0]} {saved['slaves'][str(tree)][0]} 4096 4096 {saved['blocks']} 0 sha256 {saved['root_hash']} {saved['salt']}"
    try:check_table(saved["dm_name"],table)
    except BaseException as original:
        try:quarantine(mount,saved)
        except Exception as exc:original.add_note("Quarantine incomplete: "+str(exc))
        raise
    print("VERITY_HEALTHY")


def deactivate(mount):
    # Recovery is deliberately conservative if an earlier partial cleanup
    # removed the mount or changed the mapping. Never detach unknown devices.
    recovery=vp.recovery_path(mount)
    if recovery.exists():
        saved=exact_record(mount,recovery)
        revoke(mount)
    else:
        saved=vp.active_binding(mount,lean.PROFILE_SHA256)
        if saved is None:raise RuntimeError("No active verity snapshot")
        quarantine(mount,saved)
    number=exact_dm(saved["dm_name"],saved["uuid"])
    unmount_exact(mount,number)
    if exact_dm(saved["dm_name"],saved["uuid"])!=number:raise RuntimeError("Cleanup mapping changed after unmount")
    run(DM,"remove","--retry",saved["dm_name"])
    for backing,(major_minor,_) in saved["slaves"].items():
        node=Path("/sys/dev/block")/major_minor
        detach_loop("/dev/"+node.resolve().name,backing)
    if mounted(mount) or any(mount.iterdir()):raise RuntimeError("Unexpected mount residue")
    mount.rmdir()
    recovery.unlink()
    sync_dir(mount.parent)
    print("DEACTIVATED")


def main():
    import fcntl
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--source-home",type=Path)
    mode.add_argument("--remount",action="store_true")
    mode.add_argument("--deactivate",action="store_true")
    mode.add_argument("--health-check",action="store_true")
    parser.add_argument("--runtime-user")
    parser.add_argument("--verifiers-stopped",action="store_true")
    args=parser.parse_args()
    if os.geteuid()!=0:parser.error("Root operator required")
    if not args.health_check and not args.verifiers_stopped:parser.error("Stop all verifiers before mount changes")
    BASE.mkdir(mode=0o755,exist_ok=True)
    vp.protected_dir(BASE)
    mount=BASE/lean.PROFILE_SHA256
    # Serialize root maintenance operations. Health check also uses this lock.
    with (BASE/".verity-maintenance.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if args.health_check:health_check(mount);return
        if args.deactivate:deactivate(mount);return
        if not args.runtime_user:parser.error("--runtime-user required")
        if args.remount:
            result=mount_qualified(mount,parse_metadata(mount),runtime_user=args.runtime_user)
        else:result=build(mount,args.source_home.resolve(strict=True),runtime_user=args.runtime_user)
        print(json.dumps(result,sort_keys=True))

if __name__=="__main__":main()
