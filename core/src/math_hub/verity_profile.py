"""Linux dm-verity binding checks; no root operations in verifier runtime.

The trusted root operator qualifies the image through the kernel mapping.
Unprivileged workers may only consume that exact boot/mount/device binding.
Root is inside the existing verifier trust boundary.
"""
import json
import os
import re
import stat
from pathlib import Path

HEX64=re.compile(r"[0-9a-f]{64}")
DM_UUID=re.compile(r"ANOTHER-VERITY-[0-9a-f]{64}-[0-9a-f]{32}")


def protected_dir(path):
    for p in (path,*path.parents):
        info=p.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022 or p.resolve()!=p:
            raise RuntimeError("Untrusted verity directory")


def protected_file(path,*,readable=False):
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o222 or info.st_nlink!=1:
        raise RuntimeError("Untrusted verity file")
    if readable and not info.st_mode&0o004: raise RuntimeError("Unreadable activation record")
    return [info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns]


def activation_path(mount):
    return mount.parent/(mount.name+".verity-active.json")


def recovery_path(mount):
    return mount.parent/(mount.name+".verity-recovery.json")

def image_paths(mount):
    return mount.parent/(mount.name+".squashfs"),mount.parent/(mount.name+".verity-tree")


def text(p):
    return p.read_text().strip()


def binding(mount,profile,root_hash,salt,blocks,uuid):
    mount=Path(mount)
    if (mount.name!=profile or not HEX64.fullmatch(profile) or not HEX64.fullmatch(root_hash)
        or not HEX64.fullmatch(salt) or type(blocks) is not int or blocks<=0
        or not DM_UUID.fullmatch(uuid) or not uuid.startswith("ANOTHER-VERITY-"+root_hash+"-")):
        raise RuntimeError("Invalid verity activation identity")
    protected_dir(mount)
    data,tree=image_paths(mount)
    data_info=protected_file(data); tree_info=protected_file(tree)
    if data_info[2]!=blocks*4096 or tree_info[2]<=0 or tree_info[2]%4096:
        raise RuntimeError("Invalid verity backing sizes")
    matches=[]
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        left,right=line.split(" - ",1);fields=left.split();tail=right.split()
        name=Path(re.sub(r"\\([0-7]{3})",lambda m:chr(int(m[1],8)),fields[4]))
        if name==mount or mount in name.parents: matches.append((name,fields,tail,line))
    if len(matches)!=1:raise RuntimeError("Verity mount missing or overlays present")
    name,fields,tail,line=matches[0]
    if (name!=mount or fields[3]!="/" or tail[0]!="squashfs"
        or not {"ro","nodev","nosuid"}<=set(fields[5].split(",")) or "ro" not in tail[2].split(",")):
        raise RuntimeError("Invalid verity SquashFS mount")
    dev=Path("/sys/dev/block")/fields[2]
    if (not re.fullmatch(r"dm-[0-9]+",dev.resolve().name) or text(dev/"ro")!="1"
        or text(dev/"dm"/"uuid")!=uuid or text(dev/"dm"/"suspended")!="0"
        or int(text(dev/"size"))!=blocks*8):
        raise RuntimeError("Verity mapping identity mismatch")
    slaves={}
    for child in (dev/"slaves").iterdir():
        if (not re.fullmatch(r"loop[0-9]+",child.name) or text(child/"ro")!="1"
            or text(child/"loop"/"offset")!="0" or text(child/"loop"/"sizelimit")!="0"):
            raise RuntimeError("Invalid verity loop device")
        backing=text(child/"loop"/"backing_file")
        if backing in slaves:raise RuntimeError("Duplicate verity backing device")
        slaves[backing]=[text(child/"dev"),int(text(child/"size"))]
    if set(slaves)!={str(data),str(tree)} or slaves[str(data)][1]!=blocks*8 or slaves[str(tree)][1]*512!=tree_info[2]:
        raise RuntimeError("Verity backing device mismatch")
    return {"schema":2,"profile":profile,"root_hash":root_hash,"salt":salt,"blocks":blocks,"uuid":uuid,
            "boot":text(Path("/proc/sys/kernel/random/boot_id")),"mount":line,"device":fields[2],
            "dm_name":text(dev/"dm"/"name"),"data":data_info,"tree":tree_info,"slaves":slaves}


def active_binding(mount,profile):
    path=activation_path(mount)
    if os.path.lexists(recovery_path(mount)):raise RuntimeError("Verity maintenance/recovery incomplete")
    if not os.path.lexists(mount):
        if os.path.lexists(path):raise RuntimeError("Orphan verity activation record")
        return None
    protected_dir(mount.parent)
    size=protected_file(path,readable=True)[2]
    if not 0<size<=16384:raise RuntimeError("Invalid verity activation record size")
    try:
        value=json.loads(path.read_text())
        if not isinstance(value,dict) or value.get("schema")!=2:raise ValueError("Invalid schema")
        actual=binding(mount,profile,value["root_hash"],value["salt"],value["blocks"],value["uuid"])
        if json.dumps(actual,sort_keys=True)!=json.dumps(value,sort_keys=True):
            raise ValueError("Activation identity changed")
        return actual
    except (OSError,ValueError,KeyError,TypeError) as exc:
        raise RuntimeError("Unqualified or changed verity snapshot") from exc
