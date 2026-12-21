"""Linux root operator only. Run with all verifiers stopped; never from MCP."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import stat
import time
import re
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'/'math_hub'))
from isolated_lean import verify_profile, verified_snapshot, PROFILE_SHA256, snapshot_identity, snapshot_permission_path


def protected_directory(path):
    for d in (path,*path.parents):
        info=d.lstat()
        if not stat.S_ISDIR(info.st_mode) or d.resolve()!=d or info.st_uid!=0 or info.st_mode&0o022:
            raise RuntimeError('Unsafe snapshot install directory')


def protected_image(image):
    info=image.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o222 or info.st_nlink!=1:
        raise RuntimeError('Unsafe snapshot image')


def mount_entries(path):
    entries=[]
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        raw=line.split(' - ',1)[0].split()[4]
        entry=Path(re.sub(r'\\([0-7]{3})',lambda m:chr(int(m[1],8)),raw))
        if entry==path or path in entry.parents:
            entries.append(entry)
    return entries


def revoke_permission(mount):
    # Directory is already verified root-owned; unlink never follows a link.
    marker=snapshot_permission_path(mount)
    marker.unlink(missing_ok=True)
    fd=os.open(marker.parent,os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


def record_permission(mount,identity):
    marker=snapshot_permission_path(mount)
    with tempfile.NamedTemporaryFile(mode='w',dir=marker.parent,prefix='.activation-',delete=False) as f:
        temp=Path(f.name)
        try:
            json.dump(identity,f,sort_keys=True)
            f.flush()
            os.fchmod(f.fileno(),0o400)
            os.fsync(f.fileno())
            os.replace(temp,marker)
            fd=os.open(marker.parent,os.O_DIRECTORY)
            try: os.fsync(fd)
            finally: os.close(fd)
        finally:
            temp.unlink(missing_ok=True)


def activate_snapshot(image,mount):
    """Offline qualification only; no permission survives a failed attempt."""
    protected_directory(image.parent)
    revoke_permission(mount)
    protected_image(image)
    if mount.exists():
        protected_directory(mount)
    else:
        mount.mkdir(mode=0o755)
        protected_directory(mount)
    existing=bool(mount_entries(mount))
    if not existing:
        if any(mount.iterdir()):
            raise RuntimeError('Snapshot mountpoint must be empty')
        subprocess.run(['mount','-t','squashfs','-o','loop,ro,nodev,nosuid',str(image),str(mount)],check=True)
    try:
        if verified_snapshot(mount) is None:
            raise RuntimeError('Mounted snapshot missing')
        before=snapshot_identity(mount)
        started=time.monotonic()
        verify_profile(mount)
        full=time.monotonic()-started
        started=time.monotonic()
        if verified_snapshot(mount) is None or snapshot_identity(mount)!=before:
            raise RuntimeError('Snapshot changed during qualification')
        record_permission(mount,before)
        return {'status':'ALREADY_MOUNTED_VERIFIED' if existing else 'MOUNTED_VERIFIED',
                'full_profile_seconds':full,'snapshot_check_seconds':time.monotonic()-started,
                'runtime_fast_path_enabled':False}
    except BaseException as exc:
        revoke_permission(mount)
        if not existing:
            try: subprocess.run(['umount',str(mount)],check=True)
            except Exception as cleanup:
                raise RuntimeError(f'Snapshot verification failed; unmount also failed: {cleanup}') from exc
        raise


def prerequisites():
    return {'squashfs_kernel':any(line.split()[-1:]==['squashfs'] for line in Path('/proc/filesystems').read_text().splitlines()),
            'mksquashfs':bool(shutil.which('mksquashfs')),
            'mount':bool(shutil.which('mount')),'umount':bool(shutil.which('umount')),
            'profile_sha256':PROFILE_SHA256}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--source-home',type=Path)
    mode.add_argument('--remount',action='store_true')
    mode.add_argument('--check-prerequisites',action='store_true')
    p.add_argument('--verifiers-stopped',action='store_true')
    a=p.parse_args()
    if a.check_prerequisites:
        result=prerequisites()
        print(json.dumps(result))
        if not all(result[k] for k in ('squashfs_kernel','mksquashfs','mount','umount')):
            raise SystemExit(1)
        return
    if not a.verifiers_stopped: p.error('Stop every verifier before installation or remount')
    if os.geteuid()!=0: p.error('Root operator required')
    base=Path('/opt/another-verifier')
    base.mkdir(mode=0o755,exist_ok=True)
    protected_directory(base)
    image=base/(PROFILE_SHA256+'.squashfs')
    mount=base/PROFILE_SHA256
    if a.remount:
        print(json.dumps(activate_snapshot(image,mount)))
        return
    if image.exists() or mount.exists(): raise RuntimeError('Existing snapshot: inspect offline; never replace a live image')
    home=a.source_home.resolve()
    toolchain,libraries=verify_profile(home)
    with tempfile.TemporaryDirectory(prefix='.build-',dir=base) as tmp:
        stage=Path(tmp)/'tree'; stage.mkdir()
        for source in [toolchain,*libraries]:
            dest=stage/source.relative_to(home)
            dest.parent.mkdir(parents=True,exist_ok=True)
            shutil.copytree(source,dest,symlinks=True)
        verify_profile(stage)
        marker=stage/'.verified-profile'; marker.write_text(PROFILE_SHA256+'\n'); marker.chmod(0o444)
        build=Path(tmp)/'verified.squashfs'
        subprocess.run(['mksquashfs',str(stage),str(build),'-noappend','-all-root','-processors','2'],check=True)
        build.chmod(0o400)
        check=Path(tmp)/'check'; check.mkdir()
        subprocess.run(['mount','-t','squashfs','-o','loop,ro,nodev,nosuid',str(build),str(check)],check=True)
        try: verify_profile(check)
        finally: subprocess.run(['umount',str(check)],check=True)
        os.rename(build,image)
    print(json.dumps(activate_snapshot(image,mount)))
    print('Verified immutable snapshot installed; use --remount --verifiers-stopped after reboot.')


if __name__=='__main__': main()
