"""Linux-only trusted Lean runner. Requires Landlock + PID/network namespaces.

The candidate and the checker run in distinct restricted processes. Candidate
stdout is never used as evidence. No host home, project, or network is exposed.
"""
from __future__ import annotations

from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor
import ctypes
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import signal
import time

from axiom_report import parse_print_axioms
from trusted_profile import LEAN_VERSION, LEAN_COMMIT, MATHLIB_COMMIT, PROFILE_SHA256
from memory_budget import cache_page_plan,validate_memory_tier,linux_available_mb,linux_admission,linux_cache_mb,GUEST_CACHE_MIN_MB
from resource_reservations import reserve,reserve_maintenance,begin_cache_advice
VERSION = "leanprover--lean4---v" + LEAN_VERSION

def _discard_file_cache(fd, length=0):
    # Advisory only; no privileged global drop_caches, sync, or proof data writes.
    try:
        os.posix_fadvise(fd,0,length,os.POSIX_FADV_DONTNEED)
        return True
    except (AttributeError,OSError):
        return False


class _TimedReader:
    """Transparent file_digest reader. Only trusted input bytes are counted."""
    def __init__(self, stream):
        self.stream = stream
        self.read_ns = self.total = 0

    def readable(self):
        return self.stream.readable()

    def readinto(self, buffer):
        start = time.perf_counter_ns()
        size = self.stream.readinto(buffer)
        self.read_ns += time.perf_counter_ns() - start
        if size:
            self.total += size
        return size


def _guest_sample():
    # Linux counters are guest-wide except self/io. No file names or argv.
    out = {}
    for path, fields in (
        ("/proc/meminfo", ("MemAvailable", "Cached", "Dirty", "Writeback", "SwapFree")),
        ("/proc/vmstat", ("pgfault", "pgmajfault", "pgpgin", "pgpgout", "pswpin", "pswpout")),
        ("/proc/self/io", ("read_bytes", "write_bytes")),
    ):
        try:
            for line in Path(path).read_text().splitlines():
                key, n, *_ = line.split()
                key = key.rstrip(":")
                if key in fields:
                    out[key] = int(n)
        except Exception:
            pass
    try:
        out["iowait_ticks"] = int(Path("/proc/stat").read_text().splitlines()[0].split()[5])
    except Exception:
        pass
    return out


def digest(p,discard_cache=False,*,cost=None,discard_bytes=0,size_hint=None):
    with p.open("rb") as f:
        # Hint sequential access for large files only. This never permits a
        # cached digest or omitting an entry from the trusted manifest.
        try:
            # Reuse the enumeration size for the I/O hint only. Always hash
            # through EOF, even if the file has changed since enumeration.
            if (size_hint if size_hint is not None else os.fstat(f.fileno()).st_size) >= 1048576:
                os.posix_fadvise(f.fileno(),0,0,os.POSIX_FADV_SEQUENTIAL)
        except (AttributeError,OSError):
            pass
        reader = _TimedReader(f) if cost is not None else f
        start = time.perf_counter_ns()
        result=hashlib.file_digest(reader,"sha256").hexdigest()
        if cost is not None:
            cost.extend((reader.total, reader.read_ns, time.perf_counter_ns()-start))
        if discard_cache: _discard_file_cache(f.fileno(),discard_bytes)
        return result

def check_module_axioms(output, spec):
    """A recompiled module must report exactly its signed axiom set."""
    target = spec["target_declaration"]
    if not isinstance(target, str) or not target:
        raise RuntimeError("Missing independent module axiom report target")
    actual = parse_print_axioms(output, target)
    if actual is None:
        raise RuntimeError("Missing independent module axiom report")
    if actual != sorted(spec["axioms"]):
        raise RuntimeError("Module axiom report differs from its signed source evidence")


def files_for(name):
    return [name+suffix for suffix in (".olean",".olean.private",".olean.server")]

def copy_module(src,dest,name,expected_hashes=None,*,byte_limit=None):
    """Pin the directory and each file descriptor; hash exactly the bytes copied."""
    hashes={}
    directory=os.open(src,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for filename in files_for(name):
            try:
                fd=os.open(filename,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
            except FileNotFoundError:
                if filename==name+".olean": raise
                continue
            with os.fdopen(fd,"rb") as reader:
                info=os.fstat(reader.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_size>128*1024**2:
                    raise RuntimeError("Invalid compiled module file")
                h=hashlib.sha256()
                total=0
                with (dest/filename).open("xb") as writer:
                    while chunk:=reader.read(1024*1024):
                        total+=len(chunk)
                        if total>128*1024**2: raise RuntimeError("Compiled module size limit")
                        if byte_limit is not None:
                            byte_limit -= len(chunk)
                            if byte_limit < 0:
                                raise RuntimeError("Dependency scratch limit exceeded")
                        writer.write(chunk)
                        h.update(chunk)
                hashes[filename]=h.hexdigest()
        if expected_hashes is not None and hashes!=expected_hashes:
            raise RuntimeError("Signed module digest mismatch")
        return hashes
    finally:
        os.close(directory)

# Only short-lived, already attested dependency copies qualify. The shared
# cache itself is never put on LEAN_PATH. Limit total payload even if a file
# grows while being copied. Nothing here can authorize a proof.
RAM_COPY_MB = 256


def _ram_dependencies(stack, cache, modules, memory_mb):
    if not cache or not modules or not all(s.get("cache_hashes") for s in modules):
        return None
    shm = Path("/dev/shm")
    try:
        info = shm.lstat()
        if (not stat.S_ISDIR(info.st_mode) or shm.resolve() != shm or info.st_uid != 0
                or not info.st_mode & stat.S_ISVTX):
            return None
        mounts = [line.split(" - ", 1)[1].split()[0]
                  for line in Path("/proc/self/mountinfo").read_text().splitlines()
                  if line.split()[4] == str(shm)]
        if mounts != ["tmpfs"] or shutil.disk_usage(shm).free < 2 * RAM_COPY_MB * 1048576:
            return None
        free = linux_available_mb()
        if free is None or not linux_admission(memory_mb, free - RAM_COPY_MB):
            return None
        with ExitStack() as trial:
            dest = Path(trial.enter_context(tempfile.TemporaryDirectory(dir=shm, prefix="another-deps-")))
            budget = RAM_COPY_MB * 1048576
            for spec in modules:
                hashes = copy_module(cache/spec["cache_key"], dest, spec["name"],
                                     spec["cache_hashes"], byte_limit=budget)
                budget -= sum((dest/name).stat().st_size for name in hashes)
            if not linux_admission(memory_mb, linux_available_mb()):
                return None
            stack.enter_context(trial.pop_all())
            return dest
    except (OSError, RuntimeError, IndexError):
        # Never import a partially copied tree. The disk path authenticates
        # each file afresh or recompiles it under the normal verifier.
        return None


def private_cache_root(home,namespace):
    parent=home/".another-trusted-modules-v1"
    for path in (parent,parent/namespace):
        path.mkdir(exist_ok=True,mode=0o700)
        fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            if os.fstat(fd).st_uid!=os.getuid(): raise OSError("Cache directory owner mismatch")
            os.fchmod(fd,0o700)
        finally:
            os.close(fd)
    return parent/namespace

def publish_cache(root,key,source,name,hashes):
    """Publish an immutable whole directory; concurrent writers cannot mix files."""
    with tempfile.TemporaryDirectory(prefix=".module-",dir=root) as temporary:
        stage=Path(temporary)/"entry"
        stage.mkdir(mode=0o700)
        copy_module(source,stage,name,hashes)
        os.rename(stage,root/key)

# Both bounds apply. Existing immutable entries never get replaced.
MODULE_ENTRY_LIMIT = 1024
MODULE_BYTE_LIMIT = 2 * 1024**3


def record_verified_module(root, key, source, name, hashes):
    """Called only after full independent module verification in this run."""
    dest = root / key
    if not os.path.lexists(dest):
        if not cache_has_capacity(root, key, sum((source/n).stat().st_size for n in hashes)):
            return "capacity"
        try:
            publish_cache(root, key, source, name, hashes)
            return "published"
        except OSError:
            if not os.path.lexists(dest):
                raise
    # A previous run may have timed out before the host signed its manifest.
    # Compare every file with fresh output. Never import unsigned cached bytes.
    with tempfile.TemporaryDirectory(prefix=".compare-", dir=root) as tmp:
        copy_module(dest, Path(tmp), name, hashes)
    return "matched"


def cache_has_capacity(root, key, incoming_bytes):
    """Best-effort per-database bound; verification itself never requires caching."""
    total=0
    entries=0
    try:
        for entry in root.iterdir():
            if not re.fullmatch(r"[0-9a-f]{64}",entry.name) or entry.is_symlink() or not entry.is_dir():
                continue
            if entry.name==key:
                continue
            entries+=1
            for file in entry.iterdir():
                if not file.is_symlink() and file.is_file():
                    total+=file.stat().st_size
            if entries>=MODULE_ENTRY_LIMIT or total+incoming_bytes>MODULE_BYTE_LIMIT:
                return False
        return incoming_bytes<=MODULE_BYTE_LIMIT
    except OSError:
        return False

def _hash_io_priority():
    # Only disposable reader threads run at idle I/O priority. The verifier
    # main thread and the subsequent Lean process retain normal scheduling.
    if sys.platform != "linux":
        return
    try:
        import subprocess
        subprocess.run(["/usr/bin/ionice", "-c", "3", "-p", str(threading.get_native_id())],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=2, check=False)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _profile_progress(cost, readers):
    """Bounded samples at completed batch boundaries. Never decide trust."""
    try:
        now = time.monotonic_ns()
        points = cost.setdefault("progress", [])
        if len(points) >= 48 or now < cost.get("_next_sample_ns", 0):
            return
        cost["_next_sample_ns"] = now + 5_000_000_000
        sample = _guest_sample()
        points.append([time.time_ns()//1000000, cost["files"], cost["bytes"],
                       sample.get("read_bytes"), sample.get("Cached"),
                       sample.get("MemAvailable"), readers])
    except Exception:
        pass


def verify_profile(home=None,*,discard_cache=False,cost=None,advice_mb=None,quiet=False):
    manifest=Path(__file__).with_name("trusted_environment.json")
    raw=manifest.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=PROFILE_SHA256:
        raise RuntimeError("Trusted profile manifest hash mismatch")
    data=json.loads(raw)
    if (data["lean_version"],data["lean_commit"],data["mathlib_commit"])!=(LEAN_VERSION,LEAN_COMMIT,MATHLIB_COMMIT):
        raise RuntimeError("Trusted profile version mismatch")
    roots=[]
    home=Path(home or Path.home()).resolve()
    # Never use this set for file enumeration, hashing, comparison or approval.
    plan = None
    if discard_cache and advice_mb is not None:
        plan = cache_page_plan(data["roots"], advice_mb, os.sysconf("SC_PAGE_SIZE"))
    for name,entries in data["roots"].items():
        root=home/name
        if not root.is_dir() or root.resolve()!=root or not root.is_relative_to(home):
            raise RuntimeError("Trusted root missing or redirected: "+name)
        actual={}
        files=[]
        scan_start = time.perf_counter_ns()
        pending=[root]
        while pending:
            with os.scandir(pending.pop()) as entries_on_disk:
                for item in entries_on_disk:
                    p=Path(item.path)
                    rel=p.relative_to(root).as_posix()
                    info=item.stat(follow_symlinks=False)
                    if stat.S_ISLNK(info.st_mode):
                        if not p.resolve().is_relative_to(root): raise RuntimeError("External symlink: "+rel)
                        actual[rel]=["link",os.readlink(p)]
                    elif stat.S_ISREG(info.st_mode): files.append((rel,p,info.st_size))
                    elif stat.S_ISDIR(info.st_mode): pending.append(p)
                    else: raise RuntimeError("Unexpected file type: "+rel)
        if cost is not None:
            cost["scan_ns"] += time.perf_counter_ns() - scan_start
        def hash_file(item):
            rel,p,size=item
            stats = [] if cost is not None else None
            extent = plan.get((name,rel),0) if plan is not None else 0
            release = discard_cache and (plan is None or extent > 0)
            value = digest(p,release,cost=stats,discard_bytes=extent,size_hint=size)
            return rel,["file",size,value],stats
        # Bound queued futures and simultaneous reads. Every file is still
        # digested and the full manifest is compared before starting Lean.
        # Locality within each directory, with a bounded set of readers.
        files.sort(key=lambda item:item[0])

        # Amortize executor overhead for small adjacent files. Large files
        # remain individual work units, with the same two-reader limit.
        def batches(page):
            group = []
            size = 0
            for item in page:
                if group and (len(group) >= 16 or size + item[2] > 262144):
                    yield group
                    group, size = [], 0
                group.append(item)
                size += item[2]
            if group:
                yield group

        def hash_batch(group):
            return [hash_file(item) for item in group]

        from itertools import chain
        with ThreadPoolExecutor(max_workers=1 if quiet else 2, initializer=_hash_io_priority) as pool:
            for first in range(0,len(files),256):
                chunks = pool.map(hash_batch, batches(files[first:first+256]))
                for rel,value,stats in chain.from_iterable(chunks):
                    actual[rel]=value
                    if cost is not None:
                        cost["files"] += 1
                        cost["bytes"] += stats[0]
                        cost["read_sum_ns"] += stats[1]
                        cost["digest_other_sum_ns"] += stats[2] - stats[1]
                if cost is not None:
                    _profile_progress(cost, 1 if quiet else 2)
        if actual!=entries:
            keys=set(actual)^set(entries)
            changed=next(iter(keys),None) or next((k for k in actual if actual[k]!=entries[k]),"unknown")
            raise RuntimeError("Trusted profile file mismatch: "+name+"/"+changed)
        roots.append(root)
    toolchain=home/".elan"/"toolchains"/VERSION
    if toolchain not in roots: raise RuntimeError("Toolchain not in trusted profile")
    return toolchain,[p for p in roots if p!=toolchain]


def verified_snapshot(mount=None):
    """Only trust an operator-installed, root-owned read-only SquashFS mount.

    Absence falls back to full hashing; an installed but invalid snapshot fails closed.
    The root operator is inside the verifier's existing trust boundary.
    """
    mount=Path(mount or (Path('/opt/another-verifier')/PROFILE_SHA256))
    if not mount.exists(): return None
    if mount.resolve()!=mount or mount.stat().st_uid!=0:
        raise RuntimeError('Snapshot root is redirected or not root-owned')
    for parent in mount.parents:
        info=parent.stat()
        if info.st_uid!=0 or info.st_mode & 0o022:
            raise RuntimeError('Untrusted snapshot ancestor')
    entries=[]
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        left,right=line.split(' - ',1)
        fields=left.split(); tail=right.split()
        path=Path(re.sub(r'\\([0-7]{3})',lambda m:chr(int(m[1],8)),fields[4]))
        if path==mount or mount in path.parents: entries.append((path,fields,tail))
    if len(entries)!=1:
        raise RuntimeError('Snapshot must be a single mount without overlays')
    path,fields,tail=entries[0]
    if path!=mount or fields[3]!='/' or tail[0]!='squashfs' or not {'ro','nodev','nosuid'}<=set(fields[5].split(',')) or 'ro' not in tail[2].split(','):
        raise RuntimeError('Snapshot must be a read-only SquashFS filesystem')
    image=mount.parent/(PROFILE_SHA256+'.squashfs')
    image_info=image.lstat()
    if not stat.S_ISREG(image_info.st_mode) or image_info.st_uid!=0 or image_info.st_mode&0o222 or image_info.st_nlink!=1:
        raise RuntimeError('Snapshot backing image is not protected')
    # Bind the live mount to the exact root-owned backing image, not merely
    # to a filesystem type or an attestation string from another image.
    if not re.fullmatch(r'/dev/loop[0-9]+',tail[1]): raise RuntimeError('Unexpected snapshot mount source')
    device=Path('/sys/class/block')/Path(tail[1]).name
    if (device/'ro').read_text().strip()!='1' or (device/'loop'/'backing_file').read_text().strip()!=str(image):
        raise RuntimeError('Snapshot backing device mismatch')
    marker=mount/'.verified-profile'
    info=marker.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode & 0o222 or marker.read_text().strip()!=PROFILE_SHA256:
        raise RuntimeError('Snapshot attestation mismatch')
    raw=Path(__file__).with_name('trusted_environment.json').read_bytes()
    if hashlib.sha256(raw).hexdigest()!=PROFILE_SHA256: raise RuntimeError('Trusted profile manifest hash mismatch')
    roots=[mount/name for name in json.loads(raw)['roots']]
    if any(not root.is_dir() or root.resolve()!=root for root in roots): raise RuntimeError('Snapshot root missing')
    toolchain=mount/'.elan'/'toolchains'/VERSION
    if toolchain not in roots: raise RuntimeError('Toolchain not in trusted profile')
    return toolchain,[p for p in roots if p!=toolchain]
def snapshot_permission_path(mount):
    return mount.parent/(mount.name+'.activation.json')


def snapshot_identity(mount):
    """Identity of this boot, mount and backing file, not a content hash."""
    image=mount.parent/(mount.name+'.squashfs')
    info=image.lstat()
    mounts=[]
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        fields=line.split(' - ',1)[0].split()
        name=Path(re.sub(r'\\([0-7]{3})',lambda m:chr(int(m[1],8)),fields[4]))
        if name==mount or mount in name.parents: mounts.append(line)
    if len(mounts)!=1: raise RuntimeError('Snapshot identity is ambiguous')
    return {'profile':PROFILE_SHA256,'boot':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'mount':mounts[0],'image':[info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns]}


def require_full_hash_profile(mount=None):
    """Release gate: reject any installed snapshot state, not just valid ones.

    Check ancestors before absence. Only ENOENT means absent; inaccessible,
    symlinked or otherwise ambiguous state must never authorize this release.
    No runtime switch can enable the unqualified acceleration path.
    """
    from verity_profile import protected_dir, activation_path, recovery_path
    mount=Path(mount if mount is not None else Path('/opt/another-verifier')/PROFILE_SHA256)
    for parent in reversed(mount.parents):
        try: parent.lstat()
        except FileNotFoundError: return
        protected_dir(parent)
    for path in (mount,activation_path(mount),recovery_path(mount)):
        try: path.lstat()
        except FileNotFoundError: continue
        raise RuntimeError("Full-hash-only release: snapshot state present: "+str(path))


def active_snapshot_state(mount=None):
    """Fail closed on installed but unqualified snapshots.

    Only dm-verity can take the fast path; legacy loop-only SquashFS
    and a missing/stale activation record never authorize it.
    """
    from verity_profile import active_binding
    if mount is None:
        require_full_hash_profile()
        return None
    # Explicit operator qualification helpers may inspect a private test mount.
    # The shipping runtime never supplies this argument.
    mount=Path(mount)
    binding=active_binding(mount,PROFILE_SHA256)
    if binding is None: return None
    marker=mount/'.verified-profile'
    info=marker.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o222 or marker.read_text().strip()!=PROFILE_SHA256:
        raise RuntimeError("Verity profile attestation mismatch")
    raw=Path(__file__).with_name('trusted_environment.json').read_bytes()
    if hashlib.sha256(raw).hexdigest()!=PROFILE_SHA256:raise RuntimeError("Trusted profile manifest hash mismatch")
    roots=[mount/name for name in json.loads(raw)['roots']]
    if any(not root.is_dir() or root.resolve()!=root for root in roots):raise RuntimeError("Verity profile root missing")
    toolchain=mount/'.elan'/'toolchains'/VERSION
    if toolchain not in roots:raise RuntimeError("Toolchain not in trusted profile")
    return binding,(toolchain,[p for p in roots if p!=toolchain])


def active_snapshot(mount=None):
    state=active_snapshot_state(mount)
    return state[1] if state is not None else None


def validate_snapshot_outcome(snapshot, *, failed, discard_cache=False):
    """Compare the exact original binding, not just its reused paths."""
    if active_snapshot_state()!=snapshot:raise RuntimeError("Snapshot binding changed")
    if not failed:return None
    started=time.monotonic()
    root=snapshot[1][0].parents[2]
    before=linux_cache_mb()
    # A mathematical failure and a backing read error cannot be separated
    # using candidate output. Keep the independent pinned profile scan.
    verify_profile(root,discard_cache=discard_cache)
    after=linux_cache_mb()
    if active_snapshot_state()!=snapshot:raise RuntimeError("Snapshot binding changed during verification")
    return {"stage":"verity_failure_profile_recheck",
            "wall_seconds":round(time.monotonic()-started,6),
            "guest_cache_before_mb":before,"guest_cache_after_mb":after,
            "discard_profile_cache":discard_cache}


READ = (1 << 2) | (1 << 3)
EXEC = 1
WRITE = (1 << 1) | sum(1 << i for i in range(4, 15))


class Ruleset(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class PathRule(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def isolate(toolchain: Path, work: Path, writable: bool, timeout: int, libraries: list[Path]) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    def check(result):
        if result < 0:
            raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
        return result
    abi = check(libc.syscall(444, 0, 0, 1))
    if abi < 3:
        raise RuntimeError("Landlock ABI 3+ is required; refusing unsandboxed Lean")
    attrs = Ruleset((1 << 15) - 1)
    fd = check(libc.syscall(444, ctypes.byref(attrs), ctypes.sizeof(attrs), 0))
    try:
        def allow(path: Path, access: int):
            if not path.exists():
                return
            if not path.is_dir():
                access &= (1 << 0) | (1 << 2) | (1 << 1)
            parent = os.open(path, os.O_PATH | os.O_CLOEXEC)
            try:
                rule = PathRule(access, parent)
                check(libc.syscall(445, fd, 1, ctypes.byref(rule), 0))
            finally:
                os.close(parent)
        allow(toolchain, READ | EXEC)
        for library in libraries:
            allow(library, READ | EXEC)
        for path in ("/usr/lib", "/usr/lib64", "/lib", "/lib64", "/etc/ld.so.cache"):
            allow(Path(path), READ | EXEC)
        allow(Path("/dev/urandom"), READ)
        allow(Path("/dev/null"), READ | (1 << 1))
        # This is a newly mounted procfs in the private PID namespace.
        allow(Path("/proc"), READ)
        allow(work, READ | (WRITE if writable else 0))
        check(libc.prctl(38, 1, 0, 0, 0))
        check(libc.syscall(446, fd, 0))
        # Remove capabilities from the exec bounding set before Lean starts.
        for cap in range(64):
            result = libc.prctl(24, cap, 0, 0, 0)
            if result < 0 and ctypes.get_errno() != 22:
                check(result)
    finally:
        os.close(fd)
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (32 * 1024**3, 32 * 1024**3))
    resource.setrlimit(resource.RLIMIT_FSIZE, (128 * 1024**2, 128 * 1024**2))
    resource.setrlimit(resource.RLIMIT_CPU, (2 * timeout, 2 * timeout + 1))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _limit_dump_mappings():
    # Piped crash handlers (including WSL) can ignore RLIMIT_CORE. Set the
    # inherited mapping mask only in this fresh child, before Landlock.
    # Keep RLIMIT_CORE=0 as well. Kernel notes may still be emitted.
    mask = Path("/proc/self/coredump_filter")
    mask.write_text("0\n", encoding="ascii")
    if int(mask.read_text(encoding="ascii"), 16) != 0:
        raise RuntimeError("Cannot limit sandbox crash mappings")


def child(toolchain: Path, work: Path, mode: str, timeout: int, libraries: list[Path], module_name="Candidate", memory_mb=4096) -> None:
    validate_memory_tier(memory_mb)
    try:
        _limit_dump_mappings()
    except (OSError, ValueError, RuntimeError):
        # The parent treats exit 125 as unavailable, never a failed proof.
        raise SystemExit(125) from None
    os.chdir(work)
    isolate(toolchain, work, mode in ("candidate","expected"), timeout, libraries)
    lean = str(toolchain / "bin" / "lean")
    # Trusted CLI budget only; candidate set_option remains forbidden.
    heartbeat = 200000 if timeout <= 120 else 600000 if timeout <= 300 else 1200000
    args = [lean, "--trust=0", f"--memory={memory_mb}", "--threads=2", f"-DmaxHeartbeats={heartbeat}"]
    if mode == "candidate":
        args += ["-o", module_name+".olean", module_name+".lean"]
    elif mode == "expected":
        args += ["-o", "Expected.olean", "Expected.lean"]
    elif mode == "checker":
        args += ["Check.lean"]
    elif mode == "replay":
        lean = str(toolchain / "bin" / "leanchecker")
        args = [lean, module_name]
    elif mode == "version":
        args = [lean, "--version"]
    else:
        raise ValueError("unknown mode")
    # Work is last: local candidate files can never shadow pinned library modules.
    lean_path=os.pathsep.join(map(str,[*libraries,toolchain/"lib/lean",work]))
    os.execve(lean, args, {"PATH": str(toolchain / "bin"), "HOME": str(work), "LEAN_SYSROOT":str(toolchain), "LEAN_PATH": lean_path, "TMPDIR": str(work), "LANG": "C.UTF-8"})


HEARTBEAT_RE = re.compile(r"(?m)^(?:[^\n]*\.lean:\d+:\d+:[ \t]*)?error:[ \t]*\(deterministic\) timeout(?: at [^\n,]+)?,[ \t]*maximum number of heartbeats \(\d+\) has been reached[ \t]*$")
MEMORY_RE = re.compile(r"(?m)^(?:[^\n]*\.lean:\d+(?::\d+)?:[ \t]*)?error:[ \t]*\(kernel\) excessive memory consumption detected(?:[ \t][^\n]*)?$")

def resource_kind(result, metric):
    rc=result.returncode
    if metric.get("output_limit_exceeded"): return "OUTPUT_LIMIT"
    if metric.get("rss_limit_exceeded"): return "MEMORY_LIMIT"
    if rc==0: return None
    detail=result.stdout+"\n"+result.stderr
    masked=rc==1 and not result.stdout.strip() and result.stderr.strip()=="unshare: sigprocmask unblock failed: Invalid argument"
    exhausted=metric["cpu_seconds"]>=metric["cpu_limit_seconds"]-1 or metric["wall_seconds"]>=metric["wall_limit_seconds"]-1
    if MEMORY_RE.search(detail) or ("lean::memory_exception" in result.stderr and "excessive memory consumption detected" in result.stderr): return "MEMORY_LIMIT"
    if rc in (124,-24,152) or ((masked or rc in (-9,137)) and exhausted): return "CPU_OR_WALL_LIMIT"
    if masked or rc<0 or rc>=125: return "SANDBOX_UNAVAILABLE"
    if HEARTBEAT_RE.search(detail): return "HEARTBEAT_LIMIT"
    return None

def classify_exit(result, metric):
    kind=resource_kind(result,metric)
    return kind in ("CPU_OR_WALL_LIMIT","HEARTBEAT_LIMIT"),kind in ("MEMORY_LIMIT","SANDBOX_UNAVAILABLE","OUTPUT_LIMIT")

def acquire_verifier_slot(home):
    """One expensive sandbox at a time per Linux user, across DBs/processes."""
    import fcntl
    fd=os.open(home/".another-verifier-admission.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid():
            raise OSError("Unsafe verifier admission lock")
        os.fchmod(fd,0o600)
        try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return None
        return fd
    except BaseException:
        os.close(fd)
        raise

def process_tree_rss_kib(pid):
    """Conservative sum of RSS including replay and sandbox descendants."""
    total=0
    seen=set()
    todo=[pid]
    while todo:
        pid=todo.pop()
        if pid in seen: continue
        seen.add(pid)
        path=Path("/proc")/str(pid)
        try:
            for line in (path/"status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    total+=int(line.split()[1])
                    break
        except (OSError,ValueError): pass
        # Linux attributes children to the thread which spawned them. Count
        # every thread's children while deduplicating process IDs above.
        try:
            threads=list((path/"task").iterdir())
        except OSError:
            threads=[]
        for thread in threads:
            try:
                todo.extend(int(x) for x in (thread/"children").read_text().split())
            except (OSError,ValueError): pass
    return total

def run_with_rss_guard(command,cwd,memory_mb,slot=None):
    # Lean's own allocator has its CLI cap; replay has no such option.
    # Poll aggregate RSS independently, with 512 MiB allowance for mappings.
    output_cap=4*1024**2
    # Disk-backed capture prevents pathological diagnostics consuming parent RAM.
    with tempfile.TemporaryFile() as stdout,tempfile.TemporaryFile() as stderr:
        proc=subprocess.Popen(command,cwd=cwd,stdout=stdout,stderr=stderr,
            env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"},start_new_session=True,
            pass_fds=(() if slot is None else (slot,)))
        stop=threading.Event()
        measured={"peak_tree_rss_kib":0,"rss_limit_exceeded":False,"output_limit_exceeded":False}
        def monitor():
            while not stop.is_set() and proc.poll() is None:
                rss=process_tree_rss_kib(proc.pid)
                measured["peak_tree_rss_kib"]=max(measured["peak_tree_rss_kib"],rss)
                measured["rss_limit_exceeded"]=rss>(memory_mb+512)*1024
                measured["output_limit_exceeded"]=any(os.fstat(f.fileno()).st_size>output_cap for f in (stdout,stderr))
                if measured["rss_limit_exceeded"] or measured["output_limit_exceeded"]:
                    try: os.killpg(proc.pid,signal.SIGKILL)
                    except ProcessLookupError: pass
                    return
                stop.wait(0.2)
        watcher=threading.Thread(target=monitor,daemon=True)
        watcher.start()
        try:
            proc.wait()
        finally:
            stop.set()
            watcher.join()
        def read_output(file):
            size=os.fstat(file.fileno()).st_size
            file.seek(0)
            if size>output_cap:
                measured["output_limit_exceeded"]=True
                head=file.read(output_cap//2)
                file.seek(-output_cap//2,os.SEEK_END)
                raw=head+b"\n[output limit exceeded]\n"+file.read(output_cap//2)
            else: raw=file.read(output_cap)
            return raw.decode("utf-8",errors="replace")
        out,err=read_output(stdout),read_output(stderr)
        rc=137 if measured["rss_limit_exceeded"] or measured["output_limit_exceeded"] else proc.returncode
        return subprocess.CompletedProcess(command,rc,out,err),measured


def reclaim_profile_cache(home=None, *, target_mb=None):
    """No Lean, root privileges, global cache drops, or authentication changes.

    Hold an exclusive reservation so new verifiers cannot start during advice.
    Call only after all old verifier protocols have stopped.
    """
    before=linux_cache_mb()
    result={"stage":"wsl_cache_advice","guest_cache_before_mb":before,"advised_files":0}
    if before is None or before<GUEST_CACHE_MIN_MB:
        return {**result,"status":"SKIPPED_LOW_OR_UNKNOWN_CACHE"}
    home=Path(home or Path.home()).resolve()
    if target_mb is not None:
        from memory_budget import WARM_FLOOR_MB
        if target_mb > WARM_FLOOR_MB and before < target_mb + WARM_FLOOR_MB:
            return {**result,"status":"SKIPPED_LOW_OR_UNKNOWN_CACHE"}
    slots=reserve_maintenance(home)
    if slots is None: return {**result,"status":"SKIPPED_BUSY"}
    try:
        # Only known regular files from the authenticated manifest. No new
        # file reads, file deletion or arbitrary user-selected paths.
        raw=Path(__file__).with_name('trusted_environment.json').read_bytes()
        if hashlib.sha256(raw).hexdigest()!=PROFILE_SHA256:
            return {**result,"status":"SKIPPED_INVALID_MANIFEST"}
        snapshot=active_snapshot()
        if not begin_cache_advice(home):
            return {**result,"status":"SKIPPED_COOLDOWN"}
        root_base=Path('/opt/another-verifier')/PROFILE_SHA256 if snapshot else home
        deadline=time.monotonic()+35
        roots=json.loads(raw)["roots"]
        plan=None
        if target_mb is not None and not snapshot:
            plan=cache_page_plan(roots,target_mb,os.sysconf("SC_PAGE_SIZE"))
            result.update(target_mb=target_mb,advised_bytes=0,planned_files=len(plan))
        for name,entries in roots.items():
            root=root_base/name
            if not root.is_dir() or root.resolve()!=root or not root.is_relative_to(root_base): continue
            for rel,entry in entries.items():
                if time.monotonic()>=deadline:
                    return {**result,"status":"PARTIAL_TIMEOUT","guest_cache_after_mb":linux_cache_mb()}
                if entry[0]!='file': continue
                extent=plan.get((name,rel),0) if plan is not None else 0
                if plan is not None and not extent: continue
                path=root/rel
                try:
                    if not path.is_relative_to(root) or path.resolve()!=path: continue
                    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                    try:
                        if stat.S_ISREG(os.fstat(fd).st_mode) and _discard_file_cache(fd,extent):
                            result["advised_files"]+=1
                            if extent: result["advised_bytes"]+=extent
                    finally: os.close(fd)
                except OSError: continue
        return {**result,"status":"ADVISED","guest_cache_after_mb":linux_cache_mb()}
    finally:
        for fd in slots: os.close(fd)


# The parent can take up to five seconds to resample Windows. Give it
# additional scheduling time, but never let a frozen parent hold the lease.
POST_HASH_REPLY_SECONDS = 15


def _host_allows_launch():
    # This is the one-shot helper, before any Lean process or temporary
    # proof files. A stalled pipe (including a partial line) cannot safely
    # receive diagnostics. Exit without flushing it, releasing the flock.
    deadline = time.monotonic() + POST_HASH_REPLY_SECONDS
    watchdog = threading.Timer(POST_HASH_REPLY_SECONDS, os._exit, args=(75,))
    watchdog.start()
    try:
        print("POST_HASH", flush=True)
        reply = sys.stdin.readline(8)
        return reply == "RUN\n" and time.monotonic() < deadline
    finally:
        watchdog.cancel()
        watchdog.join()


def main() -> None:
    import resource
    if len(sys.argv)==2 and sys.argv[1]=='--require-full-hash':
        require_full_hash_profile()
        print("FULL_HASH_ONLY")
        return
    if len(sys.argv) in (2,3) and sys.argv[1]=='--reclaim-profile-cache':
        target = int(sys.argv[2]) if len(sys.argv)==3 else None
        print(json.dumps(reclaim_profile_cache(target_mb=target)))
        return
    if len(sys.argv) > 1 and sys.argv[1] == "--child":
        if len(sys.argv)>9:
            # The outer timeout process retains the admission lock even if
            # its helper crashes. Never pass that descriptor into Lean.
            try: os.close(int(sys.argv[9]))
            except OSError: pass
        child(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4], int(sys.argv[5]), [Path(p) for p in json.loads(sys.argv[6])],sys.argv[7] if len(sys.argv)>7 else "Candidate",int(sys.argv[8]) if len(sys.argv)>8 else 4096)
        return
    host_check = sys.argv[1:] == ["--host-check"]
    req = json.loads(sys.stdin.readline()) if host_check else json.load(sys.stdin)
    memory_mb=validate_memory_tier(req.get("memory_mb",4096))
    parallel=req.get("max_parallel",1)
    slot=reserve(Path.home(),memory_mb,parallel)
    available=linux_available_mb()
    if slot is None or not linux_admission(memory_mb,available):
        if slot is not None: os.close(slot)
        print(json.dumps({"exit_code":127,"stdout":"","stderr":"Verifier admission deferred: busy or insufficient guest RAM",
            "toolchain_version":"unavailable","unavailable":True,"resource_kind":"ADMISSION_WAIT",
            "diagnostics":[{"stage":"admission","memory_mb":memory_mb,"guest_available_mb":available,"busy":slot is None}]}))
        return
    # Keep the non-inheritable flock descriptor open until the helper exits.
    cost = None
    if req.get("observe_cost") is True:
        cost = dict(files=0, bytes=0, scan_ns=0, read_sum_ns=0, digest_other_sum_ns=0)
        cost["before"] = _guest_sample()
        cost["start_ms"] = time.time_ns()//1000000
        profile_cpu = time.process_time_ns()
    profile_started=time.monotonic()
    snapshot=active_snapshot_state()
    discard_cache=req.get("discard_profile_cache") is True and parallel==1
    stream = req.get("stream_retry") is True
    if stream and (memory_mb != 12288 or parallel != 1 or snapshot or
                   not discard_cache or req.get("advice_mb") is not None):
        raise RuntimeError("Invalid serial retry configuration")
    toolchain,libraries=snapshot[1] if snapshot else verify_profile(
        discard_cache=discard_cache,cost=cost,advice_mb=req.get("advice_mb"),
        quiet=stream or req.get("quiet_hash") is True)
    profile_seconds=round(time.monotonic()-profile_started,6)
    profile_mode = "dm_verity_snapshot" if snapshot else "full_hash"
    if cost is not None:
        if discard_cache and not snapshot and req.get("advice_mb"):
            cost["advice_mb"]=req["advice_mb"]
        cost["cpu_ns"] = time.process_time_ns() - profile_cpu
        cost["end_ms"] = time.time_ns()//1000000
        cost["after"] = _guest_sample()
        cost.pop("_next_sample_ns", None)
    if host_check or stream:
        # Only the trusted helper can ask, before any candidate or checker.
        # Lost, denied or malformed responses cannot authorize execution.
        allowed = not host_check or _host_allows_launch()
        free = linux_available_mb()
        if not allowed or not linux_admission(memory_mb, free):
            os.close(slot)  # No child has inherited it. Release before writing diagnostics.
            print(json.dumps({"exit_code":127,"stdout":"","stderr":"RAM after full hash",
                "toolchain_version":"unavailable","unavailable":True,"resource_kind":"ADMISSION_WAIT",
                "cost":cost,"diagnostics":[{"stage":"admission","memory_mb":memory_mb,
                    "guest_available_mb":free,"mode":profile_mode,"profile_wall_seconds":profile_seconds,
                    "stream_retry":stream}]}))
            return
    if not (toolchain / "bin" / "lean").is_file():
        raise RuntimeError("Pinned Lean toolchain unavailable")
    timeout = max(1, min(600, int(req["timeout"])))
    with tempfile.TemporaryDirectory(prefix="math-hub-lean-") as tmp, ExitStack() as scratch:
        work = Path(tmp)
        dep_dir=work/"verified-modules"
        dep_dir.mkdir()
        base_libraries=libraries
        records=[]
        diagnostics = [{"stage":"trusted_environment","mode":profile_mode,
                        "stream_retry":stream, "quiet_hash":stream or req.get("quiet_hash") is True,
                        "profile_wall_seconds":profile_seconds,
                        "discard_profile_cache":discard_cache and not bool(snapshot)}]
        deadline=time.monotonic()+timeout*5+90
        def run(mode, directory, module_name="Candidate", extra_libraries=()):
            # timeout lives outside the PID namespace, which is killed with its init.
            remaining=int(deadline-time.monotonic())
            if remaining<=0:
                diagnostics.append({"stage":mode,"module":module_name,"exit_code":124,"wall_seconds":0,"cpu_seconds":0,"wall_limit_seconds":0,"cpu_limit_seconds":0})
                return subprocess.CompletedProcess([],124,"","Total verification wall budget exhausted")
            stage_timeout=min(timeout,remaining)
            command = ["timeout", "--kill-after=2", str(stage_timeout), "unshare", "--user", "--map-root-user", "--net", "--pid", "--fork", "--kill-child", "--mount-proc", sys.executable, str(Path(__file__).resolve()), "--child", str(toolchain), str(directory), mode, str(stage_timeout), json.dumps(list(map(str,[*base_libraries,*extra_libraries]))),module_name,str(memory_mb)]
            before = resource.getrusage(resource.RUSAGE_CHILDREN)
            start = time.monotonic()
            result,measured = run_with_rss_guard(command+[str(slot)],directory,memory_mb,slot)
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            cpu = (after.ru_utime + after.ru_stime) - (before.ru_utime + before.ru_stime)
            diagnostics.append({"stage": mode, "module":module_name,"exit_code": result.returncode, "wall_seconds": round(time.monotonic()-start, 3), "cpu_seconds": round(cpu, 3), "peak_child_rss_kib": after.ru_maxrss, "wall_limit_seconds": stage_timeout, "cpu_limit_seconds": 2 * stage_timeout,"memory_mb":memory_mb,**measured})
            return result
        def finish(result, *, combined=False):
            # util-linux can mask a CPU-limit signal as exit 1 under WSL.
            # Use trusted process measurements, not candidate text alone.
            timed_out, unavailable = classify_exit(result, diagnostics[-1])
            diagnostics[-1]["resource_kind"]=resource_kind(result,diagnostics[-1])
            kind=diagnostics[-1]["resource_kind"]
            if snapshot:
                try:
                    recheck=validate_snapshot_outcome(snapshot,
                        failed=bool(result.returncode and not (timed_out or unavailable)),
                        discard_cache=parallel==1)
                    if recheck: diagnostics.append(recheck)
                except (OSError,RuntimeError,ValueError) as exc:
                    unavailable=True;timed_out=False
                    kind=diagnostics[-1]["resource_kind"]="SANDBOX_UNAVAILABLE"
                    diagnostics[-1]["trusted_profile_failure"]=str(exc)
            print(json.dumps({"exit_code": result.returncode, "stdout": "" if combined else result.stdout,
                "stderr": result.stderr + result.stdout if combined else result.stderr,
                "toolchain_version": identity, "timed_out": timed_out, "unavailable": unavailable,"resource_kind":kind,
                **({"cost":cost} if cost is not None else {}),
                "diagnostics": diagnostics,"module_cache":[] if unavailable or timed_out or kind else records}))
        version = run("version",work)
        if version.returncode or ("version "+LEAN_VERSION+",") not in version.stdout or ("commit "+LEAN_COMMIT+",") not in version.stdout:
            raise RuntimeError("Sandbox or pinned toolchain failed: " + version.stderr)
        identity=version.stdout.strip()+"; profile-sha256="+PROFILE_SHA256
        def verify_one(spec,name,export=None):
            # Candidate and checker have separate writable roots. Previously
            # verified dependency modules live outside both, strictly read-only.
            with tempfile.TemporaryDirectory(prefix="math-hub-candidate-") as ct, tempfile.TemporaryDirectory(prefix="math-hub-check-") as et:
                cand,check=Path(ct),Path(et)
                (cand/(name+".lean")).write_text(spec["source"],encoding="utf-8")
                result=run("candidate",cand,name,(dep_dir,))
                if result.returncode: return result
                (check/"Expected.lean").write_text(spec["expected"],encoding="utf-8")
                result=run("expected",check,name,(dep_dir,))
                if result.returncode: return result
                copy_module(cand,check,name)
                (check/"Check.lean").write_text(spec["checker"],encoding="utf-8")
                result=run("checker",check,name,(dep_dir,))
                if result.returncode: return result
                replay=run("replay",check,name,(dep_dir,))
                if replay.returncode: return replay
                if export is not None:
                    # Only independent checker output is used. Exact prior
                    # axiom set is required again after compiling as a module.
                    check_module_axioms(result.stdout, spec)
                    copy_module(check,export,name)
                return result
        modules=req.get("modules",[])
        if modules:
            namespace=req.get("cache_namespace")
            if not isinstance(namespace,str) or not re.fullmatch(r"[0-9a-f]{64}",namespace):
                raise RuntimeError("Invalid trusted module cache namespace")
            try:
                cache_root=private_cache_root(Path.home(),namespace)
            except OSError:
                cache_root=None
                diagnostics.append({"stage":"trusted_module_cache_write_unavailable","module":"cache_root"})
            seen=set()
            for spec in modules:
                name,key=spec["name"],spec["cache_key"]
                if not re.fullmatch(r"HubDep_[0-9a-f]{64}",name) or not re.fullmatch(r"[0-9a-f]{64}",key) or name in seen:
                    raise RuntimeError("Invalid trusted module identity")
                if hashlib.sha256(spec["source"].encode("utf-8")).hexdigest()!=name.removeprefix("HubDep_"):
                    raise RuntimeError("Module source hash mismatch")
                seen.add(name)
            # Validate every source and identifier before reading any cache path.
            ram = (_ram_dependencies(scratch, cache_root, modules, memory_mb)
                   if host_check and parallel == 1 and memory_mb >= 8192 else None)
            if ram is not None:
                dep_dir = ram
                diagnostics.append({"stage":"dependency_scratch","storage":"tmpfs"})
            for spec in modules:
                name,key=spec["name"],spec["cache_key"]
                cache=cache_root/key if cache_root is not None else None
                cached = ram is not None
                if not cached and spec.get("cache_hashes") and cache is not None:
                    try:
                        copy_module(cache,dep_dir,name,spec["cache_hashes"])
                        cached=True
                    except (OSError,RuntimeError):
                        for filename in files_for(name):
                            (dep_dir/filename).unlink(missing_ok=True)
                if cached:
                    diagnostics.append({"stage":"trusted_module_cache_hit","module":name,"cache_key":key,"evidence_id":spec["evidence_id"]})
                    continue
                result=verify_one(spec,name,dep_dir)
                if result.returncode:
                    finish(result,combined=True)
                    return
                hashes={n:digest(dep_dir/n) for n in files_for(name) if (dep_dir/n).is_file()}
                if cache_root is None: continue
                try:
                    outcome = record_verified_module(cache_root, key, dep_dir, name, hashes)
                    if outcome == "capacity":
                        diagnostics.append({"stage":"trusted_module_cache_capacity","module":name})
                        continue
                    if outcome == "matched":
                        diagnostics.append({"stage":"trusted_module_cache_recovered","module":name})
                    records.append({"cache_key":key,"hashes":hashes})
                except (OSError,RuntimeError):
                    diagnostics.append({"stage":"trusted_module_cache_write_unavailable","module":name})
        result=verify_one(req,"Candidate")
        finish(result,combined=result.returncode!=0)


if __name__ == "__main__":
    main()
