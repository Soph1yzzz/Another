"""Opt-in SSD pilot. Only a root-provisioned, private endpoint."""
from pathlib import Path
import json
import hashlib
import os
import resource
import stat
import time

HERE = Path(__file__).resolve().parent
POLICY = HERE / "ssd-policy.json"


def allowed(cfg, hashes):
    # Owner-selected modes are disjoint. Inline scope is available only on
    # a distinct forced command key held by the authenticated hub process.
    if cfg.get("scope") == "inline":
        return "approved" not in cfg and len(hashes)<=1
    return ("scope" not in cfg and type(cfg.get("approved")) is list
            and all(hashlib.sha256(h.encode()).hexdigest() in cfg["approved"] for h in hashes))


def qualify(boot, hashes=(), *, launching=False):
    for p in (POLICY, HERE, *HERE.parents):
        s = p.lstat()
        kind = stat.S_ISREG if p == POLICY else stat.S_ISDIR
        if s.st_uid or s.st_mode & 0o022 or not kind(s.st_mode):
            raise PermissionError("Invalid provisioning")
    cfg = json.loads(POLICY.read_bytes())
    if (cfg["boot"] != boot or Path("/proc/sys/kernel/random/boot_id").read_text().strip()!=boot
            or not ((cfg.get("scope")=="inline" and cfg["expires"]=="persistent")
                    or (type(cfg["expires"]) is int and time.time() + (85 if launching else 0) < cfg["expires"]))
            or not allowed(cfg, hashes)
            or resource.getrlimit(resource.RLIMIT_CORE) != (0,0)
            or Path("/proc/sys/kernel/core_pattern").read_text().strip().startswith("|")
            or [s.strip() for s in Path("/etc/default/apport").read_text().splitlines()
                if s.strip() and not s.strip().startswith("#")] != ["enabled=0"]):
        raise PermissionError("SSD pilot not qualified")
    return cfg


def scratch():
    # No name, no directory entry even if the supervisor receives SIGKILL.
    if os.statvfs("/var/tmp").f_bavail * os.statvfs("/var/tmp").f_frsize < 1024**3:
        raise OSError("Storage pressure")
    fd = os.open("/var/tmp", os.O_RDWR | os.O_TMPFILE | os.O_EXCL, 0o600)
    if os.fstat(fd).st_nlink:
        os.close(fd)
        raise OSError("Not anonymous")
    return os.fdopen(fd, "w+b")
