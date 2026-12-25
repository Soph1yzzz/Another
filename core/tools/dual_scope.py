"""Private-mode qualification prototype. No installation, privilege or SSH operations."""
from pathlib import Path
import stat
import uuid


def qualified(*, boot, expected, swaps, pattern, cores, hibernation, attested):
    """Necessary checks, not a self-issued host attestation."""
    try:
        return (attested is True and boot==expected==str(uuid.UUID(expected))
                and swaps.split()==["Filename","Type","Size","Used","Priority"]
                and bool(pattern.strip()) and not pattern.strip().startswith("|")
                and cores==(0,0) and hibernation is False)
    except (TypeError,ValueError,AttributeError):
        return False


def require_private_host(expected):
    # Called in addition to, never in place of, the existing per-boot guard.
    # Only a separately staged isolated host can provide this certificate.
    import resource
    root = Path("/run/another-advisory")
    proof = root/"isolated-ingress-v1"
    for p, kind in [(root,stat.S_ISDIR),(proof,stat.S_ISREG)]:
        s = p.lstat()
        if not kind(s.st_mode) or s.st_uid or s.st_mode & 0o022:
            raise PermissionError("Untrusted ingress")
    if (proof.stat().st_size>128 or not qualified(
            boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(), expected=expected,
            swaps=Path("/proc/swaps").read_text(),
            pattern=Path("/proc/sys/kernel/core_pattern").read_text(),
            cores=resource.getrlimit(resource.RLIMIT_CORE),
            hibernation="disk" in Path("/sys/power/state").read_text().split(),
            attested=proof.read_text("ascii").strip()==expected)):
        raise PermissionError("Unqualified ingress")
