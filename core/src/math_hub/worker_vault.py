"""Windows operator-only credential escrow; no MCP exposure or plaintext fallback."""
from __future__ import annotations

import ctypes as ct
from ctypes import wintypes
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile

from .models import HubError


class VaultError(HubError):
    reason_code = "VAULT_WRITE_FAILED"


class HandoffUnavailable(ValueError):
    def __init__(self, message, code="HANDOFF_MISSING"):
        super().__init__(message)
        self.reason_code = code


class Blob(ct.Structure):
    _fields_ = [('cbData', wintypes.DWORD), ('pbData', ct.POINTER(ct.c_ubyte))]


def required():
    return os.environ.get("MATH_HUB_WORKER_VAULT_REQUIRED") == "1"


def dpapi(data, decrypt=False):
    if os.name != 'nt':
        raise RuntimeError('Windows current-user DPAPI required')
    raw = (ct.c_ubyte * len(data)).from_buffer_copy(data)
    source, target = Blob(len(data), raw), Blob()
    crypt = ct.WinDLL('crypt32', use_last_error=True)
    kernel = ct.WinDLL('kernel32', use_last_error=True)
    kernel.LocalFree.argtypes = [ct.c_void_p]
    kernel.LocalFree.restype = ct.c_void_p
    fn = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    fn.argtypes = [ct.POINTER(Blob), ct.c_void_p, ct.c_void_p, ct.c_void_p, ct.c_void_p, wintypes.DWORD, ct.POINTER(Blob)]
    fn.restype = wintypes.BOOL
    if not fn(ct.byref(source), None, None, None, None, 1, ct.byref(target)):
        raise ct.WinError(ct.get_last_error())
    try:
        return ct.string_at(target.pbData, target.cbData)
    finally:
        kernel.LocalFree(target.pbData)


def identify(actor):
    if not isinstance(actor, str) or not re.fullmatch(r'(?:gpt|neon)-[0-9a-f]{32}', actor):
        raise ValueError('Invalid researcher ID')
    return actor


def directory():
    override = os.environ.get("MATH_HUB_WORKER_VAULT_DIR")
    return Path(override) if override else Path(os.environ['LOCALAPPDATA']) / 'AnotherAdmin' / 'handoffs'


def digest(handle):
    return hashlib.sha256(handle.encode()).hexdigest()


def target_path(actor, token_hash, folder):
    if not re.fullmatch(r'[0-9a-f]{64}', token_hash):
        raise ValueError("Invalid credential digest")
    return folder / (identify(actor) + '.' + token_hash + '.dpapi')


def decode(path, actor, token_hash, crypt):
    try:
        payload = json.loads(crypt(path.read_bytes(), True))
        actual_actor, actual_hash = payload['researcher_id'], digest(payload['worker_handle'])
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError):
        raise HandoffUnavailable("Stored handoff is unreadable; investigate the vault or Windows account. Do not rotate automatically.", "HANDOFF_UNREADABLE") from None
    if actual_actor != actor or not hmac.compare_digest(actual_hash, token_hash):
        raise HandoffUnavailable("Stored handoff is stale; do not reuse", "HANDOFF_STALE")
    return payload


def load(actor, conn, *, folder=None, crypt=None):
    actor = identify(actor)
    row = conn.execute('SELECT token_hash FROM actors WHERE actor_id=?', (actor,)).fetchone()
    if not row or not row['token_hash']:
        raise HandoffUnavailable("Unknown researcher or missing credential", "ACTOR_UNKNOWN")
    try:
        folder = directory() if folder is None else folder
        crypt = dpapi if crypt is None else crypt
        current = target_path(actor, row['token_hash'], folder)
        legacy = folder / (actor + '.dpapi')
        path = current if current.exists() else legacy
        if not path.exists():
            # Distinguish a missing vault from a vault with older generations.
            if any(folder.glob(actor + '.*.dpapi')):
                raise HandoffUnavailable("Only older handoff generations exist; do not reuse", "HANDOFF_STALE")
            raise HandoffUnavailable("No current stored handoff", "HANDOFF_MISSING")
        try:
            return decode(path, actor, row['token_hash'], crypt)
        except HandoffUnavailable as exc:
            if path == current and exc.reason_code == "HANDOFF_STALE":
                raise HandoffUnavailable("Current-generation vault data does not match its filename; investigate. Do not rotate automatically.", "HANDOFF_UNREADABLE") from None
            raise
    except (OSError, KeyError, RuntimeError):
        raise HandoffUnavailable("Credential vault is unavailable; investigate storage or Windows account", "HANDOFF_UNREADABLE") from None


def store(bundle, *, folder=None, crypt=None):
    """Encrypt, flush and verify before DB commit. Never overwrite a generation."""
    tmp = None
    try:
        folder = directory() if folder is None else folder
        crypt = dpapi if crypt is None else crypt
        folder.mkdir(parents=True, exist_ok=True)
        actor = identify(bundle['researcher_id'])
        token_hash = digest(bundle['worker_handle'])
        target = target_path(actor, token_hash, folder)
        if target.exists():
            decode(target, actor, token_hash, crypt)
            return
        payload = crypt(json.dumps(bundle, ensure_ascii=False).encode('utf-8'))
        with NamedTemporaryFile(dir=folder, delete=False) as f:
            tmp = Path(f.name)
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        decode(tmp, actor, token_hash, crypt)
        # Every production caller holds the per-worker fence or owns a fresh
        # random identity inside its enrollment transaction.
        os.replace(tmp, target)
        decode(target, actor, token_hash, crypt)
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, AttributeError):
        raise VaultError("Encrypted worker credential could not be saved and verified. No new credential was committed.") from None
    finally:
        if tmp is not None:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass


def minimal_bundle(actor, handle):
    from .db import utc_now
    return {
        "captured_at": utc_now(), "researcher_id": actor, "worker_handle": handle,
        "resume_instructions": [
            "Verify worker_id exactly with get_research_identity using this private handle. Do not join_research.",
            "Reconcile current assignments, leases, jobs, events and committed evidence from the hub before resuming.",
        ],
    }


def ensure_current(actor, handle):
    """Backfill a missing generation from an already authenticated handle."""
    try:
        if target_path(actor, digest(handle), directory()).exists():
            return
        store(minimal_bundle(actor, handle))
    except (OSError, ValueError, RuntimeError, KeyError):
        raise VaultError("Encrypted worker credential could not be saved and verified.") from None
