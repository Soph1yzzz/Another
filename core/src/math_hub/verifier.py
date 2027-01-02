"""Trusted Lean 4 verification boundary.

Only this module (running outside AI control) may issue signed FORMAL_VERIFIED
evidence records. AI clients can only enqueue verification_jobs and read results.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import sqlite3
from contextlib import contextmanager
import subprocess
import time
import threading
import uuid
from datetime import datetime, timedelta, timezone
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .axiom_report import parse_print_axioms
from . import lean_placement as _placement, verification_retry
from .lean_placement import _mask_comments
from .db import HubDatabase, canonical_json, sha256_text, utc_now
from .models import FormalVerificationStatus
from .memory_budget import MEMORY_TIERS,validate_memory_tier,next_memory_tier,windows_available_mb,windows_admission,cache_pressure,ADMISSION_DELAY_SECONDS,MAX_ADMISSION_WAITS,CACHE_ADVICE_COOLDOWN_SECONDS

_DIAG_ERROR = re.compile(r"(?:^|:\d+:\d+:[ \t]*)error(?:\([^)]*\))?:", re.IGNORECASE)
_DIAG_MARKER = re.compile(r"\berror:|memory_exception|exception|failed|timeout|killed|panic|sorryAx", re.IGNORECASE)
DECL_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.']*$" )


@dataclass
class LeanRunResult:
    exit_code: int
    stdout: str
    stderr: str
    toolchain_version: str
    timed_out: bool = False
    unavailable: bool = False
    diagnostics: list[dict[str, Any]] = field(default_factory=list)
    module_cache: list[dict[str, Any]] = field(default_factory=list)
    resource_kind: str | None = None


def _diagnostic_excerpt(output, diagnostics, limit=4000, *, sqlite_contention=()):
    """Bounded diagnostic: retain relevant errors and the tail, not only warnings."""
    telemetry=canonical_json(diagnostics) if diagnostics else ""
    # Keep the last telemetry (current stage) when history is unusually large.
    if len(telemetry)>1400:
        last=diagnostics[-1]
        stages=last.get("stages",[]) if isinstance(last,dict) else []
        cache_events=[x for x in stages if isinstance(x,dict) and str(x.get("stage","")).startswith(("trusted_module_cache_","module_cache_attestation_"))]
        telemetry="Earlier execution history omitted; cache events: "+canonical_json(cache_events)[:600]+"; latest: "+canonical_json(last)
    telemetry=telemetry[:1800]
    suffix=("\nExecution: "+telemetry) if telemetry else ""
    if sqlite_contention:
        suffix+="\nSQLite contention: "+canonical_json(sqlite_contention[-4:])
    budget=limit-len(suffix)
    if len(output)<=budget:
        return output+suffix
    # Warning text can contain "failed", "timeout", etc. Give actual Lean
    # errors their own priority before taking the bounded first/last sample.
    lines=output.splitlines()
    markers=[line for line in lines if "error" in line.lower() and _DIAG_ERROR.search(line)]
    if not markers:
        markers=[line for line in lines if _DIAG_MARKER.search(line)]
    errors="\n".join(markers[:4]+(markers[-4:] if len(markers)>4 else []))
    marker_budget=budget//2
    errors=errors[:marker_budget//2]+("\n...\n"+errors[-marker_budget//2:] if len(errors)>marker_budget//2 else "")
    retained="\n[relevant errors]\n"+errors+"\n[log tail]\n"
    tail_budget=max(0,budget-len(retained)-min(300,budget//8))
    return (output[:min(300,budget//8)]+retained+output[-tail_budget:] if tail_budget else retained)[:budget]+suffix


def load_or_create_verifier_secret(secret_path: Path | None = None) -> bytes:
    env_secret = os.environ.get("MATH_HUB_VERIFIER_SECRET")
    if env_secret:
        return env_secret.encode("utf-8")
    path = secret_path or (Path(__file__).resolve().parents[2] / "data" / ".verifier_secret")
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return path.read_text(encoding="utf-8").strip().encode("utf-8")
    secret = secrets.token_hex(32)
    # Exclusive creation prevents two independent MCP processes from silently
    # replacing each other's signing key on first launch.
    try:
        with path.open("x", encoding="utf-8") as handle:
            handle.write(secret)
    except FileExistsError:
        for _ in range(50):
            result = path.read_text(encoding="utf-8").strip()
            if len(result) >= 64:
                return result.encode("utf-8")
            __import__("time").sleep(0.02)
        raise RuntimeError("Verifier key creation incomplete")
    return secret.encode("utf-8")


def evidence_payload(fields: dict[str, Any]) -> bytes:
    payload = canonical_json(
        {
            "evidence_id": fields["evidence_id"],
            "job_id": fields["job_id"],
            "claim_id": fields["claim_id"],
            "claim_version": fields["claim_version"],
            "artifact_id": fields["artifact_id"],
            "artifact_hash": fields["artifact_hash"],
            "target_declaration": fields["target_declaration"],
            "verdict": fields["verdict"],
            "axioms_used_json": fields["axioms_used_json"],
            "unauthorized_axioms_json": fields["unauthorized_axioms_json"],
            "toolchain_version": fields["toolchain_version"],
            "verifier_id": fields["verifier_id"],
            "claim_hash": fields.get("claim_hash", ""),
            "dependencies_snapshot_json": fields.get("dependencies_snapshot_json", "{}"),
            "policy_version": fields.get("policy_version", 0),
        }
    )
    return payload.encode("utf-8")

def sign_evidence(secret: bytes, fields: dict[str, Any]) -> str:
    return hmac.new(secret, evidence_payload(fields), hashlib.sha256).hexdigest()

def verify_ed25519(public_key_path, row):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(Path(public_key_path).read_bytes()).verify(bytes.fromhex(row["signature_hmac"]), evidence_payload(row))
        return True
    except Exception:
        return False

def public_key_path(db):
    return Path(db.db_path).parent / "verifier_ed25519.pub"

def private_key_path(db):
    return Path(db.db_path).parent / "verifier-private" / "ed25519.key"



def verify_evidence_signature(secret: bytes, row: dict[str, Any]) -> bool:
    expected = sign_evidence(secret, row)
    return hmac.compare_digest(expected, str(row.get("signature_hmac", "")))


def _detect_backend() -> str:
    forced = os.environ.get("MATH_HUB_LEAN_BACKEND")
    if forced not in (None, "", "wsl", "linux"):
        return "unavailable"
    if os.name == "nt" and shutil.which("wsl"):
        return "wsl"
    if os.name == "posix" and shutil.which("unshare"):
        return "linux"
    return "unavailable"


def require_full_hash_startup():
    """Use the same helper and backend as the actual verifier before DB access."""
    backend = _detect_backend()
    helper = Path(__file__).with_name("isolated_lean.py").resolve()
    if backend == "wsl":
        path = str(helper).replace(chr(92), "/")
        if len(path) > 1 and path[1] == ":":
            path = "/mnt/" + path[0].lower() + path[2:]
        cmd = ["wsl", "-d", "Ubuntu", "--exec", "python3", path]
    elif backend == "linux":
        cmd = ["python3", str(helper)]
    else:
        raise RuntimeError("Full-hash-only startup: no supported sandbox")
    proc = subprocess.run(cmd+["--require-full-hash"],capture_output=True,text=True,encoding="utf-8",errors="replace",timeout=60)
    if proc.returncode or proc.stdout.strip()!="FULL_HASH_ONLY":
        raise RuntimeError("Full-hash-only startup refused: "+proc.stderr[-1000:])


def _first_memory_tier(source, resource_filter):
    """Use the verifier's current lexical policy and memory configuration."""
    return _placement.initial_memory_tier(
        source, resource_filter, mask_comments=_mask_comments, tiers=MEMORY_TIERS
    )


def _install_tier_hint(conn):
    # Resolve the verifier classifier on each SQLite callback, as before.
    _placement.install_tier_hint(
        conn, classify=lambda source, lane: _first_memory_tier(source, lane)
    )


def _profile_points(cost):
    # epoch ms, completed files, logical bytes, guest read_bytes, Cached KiB,
    # MemAvailable KiB, reader count. Keep file paths and proof data out.
    data = cost.get("progress")
    if not isinstance(data, list):
        return []
    return [point for point in data[:48] if isinstance(point,list) and len(point)==7
            and all(type(n) is int and 0<=n<2**63 for n in point[:3])
            and all(n is None or (type(n) is int and 0<=n<2**63) for n in point[3:6])
            and type(point[6]) is int and point[6] in (1,2)]


def _observe_attempt(db, kind, ref, ready, started, tick, memory, result, retry):
    """One local record per attempt, independent of truncated evidence excerpts."""
    try:
        root = Path(__file__).resolve().parents[2]
        if db.db_path.absolute() != root / "data" / "research_hub.db":
            return
        def seconds(t):
            return datetime.fromisoformat(t).timestamp() if isinstance(t, str) else float(t)
        stages = [x for x in result.diagnostics if isinstance(x, dict)]
        failure = (result.resource_kind if result.resource_kind in ("ADMISSION_WAIT","MEMORY_LIMIT")
                   else "TIMEOUT" if result.timed_out else "UNAVAILABLE" if result.unavailable
                   else "CHECKER_EXIT" if result.exit_code else "NONE")
        row = dict(at_ms=round(seconds(started)*1000), kind=kind, failure_kind=failure,
                   ref=hashlib.sha256(ref.encode()).hexdigest()[:24],
                   ready_to_start_ms=round((seconds(started)-seconds(ready))*1000),
                   attempt_ms=round((time.monotonic()-tick)*1000),
                   memory_mb=memory, retry=retry,
                   hash_ms=round(sum(x.get("profile_wall_seconds",0) for x in stages
                                     if x.get("mode")=="full_hash")*1000),
                   peak_kib=max((x.get("peak_tree_rss_kib",0) for x in stages),default=0),
                   exit_code=result.exit_code, timed_out=result.timed_out)
        # Explicit allowlist: no source, raw error or identity in diagnostics.
        row["stream_retry"] = any(x.get("stream_retry") is True for x in stages)
        row["quiet_hash"] = any(x.get("quiet_hash") is True for x in stages)
        if any(x.get("stage") == "dependency_scratch" and x.get("storage") == "tmpfs" for x in stages):
            row["dependency_tmpfs"] = True
        for event in ("hit", "capacity", "recovered", "write_unavailable"):
            count = sum(x.get("stage") == "trusted_module_cache_" + event for x in stages)
            if count:
                row["module_cache_" + event] = count
        for stage in stages:
            if stage.get("stage") == "post_hash_host":
                row["post_hash_host_mb"] = stage["host_available_mb"]
                row["post_hash_required_mb"] = stage["required_mb"]
            if stage.get("stage")=="placement" and stage.get("reason") in ("exclusive","retry","mathlib","baseline"):
                row["placement"]=stage["reason"]
                row["age_ms"]=stage["age_ms"]
            if stage.get("stage")=="wsl_cache_advice" and stage.get("trigger") in (
                    "admission_gap","retry_gap","retry_profile","pre_run","post_run"):
                row["advice_trigger"]=stage["trigger"]
            if stage.get("stage") in ("host_admission","wsl_cache_advice","admission"):
                for field in ("host_available_mb","required_mb","guest_available_mb","host_available_before_mb",
                              "host_available_after_mb","guest_cache_before_mb","guest_cache_after_mb","busy",
                              "target_mb","planned_files","advised_files","advised_bytes","full_fallback","request_to_reply_ms"):
                    if isinstance(stage.get(field),(int,bool)):
                        row[field]=stage[field]
                if stage.get("stage")=="wsl_cache_advice" and stage.get("status") in (
                        "ADVISED","PARTIAL_TIMEOUT","SKIPPED_COOLDOWN","UNAVAILABLE"):
                    row["cache_advice"]=stage["status"]
        cost = getattr(result, "_profile_cost", None)
        if isinstance(cost, dict):
            # Physical reads and logical bytes differ with page-cache reuse.
            before, after = cost.get("before"), cost.get("after")
            if isinstance(before, dict) and isinstance(after, dict):
                a, b = before.get("read_bytes"), after.get("read_bytes")
                if type(a) is int and type(b) is int and 0 <= a <= b < 2**63:
                    row["profile_disk_bytes"] = b - a
            row["profile"] = {k: cost[k] for k in (
                "files","bytes","scan_ns","read_sum_ns","digest_other_sum_ns","cpu_ns","start_ms","end_ms","advice_mb")
                if type(cost.get(k)) is int and 0 <= cost[k] < 2**63}
            points = _profile_points(cost)
            if points:
                row["profile"]["progress"] = points
            for phase in ("before","after"):
                sample = cost.get(phase)
                if isinstance(sample,dict):
                    row["profile"][phase] = {k:sample[k] for k in (
                        "MemAvailable","Cached","Dirty","Writeback","SwapFree","pgfault","pgmajfault",
                        "pgpgin","pgpgout","pswpin","pswpout","read_bytes","write_bytes","iowait_ticks")
                        if type(sample.get(k)) is int and 0 <= sample[k] < 2**63}
        timings=[]
        for s in stages:
            if s.get("stage") not in ("candidate","version","expected","checker","replay"):
                continue
            timings.append(dict(stage=s["stage"], **{k:s[k] for k in
                ("wall_seconds","cpu_seconds","peak_child_rss_kib","peak_tree_rss_kib","wall_limit_seconds")
                if type(s.get(k)) in (float,int) and 0<=s[k]<2**63}))
        if timings:
            row["lean_steps"]=timings[:12]+(timings[-1:] if len(timings)>12 else [])
            row["lean_steps_omitted"]=len(timings)-len(row["lean_steps"])
        row["observed_end_ms"] = time.time_ns()//1000000
        folder = root / "data" / "diagnostics" / "lean"
        from . import observe
        if folder == observe.ROOT/"lean":
            observe.submit("attempts",row)
            return
        folder.mkdir(exist_ok=True,parents=True)
        path = folder / time.strftime("attempts-%Y%m%d.jsonl")
        if not path.exists() or path.stat().st_size < 8*1024**2:
            with path.open("a",encoding="ascii") as stream:
                stream.write(json.dumps(row,separators=(",",":"))+"\n")
    except Exception:
        # Optional diagnostics never affect a verification decision.
        pass


def _checker_source(formal_statement: str, target: str, *, mathlib=False, trusted_imports=(), module_name="Candidate") -> tuple[str,str]:
    header = " ".join(formal_statement.split())
    m = re.fullmatch(r"(?:theorem|lemma)\s+([A-Za-z_][A-Za-z0-9_.']*)\s*(.+)", header)
    if not m or m.group(1) != target or ":" not in m.group(2):
        raise ValueError("formal_statement must be a theorem/lemma signature for exact target")
    tail = m.group(2)
    if re.search(r':=|--|/-|-/|#(?:eval|check|print|reduce|exit|compile|guard|assert)|;|["\x60]|(?:^|\W)(?:by|where|sorry|sorryAx|admit|run_cmd|run_tac|axiom|theorem|lemma|import|macro|elab|syntax|set_option|initialize|unsafe)(?:$|\W)', tail):
        raise ValueError("Unsupported command or proof in formal statement")
    marker = "hubExpected_" + uuid.uuid4().hex
    expected_source = (
        "import Lean\n" + "".join(line+"\n" for line in trusted_imports)
        + ("open scoped Finset\n" if mathlib and "#" in tail else "")
        + "open Lean Elab Command in\n"
        "run_cmd do\n"
        "  let env \u2190 Lean.getEnv\n"
        f"  let .ok stx := Lean.Parser.runParserCategory env `command {json.dumps(f'axiom {marker} {tail}',ensure_ascii=False)} | throwError \"Invalid single signature command\"\n"
        "  elabCommand stx\n"
    )
    checker = (
        f"import Lean\nimport Expected\nimport {module_name}\n"
        "private def rigidPermutations : Nat \u2192 List Lean.Name \u2192 List (List Lean.Name)\n"
        "  | 0, _ => [[]]\n"
        "  | n+1, xs => xs.flatMap (fun x => (rigidPermutations n (xs.erase x)).map (fun ys => x :: ys))\n"
        "open Lean Elab Command in\n"
        "run_cmd do\n"
        "  let env ← Lean.getEnv\n"
        f"  let some expected := env.find? \x60{marker} | throwError \"Expected signature missing\"\n"
        f"  let some actual := env.find? \x60{target} | throwError \"Target missing\"\n"
        "  match actual with\n"
        "  | .thmInfo _ => pure ()\n"
        "  | _ => throwError \"Target is not a theorem\"\n"
        "  unless expected.levelParams.length == actual.levelParams.length do\n"
        "    throwError \"Target universe count differs\"\n"
        "  let names := expected.levelParams\n"
        "  let orders := if names.length <= 5 then rigidPermutations names.length names else [names]\n"
        "  let equal \u2190 liftTermElabM do\n"
        "    for order in orders do\n"
        "      let actualType := actual.type.instantiateLevelParams actual.levelParams (order.map Lean.Level.param)\n"
        "      if \u2190 Lean.Meta.isDefEq expected.type actualType then return true\n"
        "    return false\n"
        "  unless equal do\n"
        "    throwError \"Target theorem type differs from registered formal statement\"\n"
        f"#print axioms {target}\n"
    )
    return expected_source,checker


_META_WORDS = 'run_cmd|run_tac|macro|macro_rules|elab|elab_rules|syntax|declare_syntax_cat|initialize|builtin_initialize|unsafe|set_option|native_decide|opaque|extern|implemented_by|attribute|deriving|notation|infix|infixl|infixr|prefix|postfix|export|instance'.split('|')
_META_RE = re.compile(r'\b(?:' + '|'.join(map(re.escape, _META_WORDS))
                      + r')\b|#(?:eval|reduce|exit|compile)|@\s*\[')


def _prepare_lean(lean_source, target_declaration, formal_statement, *, module_name="Candidate", permitted_modules=()):
    from .trusted_modules import MODULE_RE
    # None only during dependency discovery. Actual execution requires exact
    # approved imports, never a user-chosen arbitrary module.
    if True:
        policy_source = _mask_comments(lean_source)
        if ("axiom" in policy_source or "constant" in policy_source) and re.search(r"\b(?:axiom|constant)\b", policy_source):
            raise ValueError("Candidate-local axiom declarations are forbidden")
        if ("sorry" in policy_source or "admit" in policy_source) and re.search(r"\b(?:sorry|sorryAx|admit)\b", policy_source):
            raise ValueError("sorry, sorryAx and admit are forbidden throughout candidate source")
        if not DECL_NAME_RE.fullmatch(target_declaration):
            raise ValueError("Invalid target declaration identifier")
        if ('#' in policy_source or '@' in policy_source or any(
                word in policy_source for word in _META_WORDS)) and _META_RE.search(policy_source):
            raise ValueError("Untrusted metaprogramming/unsafe extensions are not allowed")
        for line in policy_source.splitlines():
            if "import" in line and re.search(r"\bimport\b",line):
                if not re.fullmatch(r"\s*import\s+\S+(?:\s+\S+)*\s*",line):
                    raise ValueError("Only explicit pinned imports are approved")
                for name in line.split()[1:]:
                    if re.fullmatch(r"(?:Init|Std|Lean|Mathlib)(?:\.[A-Za-z0-9_]+)*",name): continue
                    if MODULE_RE.fullmatch(name) and (permitted_modules is None or name in permitted_modules): continue
                    raise ValueError("Only pinned core, Mathlib and signed declared HubDep modules are approved")
            if line.lstrip().startswith(("module","prelude","public","private")) and re.match(r"^\s*(?:module|prelude|public|private\s+import)\b",line):
                raise ValueError("Candidate module header extensions are not approved")
        expected,checker = _checker_source(formal_statement, target_declaration, trusted_imports=tuple(line.strip() for line in policy_source.splitlines() if "import" in line and re.match(r"^\s*import\s",line)), mathlib=bool(re.search(r"(?m)^\s*import\s+.*\bMathlib(?:\.|\s|$)",policy_source)), module_name=module_name)
        return policy_source,expected,checker


_cache_advice_lock=threading.Lock()
_last_cache_advice=-float("inf")
_cache_advice_delay=10
_partial_unmet_until=0.0


def _wsl_cache_advice(cmd,host_before,*,target_mb=None,bounded=False):
    """Rate limited, local verifier only, and never counted as proof evidence."""
    global _last_cache_advice,_cache_advice_delay,_partial_unmet_until
    if not _cache_advice_lock.acquire(blocking=False):
        return {"stage":"wsl_cache_advice","status":"SKIPPED_CONCURRENT"}
    try:
        now=time.monotonic()
        if now-_last_cache_advice<_cache_advice_delay:
            return {"stage":"wsl_cache_advice","status":"SKIPPED_COOLDOWN"}
        _last_cache_advice=now
        _cache_advice_delay=10
        try:
            # One bounded try. If Windows has not recovered by the next
            # permitted probe, use the original full-cache maintenance pass.
            from .memory_budget import windows_admission
            fallback = not bounded and target_mb is not None and now < _partial_unmet_until
            request = cmd+["--reclaim-profile-cache"]
            if target_mb is not None and not fallback:
                request.append(str(target_mb))
            proc=subprocess.run(request,capture_output=True,text=True,encoding="utf-8",errors="replace",timeout=45)
            result=json.loads(proc.stdout) if proc.returncode==0 else {}
            if not isinstance(result,dict): result={}
            if result.get("status","UNAVAILABLE") in ("ADVISED","PARTIAL_TIMEOUT","UNAVAILABLE"):
                _cache_advice_delay=CACHE_ADVICE_COOLDOWN_SECONDS
            host_after=windows_available_mb()
            if result.get("status") in ("ADVISED","PARTIAL_TIMEOUT"):
                if not bounded and result.get("target_mb") and not windows_admission(8192,host_after):
                    _partial_unmet_until=time.monotonic()+3*CACHE_ADVICE_COOLDOWN_SECONDS
                else:
                    _partial_unmet_until=0.0
            return {"stage":"wsl_cache_advice","status":result.get("status","UNAVAILABLE"),
                    "full_fallback":fallback,"request_to_reply_ms":round(1000*(time.monotonic()-now)),
                    **{key:result[key] for key in ("target_mb","planned_files","advised_bytes")
                       if type(result.get(key)) is int and 0<=result[key]<2**63},
                "advised_files":result.get("advised_files",0),
                "guest_cache_before_mb":result.get("guest_cache_before_mb"),
                "guest_cache_after_mb":result.get("guest_cache_after_mb"),
                "host_available_before_mb":host_before,"host_available_after_mb":host_after}
        except (OSError,ValueError,TypeError,subprocess.TimeoutExpired):
            _cache_advice_delay=CACHE_ADVICE_COOLDOWN_SECONDS
            return {"stage":"wsl_cache_advice","status":"UNAVAILABLE","host_available_before_mb":host_before}
    finally: _cache_advice_lock.release()


def _settle_headroom(available, memory_mb, parallel, *, floor=None):
    """Near the serial 8 GiB gate, observe delayed Windows page reporting.

    Before launch no reservation is held. After hashing the helper retains
    its reservation during this bounded wait. Only measured RAM counts.
    """
    from .memory_budget import serial_host_floor_mb, CACHE_HEADROOM_MB
    if memory_mb != 8192 or parallel != 1:
        return available
    if floor is None:
        floor = serial_host_floor_mb(memory_mb)
    for _ in range(20):
        if available is None or not floor-CACHE_HEADROOM_MB <= available < floor:
            break
        time.sleep(.25)
        available = windows_available_mb()
    return available


def _quiet_hash(backend, parallel, *, heavy_import=False):
    if backend != "wsl" or parallel != 1:
        return False
    from .io_pressure import recent_io_pressure
    # A cold scan can saturate storage before the next host sample.
    # Limit read concurrency from the first file on large imports.
    return heavy_import or recent_io_pressure()


def _run_lean(cmd, *, input, timeout, guarded_mb, diagnostics, with_modules=False):
    """One private, bounded synchronization point before any Lean process."""
    options = dict(text=True, encoding="utf-8", errors="replace")
    if guarded_mb is None:
        return subprocess.run(cmd, input=input, capture_output=True, timeout=timeout, **options)
    from .memory_budget import post_hash_floor_mb
    # Keep the profile and reservation in the same helper. No files, shell
    # interop, polling of the DB or reuse of an earlier verification.
    # Use binary pipes so Windows never translates LF for Linux's stdin.
    with subprocess.Popen(cmd + ["--host-check"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        # WSL can emit diagnostics before reading even the first request byte.
        # Give this stream a single reader from startup, including while
        # stdin is blocked. Retain only the tail in memory.
        error = bytearray()
        def drain(stream):
            with stream:
                while chunk := stream.read(65536):
                    error.extend(chunk)
                    del error[:-65536]
        reader = threading.Thread(target=drain, args=(proc.stderr,), daemon=True)
        reader.start()
        proc.stderr = None  # communicate() owns stdout only
        expired = threading.Event()
        def stop():
            expired.set()
            proc.kill()
        timer = threading.Timer(timeout, stop)
        timer.start()
        try:
            proc.stdin.write(input.encode("utf-8") + b"\n")
            proc.stdin.flush()
            first = proc.stdout.readline(4096)
            allowed = False
            answer = None
            if first in (b"POST_HASH\n", b"POST_HASH\r\n"):
                required = post_hash_floor_mb(guarded_mb, with_modules=with_modules)
                free = _settle_headroom(windows_available_mb(), guarded_mb, 1, floor=required)
                allowed = type(free) is int and free >= required and windows_admission(guarded_mb, free)
                diagnostics.append(dict(stage="post_hash_host", host_available_mb=free,
                                        required_mb=required))
                answer = b"RUN\n" if allowed else b"WAIT\n"
                first = b""
            output, _ = proc.communicate(answer)
        except BaseException:
            proc.kill()
            raise
        finally:
            timer.cancel()
            reader.join(timeout=2)
            if expired.is_set():
                raise subprocess.TimeoutExpired(cmd,timeout)
        if reader.is_alive():
            raise OSError("Verifier diagnostic stream did not close")
        output = (first + output).decode("utf-8", "replace")
        # An early guest rejection is valid. A success without the handshake
        # or after the host refused it must never reach evidence generation.
        if not proc.returncode and not allowed:
            record = json.loads(output)
            if not (isinstance(record, dict) and record.get("exit_code") == 127 and
                    record.get("unavailable") is True and record.get("resource_kind") == "ADMISSION_WAIT"):
                raise ValueError("Missing post-hash admission")
        return subprocess.CompletedProcess(cmd,proc.returncode,output,error.decode("utf-8","replace"))


def _lean_runner_once(lean_source: str, target_declaration: str, timeout_sec: int = 120, formal_statement: str = "", *, modules=(), cache_namespace=None, memory_mb=4096, exclusive=False, prior_waits=0) -> LeanRunResult:
    """Compile candidate and independently check type/axioms in mandatory sandbox."""
    try:
        _,expected,checker=_prepare_lean(lean_source,target_declaration,formal_statement,permitted_modules={m["name"] for m in modules})
    except ValueError as exc:
        return LeanRunResult(2, "", str(exc), "policy-v2")
    backend = _detect_backend()
    if backend == "unavailable":
        return LeanRunResult(127, "", "No supported sandbox; verification refused.", "unavailable", unavailable=True)
    validate_memory_tier(memory_mb)
    from .memory_budget import configured_parallelism, serial_host_floor_mb, bounded_reclaim_mb, GUEST_CACHE_MIN_MB
    parallel=configured_parallelism()
    if parallel not in (1,2): raise ValueError("Verifier parallelism must be 1 or 2")
    if memory_mb==16384 and not exclusive:raise ValueError("16 GiB requires explicit exclusive request")
    if exclusive:parallel=1
    helper = Path(__file__).with_name("isolated_lean.py").resolve()
    observe = os.environ.get("ANOTHER_OBSERVE", "1") != "0"
    advice=[]
    streaming=False
    discard=False
    if backend == "wsl":
        path = str(helper).replace("\\", "/")
        if len(path) > 1 and path[1] == ":":
            path = "/mnt/" + path[0].lower() + path[2:]
        cmd = ["wsl", "-d", "Ubuntu", "--exec", "python3", path]
        available=windows_available_mb()
        if os.environ.get("MATH_HUB_WSL_CACHE_ADVICE")=="1":
            available = _settle_headroom(available,memory_mb,parallel)
        discard=os.environ.get("MATH_HUB_WSL_CACHE_ADVICE")=="1" and cache_pressure(memory_mb,available,parallel)
        guarded = parallel == 1 and memory_mb >= 8192
        required = serial_host_floor_mb(memory_mb) if guarded else 0
        from .memory_budget import STREAM_FLOOR_MB, stream_retry
        if (os.environ.get("MATH_HUB_WSL_CACHE_ADVICE") == "1"
                and stream_retry(memory_mb, available, prior_waits, parallel)):
            # Do not count predicted eviction as RAM. Reject a falling sample.
            available = windows_available_mb()
            if stream_retry(memory_mb, available, prior_waits, parallel):
                streaming = True
                required = STREAM_FLOOR_MB
                discard = True
        if guarded and (available is None or available < required):
            if os.environ.get("MATH_HUB_WSL_CACHE_ADVICE") == "1":
                from .memory_budget import retry_reclaim_mb
                target = bounded_reclaim_mb(memory_mb, available)
                retry = None if target else retry_reclaim_mb(memory_mb, available, prior_waits)
                # On persistent waits a small probe can keep touching the same
                # cold pages, or the shortfall can exceed the retry range.
                # Give the larger bounded plan a chance first. It can also
                # stall indefinitely if the guest cannot keep its warm floor.
                if (memory_mb == 8192 and prior_waits >= 4 and prior_waits % 4 == 0
                        and available is not None and available > 0
                        and (retry is None or prior_waits >= 8)):
                    advice.append(dict(_wsl_cache_advice(cmd, available), trigger="retry_profile"))
                elif target or retry:
                    advice.append(dict(_wsl_cache_advice(cmd, available, target_mb=target or retry,
                                                        bounded=True),
                                       trigger="admission_gap" if target else "retry_gap"))
                if advice:
                    available = windows_available_mb()
            discard = False
        elif discard and not streaming:
            advice.append(dict(_wsl_cache_advice(cmd,available),trigger="pre_run"))
            available=windows_available_mb()
        if not windows_admission(memory_mb,available) or available < required or (parallel==2 and (available is None or available<2048+2*(memory_mb+512))):
            if memory_mb>=8192 and parallel==1:
                from .io_pressure import defer_heavy
                # On sustained shortfalls, keep smaller ready jobs eligible
                # instead of letting other large retries spend their probes.
                # The ceiling is lifted on recovery, before the timer expires.
                if memory_mb == 12288 and prior_waits >= 8:
                    gate = STREAM_FLOOR_MB if os.environ.get("MATH_HUB_WSL_CACHE_ADVICE") == "1" else required
                    defer_heavy(seconds=120, memory_mb=memory_mb, minimum_mb=gate)
                elif (memory_mb == 8192 and advice and
                      advice[-1].get("status") == "SKIPPED_LOW_OR_UNKNOWN_CACHE" and
                      type(advice[-1].get("guest_cache_before_mb")) is int and
                      0 <= advice[-1]["guest_cache_before_mb"] < GUEST_CACHE_MIN_MB and
                      available is not None and available < required):
                    # Nothing to reclaim. Avoid spending another job's probe
                    # while the same pressure persists. Actual recovery lifts
                    # the tier ceiling immediately, even during this cooldown.
                    defer_heavy(seconds=CACHE_ADVICE_COOLDOWN_SECONDS,
                                memory_mb=memory_mb, minimum_mb=required)
                else:
                    defer_heavy(memory_mb=memory_mb, minimum_mb=required)
                if memory_mb == 12288 and prior_waits >= 8:
                    from .io_pressure import defer_distant_retry
                    defer_distant_retry()
            return LeanRunResult(127,"","Verifier admission deferred: insufficient host RAM","unavailable",
                unavailable=True,resource_kind="ADMISSION_WAIT",
                diagnostics=advice+[{"stage":"host_admission","memory_mb":memory_mb,"host_available_mb":available,"required_mb":required}])
        if memory_mb==8192 and parallel==1:
            # Successful admission ends the prior pressure episode. A later
            # dip must not inherit its fallback to whole-profile eviction.
            global _partial_unmet_until
            _partial_unmet_until = 0.0
    else:
        cmd = ["python3", str(helper)]
    # Admission above always uses a fresh Windows reading. A cache estimate
    # can only narrow the advisory range after every byte has been hashed.
    extent = advice[-1].get("target_mb") if discard and advice else None
    if backend=="wsl" and os.environ.get("MATH_HUB_WSL_CACHE_ADVICE")=="1" and (not discard or extent):
        from .memory_budget import steady_advice_mb
        # Keep the first plain pass warm. After a wait, use the existing
        # conservative import plan, still subject to both measured gates.
        steady = steady_advice_mb(memory_mb,available,parallel,
                                  with_modules=bool(modules) or prior_waits > 0)
        extent = max(extent or 0,steady or 0) or None
        discard = extent is not None
    try:
        proc = _run_lean(cmd, with_modules=bool(modules), guarded_mb=memory_mb if backend=="wsl" and guarded else None, diagnostics=advice,
            input=json.dumps({"source": lean_source, "expected": expected, "checker": checker, "timeout": timeout_sec,"modules":list(modules),"cache_namespace":cache_namespace,"memory_mb":memory_mb,"max_parallel":parallel,"discard_profile_cache":discard,"observe_cost":observe,
            "stream_retry":streaming,
            "quiet_hash":_quiet_hash(backend, parallel, heavy_import=memory_mb >= 8192),
            **({"advice_mb":extent} if extent else {})}), timeout=timeout_sec * 5 + 180)
        if proc.returncode:
            return LeanRunResult(127, "", proc.stderr or "Sandbox failure", "unavailable", unavailable=True, diagnostics=advice+[{"stage":"sandbox", "exit_code":proc.returncode}])
        record = json.loads(proc.stdout)
        cost = record.pop("cost", None)
        result = LeanRunResult(**record)
        # Separate side channel, absent from signed evidence, logs and retry decisions.
        result._profile_cost = cost
        # A forced kill can mask the original crash. SIGKILL alone does
        # not establish memory pressure (timeouts and output limits use it too).
        memory_kill = result.exit_code in (-9, 137) and result.resource_kind == "MEMORY_LIMIT"
        if backend == "wsl" and (result.exit_code in (-11, 139) or memory_kill):
            # A crash can outlive the last observed disk spike. Start recovery
            # at child exit, leaving the result and retry classification intact.
            from .io_pressure import defer_after_stall
            defer_after_stall()
        if result.resource_kind == "ADMISSION_WAIT" and advice and advice[-1]["stage"]=="post_hash_host":
            # Avoid immediately rehashing another large job under unchanged
            # pressure. Windows recovery cannot demonstrate guest recovery.
            # Only host-only shortages allow early release of the ceiling.
            from .io_pressure import defer_heavy
            from .memory_budget import linux_admission
            sample = advice[-1]
            host_free = sample["host_available_mb"]
            deficit = max(0, sample["required_mb"] - host_free) if host_free is not None else 0
            guest_ok = any(s.get("stage") == "admission" and
                           linux_admission(memory_mb, s.get("guest_available_mb"))
                           for s in result.diagnostics)
            floor = available + deficit if deficit and guest_ok else None
            defer_heavy(seconds=120, memory_mb=memory_mb, minimum_mb=floor)
        if backend=="wsl" and os.environ.get("MATH_HUB_WSL_CACHE_ADVICE")=="1" and not any(
                item["stage"]=="wsl_cache_advice" for item in advice):
            host_after=windows_available_mb()
            if cache_pressure(4096,host_after,1):
                # Preserve warm pages for a following serial stage under
                # moderate pressure. Critical pressure keeps full reclamation.
                from .memory_budget import post_run_reclaim_mb
                target = post_run_reclaim_mb(host_after, parallel)
                if target:
                    advice.append(_wsl_cache_advice(cmd, host_after, target_mb=target, bounded=True))
                else:
                    advice.append(_wsl_cache_advice(cmd,host_after))
                if advice:
                    advice[-1]["trigger"]="post_run"
        result.diagnostics=advice+result.diagnostics
        return result
    except subprocess.TimeoutExpired:
        return LeanRunResult(124, "", "Sandbox timed out", backend, timed_out=True,diagnostics=advice)
    except (OSError, ValueError, TypeError) as exc:
        return LeanRunResult(127, "", str(exc), backend, unavailable=True,diagnostics=advice)



def _verification_budgets(timeout_sec):
    initial = max(1, min(600, int(timeout_sec)))
    return [initial] + [x for x in (300, 600) if x > initial]


def default_lean_runner(lean_source: str, target_declaration: str, timeout_sec: int = 120, formal_statement: str = "") -> LeanRunResult:
    # Only resource timeouts retry, with the same immutable source and exact signature.
    # No proof failure, security-policy rejection, or unknown infrastructure error retries.
    diagnostics = []
    budgets=_verification_budgets(timeout_sec)
    index=0
    memory_mb=MEMORY_TIERS[0]
    while True:
        budget=budgets[index]
        result = _lean_runner_once(lean_source, target_declaration, budget, formal_statement,**({"memory_mb":memory_mb} if memory_mb!=MEMORY_TIERS[0] else {}))
        diagnostics.append({"budget_seconds": budget,"memory_mb":memory_mb, "exit_code": result.exit_code, "timed_out": result.timed_out, "unavailable": result.unavailable, "stages": result.diagnostics})
        higher=next_memory_tier(memory_mb)
        if result.resource_kind=="MEMORY_LIMIT" and higher:
            memory_mb=higher
        elif result.timed_out and not result.unavailable and index+1<len(budgets):
            index+=1
        else: break
    result.diagnostics = diagnostics
    return result


def _sqlite_contention(exc):
    # Extended SQLite result codes retain the primary code in the low byte.
    code = getattr(exc, "sqlite_errorcode", None)
    return (isinstance(exc, sqlite3.OperationalError) and type(code) is int
            and code & 0xff in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED))


def _note_sqlite_contention(diagnostics, exc, stage, started, attempt):
    if diagnostics is not None and _sqlite_contention(exc):
        diagnostics.append({"stage":stage,"sqlite_code":exc.sqlite_errorcode,
                            "elapsed_ms":round((time.monotonic()-started)*1000),"attempt":attempt})


def _resolve_running_modules(db, job, resolve, diagnostics=None):
    # A fresh snapshot may retry a read only, before invoking Lean.
    for attempt in range(2):
        started=time.monotonic()
        try:
            with db.read_tx() as conn:
                owner = conn.execute("SELECT status,started_at FROM verification_jobs WHERE job_id=?",
                                     (job["job_id"],)).fetchone()
                if not owner or owner["status"] != "RUNNING" or owner["started_at"] != job["started_at"]:
                    return None
                return resolve(conn)
        except sqlite3.OperationalError as exc:
            _note_sqlite_contention(diagnostics,exc,"immutable_dependency_read",started,attempt+1)
            if attempt or not _sqlite_contention(exc):
                raise


@contextmanager
def _retry_state_tx(db, diagnostics=None):
    # The retry decision has already been computed. Only retry a lock failure
    # before BEGIN IMMEDIATE was acquired: never retry body or COMMIT.
    for attempt in range(2):
        acquired = False
        stage,started="retry_state_begin",time.monotonic()
        try:
            with db.write_tx() as conn:
                acquired = True
                stage,started="retry_state_body",time.monotonic()
                yield conn
                stage,started="retry_state_commit",time.monotonic()
            return
        except sqlite3.OperationalError as exc:
            _note_sqlite_contention(diagnostics,exc,stage,started,attempt+1)
            if acquired or attempt or not _sqlite_contention(exc):
                raise


def _record_verification_attempt(job_dict, run_result, budget, memory_mb, history):
    """Retain the actual stage diagnostics and compress consecutive waits."""
    admission=run_result.resource_kind=="ADMISSION_WAIT"
    run_result.diagnostics.append({"stage":"placement",
        "reason":("exclusive" if job_dict["exclusive_mb"] else "retry" if history
                  else "mathlib" if memory_mb==8192 else "baseline"),
        "age_ms":round(1000*(datetime.fromisoformat(job_dict["started_at"])-
                             datetime.fromisoformat(job_dict["created_at"])).total_seconds())})
    entry={"budget_seconds":budget,"memory_mb":memory_mb,"exit_code":run_result.exit_code,"timed_out":run_result.timed_out,"unavailable":run_result.unavailable,"resource_kind":run_result.resource_kind,"stages":run_result.diagnostics}
    # Repeated resource deferrals are compressed, not proof attempts.
    if admission:
        entry["admission_waits"]=1
        # Only a completed scan should yield its place in the ready queue.
        if any(s.get("stage") == "post_hash_host" for s in run_result.diagnostics):
            entry["post_hash_wait"] = True
        if history and history[-1].get("resource_kind")=="ADMISSION_WAIT":
            entry["admission_waits"]+=history.pop().get("admission_waits",0)
    history.append(entry)
    return admission, entry


class TrustedLeanVerifier:
    """Trusted verifier worker that processes verification_jobs and signs evidence."""

    def __init__(
        self,
        db: HubDatabase,
        *,
        verifier_id: str = "trusted-lean4-verifier",
        secret: bytes | None = None,
        runner: Callable[[str, str, int], LeanRunResult] | None = None,
        timeout_sec: int = 120,
    ) -> None:
        self.db = db
        self.verifier_id = verifier_id
        self.secret = secret or load_or_create_verifier_secret()
        self.signing_key = None
        key_path = private_key_path(db)
        if key_path.exists() and runner is None:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
            self.signing_key = Ed25519PrivateKey.from_private_bytes(key_path.read_bytes())
            if self.signing_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) != public_key_path(db).read_bytes():
                raise RuntimeError("Worker signing key does not match configured public key")
        self.runner = runner or default_lean_runner
        self.timeout_sec = timeout_sec

    @staticmethod
    def _stale_reason(conn, job):
        claim=conn.execute("SELECT version, content_hash FROM claims WHERE claim_id=?",(job["claim_id"],)).fetchone()
        if not claim or claim["version"]!=job["claim_version"] or claim["content_hash"]!=job["claim_hash"]:
            return "Claim changed"
        for dep_id,expected in json.loads(job["dependencies_snapshot_json"]).items():
            dep=conn.execute("SELECT version, content_hash FROM claims WHERE claim_id=?",(dep_id,)).fetchone()
            if not dep or dep["version"]!=expected["version"] or dep["content_hash"]!=expected["hash"]:
                return "Dependency changed"
        return None

    @staticmethod
    def _mark_stale(conn, job, reason):
        conn.execute("UPDATE verification_jobs SET status='STALE',finished_at=? WHERE job_id=?",(utc_now(),job["job_id"]))
        conn.execute("DELETE FROM verification_retry_state WHERE job_id=?",(job["job_id"],))
        return {"job_id":job["job_id"],"verdict":"STALE","reason":reason}

    def _after_modules(self, job):
        """Discard a superseded lease before launching the expensive sandbox."""
        def owned(conn):
            row=conn.execute("SELECT status,started_at FROM verification_jobs WHERE job_id=?",
                             (job["job_id"],)).fetchone()
            return row and row["status"]=="RUNNING" and row["started_at"]==job["started_at"]

        superseded={"job_id":job["job_id"],"verdict":"STALE","reason":"Job superseded"}
        with self.db.read_tx() as conn:
            if not owned(conn):
                return superseded
            if not self._stale_reason(conn, job):
                return None
        # As at completion, never retire another generation.
        with self.db.write_tx() as conn:
            if not owned(conn):
                return superseded
            reason=self._stale_reason(conn, job)
            return self._mark_stale(conn, job, reason) if reason else None

    @staticmethod
    def _ordered(conn,predicate,params=(),limit=1):
        from . import team
        focus = team.focus(conn)
        _install_tier_hint(conn)
        return conn.execute(
                f"""
                WITH pending AS (
                    SELECT job_id,row_number() OVER
                        (PARTITION BY requested_by ORDER BY created_at,job_id) AS position
                    FROM verification_jobs WHERE status='QUEUED'
                ), recent AS (
                    SELECT requested_by,count(*) AS served FROM
                    (SELECT requested_by FROM verification_jobs
                     WHERE status='DONE' ORDER BY finished_at DESC,job_id DESC LIMIT 4)
                    GROUP BY requested_by
                ), blockers AS (
                    SELECT dep.claim_id,dep.version,dep.claim_hash,count(DISTINCT dep.job_id) AS waiting_count
                    FROM verification_job_dependencies dep
                    JOIN verification_jobs child ON child.job_id=dep.job_id AND child.status='QUEUED'
                    GROUP BY 1,2,3
                )
                SELECT j.*, COALESCE(r.ready_at,j.created_at) AS eligible_at, COALESCE(r.next_attempt,0) AS retry_attempt,
                       COALESCE(r.diagnostics_json,'[]') AS retry_diagnostics,e.memory_mb AS exclusive_mb
                FROM verification_jobs j LEFT JOIN verification_retry_state r ON r.job_id=j.job_id
                LEFT JOIN exclusive_resource_requests e ON e.job_id=j.job_id
                JOIN pending ON pending.job_id=j.job_id
                LEFT JOIN recent ON recent.requested_by=j.requested_by
                LEFT JOIN blockers b ON b.claim_id=j.claim_id AND b.version=j.claim_version AND b.claim_hash=j.claim_hash
                WHERE j.status = 'QUEUED' AND (r.ready_at IS NULL OR r.ready_at<=?)
                  AND ({predicate})
                  AND NOT EXISTS (
                      SELECT 1 FROM lean_prechecks p WHERE p.state='RUNNING'
                      AND p.started_at > (julianday('now')-2440587.5)*86400-600
                      AND p.artifact_id=j.artifact_id AND p.artifact_hash=j.artifact_hash
                      AND p.formal_statement=j.formal_statement AND p.target_declaration=j.target_declaration)

                  AND NOT EXISTS (
                      SELECT 1
                      FROM verification_job_dependencies dep
                      JOIN verification_jobs parent
                        ON parent.claim_id=dep.claim_id
                       AND parent.claim_version=dep.version
                       AND parent.claim_hash=dep.claim_hash
                      WHERE dep.job_id=j.job_id AND parent.job_id<>j.job_id
                        AND parent.status IN ('QUEUED','RUNNING')
                  )
                -- At most five minutes of dependency credit and one minute of
                -- elected-topic credit. New work cannot indefinitely overtake
                -- older ready work. Retry backoff and exact pins stay hard gates.
                -- Bound the burst penalty to five minutes. Never reject or
                -- delete another researcher's work to make space.
                -- A deferred full scan yields to already waiting peers.
                -- A cheap admission probe keeps its age. A real timeout
                -- yields at most 30 seconds. The ready_at gate still applies.
                ORDER BY CASE WHEN json_extract(
                             CASE WHEN json_valid(r.diagnostics_json) THEN r.diagnostics_json ELSE '[]' END,
                             '$[#-1].post_hash_wait')=1
                         THEN julianday(r.ready_at)
                         WHEN r.next_attempt>0 AND json_extract(
                             CASE WHEN json_valid(r.diagnostics_json) THEN r.diagnostics_json ELSE '[]' END,
                             '$[#-1].timed_out')=1
                         THEN min(julianday(j.created_at)+30.0/86400,julianday(r.ready_at))
                         ELSE julianday(j.created_at) END
                         +min(300,90*COALESCE(recent.served,0)+120*(pending.position>3))/86400.0
                         -(min(300,60*COALESCE(b.waiting_count,0))
                           +CASE WHEN j.problem_id=? THEN 60 ELSE 0 END)/86400.0,
                         j.created_at, j.job_id
                LIMIT ?
                """,(utc_now(),*params,focus,limit)
        )

    def process_next_job(self, *, resource_filter=None, stop_requested=None, tier_ceiling=None, formal_node_endpoint=None, node_pool=None):
        from . import exclusive_resources
        predicate = exclusive_resources.selection_filter("verify", resource_filter, tier_ceiling)
        params=()
        budgets=_verification_budgets(self.timeout_sec)
        if node_pool is not None:
            if (resource_filter!="normal" or formal_node_endpoint is None or self.signing_key is None
                    or self.runner is not default_lean_runner or budgets[0]!=120):
                return None
            from . import formal_node as fn
            # No Windows tier ceiling. Read from the same ordered set, then
            # recheck the exact job and all queue gates under BEGIN IMMEDIATE.
            with self.db.read_tx() as read:
                if not exclusive_resources.can_claim(read,False):return None
                if read.execute("SELECT 1 FROM verification_retry_state WHERE ready_at=? LIMIT 1",(fn.HELD,)).fetchone():return None
                choice=next((row for row in self._ordered(read,predicate+" AND r.next_attempt IS NOT NULL",limit=-1)
                             if fn.candidate(read,row,formal_node_endpoint,budgets)),None)
            if choice is None:return None
            predicate+=" AND j.job_id=? AND r.next_attempt=? AND r.ready_at=? AND r.diagnostics_json=?"
            params=(choice["job_id"],choice["retry_attempt"],choice["eligible_at"],choice["retry_diagnostics"])
        with self.db.write_tx() as conn:
            if stop_requested is not None and stop_requested(): return None
            # One RUNNING lease now executes exactly one sandbox budget stage.
            # Ownership is fenced by started_at; reclaim only after its full stage deadline plus margin.
            for index,budget in enumerate(budgets):
                cutoff=(datetime.now(timezone.utc)-timedelta(seconds=max(900,budget*5+480))).isoformat()
                conn.execute("""UPDATE verification_jobs SET status='QUEUED',started_at=NULL
                  WHERE status='RUNNING' AND started_at IS NOT NULL AND started_at<?
                  AND min(COALESCE((SELECT next_attempt FROM verification_retry_state r WHERE r.job_id=verification_jobs.job_id),0),?)=?""",
                  (cutoff,len(budgets)-1,index))
            conn.execute("DELETE FROM verification_retry_state WHERE EXISTS (SELECT 1 FROM verification_jobs j WHERE j.job_id=verification_retry_state.job_id AND j.status IN ('DONE','STALE'))")
            job=self._ordered(conn,predicate,params).fetchone()
            if job is None or not exclusive_resources.can_claim(conn,job["exclusive_mb"] is not None):
                return None
            if stop_requested is not None and stop_requested(): return None
            job_dict = dict(job)
            reason=self._stale_reason(conn,job_dict)
            if reason:
                return self._mark_stale(conn,job_dict,reason)
            job_dict["started_at"] = utc_now()
            conn.execute(
                "UPDATE verification_jobs SET status = 'RUNNING', started_at = ? WHERE job_id = ?",
                (job_dict["started_at"], job_dict["job_id"]),
            )
            artifact = conn.execute(
                "SELECT * FROM artifacts WHERE artifact_id = ?",
                (job_dict["artifact_id"],),
            ).fetchone()
            artifact_dict = dict(artifact) if artifact else None

        if node_pool is not None:
            return node_pool.submit(self._run_claimed,job_dict,artifact_dict,resource_filter,formal_node_endpoint,True)
        return self._run_claimed(job_dict,artifact_dict,resource_filter,formal_node_endpoint,False)

    def _run_claimed(self,job_dict,artifact_dict,resource_filter,formal_node_endpoint,node_only):
        from .queue_observe import selected
        selected(self.db,"verify",job_dict["job_id"],resource_filter)
        if artifact_dict is None:
            return self._finalize_job(
                job_dict,
                verdict=FormalVerificationStatus.UNVERIFIABLE.value,
                axioms_used=[],
                unauthorized_axioms=[],
                toolchain_version="none",
                log_excerpt="Artifact not found.",
            )

        # Verify immutable artifact hash before executing Lean.
        actual_hash = sha256_text(artifact_dict["content"])
        if actual_hash != job_dict["artifact_hash"]:
            return self._finalize_job(
                job_dict,
                verdict=FormalVerificationStatus.UNVERIFIABLE.value,
                axioms_used=[],
                unauthorized_axioms=[],
                toolchain_version="none",
                log_excerpt="Artifact hash mismatch: content modified after job submission.",
            )

        sqlite_diagnostics=[]
        dispatch=None
        from . import formal_node as fn
        try:
            if self.runner is default_lean_runner:
                budgets=_verification_budgets(self.timeout_sec)
                index=min(job_dict["retry_attempt"],len(budgets)-1)
                budget=budgets[index]
                history=json.loads(job_dict["retry_diagnostics"])
                attempt_tick=time.monotonic()
                initial_memory=job_dict["exclusive_mb"] or (MEMORY_TIERS[0] if history else
                    _first_memory_tier(artifact_dict["content"],resource_filter))
                memory_mb=validate_memory_tier(history[-1].get("next_memory_mb",initial_memory) if history else initial_memory)
                memory_kwargs={"memory_mb":memory_mb} if memory_mb!=MEMORY_TIERS[0] else {}
                if job_dict["exclusive_mb"] is not None:memory_kwargs["exclusive"]=True
                if history and history[-1].get("admission_waits", 0) > 0:
                    memory_kwargs["prior_waits"] = history[-1]["admission_waits"]
                from .trusted_modules import ModuleCache, imported_modules
                try:
                    names=imported_modules(_mask_comments(artifact_dict["content"]))
                except ValueError:
                    names=[]
                def unsent():
                    with self.db.write_tx() as conn:
                        result=fn.back(conn,job_dict,"NOT_SENT")
                        if result["verdict"]=="NOT_SENT":
                            from .memory_budget import admission_delay
                            delay=admission_delay(history[-1].get("admission_waits",1))
                            ready=(datetime.now(timezone.utc)+timedelta(seconds=delay)).isoformat()
                            conn.execute("""UPDATE verification_retry_state SET ready_at=?
                                WHERE job_id=? AND diagnostics_json=? AND ready_at<>?""",
                                (ready,job_dict["job_id"],job_dict["retry_diagnostics"],fn.HELD))
                        return result
                if node_only and names:return unsent()
                if names:
                    module_cache=ModuleCache(self.db,self.signing_key)
                    try:
                        modules=_resolve_running_modules(self.db,job_dict,lambda conn:
                            module_cache.resolve(conn,job_dict,artifact_dict["content"],_prepare_lean,
                                lambda item:verify_ed25519(public_key_path(self.db),item)),sqlite_diagnostics)
                        if modules is None:
                            return {"job_id":job_dict["job_id"],"verdict":"STALE","reason":"Job superseded"}
                    except ValueError as exc:
                        modules=None
                        run_result=LeanRunResult(2,"",str(exc),"policy-v2")
                    if modules is not None:
                        stale=self._after_modules(job_dict)
                        if stale:
                            return stale
                        run_result=_lean_runner_once(artifact_dict["content"],job_dict["target_declaration"],budget,job_dict["formal_statement"],
                            modules=modules,cache_namespace=module_cache.namespace,**memory_kwargs)
                        try:
                            if not (run_result.unavailable or run_result.timed_out or run_result.resource_kind):
                                module_cache.attest(modules,run_result.module_cache)
                        except OSError:
                            # Cache persistence is optional; the exact proof has
                            # already been checked independently.
                            run_result.diagnostics.append({"stage":"module_cache_attestation_unavailable"})
                elif (formal_node_endpoint is not None and self.signing_key is not None
                      and memory_mb==8192 and job_dict["exclusive_mb"] is None
                      and fn.stage_ok(history,job_dict["retry_attempt"],budgets)
                      and resource_filter=="normal" and not json.loads(job_dict["dependencies_snapshot_json"])
                      and fn.matches(artifact_dict,job_dict) and fn.authorized(formal_node_endpoint,job_dict)):
                    dispatch=formal_node_endpoint
                    run_result=fn.attempt(self,dispatch,job_dict,artifact_dict["content"],budget,history)
                    if isinstance(run_result,dict):
                        if run_result["verdict"]!="NOT_SENT":return run_result
                        if node_only:return unsent()
                        dispatch=None
                        run_result=_lean_runner_once(artifact_dict["content"],job_dict["target_declaration"],budget,job_dict["formal_statement"],**memory_kwargs)
                    if run_result is None:
                        with self.db.write_tx() as conn:
                            return fn.release_running(conn,job_dict)
                else:
                    if node_only:return unsent()
                    run_result = _lean_runner_once(artifact_dict["content"], job_dict["target_declaration"], budget, job_dict["formal_statement"],**memory_kwargs)
                admission, entry = _record_verification_attempt(
                    job_dict, run_result, budget, memory_mb, history
                )
                decision = verification_retry.classify(
                    job_dict, run_result, history, admission, memory_mb, index, budgets,
                    next_memory_tier=next_memory_tier, max_admission_waits=MAX_ADMISSION_WAITS,
                )
                retry_reason = decision.observation
                _observe_attempt(self.db,"verify",job_dict["job_id"],job_dict["eligible_at"],
                                 job_dict["started_at"],attempt_tick,memory_mb,run_result,retry_reason)
                run_result.diagnostics=history
                plan = decision.prepare(
                    history, entry, index, memory_mb, delay_seconds=ADMISSION_DELAY_SECONDS
                )
                if plan is not None:
                    return self._persist_retry(
                        job_dict, budgets, history, entry, plan, sqlite_diagnostics
                    )
            else:
                run_result = self.runner(artifact_dict["content"], job_dict["target_declaration"], self.timeout_sec)
        except sqlite3.OperationalError as exc:
            if node_only or dispatch is not None: raise
            # A database failure is not a compiler/verifier judgment.
            backend = "database-unavailable" if _sqlite_contention(exc) else "unavailable"
            message="SQLite database contention" if backend=="database-unavailable" else str(exc)
            run_result = LeanRunResult(127, "", message, backend, unavailable=True)
        except Exception as exc:
            if node_only or dispatch is not None: raise
            run_result = LeanRunResult(127, "", str(exc), "unavailable", unavailable=True)

        allowed_axioms = set(json.loads(job_dict["allowed_axioms_json"]))
        combined_output = f"{run_result.stdout}\n{run_result.stderr}".strip()
        # Preserve the verifier's own output and trusted execution telemetry separately.
        log_excerpt = _diagnostic_excerpt(combined_output,run_result.diagnostics,sqlite_contention=sqlite_diagnostics)

        if run_result.unavailable or run_result.timed_out:
            verdict = FormalVerificationStatus.UNVERIFIABLE.value
            axioms_used: list[str] = []
            unauthorized: list[str] = []
        elif run_result.exit_code != 0:
            verdict = FormalVerificationStatus.FAILED.value
            axioms_used = parse_print_axioms(run_result.stdout, job_dict["target_declaration"]) or []
            unauthorized = sorted(a for a in axioms_used if a not in allowed_axioms or a == "sorryAx" or "_native" in a)
        else:
            parsed = parse_print_axioms(run_result.stdout, job_dict["target_declaration"])
            if parsed is None:
                verdict = FormalVerificationStatus.FAILED.value
                axioms_used = []
                unauthorized = ["MISSING_AXIOM_REPORT"]
            else:
                axioms_used = parsed
                unauthorized = sorted(a for a in axioms_used if a not in allowed_axioms or a == "sorryAx" or "_native" in a)
                if unauthorized:
                    verdict = FormalVerificationStatus.FAILED.value
                else:
                    verdict = FormalVerificationStatus.FORMAL_VERIFIED.value

        return self._finalize_job(
            job_dict,
            verdict=verdict,
            axioms_used=axioms_used,
            unauthorized_axioms=unauthorized,
            toolchain_version=verification_retry.evidence_backend(run_result),
            log_excerpt=log_excerpt,dispatch=dispatch,
            node_error=(json.loads(run_result.stderr)["receipt"]["request"]
                if dispatch is not None and run_result.exit_code==1 else None),
        )

    def _persist_retry(self, job_dict, budgets, history, entry, plan, sqlite_diagnostics):
        """Recheck the lease and immutable snapshot before atomically requeueing."""
        next_index = plan.next_index
        next_memory = plan.next_memory
        delay = plan.delay
        ready=(datetime.now(timezone.utc)+timedelta(seconds=delay)).isoformat()
        with _retry_state_tx(self.db,sqlite_diagnostics) as conn:
            current=conn.execute("SELECT status,started_at FROM verification_jobs WHERE job_id=?",(job_dict["job_id"],)).fetchone()
            if not current or current["status"]!="RUNNING" or current["started_at"]!=job_dict["started_at"]:
                return {"job_id":job_dict["job_id"],"verdict":"STALE","reason":"Job superseded"}
            reason=self._stale_reason(conn,job_dict)
            if reason:
                return self._mark_stale(conn,job_dict,reason)
            if sqlite_diagnostics: entry["sqlite_contention"]=sqlite_diagnostics
            conn.execute("INSERT INTO verification_retry_state VALUES (?,?,?,?) ON CONFLICT(job_id) DO UPDATE SET next_attempt=excluded.next_attempt,ready_at=excluded.ready_at,diagnostics_json=excluded.diagnostics_json",(job_dict["job_id"],next_index,ready,canonical_json(history)))
            conn.execute("UPDATE verification_jobs SET status='QUEUED',started_at=NULL WHERE job_id=?",(job_dict["job_id"],))
        return {"job_id":job_dict["job_id"],"verdict":"RETRY_QUEUED","next_budget_seconds":budgets[next_index],"next_memory_mb":next_memory,
            "reason":plan.reason}

    def _finalize_job(
        self,
        job_dict: dict[str, Any],
        *,
        verdict: str,
        axioms_used: list[str],
        unauthorized_axioms: list[str],
        toolchain_version: str,
        log_excerpt: str,
        dispatch=None,
        node_error=None,
    ) -> dict[str, Any]:
        evidence_id = f"ev_{uuid.uuid4().hex[:12]}"
        axioms_used_json = canonical_json(axioms_used)
        unauthorized_json = canonical_json(unauthorized_axioms)
        now = utc_now()

        fields = {
            "evidence_id": evidence_id,
            "job_id": job_dict["job_id"],
            "claim_id": job_dict["claim_id"],
            "claim_version": job_dict["claim_version"],
            "artifact_id": job_dict["artifact_id"],
            "artifact_hash": job_dict["artifact_hash"],
            "target_declaration": job_dict["target_declaration"],
            "verdict": verdict,
            "axioms_used_json": axioms_used_json,
            "unauthorized_axioms_json": unauthorized_json,
            "toolchain_version": toolchain_version,
            "verifier_id": self.verifier_id,
            "claim_hash": job_dict["claim_hash"],
            "dependencies_snapshot_json": job_dict["dependencies_snapshot_json"],
            "policy_version": 4 if self.signing_key else 2,
        }
        signature = self.signing_key.sign(evidence_payload(fields)).hex() if self.signing_key else sign_evidence(self.secret, fields)

        with self.db.write_tx() as conn:
            current = conn.execute("SELECT status, started_at FROM verification_jobs WHERE job_id=?", (job_dict["job_id"],)).fetchone()
            if current is None or current["status"] != "RUNNING" or current["started_at"] != job_dict["started_at"]:
                return {"job_id":job_dict["job_id"],"verdict":"STALE","reason":"Job superseded"}
            reason=self._stale_reason(conn,job_dict)
            if reason:
                return self._mark_stale(conn,job_dict,reason)
            if dispatch is not None:
                from . import formal_node as fn
                # Only accept FAILED from the explicit signed negative variant.
                negative = verdict=="FAILED" and node_error is not None
                if (not fn.held(conn,job_dict,node_error) or not fn.current(conn,job_dict,dispatch)
                        or not (negative or (node_error is None and verdict=="FORMAL_VERIFIED"))):
                    return fn.release_running(conn,job_dict)
            conn.execute(
                """
                INSERT INTO verification_evidence (
                    evidence_id, job_id, claim_id, claim_version, artifact_id, artifact_hash,
                    target_declaration, verdict, axioms_used_json, unauthorized_axioms_json,
                    toolchain_version, verifier_id, log_excerpt, signature_hmac, created_at,
                    claim_hash, dependencies_snapshot_json, policy_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence_id,
                    job_dict["job_id"],
                    job_dict["claim_id"],
                    job_dict["claim_version"],
                    job_dict["artifact_id"],
                    job_dict["artifact_hash"],
                    job_dict["target_declaration"],
                    verdict,
                    axioms_used_json,
                    unauthorized_json,
                    toolchain_version,
                    self.verifier_id,
                    log_excerpt,
                    signature,
                    now,
                    job_dict["claim_hash"],
                    job_dict["dependencies_snapshot_json"],
                    fields["policy_version"],
                ),
            )
            conn.execute("DELETE FROM verification_retry_state WHERE job_id=?",(job_dict["job_id"],))
            conn.execute(
                "UPDATE verification_jobs SET status = 'DONE', finished_at = ? WHERE job_id = ?",
                (now, job_dict["job_id"]),
            )

            # Only update claim's current formal_status if claim is STILL at the verified version!
            claim = conn.execute(
                "SELECT version, formal_status FROM claims WHERE claim_id = ?",
                (job_dict["claim_id"],),
            ).fetchone()
            if claim and int(claim["version"]) == int(job_dict["claim_version"]) and (verdict == "FORMAL_VERIFIED" or claim["formal_status"] != "FORMAL_VERIFIED"):
                conn.execute(
                    "UPDATE claims SET formal_status = ?, updated_at = ? WHERE claim_id = ?",
                    (verdict, now, job_dict["claim_id"]),
                )

            self.db.record_event(
                conn,
                problem_id=job_dict["problem_id"],
                entity_type="verification_evidence",
                entity_id=evidence_id,
                event_type="VERIFICATION_COMPLETED",
                payload={
                    "job_id": job_dict["job_id"],
                    "claim_id": job_dict["claim_id"],
                    "claim_version": job_dict["claim_version"],
                    "verdict": verdict,
                    "axioms_used": axioms_used,
                    "unauthorized_axioms": unauthorized_axioms,
                },
                actor_id=self.verifier_id,
                session_id="trusted-worker",
            )

        return {
            **fields,
            "axioms_used": axioms_used,
            "unauthorized_axioms": unauthorized_axioms,
            "log_excerpt": log_excerpt,
            "signature_hmac": signature,
            "created_at": now,
        }
