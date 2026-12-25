"""Opt-in one-slot companion for standalone, compile-only Lean diagnostics.

The Windows verifier remains the only producer of CHECK_COMPLETED. This worker
cannot request verification, change claims, read keys or supply proof evidence.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "src"))
import node_client
from node_precheck import HEAVY_MIB, MAX_BYTES, MAX_TIME, PROFILE
from math_hub import exclusive_resources
from math_hub.db import HubDatabase
from math_hub.draft_ledger import DispatchLog
from math_hub.prechecks import ADVISORY_OPT_IN, ADVISORY_RUNNING
from math_hub.verifier import _prepare_lean
sys.path[:2] = []


class QueueDB(HubDatabase):
    """Open an existing operator-selected queue without initializing or migrating it."""
    def __init__(self, path):
        self.db_path = Path(path).resolve(strict=True)
        if not self.db_path.is_file():
            raise ValueError("Expected an existing database")


def approved_file(path):
    """Windows-only pairs. Neither actor IDs nor credentials are sent to the node."""
    pairs = set()
    for line in path.read_text("utf8").splitlines():
        actor, digest = line.split()
        if not re.fullmatch("[0-9a-f]{64}",digest):
            raise ValueError("Invalid digest")
        pairs.add((actor,digest))
    return frozenset(pairs)


def checked_reply(reply, request, now, elapsed, lines):
    if not (0 <= elapsed < MAX_TIME and now < request["expires"]
            and type(reply) is dict and set(reply) == {"request", "compiled", "line", "peak"}
            and reply["request"] == request and type(reply["request"]["expires"]) is int
            and type(reply["compiled"]) is bool
            and ((not reply["compiled"] and reply["line"] is None) or
                 (type(reply["line"]) is int and
                  (reply["line"] == 0 if reply["compiled"] else 1 <= reply["line"] <= lines)))
            and type(reply["peak"]) in (int, float) and 0 < reply["peak"] < 85):
        raise ValueError("Invalid or late reply")
    if reply["line"] is None:
        return dict(local_only=True, attempt=2, reason="diagnostic_unavailable")
    return dict(advisory=True, compiled=reply["compiled"], error_line=reply["line"] or None,
                target_checked=False, certification=False)


# Reuse the existing quota and crash recovery. The SQL predicates
# exclude formal work, automated intake, resource escalations and retry attempts.
PENDING = """
 FROM lean_prechecks p JOIN artifacts a ON a.artifact_id=p.artifact_id
 WHERE p.state='QUEUED' AND p.diagnostics_json=? AND p.started_at IS NULL
 AND p.actor_id=a.actor_id AND p.artifact_hash=a.content_hash
 AND a.claim_id IS NULL AND a.kind='lean_proof'
 AND NOT EXISTS (SELECT 1 FROM lean_precheck_retry_state r WHERE r.precheck_id=p.precheck_id)
 AND NOT EXISTS (SELECT 1 FROM exclusive_resource_requests e WHERE e.precheck_id=p.precheck_id)
 AND NOT EXISTS (SELECT 1 FROM verification_jobs j WHERE j.artifact_id=p.artifact_id)
 ORDER BY p.created_at,p.precheck_id LIMIT 32
"""


def candidate(conn, allowed):
    # Read only identifiers until an operator-approved digest matches.
    rows = conn.execute("SELECT p.precheck_id,p.artifact_hash,p.actor_id,p.artifact_id" + PENDING,
                        (ADVISORY_OPT_IN,)).fetchall()
    held = DispatchLog.exclusions(conn, rows)
    for row in rows:
        if held(row["actor_id"],row["artifact_id"]):
            continue
        if (row["actor_id"], row["artifact_hash"]) not in allowed:
            continue
        if (conn.execute("SELECT 1 FROM lean_prechecks WHERE state='RUNNING' "
                         "AND diagnostics_json=?", (ADVISORY_RUNNING,)).fetchone()
                or conn.execute("SELECT 1 " + exclusive_resources.ACTIVE + " LIMIT 1").fetchone()):
            return None
        return conn.execute("SELECT p.*,a.content FROM lean_prechecks p JOIN artifacts a "
                            "USING(artifact_id) WHERE p.precheck_id=?", (row["precheck_id"],)).fetchone()


def reserve(db, row, allowed, stopping, ready):
    # Revalidate the entire immutable input, consent, queue and exclusions after probing.
    with db.write_tx() as conn:
        if stopping() or candidate(conn, allowed) != row:
            return None
        uid = row["precheck_id"]
        if not ready:
            conn.execute("UPDATE lean_prechecks SET diagnostics_json=? WHERE precheck_id=?",
                         (json.dumps({"local_only": True}), uid))
            return None
        DispatchLog.legacy_claim(conn,[(row["actor_id"],row["artifact_id"])])
        started = time.time()
        conn.execute("UPDATE lean_prechecks SET state='RUNNING',started_at=?,diagnostics_json=? "
                     "WHERE precheck_id=?", (started, ADVISORY_RUNNING, uid))
        return started


def finish(db, row, started, state, diagnostics):
    with db.write_tx() as conn:
        return finish_row(conn, row, started, state, diagnostics)


def finish_row(conn, row, started, state, diagnostics):
    uid = row["precheck_id"]
    retry = state == "QUEUED"
    cur = conn.execute(
        "UPDATE lean_prechecks SET state=?,started_at=?,finished_at=?,diagnostics_json=? "
        "WHERE precheck_id=? AND state='RUNNING' AND started_at=? AND actor_id=? "
        "AND artifact_id=? AND artifact_hash=? AND diagnostics_json=? "
        "AND EXISTS(SELECT 1 FROM artifacts a WHERE a.artifact_id=lean_prechecks.artifact_id "
        "AND a.actor_id=lean_prechecks.actor_id AND a.content_hash=lean_prechecks.artifact_hash "
        "AND a.kind='lean_proof' AND a.claim_id IS NULL)",
        (state, None if retry else started, None if retry else time.time(),
         json.dumps(diagnostics), uid, started, row["actor_id"], row["artifact_id"],
         row["artifact_hash"], ADVISORY_RUNNING))
    if cur.rowcount != 1:
        return "STALE"
    return state


ERRORS = (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError,
          node_client.SafetyHold, node_client.StopUnconfirmed)


def step(db, approved, send, stopping=lambda: False):
    """No SQL transaction during policy checks, SSH, compilation or waiting."""
    # Tests can pass an immutable set. The live worker reloads administrator approval.
    def current():
        return approved() if callable(approved) else approved
    try:
        snapshot = current()
    except (OSError, ValueError):
        return "HOLD"
    with db.read_tx() as conn:
        row = candidate(conn, snapshot)
    if row is None or stopping():
        return None
    try:
        raw = row["content"].encode("utf-8")
        digest = hashlib.sha256(raw).hexdigest()
        if not 0 < len(raw) <= MAX_BYTES or digest != row["artifact_hash"] or (row["actor_id"], digest) not in snapshot:
            raise ValueError
        _prepare_lean(row["content"], row["target_declaration"], row["formal_statement"])
        if send({"probe": PROFILE, "sha256": digest}) != {"ready": PROFILE, "sha256": digest}:
            raise ValueError
    except ERRORS as exc:
        reserve(db, row, snapshot, stopping, False)
        if isinstance(exc, (node_client.SafetyHold, node_client.StopUnconfirmed)):
            return "HOLD"
        return "OFFLINE" if isinstance(exc, (OSError, subprocess.SubprocessError)) else "QUEUED"
    started = reserve(db, row, snapshot, stopping, True)
    if started is None:
        return None
    try:
        req = dict(profile=PROFILE, job=uuid.uuid4().hex, expires=int(time.time())+MAX_TIME,
                   sha256=digest)
        encoded = base64.b64encode(raw).decode("ascii")
        try:
            allowed = (row["actor_id"], digest) in current()
        except (OSError, ValueError):
            allowed = False
        if not allowed or stopping():
            return finish(db, row, started, "QUEUED", {"local_only": True})
        tick = time.monotonic()
        reply = send({"request": dict(req), "source": encoded})
        details = checked_reply(reply, req, time.time(), time.monotonic()-tick, raw.count(b"\n")+1)
    except ERRORS:
        # A lost reply never triggers a replay.
        return finish(db, row, started, "INTERRUPTED", {"advisory": True, "outcome": "UNKNOWN"})
    return finish(db, row, started, "QUEUED" if details.get("local_only") else "ADVISORY", details)


def watch(db, approved, send, stopping, *, interval=2, sleep=time.sleep):
    # No automatic restart after uncertain work or a guard fault.
    delay = interval
    while not stopping():
        result = step(db, approved, send, stopping)
        if result in ("STALE", "INTERRUPTED", "HOLD"):
            return result
        if result == "OFFLINE":
            delay = min(300, max(15, delay*2))
        else:
            delay = interval
        if result != "ADVISORY":
            deadline = time.monotonic() + delay
            while not stopping() and time.monotonic() < deadline:
                sleep(min(1., max(0., deadline-time.monotonic())))
    return "DRAINED"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--approved", required=True, type=Path)
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--drain-file", required=True, type=Path)
    args = parser.parse_args()
    profile = args.profile.resolve(strict=True)
    def approved():
        return approved_file(args.approved)
    def send(packet):
        return node_client.exchange(profile, packet, advisory=True)
    result = watch(QueueDB(args.db), approved, send, args.drain_file.exists)
    print(result)
    return int(result != "DRAINED")


if __name__ == "__main__":
    sys.exit(main())
