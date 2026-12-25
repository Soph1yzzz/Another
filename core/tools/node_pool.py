"""Windows-only scheduler for advisory compiler batches. Does not own verification."""
import argparse
import base64
from collections import deque
import hashlib
import json
import math
import re
import sqlite3
from contextlib import contextmanager, ExitStack
from pathlib import Path
import subprocess
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import node_precheck_worker as single
from node_capacity import LIMIT, PROFILE, RESERVE
import node_client as client
import node_trial as guard
sys.path.pop(0)


class Budget:
    """Start cold, retain measured per-input high-water marks and leave 20% spare."""
    def __init__(self):
        self.width = 1
        self.cost = {}
        self.single_peak = {}
        self.cooling = False

    def select(self, hashes, info):
        if self.cooling:
            if info["sample"]["temp"] >= (60 if info["slots"]<=1 else 72):
                return 0
            self.cooling = False
        n = 0
        memory = min(single.HEAVY_MIB, info["sample"]["memory"] - RESERVE)
        tasks = 300
        if info["slots"] == 1:
            memory, tasks = min(memory, 4096), 128
        for h in hashes[:min(self.width, info["slots"])]:
            mem, count = self.cost.get(h, (4096,128))
            if memory < mem or tasks < count:
                break
            memory -= mem
            tasks -= count
            n += 1
        return n

    def observe(self, hashes, reply):
        n = len(hashes)
        # Keep measured peaks. A mixed group can be retested alone within
        # the application budget, but never count a 5 GiB singleton as 4 GiB.
        per_job = n if len(set(hashes)) == 1 else 1
        # A mixed cgroup peak is one measurement, not n separate peaks.
        # Retain a known bound while the sum covers that resource. For a
        # new digest (or an overrun), charge the entire observed cost. Do
        # not divide by n for heterogeneous work or relax the kernel limits.
        prior = [self.cost.get(h) for h in hashes]
        covered = [all(prior) and reply[field] <= sum(v[i] for v in prior)
                   for i,field in enumerate(("mib","tasks"))]
        current = set(hashes)
        for key in current:
            if len(self.cost) >= 512 and key not in self.cost:
                evicted = next(k for k in self.cost if k not in current)
                self.cost.pop(evicted)
                self.single_peak.pop(evicted,None)
            prev = self.cost.get(key, (0,0))
            mem = math.ceil(reply["mib"] / per_job)
            tasks = math.ceil(reply["tasks"] / per_job)
            if n > 1:
                if per_job == 1:
                    mem = prev[0] if covered[0] else min(single.HEAVY_MIB, mem)
                    tasks = prev[1] if covered[1] else min(300, tasks)
                mem, tasks = max(prev[0], mem), max(prev[1], tasks)
            else:
                old_mem,old_tasks=self.single_peak.get(key,(0,0))
                mem,tasks=max(mem,old_mem),max(tasks,old_tasks)
                self.single_peak[key]=(mem,tasks)
            self.cost[key] = (max(512, mem), max(16, tasks))
        s = reply["sample"]
        if (s["temp"] >= 79 or s["memory"] < RESERVE+1024
                or reply["mib"] > single.HEAVY_MIB or reply["tasks"] > 300):
            self.width = max(1, n//2)
            self.cooling = s["temp"] >= 79
        elif s["temp"] <= 76:
            self.width = min(LIMIT, max(self.width, min(n*2,n+4)))


grants = single.approved_file


class AutoPolicy:
    """Local scope. A grant is derived only for a revalidated opt-in queue row."""
    def __init__(self, path):
        policy = json.loads(path.read_text("utf8"))
        if (type(policy) is not dict or set(policy) != {"actors", "public", "private_boot"}
                or type(policy["actors"]) is not list or not policy["actors"]
                or any(type(a) is not str or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", a)
                       for a in policy["actors"])
                or type(policy["public"]) is not list
                or any(type(h) is not str or not re.fullmatch("[0-9a-f]{64}", h)
                       for h in policy["public"])):
            raise ValueError("Invalid local policy")
        self.actors = frozenset(policy["actors"])
        self.public = frozenset(policy["public"]) | guard.inputs().keys()
        self.boot = policy["private_boot"]
        if self.boot is not None and (type(self.boot) is not str
                or str(uuid.UUID(self.boot)) != self.boot):
            raise ValueError("Invalid boot qualification")

    def __contains__(self, pair):
        actor, digest = pair
        return (actor in self.actors and type(digest) is str
                and re.fullmatch("[0-9a-f]{64}", digest) is not None
                and (digest in self.public or self.boot is not None))


def candidates(conn, allowed, selected=None):
    # The pre-existing global queue quota bounds this query. No speculative claim.
    rows = conn.execute("SELECT p.precheck_id,p.artifact_hash,p.actor_id,p.artifact_id"+single.PENDING,
                        (single.ADVISORY_OPT_IN,)).fetchall()
    held = single.DispatchLog.exclusions(conn,rows)
    keys = [r[0] for r in rows if (r[2],r[1]) in allowed and not held(r[2],r[3])]
    if (not keys or conn.execute("SELECT 1 FROM lean_prechecks WHERE state='RUNNING' "
                                 "AND diagnostics_json=?", (single.ADVISORY_RUNNING,)).fetchone()
            or conn.execute("SELECT 1 "+single.exclusive_resources.ACTIVE+" LIMIT 1").fetchone()):
        return []
    keys = keys[:LIMIT]
    if selected is not None:
        wanted = {row["precheck_id"] for row in selected}
        keys = [key for key in keys if key in wanted]
        if not keys:
            return []
    marks = ",".join("?" for _ in keys)
    rows = conn.execute("SELECT p.*,a.content FROM lean_prechecks p JOIN artifacts a "
                        f"USING(artifact_id) WHERE p.precheck_id IN ({marks})", keys)
    grouped = {r["precheck_id"]:r for r in rows}
    return [grouped[uid] for uid in keys]


def db_busy(exc):
    return (getattr(exc, "sqlite_errorcode", 0) & 255) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)


@contextmanager
def completion_tx(db):
    # Retry only lock acquisition, once. Never replay DML, a commit or a transfer.
    with ExitStack() as stack:
        try:
            conn = stack.enter_context(db.write_tx())
        except sqlite3.OperationalError as exc:
            if not db_busy(exc):
                raise
            time.sleep(.15)
            conn = stack.enter_context(db.write_tx())
        yield conn


def still_reserved(db, rows, start):
    keys = [r["precheck_id"] for r in rows]
    marks = ",".join("?" for _ in keys)
    with db.read_tx() as conn:
        live = conn.execute(
            "SELECT p.precheck_id,p.actor_id,p.artifact_id,p.artifact_hash,p.target_declaration,"
            "p.formal_statement,a.content FROM lean_prechecks p JOIN artifacts a USING(artifact_id) "
            f"WHERE p.precheck_id IN ({marks}) AND p.state='RUNNING' AND p.started_at=? "
            "AND p.diagnostics_json=? AND p.actor_id=a.actor_id AND p.artifact_hash=a.content_hash "
            "AND a.claim_id IS NULL AND a.kind='lean_proof' "
            "AND NOT EXISTS (SELECT 1 FROM verification_jobs v WHERE v.artifact_id=p.artifact_id) "
            "AND NOT EXISTS (SELECT 1 FROM exclusive_resource_requests e WHERE e.precheck_id=p.precheck_id) "
            "AND NOT EXISTS (SELECT 1 FROM lean_precheck_retry_state s WHERE s.precheck_id=p.precheck_id)",
            [*keys, start, single.ADVISORY_RUNNING])
        snapshot = {r["precheck_id"]:r for r in live}
    return all(k in snapshot and all(r[col] == snapshot[k][col] for col in snapshot[k].keys())
               for k, r in zip(keys, rows, strict=True))


def lock_batch(db, allowed, selected, stop, *, local=False):
    with db.write_tx() as conn:
        remaining = candidates(conn,allowed,selected)
        if stop():
            return None
        # The local slot may have taken a prefix during SSH. Preserve only rows
        # identical to their inspected snapshots and covered by the same probe.
        selected[:] = [row for row in selected if row in remaining]
        if not selected:
            return None
        if not local:
            unique = {}
            for row in selected:
                unique.setdefault((row["actor_id"],row["artifact_id"]),row)
            if single.DispatchLog.paired(db):
                selected[:] = unique.values()
                single.DispatchLog.legacy_claim(conn,unique)
        start = time.time()
        for row in selected:
            conn.execute("UPDATE lean_prechecks SET state=?,started_at=?,diagnostics_json=? "
                         "WHERE precheck_id=?", ("QUEUED" if local else "RUNNING",
                         None if local else start, '{"local_only":true}' if local
                         else single.ADVISORY_RUNNING, row["precheck_id"]))
        return start


def validate_sample(s):
    if (type(s) is not dict or set(s) != {"temp","fans","minimum","turbo","memory","ac","throttle"}
            or type(s["temp"]) not in (float,int) or type(s["turbo"]) is not bool
            or any(type(s[k]) is not int for k in ("ac","memory","throttle"))
            or any(type(s[k]) is not list or len(s[k]) != 2 or any(type(x) is not int for x in s[k])
                   for k in ("fans","minimum"))
            or not guard.safe(s,s)):
        raise ValueError("Invalid telemetry")


class PeerBusy(ConnectionError):
    """Only a preflight can return this transient state."""


def probe(send, hashes, after=0, *, partial=False, boot=None):
    # A peer response alone cannot authorize private work.
    packet = dict(batch=PROFILE, probe=list(hashes), after=after)
    if boot is not None:
        packet["private_boot"] = boot
    info = send(packet)
    if type(info) is dict and info == {"busy":True} and info["busy"] is True:
        raise PeerBusy
    if boot is not None and (type(info) is not dict or info.pop("private_boot", None) != boot):
        raise ValueError("Unqualified ingress")
    if (type(info) is not dict or set(info) != {"ready","hashes","after","sample","slots"}
            or info["ready"] != PROFILE or type(info["hashes"]) is not list
            or type(info["after"]) is not int or info["after"] != after
            or type(info["slots"]) is not int or not 0 <= info["slots"] <= LIMIT):
        raise ValueError("Invalid peer")
    # A peer can only remove whole digests. Never accept additions, reordering
    # or a partial acknowledgment of repeated occurrences of one digest.
    accepted = info["hashes"]
    if accepted != hashes:
        if not partial or any(type(h) is not str for h in accepted):
            raise ValueError("Invalid peer")
        if accepted != [h for h in hashes if h in accepted]:
            raise ValueError("Invalid peer")
    validate_sample(info["sample"])
    return info


def job(row, deadline):
    raw = row["content"].encode("utf8")
    req = dict(profile=PROFILE, job=uuid.uuid4().hex, sha256=row["artifact_hash"], expires=deadline)
    return dict(attempt=1,packet=dict(request=req,source=base64.b64encode(raw).decode("ascii")))


def validate(reply, rows, jobs, elapsed):
    if (type(reply) is not dict or set(reply) != {"results","sample","mib","tasks"}
            or type(reply["results"]) is not list or len(reply["results"]) != len(jobs)
            or type(reply["mib"]) is not int or not 0 < reply["mib"] <= 10240
            or type(reply["tasks"]) is not int or not 0 < reply["tasks"] <= 384):
        raise ValueError
    validate_sample(reply["sample"])
    output = []
    for row, request, item in zip(rows,jobs,reply["results"],strict=True):
        if (type(item) is dict and set(item)=={"attempt","timeout"}
                and type(item["attempt"]) is int and item["attempt"]==request["attempt"]
                and item["timeout"]==request["packet"]["request"]
                and type(item["timeout"]["expires"]) is int and time.time()<item["timeout"]["expires"]
                and 0 <= elapsed < single.MAX_TIME):
            output.append(None)
            continue
        if (type(item) is not dict or set(item) != {"attempt","result"}
                or type(item["attempt"]) is not int or item["attempt"] != request["attempt"]):
            raise ValueError
        output.append(single.checked_reply(item["result"],request["packet"]["request"],
                                           time.time(),elapsed,row["content"].count("\n")+1))
    return output


class Pool:
    def __init__(self, db, approved, send, stop, status=None):
        self.db, self.approved, self.send = db, approved, send
        self.stop, self.status = stop, status
        self.budget = Budget()
        self.recent = deque()
        self.seen = None
        self.sample = None
        self.depth = 0
        self.reserved = False
        self.slots = 1

    def observe_node(self, sample):
        if self.sample and sample["throttle"] != self.sample["throttle"]:
            self.sample = None
            raise guard.SafetyHold
        self.seen, self.sample = time.time(), sample

    def publish(self, state, active=None):
        if self.status is None:
            return
        now = time.time()
        while self.recent and self.recent[0][0]<now-300:
            self.recent.popleft()
        waits = sorted(w for _,_,w in self.recent)
        ok = sum(int(v) for _,v,_ in self.recent)
        client.publish(self.status,state,now,self.seen,self.sample if self.seen else None,
                       depth=self.depth,active=active,slots=self.slots,
                       stats=dict(completed_5m=ok,failed_5m=len(waits)-ok,
                                  wait_p95_ms=waits[math.ceil(.95*len(waits))-1] if waits else None))

    def step(self):
        self.reserved = False
        approved = self.approved()
        with self.db.read_tx() as conn:
            rows = candidates(conn,approved)
        self.depth = len(rows)
        if not rows or self.stop():
            return "idle"
        for row in rows:
            try:
                raw = row["content"].encode("utf8")
                if (not 0<len(raw)<=single.MAX_BYTES or
                        hashlib.sha256(raw).hexdigest()!=row["artifact_hash"]):
                    raise ValueError
                single._prepare_lean(row["content"],row["target_declaration"],row["formal_statement"])
            except ValueError:
                lock_batch(self.db,approved,[row],self.stop,local=True)
                return "local"
        hashes = [r["artifact_hash"] for r in rows]
        boot = approved.boot if isinstance(approved, AutoPolicy) else None
        try:
            info = probe(self.send, hashes, partial=True, boot=boot)
            self.observe_node(info["sample"])
        except PeerBusy:
            return "busy"
        except single.ERRORS as exc:
            # No lease, source or attempt exists on the peer at this stage.
            # Leave first execution to the original Windows queue; never
            # reassign a submitted job on an unconfirmed safety stop.
            lock_batch(self.db,approved,rows,self.stop,local=True)
            return "offline" if isinstance(exc,ConnectionError) else "hold"
        if info["hashes"] != hashes:
            # No source was sent. Absent approvals are local-only, not faults.
            missing = [r for r in rows if r["artifact_hash"] not in info["hashes"]]
            lock_batch(self.db,approved,missing,self.stop,local=True)
            rows = [r for r in rows if r["artifact_hash"] in info["hashes"]]
            hashes = info["hashes"]
            self.depth = len(rows)
            if not rows:
                return "local"
        self.slots = min(info["slots"],self.budget.width)
        n = self.budget.select(hashes,info)
        if n == 0:
            mib,tasks = self.budget.cost.get(hashes[0], (4096,128))
            if (mib > single.HEAVY_MIB or tasks > 300 or
                    (info["slots"] and mib > info["sample"]["memory"] - RESERVE) or
                    (info["slots"] == 1 and (mib > 4096 or tasks > 128))):
                lock_batch(self.db,approved,rows[:1],self.stop,local=True)
                return "local"
            return "cooling"
        rows = rows[:n]
        start = lock_batch(self.db,approved,rows,self.stop)
        if start is None:
            return "idle"
        self.reserved = True
        n = len(rows)
        hashes = [r["artifact_hash"] for r in rows]

        def finish(state, details):
            # Per-row CAS preserves a concurrent manual intervention.
            results = []
            with completion_tx(self.db) as conn:
                for row, detail in zip(rows, details, strict=True):
                    if detail is None:
                        detail = dict(local_only=True, attempt=2, reason="compile_timeout")
                    destination = "QUEUED" if detail.get("local_only") else state
                    results.append(single.finish_row(conn, row, start, destination, detail))
            return "stale" if "STALE" in results else state.lower()

        self.depth = max(0, self.depth - n)
        self.publish("running", n)
        deadline = int(time.time()) + single.MAX_TIME
        jobs = [job(row,deadline) for row in rows]
        tick = time.monotonic()
        try:
            current = self.approved()
            consent = (all((r["actor_id"], r["artifact_hash"]) in current for r in rows)
                       and getattr(current, "boot", None) == boot)
        except (OSError,ValueError):
            consent = False
        if not consent or self.stop():
            return finish("QUEUED",[dict(local_only=True)]*n)
        try:
            # Keep the comparison data separate even in a custom transport.
            message = dict(batch=PROFILE,jobs=json.loads(json.dumps(jobs)),
                           throttle=info["sample"]["throttle"])
            if boot is not None:
                message["private_boot"] = boot
                def confirm():
                    try:
                        if not still_reserved(self.db, rows, start):
                            return False
                        latest = self.approved()
                    except (sqlite3.Error, OSError, ValueError):
                        return False
                    return (not self.stop() and isinstance(latest, AutoPolicy)
                            and latest.boot == boot and time.time() < deadline - 62
                            and all((r["actor_id"],r["artifact_hash"]) in latest for r in rows))
                reply = self.send(message, confirm=confirm)
            else:
                if not still_reserved(self.db, rows, start):
                    return finish("QUEUED", [dict(local_only=True)]*n)
                reply = self.send(message)
            if reply == {"busy":True} and type(reply["busy"]) is bool:
                return finish("QUEUED",[dict(local_only=True)]*n)
            details = validate(reply,rows,jobs,time.monotonic()-tick)
            self.observe_node(reply["sample"])
        except client.BeforeTransfer as exc:
            result = finish("QUEUED", [dict(local_only=True)]*n)
            return "hold" if exc.hold else result
        except single.ERRORS as exc:
            # An idle, healthy unit AND expiry on both clocks are required before
            # reassigning compute only. Never resend the body or a research write.
            if isinstance(exc,ConnectionError) and self.expired_and_idle(tick,deadline):
                result = finish("QUEUED",[dict(local_only=True,attempt=2)]*n)
                # The ordinary Windows reaper may have fenced this old attempt
                # already. Leave that decision intact. The peer is now idle.
                return "reconciled" if result == "stale" else result
            return finish("INTERRUPTED",[dict(advisory=True,outcome="UNKNOWN")]*n)
        self.budget.observe(hashes,reply)
        state = finish("ADVISORY",details)
        if state == "advisory":
            for row, d in zip(rows,details,strict=True):
                self.recent.append((self.seen,d is not None and d.get("compiled",False),max(0,round(1000*(start-row["created_at"])))))
        if state == 'advisory' and all(d is None or d.get("local_only") for d in details):
            return 'queued'
        return state

    def expired_and_idle(self, tick, deadline):
        self.publish("waiting")
        # Header validation permits up to five seconds of clock skew.
        while time.monotonic()-tick < single.MAX_TIME + 5:
            if self.stop():
                return False
            time.sleep(.25)
        if time.time() < deadline or self.stop():
            return False
        failures = 0
        while not self.stop():
            try:
                self.observe_node(probe(self.send,[],deadline)["sample"])
                return True
            except ConnectionError:
                # An offline peer cannot confirm old work. Keep ordinary Windows
                # work moving. Its existing crash recovery fences stale rows.
                pause = client.BACKOFF[min(failures,len(client.BACKOFF)-1)]
                end = time.monotonic()+pause
                failures += 1
                while not self.stop() and time.monotonic()<end:
                    time.sleep(.25)
            except single.ERRORS:
                return False
        return False

    def run(self):
        failures = 0
        next_probe = 0
        while not self.stop():
            try:
                if failures and time.monotonic() < next_probe:
                    time.sleep(.5)
                    continue
                # Boot/reconnect probes carry no identifiers. Refresh idle
                # telemetry without holding a database transaction.
                if failures or self.seen is None or time.time() - self.seen >= 60:
                    info = probe(self.send, [])
                    self.observe_node(info["sample"])
                    self.slots = min(self.budget.width, info["slots"])
                    failures = 0
                state = self.step()
            except PeerBusy:
                state = "busy"
            except sqlite3.OperationalError as exc:
                # Do not retry a write or a delivery once ownership was acquired.
                if self.reserved or not db_busy(exc):
                    state = "hold"
                else:
                    state = "busy"
            except ConnectionError:
                state = "offline"
            except single.ERRORS:
                state = "hold"
            self.publish(state,0 if state=="advisory" else None)
            if state in ("hold","stale","interrupted"):
                return 2
            if state=="offline":
                next_probe = time.monotonic()+client.BACKOFF[min(failures,len(client.BACKOFF)-1)]
                failures += 1
            elif state!="advisory":
                time.sleep(2)
        self.publish("drained")
        return 0


def main():
    parser = argparse.ArgumentParser()
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--approved", type=Path)
    source.add_argument("--auto-policy", type=Path)
    for name in ("db","profile","drain-file","status-dir"):
        parser.add_argument("--"+name,required=True,type=Path)
    args = parser.parse_args()
    policy = args.auto_policy or args.approved
    def load_policy():
        if not args.auto_policy:
            return grants(policy)
        snapshot = AutoPolicy(policy)
        if snapshot.boot is not None:
            raise ValueError("Use the separate authenticated pilot for private work")
        return snapshot
    folder = args.status_dir.resolve(strict=True)
    if not folder.is_dir() or (folder/"trial-status.json").resolve() in {
            p.resolve() for p in [args.db,args.profile,policy,args.drain_file]}:
        parser.error("Use a separate local status directory")
    def send(message, *, confirm=None):
        return client.exchange(args.profile, message, advisory=True, confirm=confirm)
    db = single.QueueDB(args.db)
    run = Pool(db,load_policy,send,args.drain_file.exists,folder).run
    if args.auto_policy and (single.DispatchLog.operator_dir(args.db)/"inline.json").is_file():
        sys.path.insert(0,str(Path(__file__).resolve().parent))
        try:
            from dual_intake import run_with_inline
        finally:
            sys.path.pop(0)
        return run_with_inline(db,args.profile,args.drain_file.exists,run)
    return run()


if __name__=="__main__":
    sys.exit(main())
