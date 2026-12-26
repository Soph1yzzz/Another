"""Operator-attached, ephemeral hints for existing authenticated calls."""
from collections import OrderedDict
from contextlib import contextmanager
import hashlib
from pathlib import Path
import threading
import sys
import sqlite3
from concurrent.futures import ThreadPoolExecutor
import time

from dual_compute import Draft, Pool, Windows, Mac, peer
from math_hub import exclusive_resources
from math_hub.v4_composition import _formal_target
from math_hub.draft_ledger import DispatchLog, Grant, InlineHints


def _formal_reserve(conn, *, cold=False):
    """Use a warm guest only when send and response both fit before a known retry."""
    from math_hub.memory_budget import MEMORY_TIERS
    # Cold hashing can outlast any retry interval. Look only at the status
    # indexes and leave both queues alone, even if all retries are delayed.
    if not conn.execute("""SELECT
            EXISTS(SELECT 1 FROM lean_prechecks WHERE state IN ('RUNNING','QUEUED'))
            OR EXISTS(SELECT 1 FROM verification_jobs WHERE status IN ('RUNNING','QUEUED'))"""
            ).fetchone()[0]:
        return 0
    if cold or exclusive_resources.pending_stages_by(conn, Windows.SLOT_SECONDS):
        return Windows.PRIORITY_RESERVED_MB
    # Leave a full normal verification tier untouched, even during backoff.
    return MEMORY_TIERS[1]


class Intake:
    def __init__(self, db, actors, pool, ledger=None):
        self.ledger = ledger
        self.db, self.actors, self.pool = db, frozenset(actors), pool
        self.pending, self.running, self.done = {}, set(), OrderedDict()

        self.lock = threading.Condition()
        self.closed = False
        self.failures = 0
        self.loaded = {}
        self.mail = None
        self.live = lambda: True

    def observe(self, actor, method, args, result):
        if actor not in self.actors or type(result) is not dict:
            return result
        if method not in {"commit_result", "request_lean_precheck", "request_verification",
                          "read_artifact", "read_lean_precheck"}:
            return result
        aid = result.get("artifact_id") or args.get("artifact_id")
        if type(aid) is not str or not 0 < len(aid) <= 128:
            return result
        key = actor, aid
        with self.lock:
            if self.closed:
                return result
            entry = self.done.get(key)
            if entry and time.monotonic()>=entry[1] and entry[2]["state"]!="unconfirmed":
                self.done.pop(key)
            if method.startswith("read_"):
                entry = self.done.get(key)
                digest = result.get("content_hash") or result.get("artifact_hash")
                if (entry and result.get("actor_id")==actor and digest==entry[0]
                        and time.monotonic() < entry[1]):
                    return dict(result, compile_hint=dict(entry[2]))
                return result
            if (method=="commit_result" and args.get("kind") not in
                    {"lean_proof","LEAN_PROOF","lean_source","lean4_proof"}):
                return result
            if (args.get("resource_mode") or args.get("advisory_ok") or result.get("resource_request")
                    or method=="request_verification"):
                self.pending.pop(key,None)
                return result
            if method=="request_lean_precheck" and result.get("state","QUEUED")!="QUEUED":
                self.pending.pop(key,None)
                return result
            if key in self.done or key in self.running:
                return result
            if key not in self.pending:
                busy = self.pending.keys() | self.running
                if key not in busy and (len(busy)>=32 or sum(a==actor for a,_ in busy)>=2):
                    return result
            grant = Grant.issue(self.actors,actor,args,result) if method=="commit_result" else None
            if method=="request_lean_precheck" and key in self.pending:
                # Preserve an authenticated commit grant only until its original
                # expiry. Mac.permitted checks the exact bytes again before send.
                return result
            self.pending[key] = time.monotonic(), grant
            self.lock.notify()
        return result

    @staticmethod
    def queue_state(conn,key):
        return tuple(tuple(row) for row in conn.execute(
            "SELECT precheck_id,state,created_at,artifact_hash FROM lean_prechecks "
            "WHERE actor_id=? AND artifact_id=? ORDER BY precheck_id",key))

    def load(self, key):
        actor, aid = key
        with self.db.read_tx() as conn:
            row = conn.execute("""
                SELECT a.content,a.content_hash,c.formal_statement
                FROM artifacts a LEFT JOIN claims c
                 ON c.claim_id=a.claim_id AND c.version=a.claim_version
                  AND c.problem_id=a.problem_id AND c.actor_id=a.actor_id
                WHERE a.artifact_id=? AND a.actor_id=? AND a.kind='lean_proof'
                  AND length(CAST(a.content AS BLOB)) BETWEEN 1 AND ?
                  AND (a.claim_id IS NULL OR c.claim_id IS NOT NULL)
                """, (aid, actor, peer.single.MAX_BYTES)).fetchone()
            if not row:
                return
            src, digest, statement = row
            self.loaded[key] = self.queue_state(conn,key)
            if self.mail and (self.loaded[key] or conn.execute(
                    "SELECT 1 FROM verification_jobs WHERE artifact_id=? LIMIT 1",(aid,)).fetchone()):
                return  # The real precheck already owns this artifact.
            if any(state not in ("QUEUED","RUNNING") and h==digest
                   for _,state,_,h in self.loaded[key]):
                return
            if conn.execute("SELECT 1 FROM verification_jobs WHERE artifact_id=? "
                            "AND status IN ('QUEUED','RUNNING') LIMIT 1",(aid,)).fetchone():
                return
            if conn.execute("SELECT 1 FROM lean_prechecks WHERE artifact_id=? AND "
                            "(state='RUNNING' OR (state='QUEUED' AND diagnostics_json IS NOT NULL)) "
                            "LIMIT 1",(aid,)).fetchone():
                return
            pre = conn.execute("""
                SELECT target_declaration,formal_statement FROM lean_prechecks
                WHERE actor_id=? AND artifact_id=? AND artifact_hash=?
                AND state='QUEUED' AND diagnostics_json IS NULL
                ORDER BY created_at DESC LIMIT 1""", (actor,aid,digest)).fetchone()
        if hashlib.sha256(src.encode()).hexdigest()!=digest:
            return
        if pre:
            return Draft(src, *pre)
        if statement:
            return Draft(src, _formal_target(statement), statement)

    def clear_for_advice(self):
        if self.closed or not self.live():
            return False
        with self.db.read_tx() as conn:
            if conn.execute("SELECT 1 "+exclusive_resources.ACTIVE+" LIMIT 1").fetchone():
                return False
            for _, aid in tuple(self.running):
                if (conn.execute("SELECT 1 FROM verification_jobs WHERE artifact_id=? AND "
                                 "status IN ('QUEUED','RUNNING') LIMIT 1",(aid,)).fetchone()
                        or conn.execute("SELECT 1 FROM lean_prechecks WHERE artifact_id=? AND "
                                        "(state='RUNNING' OR (state='QUEUED' AND diagnostics_json IS NOT NULL)) "
                                        "LIMIT 1",(aid,)).fetchone()):
                    return False
            return True

    def run_once(self):
        with self.lock:
            todo = self.pending
            self.pending = {}
            self.running.update(todo)
        try:
            ready = {}
            for key, (stamp, _) in todo.items():
                if time.monotonic()-stamp>90 or key in self.done:
                    continue
                try:
                    d = self.load(key)
                    if self.mail and (not d or not todo[key][1].covers(*key,d.source)):
                        continue
                    if d and (self.ledger is None or not self.ledger.seen(key)):
                        ready[key] = d
                except (ValueError, TypeError):
                    continue
            if ready and self.clear_for_advice():
                if self.mail:
                    self.warm()
                lookup = {id(d):key for key,d in ready.items()}
                def claim(group):
                    keys = [lookup[id(d)] for d in group]
                    # Serialize with the local precheck claim only. Never span I/O
                    # to a compiler or an SSH peer with a hub transaction.
                    with self.db.write_tx() as conn:
                        if conn.execute("SELECT 1 "+exclusive_resources.ACTIVE+" LIMIT 1").fetchone():
                            return False
                        for actor,aid in keys:
                            if self.queue_state(conn,(actor,aid))!=self.loaded[(actor,aid)]:
                                return False
                            if (conn.execute("SELECT 1 FROM lean_prechecks WHERE artifact_id=? AND "
                                             "(state='RUNNING' OR (state='QUEUED' AND diagnostics_json IS NOT NULL))",
                                             (aid,)).fetchone() or
                                conn.execute("SELECT 1 FROM verification_jobs WHERE artifact_id=? "
                                             "AND status IN ('QUEUED','RUNNING')",(aid,)).fetchone()):
                                return False
                        return self.ledger.reserve(*keys)
                old_claim = self.pool.claim
                if self.ledger is not None:
                    self.pool.claim = claim
                nodes = [h for h in self.pool.hosts if isinstance(h,Mac) and h.boot]
                with self.lock:
                    for node in nodes:
                        node.grants = {id(d):(todo[key][1],*key) for key,d in ready.items()
                                       if todo[key][1]}
                def completed(d,r):
                    key = lookup[id(d)]
                    if self.ledger is not None:
                        # Only a pre-write expiry can release a sibling for
                        # re-selection. Never regenerate a grant from the DB.
                        defer = todo[key][1] if self.mail and r.reason=="batch_expiry" else None
                        self.ledger.finish(key,r.state,defer=defer)
                    if r.state in ("deferred","busy","not_sent"):
                        return
                    hint = dict(state=r.state,error_line=r.line,advisory=True,
                                certification=False,target_checked=False)
                    if self.mail:
                        try:
                            self.mail.publish(key,d.digest,hint)
                        except sqlite3.Error:
                            self.failures += 1  # Optional hint only. Delivery is already settled.
                        return
                    with self.lock:
                        self.done[key] = d.digest, time.monotonic()+600, hint
                        if len(self.done)>512:
                            self.done.popitem(last=False)
                try:
                    def permit_until(d):
                        key = lookup[id(d)]
                        grant = todo[key][1]
                        return grant.expires if grant is not None and grant.covers(*key, d.source) else 0.
                    results = self.pool.run(list(ready.values()),seconds=20,completed=completed,
                                            windows_permit=permit_until if self.mail else None)
                    if self.mail:
                        self.mail.count(results)
                finally:
                    self.pool.claim = old_claim
                    for node in nodes:
                        node.grants.clear()
        finally:
            with self.lock:
                self.running.difference_update(todo)
                self.loaded.clear()

    def process_grants(self):
        self.pending = self.mail.take()
        if self.pending and self.live():
            self.run_once()

    def loop(self):
        while True:
            with self.lock:
                self.lock.wait_for(lambda: self.pending or self.closed)
                if self.closed:
                    return
            try:
                self.run_once()
            except Exception:
                self.failures += 1  # Never log drafts, handles or compiler output.


@contextmanager
def attach(service, policy_file, config, pin, distro="Ubuntu", *, journal_dir, isolated_boot=None, pilot=None):
    """Explicit prototype harness; no new MCP action or persisted settings."""
    if Path(journal_dir).resolve(strict=True)!=Path(service.db.db_path).resolve().parent:
        raise ValueError("Use one operator directory per isolated hub")
    ledger = DispatchLog(journal_dir)
    with ledger.owner():
        with _attach(service,policy_file,config,pin,distro,isolated_boot,pilot,ledger) as intake:
            yield intake


@contextmanager
def _attach(service,policy_file,config,pin,distro,isolated_boot,pilot,ledger,*,live=None):
    def current():
        return peer.AutoPolicy(Path(policy_file))
    policy = current()
    if (policy.boot != isolated_boot or hasattr(service, "draft_advice")
            or hasattr(service.db, "draft_held")):
        raise ValueError("Wrong boot or service already attached")
    def unchanged():
        latest = current()
        return ((live is None or live()) and latest.actors==policy.actors and latest.public==policy.public
                and latest.boot==policy.boot and hashlib.sha256(Path(config).read_bytes()).hexdigest()==pin)
    def send(packet, *, confirm=None):
        if not unchanged() or ("private_boot" in packet and
                (not isolated_boot or packet["private_boot"]!=isolated_boot or packet.get("isolated") is not True)):
            raise ValueError("Profile changed")
        check = None if confirm is None else lambda: (unchanged() and intake.clear_for_advice()
                                                       and confirm())
        if pilot is not None and "private_boot" in packet:
            if pilot.inline:
                # The SSH key belongs only to this sender. Never issue even a
                # probe from a standalone DB opt-in or a previous operation.
                requested = packet.get("probe",[]) or [
                    j["packet"]["request"]["sha256"] for j in packet.get("jobs",[])]
                if any(not any(g.digest==h and g.actor==actor and g.artifact==aid
                               and actor in policy.actors and time.monotonic()<g.expires
                               for g,actor,aid in mac.grants.values()) for h in requested):
                    expired = all(any(g.digest==h and g.actor==actor and g.artifact==aid
                                      and actor in policy.actors and time.monotonic()>=g.expires
                                      for g,actor,aid in mac.grants.values()) for h in requested)
                    raise peer.client.BeforeTransfer("No live commit grant", hold=not expired)
            return pilot.send(packet,confirm=check)
        return peer.client.exchange(config,packet,advisory=True,confirm=check)

    db = service.db
    def reserve(*, cold=False):
        with db.read_tx() as conn:
            return _formal_reserve(conn,cold=cold)

    win = None
    mac = Mac(send, () if live else policy.public, boot=isolated_boot, pilot=pilot)
    hosts = [mac]
    if live:
        # A cold WSL full hash can outlive a grant. Never block Mac or MCP on startup.
        if not unchanged():
            raise ValueError("Changed profile")
        intake = Intake(db, policy.actors, Pool(hosts), ledger)
        intake.live = unchanged
        intake.pool.guard = intake.clear_for_advice
        intake.mail = InlineHints(ledger,policy.actors)
        intake.mail.reset()
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = None
            retry_after = 0
            def warm():
                nonlocal future, retry_after
                if future and future.done():
                    if future.exception() is not None:
                        future = None
                        retry_after = time.monotonic()+peer.client.BACKOFF[0]
                    else:
                        local = future.result()
                        status = local.proc.poll()
                        failed = local in intake.pool.disabled or status not in (None, 0)
                        if failed or status is not None or time.monotonic()-local.opened > 1670:
                            # Retire only this instance. An unconfirmed draft
                            # remains fenced in the independent dispatch ledger.
                            intake.pool.hosts = (mac,)
                            intake.pool.disabled.discard(local)
                            intake.pool.cost.pop(local, None)
                            future = None
                            if failed:
                                retry_after = time.monotonic()+peer.client.BACKOFF[0]
                            local.close()
                        else:
                            local.supervised = True
                            intake.pool.hosts = (local,mac)
                if future is None and time.monotonic()>=retry_after and not reserve(cold=True):
                    future = executor.submit(Windows,distro,reserve)
            intake.warm = warm
            try:
                yield intake
            finally:
                if future and not future.cancel() and future.exception() is None:
                    future.result().close()
        return
    try:
        try:
            win = Windows(distro, reserve)
            hosts.insert(0,win)
        except (RuntimeError, OSError, ValueError):
            pass
        intake = Intake(db, policy.actors, Pool(hosts), ledger)
        intake.pool.guard = intake.clear_for_advice
        thread = threading.Thread(target=intake.loop,daemon=True)
        thread.start()
        db.draft_held = ledger.snapshot
        service.draft_advice = intake
        try:
            yield intake
        finally:
            del service.draft_advice
            with intake.lock:
                intake.closed = True
                intake.lock.notify()
            thread.join()
            # Retain the paired precheck fence if a crash or interrupted
            # transport leaves ownership uncertain. Reconcile offline before
            # opening this isolated database with an unpaired worker.
            with ledger.open() as conn:
                if not conn.execute("SELECT 1 FROM deliveries WHERE active=1 LIMIT 1").fetchone():
                    del db.draft_held
    finally:
        if win:
            win.close()


def run_with_inline(db, public_profile, stop, run):
    """Use the existing login task. A missing private endpoint never stops the public pool."""
    from types import SimpleNamespace
    import json
    from dual_compute import Pilot
    folder = DispatchLog.operator_dir(db.db_path)
    switch = folder/"inline.json"
    shutdown = threading.Event()

    def worker():
        try:
            data = switch.read_bytes()
            spec = json.loads(data)
            config = folder/"ssh_config"
            if (not config.is_file() or config.samefile(public_profile) or set(spec)!={"hello","pin"}
                    or set(spec["hello"])!={"boot","pilot","until","scope"}
                    or spec["hello"]["scope"]!="inline" or not spec["hello"]["boot"]
                    or not spec["hello"]["pilot"]):
                raise ValueError("Invalid inline profile")
            pilot = Pilot(config,spec["pin"],spec["hello"],[])
            def live():
                return (not shutdown.is_set() and not stop() and switch.read_bytes()==data
                        and pilot.current())
            if not live():
                raise ValueError("Expired scope")
            ledger = DispatchLog(folder)
            with ledger.owner():
                with _attach(SimpleNamespace(db=db),folder/"policy.json",config,spec["pin"],
                             "Ubuntu",pilot.hello["boot"],pilot,ledger,live=live) as intake:
                    while not shutdown.wait(1) and live():
                        try:
                            intake.process_grants()
                        except sqlite3.OperationalError:
                            # Optional hints may be lost to contention. Never retry a taken batch.
                            continue
        except Exception:
            print("Inline diagnostics unavailable",file=sys.stderr)

    thread = threading.Thread(target=worker,daemon=True)
    thread.start()
    try:
        return run()
    finally:
        shutdown.set()
        thread.join()
