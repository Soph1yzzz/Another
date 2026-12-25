"""Run one private operator batch of independent, public, advisory checks.

No hub submission, discovery, credentials in messages or access to research stores.
A batch is a JSON list of reviewed public digests. Repeated entries are independent
replicates. Its adjacent append-only journal prohibits implicit restart or replay.
"""
import argparse
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import json
import math
import os
from pathlib import Path
import subprocess
import time
import uuid

import node_client as client
from node_trial import (ENVIRONMENT, LEAN_BUILD, LEAN_VERSION, MAX_SECONDS, SafetyHold,
                        StopUnconfirmed, inputs)


def windows_check(digest):
    """A low-priority WSL process, with the same reviewed Init-only input as the peer."""
    wsl = Path(os.environ["SystemRoot"]) / "System32/wsl.exe"
    command = (
        f'set -eu; bin="$HOME/.elan/toolchains/leanprover--lean4---v{LEAN_VERSION}/bin/lean"; '
        'test "$("$bin" --version)" = "$1"; exec "$bin" -j1 --stdin'
    )
    args = [str(wsl), "-d", "Ubuntu", "--cd", "/", "--exec",
            "/usr/bin/timeout", "-k", "1", str(MAX_SECONDS), "/usr/bin/nice", "-n", "15",
            "/bin/sh", "-ec", 'exec /usr/bin/env -i HOME="$HOME" /bin/sh -ec "$1" check "$2"',
            "public", command, LEAN_BUILD]
    result = subprocess.run(args, input=inputs()[digest], timeout=MAX_SECONDS + 8,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return result.returncode == 0


def load_batch(path):
    with path.open("rb") as f:
        raw = f.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError("Batch too large")
    queue = json.loads(raw)
    if (type(queue) is not list or not 0 < len(queue) <= 4096
            or any(type(key) is not str or key not in inputs() for key in queue)):
        raise ValueError("Expected reviewed public digests")
    return queue


# Conservative starting threshold: include both SSH trips in the measured cost.
DEFAULT_BACKLOG = 10


def dispatch(batch, local, send=None, *, min_backlog=DEFAULT_BACKLOG, status=None,
             wall=time.time, tick=time.monotonic, sleep=time.sleep, capacity=False):
    """One Windows slot with an optional single or adaptive peer. No hub submission."""
    if capacity:
        from node_pool import Budget, LIMIT, PROFILE, probe, job as make_job, validate
        from node_precheck import MAX_TIME
        budget = Budget()
    width = 1
    if type(min_backlog) is not int or min_backlog < 1:
        raise ValueError("Invalid backlog threshold")
    batch = batch.resolve(strict=True)
    if status is not None and (status / "trial-status.json").resolve() == batch:
        raise ValueError("Batch conflicts with status file")
    queue = deque((uuid.uuid4().hex, digest, 1) for digest in load_batch(batch))
    total = len(queue)
    started = tick()
    next_probe = started
    failures = 0
    exhausted = False
    recent = deque()
    pending = {}
    deferred = None
    sample = seen = None
    throttle = None
    state = "idle" if send else "disabled"
    summary = dict(local=0, remote=0, failed=0, unconfirmed=0, disconnects=0)

    with batch.with_name(batch.name + ".journal").open("x", encoding="ascii") as journal:
        def record(event, **fields):
            row = dict(event=event, at=wall(), elapsed_ms=round(1000 * (tick()-started)), **fields)
            print(json.dumps(row, allow_nan=False), file=journal, flush=True)
            os.fsync(journal.fileno())

        def eligible():
            # A confirmed retry stays at the head until the Windows slot takes it.
            return len(queue) >= min_backlog and queue[0][2] == 1

        def display():
            if status is None:
                return
            now = tick()
            while recent and recent[0][0] < now - 300:
                recent.popleft()
            waits = sorted(r[2] for r in recent)
            ok = sum(r[1] for r in recent)
            stats = dict(completed_5m=ok, failed_5m=len(recent)-ok,
                         wait_p95_ms=waits[math.ceil(.95*len(waits))-1] if waits else None)
            client.publish(status, state, wall(), seen, sample if state == "complete" else None,
                           depth=len(queue)+(len(deferred[1]) if deferred else 0), stats=stats,
                           slots=width, active=next((len(v[1]) for v in pending.values()
                                                    if v[0] == "remote"), None))

        record("begin", count=total, environment=ENVIRONMENT, catalog=client.CATALOG)
        with ThreadPoolExecutor(max_workers=2) as pool:
            while queue or pending or deferred:
                if deferred and tick() >= deferred[0]:
                    _, group = deferred
                    expires = group[0]["expires"]
                    if wall() >= expires:
                        # The peer must also have passed the deadline and proved unit idle.
                        state = "confirming"
                        confirmation = (pool.submit(probe,send,[],expires) if capacity else
                                        pool.submit(send, {"probe": 2, "after": expires}))
                        pending[confirmation] = ("confirm", group, tick())
                    else:
                        summary["unconfirmed"] += len(group)
                        record("clock_hold", count=len(group))
                        state = "stopped"
                    deferred = None
                active = {item[0] for item in pending.values()}
                if queue and "local" not in active:
                    key, digest, attempt = queue.popleft()
                    job = dict(job=key, attempt=attempt, sha256=digest, env=ENVIRONMENT)
                    record("start", slot="local", **job)
                    pending[pool.submit(local, digest)] = ("local", job, tick())
                if (send and not exhausted and state in ("idle", "complete", "offline") and not deferred
                        and eligible() and tick() >= next_probe):
                    state = "probing"
                    if capacity:
                        # Probe the tail while the ordinary Windows slot drains the head.
                        offered = list(reversed(queue))[:LIMIT]
                        check = pool.submit(probe,send,[r[1] for r in offered])
                    else:
                        check = pool.submit(send, {"probe": 2})
                    pending[check] = ("probe", None, tick())
                display()
                if not pending:
                    if deferred:
                        sleep(max(0, deferred[0] - tick()))
                    continue
                timeout = None
                if deferred:
                    timeout = max(0, deferred[0]-tick())
                elif state == "offline" and eligible():
                    timeout = max(0, next_probe-tick())
                done, _ = wait(pending, timeout=timeout, return_when=FIRST_COMPLETED)
                # Local completions have priority over a simultaneous probe.
                for future in sorted(done, key=lambda task: pending[task][0]):
                    slot, job, sent = pending.pop(future)
                    if slot == "local":
                        try:
                            ok = future.result() is True
                        except (OSError, subprocess.SubprocessError, ValueError):
                            ok = False
                        summary["local" if ok else "failed"] += 1
                        record("finish", slot=slot, job=job["job"], attempt=job["attempt"], ok=ok)
                        continue
                    group = job
                    try:
                        reply = future.result()
                        if capacity and slot in ("confirm", "probe"):
                            counter = reply["sample"]["throttle"]
                            if throttle is not None and throttle != counter:
                                raise SafetyHold
                            throttle = counter
                        if slot == "confirm":
                            if not capacity:
                                client.check_probe(reply, 2, after=group[0]["expires"])
                            seen = wall()
                            if seen < group[0]["expires"]:
                                raise ValueError
                            for job in group:
                                queue.appendleft((job["job"], job["sha256"], job["attempt"]+1))
                                record("idle_confirmed", job=job["job"])
                            state = "stopped" if exhausted else "idle"
                            continue
                        if slot == "probe":
                            if not capacity:
                                client.check_probe(reply, 2)
                            seen = wall()
                            state = "idle"
                            if not eligible() or not any(v[0] == "local" for v in pending.values()):
                                continue
                            if capacity:
                                remaining = offered[:len(queue)]
                                if remaining!=list(reversed(queue))[:len(remaining)]:
                                    continue
                                width=min(budget.width,reply["slots"])
                                count=budget.select([r[1] for r in remaining],reply)
                                if count==0:
                                    next_probe=tick()+2
                                    continue
                                group=[]
                                rows=[]
                                jobs=[]
                                for _ in range(count):
                                    key,digest,attempt=queue.pop()
                                    entry=dict(job=key,attempt=attempt,sha256=digest,env=PROFILE,
                                               expires=int(seen)+MAX_TIME)
                                    group.append(entry)
                                    rows.append(dict(content=inputs()[digest].decode(),artifact_hash=digest))
                                    item=make_job(rows[-1],entry["expires"])
                                    item["packet"]["request"]["job"]=key
                                    jobs.append(item)
                                packet=dict(batch=PROFILE,jobs=json.loads(json.dumps(jobs)),throttle=throttle)
                            else:
                                key, digest, attempt = queue.popleft()
                                group=[dict(job=key, attempt=attempt, sha256=digest, env=ENVIRONMENT,
                                            expires=int(seen)+MAX_SECONDS)]
                                packet=dict(group[0])
                            for assigned in group:
                                record("start",slot="remote",**assigned)
                            state = "running"
                            sent = tick()
                            pending[pool.submit(send, packet)] = ("remote", group, sent)
                            continue
                        now = wall()
                        if capacity:
                            if type(reply) is dict and set(reply)=={"busy"} and reply["busy"] is True:
                                # The peer declined before starting. Keep the batch local.
                                for j in group:
                                    queue.appendleft((j["job"], j["sha256"], 2))
                                    record("declined", job=j["job"])
                                next_probe = tick() + 2
                                state = "idle"
                                continue
                            results=validate(reply,rows,jobs,tick()-sent)
                            if reply["sample"]["throttle"] != throttle:
                                raise SafetyHold
                            budget.observe([j["sha256"] for j in group],reply)
                            sample=reply["sample"]
                            for j,d in zip(group,results,strict=True):
                                retry=d is None or d.get("local_only",False)
                                ok=not retry and d["compiled"]
                                if retry:
                                    queue.appendleft((j["job"],j["sha256"],2))
                                else:
                                    summary["remote" if ok else "failed"]+=1
                                recent.append((tick(),ok,round(1000*(sent-started))))
                                record("finish",slot="remote",job=j["job"],attempt=1,
                                       ok=ok,state="timeout" if d is None else
                                         ("diagnostic_unavailable" if retry else "complete"))
                            state,seen,failures="complete",now,0
                            continue
                        if tick() - sent >= MAX_SECONDS:
                            raise ValueError
                        sample = client.accept(reply, group[0], now)
                        state, seen, failures = "complete", now, 0
                        summary["remote"] += 1
                    except ConnectionError:
                        summary["disconnects"] += 1
                        state = "offline"
                        if failures == len(client.BACKOFF):
                            exhausted = True
                            state = "stopped"
                        else:
                            next_probe = tick()+client.BACKOFF[failures]
                            failures += 1
                        if slot == "confirm":
                            state = "stop_unconfirmed"
                        elif group:
                            # No re-assignment before both clocks and the idle probe agree.
                            life = MAX_TIME if capacity else MAX_SECONDS
                            deferred = (max(sent + life + 5, next_probe), group)
                    except SafetyHold:
                        state = "safety_hold"
                    except StopUnconfirmed:
                        state = "stop_unconfirmed"
                    except (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError):
                        state = "stopped"
                    if slot == "confirm":
                        summary["unconfirmed"] += len(group)
                        for job in group:
                            record("hold", job=job["job"], state=state)
                    elif group:
                        ok = state == "complete"
                        for job in group:
                            recent.append((tick(), ok, round(1000*(sent-started))))
                            if not ok and not deferred:
                                summary["unconfirmed"] += 1
                            record("finish", slot=slot, job=job["job"], attempt=job["attempt"],
                                   ok=ok, state=state, sample=sample if ok else None)
                    else:
                        record("unavailable", state=state)
        if total != sum(summary[k] for k in ("local", "remote", "failed", "unconfirmed")):
            raise RuntimeError("Incomplete batch accounting")
        display()
        record("end", state=state, **summary)
        return dict(state=state, **summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("batch", type=Path)
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--runner-config", type=Path)
    choice.add_argument("--capacity-profile", type=Path)
    parser.add_argument("--min-backlog", type=int, default=DEFAULT_BACKLOG,
                        help="Minimum waiting public checks after filling the Windows slot")
    parser.add_argument("--status-dir", type=Path)
    opts = parser.parse_args()
    send = None
    if opts.runner_config or opts.capacity_profile:
        profile = client.runner_profile(parser, opts.runner_config or opts.capacity_profile, opts.status_dir)
        def send(request):
            return client.exchange(profile, request, advisory=bool(opts.capacity_profile))
    result = dispatch(opts.batch, windows_check, send, min_backlog=opts.min_backlog,
                      status=opts.status_dir,capacity=bool(opts.capacity_profile))
    print(json.dumps(result))
    return int(bool(result["failed"] or result["unconfirmed"]
                    or result["state"] in ("stopped", "safety_hold", "stop_unconfirmed")))


if __name__ == "__main__":
    raise SystemExit(main())
