"""Opt-in operator prototype. Diagnostics only. No database or signing interface."""
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from dataclasses import dataclass, field
import ctypes
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "src")]
import node_pool as peer
from math_hub import memory_budget as memory
from math_hub.verifier import _prepare_lean, _first_memory_tier
del sys.path[:2]


@dataclass(frozen=True)
class Draft:
    source: str = field(repr=False)
    target: str
    statement: str = field(repr=False)
    digest: str = field(init=False)
    tier: int = field(init=False)

    def __post_init__(self):
        if (type(self.source) is not str or not 0 < len(self.source.encode()) <= peer.single.MAX_BYTES
                or type(self.statement) is not str or not 0 < len(self.statement) <= 16000
                or type(self.target) is not str or not 0 < len(self.target) <= 1024):
            raise ValueError("Not a bounded candidate")
        _prepare_lean(self.source, self.target, self.statement)
        object.__setattr__(self, "tier", _first_memory_tier(self.source,None))
        object.__setattr__(self, "digest", hashlib.sha256(self.source.encode()).hexdigest())


@dataclass(frozen=True)
class Advice:
    host: str
    state: str
    line: int | None = None
    reason: str | None = None  # Local aggregate only. Never part of a proof or MCP response.


def cpu_sample():
    idle, kernel, user = (ctypes.c_ulonglong() for _ in range(3))
    if not ctypes.windll.kernel32.GetSystemTimes(*map(ctypes.byref, (idle, kernel, user))):
        return None
    return idle.value, kernel.value + user.value


def windows_slots(free, fraction, reserved=0):
    if not free or not 0 <= fraction <= 1 or fraction < .1:
        return 0
    tier = memory.MEMORY_TIERS[0]
    ram = (free - memory.windows_floor_mb(tier) - reserved) // (tier+512)
    cpu = max(1, int((os.cpu_count() or 1) * fraction / 2))
    return max(0, min(2, cpu, ram))


class _SendDeadline(threading.Timer):
    """Charge thread startup time to the same deadline as the payload."""
    def run(self):
        self.interval = max(0., self.interval - time.monotonic())
        super().run()


class Windows:
    name = "windows"
    supervised = False  # The login task owns asynchronous cold starts.
    SEND_SECONDS = 10
    RESPONSE_SECONDS = 80
    SLOT_SECONDS = SEND_SECONDS + RESPONSE_SECONDS
    PRIORITY_RESERVED_MB = 2**30
    PRIORITY_POLL_SECONDS = 2

    def __init__(self, distro="Ubuntu", reserve_mb=lambda: 0):
        self.reserve_mb = reserve_mb
        self.distro = distro
        script = HERE / "dual_guest.py"
        guest = "/mnt/" + script.drive[0].lower() + "/" + script.as_posix()[3:]
        free = memory.windows_available_mb()
        if reserve_mb() or not windows_slots(free, 1):
            raise RuntimeError("Host pressure")
        self.proc = subprocess.Popen(
            ["wsl.exe", "-d", distro, "--exec", "/usr/bin/python3", "-I", "-B", guest, str(free)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            info = self.read(480)
            if info["ready"] != peer.PROFILE.split(":")[-1]:
                raise RuntimeError("Unknown advisory profile")
            self.startup = info["seconds"]
            self.last = cpu_sample()
            self.opened = time.monotonic()
        except BaseException:
            self.close()
            raise

    def read(self, timeout):
        timer = threading.Timer(timeout, self.proc.kill)
        timer.start()
        try:
            line = self.proc.stdout.readline(2049)
            if len(line)>2048 or not line.endswith(b"\n"):
                raise RuntimeError("Lost guest")
            return json.loads(line)
        finally:
            timer.cancel()

    def close(self):
        try:
            self.proc.stdin.close()
        except BrokenPipeError:
            pass
        try:
            self.proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.proc.stdout.close()

    def accepts(self, draft):
        return True

    def capacity(self, drafts, *, may_restart=True):
        self.light_slots = 0
        self.priority_busy = False
        if time.monotonic()-self.opened>1680 or self.proc.poll()==0:
            if self.supervised or not may_restart or self.reserve_mb() or not windows_slots(memory.windows_available_mb(),1):
                return 0
            self.close()
            self.__init__(self.distro, self.reserve_mb)
        old, self.last = self.last, cpu_sample()
        if self.proc.poll() is not None:
            raise RuntimeError("Guest stopped")
        if old is None or self.last is None or old[1] >= self.last[1]:
            return 0
        fraction = (self.last[0]-old[0]) / (self.last[1]-old[1])
        return self._slots(drafts, fraction)

    def _slots(self, drafts, fraction):
        if not .1 <= fraction <= 1:
            return 0  # No CPU headroom. Skip the database entirely.
        reserved = self.reserve_mb()
        if reserved == self.PRIORITY_RESERVED_MB:
            self.priority_busy = True
            return 0
        free = memory.windows_available_mb()
        tier = drafts[0].tier
        if tier>memory.MEMORY_TIERS[0]:
            # Same host floor as the verifier. Guest acquires an exclusive full
            # tier reservation and rechecks its own physical budget at launch.
            if free is not None and free-reserved >= memory.serial_host_floor_mb(tier):
                return 1
            # Only base-tier drafts which fit this exact snapshot can backfill.
            self.light_slots = windows_slots(free, fraction, reserved)
            return 0
        count = windows_slots(free, fraction, reserved)
        return min(count, next((i for i,d in enumerate(drafts) if d.tier!=tier), len(drafts)))

    def run(self, drafts, *, confirm=lambda: True, permit_until=None):
        started = time.monotonic()
        time.sleep(.05)
        deadline = started + self.SLOT_SECONDS
        body = json.dumps([drafts[0].tier,[d.source for d in drafts]]).encode()+b"\n"
        def unsent(reason):
            return [Advice(self.name, "not_sent", reason=reason) for _ in drafts]

        expiry = started + self.SEND_SECONDS
        if permit_until is not None:
            try:
                expiry = min(expiry, *(permit_until(d) for d in drafts))
            except Exception:
                return unsent("guard")
        # A grant expiring before the first byte can strand another, still
        # authorized draft in this batch. Only that case permits re-selection.
        reason = ("batch_expiry" if len(drafts)>1 and expiry < started + self.SEND_SECONDS
                  else "admission_window")
        if time.monotonic() >= expiry:
            return unsent(reason)
        gate = threading.Lock()
        sending = expired = False

        def expire():
            nonlocal expired
            with gate:
                expired = True
                if sending:
                    self.proc.kill()

        timer = _SendDeadline(expiry, expire)
        timer.start()
        try:
            # Startup may block. Sample CPU, memory and both queues once after
            # startup and the guard. Keep the original absolute grant deadline.
            try:
                allowed = confirm() is True and self.capacity(drafts, may_restart=False) >= len(drafts)
            except Exception:
                allowed = False
            if not allowed:
                return unsent("guard")
            # Only an in-flight write can kill an otherwise healthy guest.
            # Never hold the gate during I/O: the timer must unblock a stuck pipe.
            with gate:
                if expired or time.monotonic() >= expiry:
                    return unsent(reason)
                sending = True
            self.proc.stdin.write(body)
            self.proc.stdin.flush()
            with gate:
                sending = False
                if expired or time.monotonic() >= expiry:
                    if not expired:
                        self.proc.kill()
                    raise TimeoutError("Local send outcome unknown")
        finally:
            timer.cancel()
            timer.join()
        data = self.read(min(self.RESPONSE_SECONDS, max(0, deadline - time.monotonic())))
        self.resources = [(i.get("rss"), i.get("limit")) for i in data]
        out = []
        for d, item in zip(drafts, data, strict=True):
            state, line = item["state"], item.get("line")
            if (item["digest"] != d.digest or state not in ("busy","compiled","diagnostic","unknown")
                    or (state == "diagnostic" and not (type(line) is int and 1<=line<=d.source.count("\n")+1))
                    or (state != "diagnostic" and line is not None)):
                raise ValueError("Invalid local response")
            out.append(Advice(self.name, state, line))
        return out


class Pilot:
    """A separately provisioned profile. Never upgrade the permanent public key."""
    def __init__(self, config, pin, hello, pins):
        self.config, self.pin, self.hello = Path(config), pin, dict(hello)
        self.pins = frozenset(pins)
        self.inline = self.hello.get("scope") == "inline"
        if "scope" in self.hello and (not self.inline or self.pins):
            raise ValueError("Do not mix pilot scopes")

    def current(self):
        until = self.hello["until"]
        return ((self.inline and until=="persistent") or
                (type(until) in (int,float) and until>time.time()+90))

    def accepts(self, digest):
        return self.inline or hashlib.sha256(digest.encode()).hexdigest() in self.pins

    def send(self, packet, *, confirm=None):
        def valid():
            return (self.current()
                    and hashlib.sha256(self.config.read_bytes()).hexdigest() == self.pin)
        if (not valid() or packet.get("private_boot") != self.hello["boot"]
                or packet.get("isolated") is not True or packet.get("batch") != peer.PROFILE
                or set(packet) not in ({"private_boot","isolated","batch","probe","after"},
                                       {"private_boot","isolated","batch","jobs","throttle"})
                or ("jobs" in packet and not callable(confirm))):
            raise peer.client.BeforeTransfer("Unqualified pilot")
        hashes = packet["probe"] if "probe" in packet else [
            job["packet"]["request"]["sha256"] for job in packet["jobs"]]
        if ((hashes and not callable(confirm)) or (self.inline and len(hashes)>1)
                or not all(self.accepts(h) for h in hashes)
                or ("jobs" in packet and len(hashes)!=1)):
            raise peer.client.BeforeTransfer("Outside pilot scope")
        return peer.client._exchange(self.config, packet, True,
                                     lambda: valid() and confirm(), self.hello)


class Mac:
    name = "mac"
    from_tail = True

    def __init__(self, send, public, *, boot=None, pilot=None):
        self.pilot = pilot
        self.send, self.public = send, frozenset(public)
        self.boot, self.grants = boot, {}
        self.budget = peer.Budget()
        self.throttle = None
        self.blocked = None
        self.peak = 0

    def accepts(self, draft):
        return draft.digest in self.public or (
            self.boot is not None and self.permitted(draft)
            and (self.pilot is None or self.pilot.accepts(draft.digest)))

    def permitted(self, draft):
        binding = self.grants.get(id(draft))
        if binding is None:
            return False
        grant, actor, artifact = binding
        return grant.covers(actor, artifact, draft.source)

    def require_scope(self, drafts):
        for d in drafts:
            if self.accepts(d):
                continue
            binding = self.grants.get(id(d))
            if binding:
                grant, actor, aid = binding
                if ((grant.actor, grant.artifact, grant.digest) == (actor, aid, d.digest)
                        and time.monotonic() >= grant.expires):
                    # No bytes of this operation have been handed to the sender.
                    raise peer.client.BeforeTransfer("Expired draft grant", hold=False)
            raise ValueError("Outside scope")

    def private_probe(self, packet, confirm=None):
        message = dict(packet, isolated=True)
        response = self.send(message) if confirm is None else self.send(message,confirm=confirm)
        if response == {"busy": True}:
            return response
        if type(response) is not dict or response.pop("isolated",None) is not True:
            raise ValueError("Unqualified private peer")
        return response

    def observe(self, sample):
        if self.throttle is not None and sample["throttle"] != self.throttle:
            raise peer.guard.SafetyHold
        self.throttle = sample["throttle"]
        self.peak = max(self.peak, sample["temp"])

    def capacity(self, drafts):
        self.blocked = None
        # Keep the exact prefix of one route. Never expose a private digest
        # to a public profile, even in a mixed wave.
        public = drafts[0].digest in self.public
        limit = peer.LIMIT if public else 1
        prefix = []
        for d in drafts[:limit]:
            if (d.digest in self.public) != public:
                break
            prefix.append(d)
        hashes = [d.digest for d in prefix]
        self.require_scope(prefix)
        private = not set(hashes) <= self.public
        try:
            if private and self.pilot is None:
                # A pinned pilot checks the hello on the digest connection itself.
                # No private content identifier until the isolated peer has
                # independently attested this boot. An ordinary peer must fail.
                status = peer.probe(self.private_probe, [], boot=self.boot)
                self.observe(status["sample"])
                if not all(self.accepts(d) for d in prefix):
                    self.blocked = "grant_expired"
                    return 0
            sender = self.private_probe if private else self.send
            if private and self.pilot is not None:
                sender = lambda pkt: self.private_probe(pkt,lambda: all(self.accepts(d) for d in prefix))
            info = peer.probe(sender, hashes, boot=self.boot if private else None)
        except peer.PeerBusy:
            self.blocked = "peer_busy"
            return 0
        self.observe(info["sample"])
        if private:
            # One full Mathlib import can use most of the 10 GiB unit.
            if not (info["sample"]["memory"] >= peer.RESERVE + peer.single.HEAVY_MIB):
                self.blocked = "peer_memory"
            elif not info["sample"]["temp"] < (72 if self.budget.cooling else 79):
                self.blocked = "peer_temperature"
            elif not info["slots"] > 0:
                self.blocked = "peer_busy"
            return int(self.blocked is None)
        return self.budget.select(hashes, info)

    def run(self, drafts):
        self.require_scope(drafts)
        rows = [dict(content=d.source, artifact_hash=d.digest) for d in drafts]
        start = time.monotonic()
        jobs = [peer.job(row, int(time.time())+peer.single.MAX_TIME) for row in rows]
        message = dict(batch=peer.PROFILE, jobs=jobs, throttle=self.throttle)
        if all(d.digest in self.public for d in drafts):
            reply = self.send(message)
        else:
            reply = self.send(dict(message, private_boot=self.boot, isolated=True),
                              confirm=lambda: all(self.accepts(d) for d in drafts))
        if type(reply) is dict and reply == {"busy":True} and reply["busy"] is True:
            return [Advice(self.name, "unconfirmed") for _ in drafts]
        result = peer.validate(reply, rows, jobs, time.monotonic()-start)
        self.observe(reply["sample"])
        self.budget.observe([d.digest for d in drafts], reply)
        return [Advice(self.name, "unknown") if not r or r.get("local_only") else
                Advice(self.name, "compiled" if r["compiled"] else "diagnostic", r["error_line"])
                for r in result]


class Pool:
    """One outstanding wave per host. Probes and calculations never serialize peers."""
    def __init__(self, hosts, guard=lambda: True, claim=lambda group: True):
        self.claim = claim
        self.hosts = tuple(hosts)
        self.guard = guard
        self.disabled = set()
        self.faults = {}
        self.cost = {}
        if len({h.name for h in self.hosts}) != len(self.hosts):
            raise ValueError("Duplicate host")

    def prefer_local(self, remote, active, now):
        # Only delay the final unclaimed item. A slow or stalled local wave
        # loses priority as soon as it overruns its observed duration.
        for host, ids, start in active:
            if not isinstance(host,Windows):
                continue
            if start is None:
                return True
            local = self.cost.get(host)
            other = self.cost.get(remote)
            if not local or not other:
                return False
            left = start + local*len(ids) - now
            return 0 < left and left+local < other
        return False

    def run(self, drafts, seconds=90, *, completed=None, windows_permit=None):
        if not 1 <= len(drafts) <= 32 or not all(type(d) is Draft for d in drafts):
            raise ValueError("Invalid work")
        # Admission window only. In-flight, bounded operations drain without replay.
        deadline = time.monotonic()+seconds
        pending = dict(enumerate(drafts))
        replies = [Advice("none","deferred") for d in drafts]
        blocked = "admission_window"
        reasons = {}
        active, next_try = {}, {}
        errors = []
        def finish(i):
            nonlocal deadline
            if completed is not None:
                try:
                    completed(drafts[i],replies[i])
                except Exception as exc:
                    # Stop admissions, but account for every already submitted wave.
                    deadline = 0
                    errors.append(exc)
        with ThreadPoolExecutor(max_workers=max(1,len(self.hosts))) as threads:
            while active or pending:
                now = time.monotonic()
                available = [h for h in self.hosts if h not in self.disabled]
                if not available:
                    blocked = "disabled"
                if not active and (now >= deadline or not available or
                        not any(h.accepts(d) for h in available for d in pending.values())):
                    break
                for h in sorted(available, key=lambda host:(len(pending)==1 and isinstance(host,Mac),
                                                             self.cost.get(host,0))):
                    if (now>=deadline or now < next_try.get(h,0)
                            or any(x[0] is h for x in active.values())):
                        continue
                    # One draft and a warm local probe: no competing SSH connection.
                    if (len(pending)==1 and isinstance(h,Mac)
                            and self.prefer_local(h,active.values(),now)):
                        next_try[h] = now + .1
                        continue
                    ids = [i for i,d in pending.items() if h.accepts(d)]
                    if len(available)>1 and getattr(h, "from_tail", False):
                        ids.reverse()
                    if ids:
                        active[threads.submit(h.capacity,[pending[i] for i in ids])] = h, ids, None
                if not active:
                    time.sleep(.1)
                    continue
                # A cooling peer must re-probe while a long local wave is still running.
                wake = min((at for host,at in next_try.items() if host in available
                            and at>now and pending and not any(x[0] is host for x in active.values())),
                           default=None)
                done, _ = wait(active, timeout=None if wake is None else max(0,wake-time.monotonic()),
                               return_when=FIRST_COMPLETED)
                for future in done:
                    host, ids, started = active.pop(future)
                    try:
                        value = future.result()
                        if started is None:
                            # Preserve the exact prefix covered by the probe.
                            selected = []
                            for i in ids[:value]:
                                if i not in pending:
                                    break
                                selected.append(i)
                            if not value and isinstance(host, Windows) and getattr(host, "light_slots", 0):
                                # Reuse the same probe, retaining original indices even
                                # if the Mac claimed some drafts during the sample.
                                selected = [i for i in ids if i in pending and
                                            drafts[i].tier == memory.MEMORY_TIERS[0]][:host.light_slots]
                            if not selected:
                                if isinstance(host, Windows) and getattr(host, "priority_busy", False):
                                    # Taken grants are not carried to a subsequent batch.
                                    # Back off this host only, retaining a chance to resume.
                                    next_try[host] = time.monotonic()+host.PRIORITY_POLL_SECONDS
                                    continue
                                if isinstance(host, Mac) and getattr(host, "blocked", None):
                                    # A private probe covers only the first draft.
                                    reasons[ids[0]] = host.blocked
                                next_try[host] = time.monotonic()+(.35 if not value else .01)
                                continue
                            for i in selected:
                                reasons.pop(i, None)
                            if time.monotonic() >= deadline:
                                continue
                            try:
                                allowed = self.guard()
                            except Exception as exc:
                                self.faults["admission"] = type(exc).__name__
                                allowed = False
                            if not allowed or time.monotonic() >= deadline:
                                blocked = "guard" if not allowed else "admission_window"
                                deadline = 0
                                continue
                            group = [pending[i] for i in selected]
                            try:
                                claimed = self.claim(group)
                            except Exception as exc:
                                self.faults["claim"] = type(exc).__name__
                                deadline = 0
                                continue
                            for i in selected:
                                pending.pop(i)
                            if not claimed:
                                for i in selected:
                                    replies[i] = Advice("none","deferred",reason="claim")
                                continue
                            if time.monotonic() >= deadline:
                                for i in selected:
                                    replies[i] = Advice(host.name,"not_sent")
                                    finish(i)
                                continue
                            opts = {"confirm":self.guard} if isinstance(host,Windows) else {}
                            if opts and windows_permit is not None:
                                opts["permit_until"] = windows_permit
                            active[threads.submit(host.run,group,**opts)] = host,selected,time.monotonic()
                        else:
                            elapsed = time.monotonic()-started
                            if len(value)==len(ids) and all(r.state in ("compiled","diagnostic") for r in value):
                                sample = elapsed/len(ids)
                                self.cost[host] = (self.cost.get(host,sample)+sample)/2
                            for i, result in zip(ids,value,strict=True):
                                if result.state=="unconfirmed":
                                    self.disabled.add(host)
                                    replies[i] = result
                                elif result.state=="busy":
                                    replies[i] = result
                                    next_try[host] = time.monotonic()+.5
                                else:
                                    replies[i] = result
                    except peer.client.BeforeTransfer as exc:
                        self.faults[host.name] = "before_transfer"
                        if exc.hold:
                            self.disabled.add(host)
                        elif started is None:
                            next_try[host] = time.monotonic()+peer.client.BACKOFF[0]
                        if started is not None:
                            for i in ids:
                                replies[i] = Advice(host.name, "not_sent", reason="before_transfer")
                    except Exception as exc:
                        self.faults[host.name] = type(exc).__name__
                        self.disabled.add(host)
                        if started is not None:
                            # Ambiguous delivery: retain an explicit outcome, no replay.
                            for i in ids:
                                replies[i] = Advice(host.name, "unconfirmed")
                    if started is not None:
                        for i in ids:
                            finish(i)
        if errors:
            raise errors[0]
        for i in pending:
            replies[i] = Advice("none","deferred",reason=reasons.get(i, blocked))
        return replies
