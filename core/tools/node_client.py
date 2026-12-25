"""Windows operator: one public smoke job. Never imports or contacts the hub."""
import argparse
from datetime import datetime, timezone
import json
import os
import re
from pathlib import Path
import subprocess
import tempfile
from threading import Thread, Timer
import time
import uuid

from node_trial import CATALOG, DIGEST, ENVIRONMENT, MAX_SECONDS, SafetyHold, StopUnconfirmed, accept

BACKOFF = (15, 30, 60, 120, 240, 300)


def check_exit(code, diagnostic, timed_out=False):
    """Only retry recognized transport failures. Never export SSH diagnostics."""
    if code == 2:
        raise StopUnconfirmed
    if code == 3:
        raise SafetyHold
    if timed_out:
        raise ConnectionError
    if code == 0:
        return
    first = diagnostic.lower().split(b"\n", 1)[0].strip()
    if code == 255 and re.fullmatch(
            rb"ssh: could not resolve hostname [a-z0-9_.-]+: temporary failure in name resolution\.?", first):
        raise ConnectionError
    if code == 255 and re.fullmatch(rb"connection (?:closed|reset) by [a-z0-9_.:%-]+ port [0-9]{1,5}",first):
        raise ConnectionError
    if code == 255 and re.fullmatch(rb"connection to [a-z0-9_.:%-]+ closed by remote host\.?",first):
        raise ConnectionError
    if code == 255 and first in (b"connection timed out during banner exchange",
                                 b"connection closed by remote host",
                                 b"connection closed by remote host.",
                                 b"kex_exchange_identification: connection closed by remote host"):
        raise ConnectionError
    if code == 255 and first.endswith((b"connection timed out", b"connection refused",
                                       b"no route to host", b"network is unreachable",
                                       b"connection reset by peer", b"broken pipe")):
        raise ConnectionError
    raise ValueError("SSH or trial rejected")


def check_probe(reply, protocol, *, after=None):
    expected = {"ready": ENVIRONMENT, "guard": protocol}
    if protocol == 2:
        expected["catalog"] = CATALOG
        if after is not None:
            expected["idle_after"] = after
            if type(reply) is not dict or type(reply.get("idle_after")) is not int:
                raise ValueError("Unconfirmed remote expiry")
    if type(reply) is not dict or type(reply.get("guard")) is not int or reply != expected:
        raise ValueError("Incompatible runner")


def runner_profile(parser, config, status):
    profile = config.resolve(strict=True)
    if status is not None and (status / "trial-status.json").resolve() == profile:
        parser.error("Runner profile conflicts with status file")
    return profile


class BeforeTransfer(ValueError):
    """No source bytes were submitted."""
    def __init__(self, reason, *, hold=True):
        super().__init__(reason)
        self.hold = hold


def _authorized(confirm):
    # This function is called only before a header or body write. Never
    # classify failure of the actual body write as safe to release.
    try:
        return confirm is not None and confirm() is True
    except Exception as exc:
        raise BeforeTransfer("Authorization unavailable") from exc


def send_packet(proc, message, confirm):
    if "private_boot" in message and "jobs" in message:
        body = message.copy()
        boot = body.pop("private_boot")
        hashes = [j["packet"]["request"]["sha256"] for j in body["jobs"]]
        if body.pop("isolated", False) is not True:
            raise BeforeTransfer("Private transport requires isolated ingress")
        scope = {"isolated": True}
        header = json.dumps(dict(begin=boot, hashes=hashes, **scope)).encode("ascii") + b"\n"
        try:
            proc.stdin.write(header)
            proc.stdin.flush()
            ack = proc.stdout.readline(128)
            response = json.loads(ack) if ack.endswith(b"\n") else None
            if response == {"busy":True} and response["busy"] is True:
                raise BeforeTransfer("Permit in use", hold=False)
            if response != {"accept": boot, **scope} or response["isolated"] is not True:
                raise BeforeTransfer("Invalid admission response")
            if not _authorized(confirm):
                proc.stdin.write(b'{"cancel":true}\n')
                proc.stdin.close()
                raise BeforeTransfer("Policy withdrawn", hold=False)
        except BeforeTransfer:
            raise
        except (OSError, ValueError) as exc:
            raise BeforeTransfer("Private transfer declined") from exc
        message = body
    proc.stdin.write(json.dumps(message).encode("ascii") + b"\n")
    proc.stdin.close()


def exchange(config, message, *, advisory=False, confirm=None):
    """The dedicated SSH account has a fixed server command. No command argument."""
    # Permanent profiles remain public-only. A pilot has a distinct key and greeting.
    if "private_boot" in message or "isolated" in message or "begin" in message:
        raise BeforeTransfer("Operator transport is public-only")
    return _exchange(config,message,advisory,confirm)


def _exchange(config,message,advisory,confirm,hello=None):
    ssh = Path(os.environ["SystemRoot"]) / "System32/OpenSSH/ssh.exe"
    args = [str(ssh), "-F", str(config), "-T", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
            "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "ForwardAgent=no",
            "-o", "ClearAllForwardings=yes", "-o", "IdentitiesOnly=yes",
            "-o", "ConnectTimeout=6", "-o", "ControlPath=none", "-o", "IdentityAgent=none",
            "another-node1-precheck" if advisory else "another-node1-runner"]
    grouped = advisory and "batch" in message
    if grouped:
        args[-1:-1] = ["-4", "-o", "GlobalKnownHostsFile=none"]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as proc:
        diagnostic = bytearray()
        def drain():
            diagnostic.extend(proc.stderr.read(4097))
            if len(diagnostic) > 4096 and proc.poll() is None:
                proc.kill()
        reader = Thread(target=drain, daemon=True)
        reader.start()
        timeout = (9 if "probe" in message else 83) if advisory else MAX_SECONDS + 8
        timer = Timer(timeout, proc.kill)
        timer.start()
        try:
            try:
                cancelled_before_header = False
                if hello is not None:
                    try:
                        if json.loads(proc.stdout.readline(256)) != hello:
                            raise BeforeTransfer("Pilot mismatch")
                        if (message.get("probe") or "jobs" in message) and not _authorized(confirm):
                            cancelled_before_header = True
                            raise BeforeTransfer("Expired before header", hold=False)
                    except BeforeTransfer:
                        raise
                    except ValueError as exc:
                        raise BeforeTransfer("No pilot response") from exc
                send_packet(proc, message, confirm)
            except BeforeTransfer as exc:
                try:
                    if not proc.stdin.closed:
                        proc.stdin.close()
                except BrokenPipeError:
                    pass
                try:
                    code = proc.wait(timeout=8)
                except subprocess.TimeoutExpired as timeout_error:
                    raise BeforeTransfer("Unsent, shutdown unconfirmed") from timeout_error
                reader.join(timeout=1)
                if timer.finished.is_set():
                    raise BeforeTransfer("Unsent, transport timeout") from exc
                if cancelled_before_header and code==1:
                    # No header or digest. The fixed peer rejects clean EOF.
                    raise
                if code:
                    try:
                        check_exit(code, diagnostic, timer.finished.is_set())
                    except ConnectionError as lost:
                        raise BeforeTransfer("Disconnected before acceptance", hold=False) from lost
                    except (SafetyHold, StopUnconfirmed, ValueError) as fault:
                        raise BeforeTransfer("Unconfirmed admission") from fault
                raise
            except BrokenPipeError:
                # Authentication may have failed before reading any input.
                pass
            cap = 16384 if grouped else 4096
            data = proc.stdout.read(cap + 1)
            if len(data) > cap:
                raise ValueError
            code = proc.wait()
            reader.join(timeout=1)
            if reader.is_alive() or len(diagnostic) > 4096:
                raise ValueError("Invalid SSH diagnostics")
            check_exit(code, diagnostic, timer.finished.is_set())
            return json.loads(data)
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.kill()


def stamp(now):
    return datetime.fromtimestamp(now, timezone.utc).isoformat()


def publish(folder, state, now, seen=None, sample=None, *, depth=None, stats=None,
            slots=1, active=None):
    """Best effort on local disk. Never expose request IDs or raw worker data."""
    s = sample or {}
    data = dict(schema_version=1, generated_at=stamp(now), node_id="another-node1",
                last_seen_at=stamp(seen) if seen is not None else None, state=state,
                queue_depth=int(state in ("offline", "waiting")),
                # A stopped client cannot attest that the remote unit is idle.
                running={"running": 1, "complete": 0}.get(state),
                slot_limit=slots, completed_5m=None, failed_5m=None, wait_p95_ms=None,
                cpu_temp_c=s.get("temp"), fan_rpm=s.get("fans", [None, None]),
                turbo_enabled=s.get("turbo"), thermal_throttled=(False if s and state in
                    ("idle","running","complete","advisory","cooling") else None),
                memory_available_mib=s.get("memory"))
    if active is not None:
        data["running"] = active
    if depth is not None:
        data["queue_depth"] = depth
    if stats:
        for key in ("completed_5m", "failed_5m", "wait_p95_ms"):
            data[key] = stats[key]
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", dir=folder, delete=False, encoding="ascii") as f:
            tmp = Path(f.name)
            json.dump(data, f)
        tmp.replace(folder / "trial-status.json")
    except OSError:
        if tmp:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass


def run(send, folder, clock=time.time, sleep=time.sleep):
    """One in-memory job. A disconnect never resubmits a still-live attempt."""
    job_id = uuid.uuid4().hex
    seen = expiry = None
    attempt = failures = 0
    while True:
        try:
            if expiry is not None and clock() < expiry:
                publish(folder, "waiting", clock(), seen)
                sleep(max(0, expiry - clock()))
                continue
            check_probe(send({"probe": 1}), 1)
            seen = clock()
            attempt += 1
            expiry = int(seen) + MAX_SECONDS
            job = dict(job=job_id, attempt=attempt, sha256=DIGEST, env=ENVIRONMENT, expires=expiry)
            publish(folder, "running", seen, seen)
            sent = time.monotonic()
            reply = send(job)
            now = clock()
            if time.monotonic() - sent >= MAX_SECONDS:
                raise ValueError("Late trial result")
            result = accept(reply, job, now)
            publish(folder, "complete", now, now, result)
            return result
        except ConnectionError:
            if failures >= len(BACKOFF):
                publish(folder, "stopped", clock(), seen)
                return None
            publish(folder, "offline", clock(), seen)
            sleep(BACKOFF[failures])
            failures += 1
        except StopUnconfirmed:
            publish(folder, "stop_unconfirmed", clock(), seen)
            return None
        except SafetyHold:
            publish(folder, "safety_hold", clock(), seen)
            return None
        except (OSError, ValueError, RecursionError):
            publish(folder, "stopped", clock(), seen)
            return None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner-config", type=Path, required=True)
    parser.add_argument("--status-dir", type=Path, required=True)
    args = parser.parse_args()
    cfg = runner_profile(parser, args.runner_config, args.status_dir)
    result = run(lambda message: exchange(cfg, message), args.status_dir.resolve(strict=True))
    raise SystemExit(0 if result is not None else 1)
