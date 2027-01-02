"""Post-hash recheck through private pipes. No WSL or proof execution."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import types

import pytest
from math_hub import verifier, memory_budget as budget
from test_v38_scheduling import hub


# Real Windows pipe exchange with a synthetic counterpart.
SCRIPT = r"""
import json, sys, time
if sys.argv[1] == 'noisy':
    sys.stderr.buffer.write(b'W' * 1048576 + b'END')
    sys.stderr.buffer.flush()
req = json.loads(sys.stdin.buffer.readline())
assert req["body"] == "a\nb" + "x"*100000
if req["mode"] == "hang":
    time.sleep(60)
if req["mode"] not in ["early", "missing"]:
    print('POST_HASH', flush=True)
    answer = sys.stdin.buffer.readline()
    assert answer in [b'RUN\n', b'WAIT\n']
else:
    answer = b'WAIT\n'
if answer == b'RUN\n' or req["mode"] in ["missing", "ignore_wait"]:
    print(json.dumps(dict(exit_code=0)))
else:
    print(json.dumps(dict(exit_code=127, unavailable=True, resource_kind='ADMISSION_WAIT')))
"""


def exchange(monkeypatch, free, tier, mode="ok", timeout=8, with_modules=False):
    seen = []
    monkeypatch.setattr(verifier, "windows_available_mb", lambda: free)
    result = verifier._run_lean([sys.executable, "-I", "-B", "-c", SCRIPT, mode],
        input=json.dumps(dict(body="a\nb" + "x"*100000, mode=mode)),
        guarded_mb=tier, timeout=timeout, diagnostics=seen, with_modules=with_modules)
    assert not result.returncode, result.stderr
    if mode == "noisy":
        assert len(result.stderr) == 65536 and result.stderr.endswith("END")
    return json.loads(result.stdout), seen


def test_stderr_before_request_and_marker(monkeypatch):
    record, seen = exchange(monkeypatch, 16000, 8192, mode="noisy")
    assert record["exit_code"] == 0 and len(seen) == 1


def _claim(fd):
    import os
    if os.name == "nt":
        import msvcrt
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


@pytest.mark.parametrize("partial", [b"", b"RUN"])
def test_guest_releases_lease_with_frozen_parent(tmp_path, partial):
    """Keep the request pipe open. No parent timer or WSL is involved."""
    import inspect
    lease = tmp_path / "lease"
    lease.write_bytes(b"1")
    started = tmp_path / "lean-started"
    script = inspect.getsource(_claim) + r"""
import sys, types, pathlib
sys.path.insert(0, sys.argv[1])
import isolated_lean as lean
sys.modules['resource'] = types.SimpleNamespace()
slot = open(sys.argv[2], 'r+b')
started = pathlib.Path(sys.argv[3])
def reserve(*args):
    _claim(slot.fileno())
    return slot.fileno()
lean.reserve = reserve
lean.linux_available_mb = lambda: 19000
lean.active_snapshot_state = lambda: None
lean.verify_profile = lambda **kw: (pathlib.Path.cwd(), [])
lean.run_with_rss_guard = lambda *a: started.touch()
lean.POST_HASH_REPLY_SECONDS = 1
sys.argv = ['isolated_lean.py', '--host-check']
lean.main()
"""
    path = Path(__file__).parents[1] / "src/math_hub"
    with subprocess.Popen([sys.executable, "-I", "-B", "-c", script, str(path),
                           str(lease), str(started)], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as child, lease.open("r+b") as probe:
        try:
            child.stdin.write(b'{"memory_mb":8192}\n')
            child.stdin.flush()
            assert child.stdout.readline().strip() == b"POST_HASH"
            with pytest.raises(OSError):
                _claim(probe.fileno())
            child.stdin.write(partial)
            child.stdin.flush()
            assert child.wait(timeout=5) == 75
            _claim(probe.fileno())
            assert not started.exists()
        finally:
            if child.poll() is None:
                child.kill()


@pytest.mark.parametrize("tier", [8192, 12288, 16384])
def test_post_hash_measurement_not_estimate(monkeypatch, tier):
    monkeypatch.setattr(verifier.time, "sleep", lambda _: None)
    need = budget.post_hash_floor_mb(tier)
    for free in (None, need-1, need):
        out, seen = exchange(monkeypatch, free, tier)
        assert seen == [dict(stage="post_hash_host", host_available_mb=free, required_mb=need)]
        assert out["exit_code"] == (0 if free == need else 127)
        if free != need:
            assert out["unavailable"] and out["resource_kind"] == "ADMISSION_WAIT"


@pytest.mark.parametrize("free,imports,admitted", [
    (7737, True, False), (8426, True, False), (10239, True, False),
    (10240, True, True), (8191, False, False), (8192, False, False),
    (8375, False, False), (10239, False, False), (10240, False, True),
])
def test_serial_import_reserve(monkeypatch, free, imports, admitted):
    monkeypatch.setattr(verifier.time, "sleep", lambda _: None)
    out, seen = exchange(monkeypatch, free, 8192, with_modules=imports)
    assert seen[0]["required_mb"] == 10240
    assert (out["exit_code"] == 0) is admitted
    if not admitted:
        assert out["resource_kind"] == "ADMISSION_WAIT"


def test_early_admission_and_broken_protocol(monkeypatch):
    out, seen = exchange(monkeypatch, 16000, 8192, mode="early")
    assert not seen and out["resource_kind"] == "ADMISSION_WAIT"
    for mode in ("missing", "ignore_wait"):
        with pytest.raises(ValueError, match="post-hash admission"):
            exchange(monkeypatch, 0, 8192, mode=mode)
    with pytest.raises(subprocess.TimeoutExpired):
        exchange(monkeypatch, 16000, 8192, mode="hang", timeout=.5)


@pytest.mark.parametrize("snapshot", [False, True])
@pytest.mark.parametrize("reply,guest", [("", 19000), ("x\n", 19000), ("WAIT\n", 19000),
                                         ("RUN\n", 9199), ("RUN\n", None)])
def test_guest_denies_before_any_lean(monkeypatch, reply, guest, capsys, snapshot):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "src/math_hub"))
    import isolated_lean as lean
    monkeypatch.setitem(sys.modules, "resource", types.SimpleNamespace())
    monkeypatch.setattr(sys, "argv", ["isolated_lean.py", "--host-check"])
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"memory_mb":8192}\n'+reply))
    samples = iter([19000, guest])
    monkeypatch.setattr(lean, "linux_available_mb", lambda: next(samples))
    lease = os.open(os.devnull, os.O_RDONLY)
    monkeypatch.setattr(lean, "reserve", lambda *args: lease)
    monkeypatch.setattr(lean, "active_snapshot_state", lambda: ("fixture", (None, [])) if snapshot else None)
    checked = []
    def full(**kw):
        checked.append(True)
        assert capsys.readouterr().out == ""
        return None, []
    monkeypatch.setattr(lean, "verify_profile", full)
    lean.main()
    with pytest.raises(OSError):
        os.fstat(lease)
    marker, output = capsys.readouterr().out.splitlines()
    assert marker == "POST_HASH" and checked == ([] if snapshot else [True])
    record = json.loads(output)
    assert record["resource_kind"] == "ADMISSION_WAIT" and record["unavailable"]
    assert record["diagnostics"][0]["mode"] == ("dm_verity_snapshot" if snapshot else "full_hash")


def test_cache_hint_cannot_bound_digest(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "src/math_hub"))
    import isolated_lean as lean
    path = tmp_path/"partial"
    for body in (b"", b"short", b"z"*1400000):
        path.write_bytes(body)
        with monkeypatch.context() as patch:
            patch.setattr(lean.os, "fstat", lambda *_: pytest.fail("duplicate size query"))
            assert lean.digest(path, size_hint=1) == hashlib.sha256(body).hexdigest()
    sizes = [budget.steady_advice_mb(8192, free) or 0 for free in range(10240, 23041, 128)]
    assert sizes == sorted(sizes, reverse=True)
    # The hint tapers from the post-hash reserve to the plain target.
    assert sizes[0] == 10752 and sizes[-1] == 0
    assert budget.steady_advice_mb(8192, 12288) == 9728
    assert budget.steady_advice_mb(8192, 13312) == 8704
    assert budget.steady_advice_mb(8192, 13312, with_modules=True) == 10752


@pytest.mark.parametrize("after_hash",[5000, None])
def test_post_hash_wait_suppresses_next_large_pass(monkeypatch, after_hash):
    from math_hub import io_pressure
    monkeypatch.setenv("MATH_HUB_VERIFIER_PARALLEL", "1")
    monkeypatch.delenv("MATH_HUB_WSL_CACHE_ADVICE", raising=False)
    monkeypatch.setattr(verifier, "_detect_backend", lambda: "wsl")
    monkeypatch.setattr(verifier, "windows_available_mb", lambda: 11000)
    monkeypatch.setattr(io_pressure, "_large_retry_after", 0)
    for name in ("_heavy_after","_paused_mb","_paused_floor"):
        monkeypatch.setattr(io_pressure, name, 0)
    def wait(cmd, *, guarded_mb, diagnostics, **kw):
        assert guarded_mb == 8192
        diagnostics.append(dict(stage="post_hash_host", host_available_mb=after_hash, required_mb=6144))
        return subprocess.CompletedProcess(cmd, 0, json.dumps(dict(
            exit_code=127, stdout="", stderr="", toolchain_version="unavailable",
            resource_kind="ADMISSION_WAIT", unavailable=True,
            diagnostics=[dict(stage="admission", guest_available_mb=16000)])), "")
    monkeypatch.setattr(verifier, "_run_lean", wait)
    result = verifier._lean_runner_once("theorem t : True := trivial", "t",
        formal_statement="theorem t : True", memory_mb=8192)
    assert result.resource_kind == "ADMISSION_WAIT"
    monkeypatch.setattr(budget, "windows_available_mb", lambda: 11000)
    assert io_pressure.serial_tier_ceiling() == 4096
    monkeypatch.setattr(budget, "windows_available_mb", lambda: 12144 if after_hash is not None else 32000)
    # A missing sample cannot show which side recovered.
    assert io_pressure.serial_tier_ceiling() == (None if after_hash is not None else 4096)
    monkeypatch.setattr(budget, "windows_available_mb", lambda: 11000)
    monkeypatch.setattr(io_pressure, "_heavy_after", 0)
    assert io_pressure.serial_tier_ceiling() is None


def test_guest_shortage_keeps_second_heavy_job_paused(hub, monkeypatch):
    from math_hub import io_pressure
    from test_exclusive_resources import candidate
    from test_io3_scheduling import submit

    monkeypatch.setenv("MATH_HUB_VERIFIER_PARALLEL", "1")
    monkeypatch.delenv("MATH_HUB_WSL_CACHE_ADVICE", raising=False)
    monkeypatch.setattr(verifier, "_detect_backend", lambda: "wsl")
    monkeypatch.setattr(verifier, "windows_available_mb", lambda: 16000)
    monkeypatch.setattr(budget, "windows_available_mb", lambda: 32000)
    for name in ("_heavy_after", "_paused_mb", "_paused_floor", "_large_retry_after"):
        monkeypatch.setattr(io_pressure, name, 0)
    seen = []
    def wait(cmd, *, guarded_mb, diagnostics, **kw):
        seen.append(guarded_mb)
        if guarded_mb:
            diagnostics.append(dict(stage="post_hash_host", host_available_mb=16000, required_mb=6144))
        record = dict(exit_code=127, stdout="", stderr="", toolchain_version="unavailable",
                      resource_kind="ADMISSION_WAIT", unavailable=True,
                      diagnostics=[dict(stage="admission", guest_available_mb=8000)])
        if guarded_mb is None:
            record = dict(exit_code=0, stdout="'t' does not depend on any axioms",
                          stderr="", toolchain_version="fixture")
        return subprocess.CompletedProcess(cmd, 0, json.dumps(record), "")
    monkeypatch.setattr(verifier, "_run_lean", wait)
    worker = verifier.TrustedLeanVerifier(hub.db, secret=b"fixture")
    for n in (1, 2):
        hub.request_verification(**submit(hub, n))
    small = hub.request_verification(**candidate(hub, 3))["job_id"]
    def step():
        return worker.process_next_job(resource_filter="normal", tier_ceiling=io_pressure.serial_tier_ceiling())
    assert step()["reason"] == "RESOURCE_ADMISSION"
    assert io_pressure.serial_tier_ceiling() == 4096
    assert step()["job_id"] == small and seen == [8192, None]
    assert step() is None
    monkeypatch.setattr(io_pressure, "_heavy_after", 0)
    assert step()["reason"] == "RESOURCE_ADMISSION" and seen == [8192, None, 8192]
