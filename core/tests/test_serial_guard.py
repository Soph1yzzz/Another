"""Host measurements, never a predicted eviction, decide admission."""
import pytest
from math_hub import memory_budget as budget, verifier as v, io_pressure


@pytest.mark.parametrize("tier,free", [(8192,4300),(12288,9507),(12288,16621),(16384,None)])
def test_guarded_probe(monkeypatch,tier,free):
    monkeypatch.setenv("MATH_HUB_WSL_CACHE_ADVICE","1")
    monkeypatch.setenv("MATH_HUB_VERIFIER_PARALLEL","1")
    monkeypatch.setattr(v,"_detect_backend",lambda:"wsl")
    monkeypatch.setattr(v,"windows_available_mb",lambda:free)
    monkeypatch.setattr(v.subprocess,"run",lambda *a,**kw:pytest.fail("unexpected launch"))
    monkeypatch.setattr(io_pressure,"defer_heavy",lambda **kw:None)
    targets=[]
    def reclaim(cmd,before,*,target_mb,bounded):
        assert bounded and 0 < target_mb <= 3328
        targets.append(target_mb)
        return {"stage":"wsl_cache_advice","status":"ADVISED","host_available_after_mb":32000}
    monkeypatch.setattr(v,"_wsl_cache_advice",reclaim)
    result=v._lean_runner_once("theorem t : True := trivial","t",formal_statement="theorem t : True",
                              memory_mb=tier,exclusive=tier==16384)
    assert result.resource_kind=="ADMISSION_WAIT"
    assert result.diagnostics[-1]["required_mb"]==budget.serial_host_floor_mb(tier)
    assert len(targets)==int(free==16621)


def test_settle_at_actual_launch_floor_before_reclaim(monkeypatch):
    import json
    import subprocess
    monkeypatch.setenv("MATH_HUB_WSL_CACHE_ADVICE","1")
    monkeypatch.setenv("MATH_HUB_VERIFIER_PARALLEL","1")
    monkeypatch.setattr(v, "_detect_backend", lambda: "wsl")
    samples = iter([10000, 10240, 12000])
    monkeypatch.setattr(v, "windows_available_mb", lambda: next(samples))
    waits = []
    monkeypatch.setattr(v.time, "sleep", waits.append)
    monkeypatch.setattr(v, "_wsl_cache_advice", lambda *a, **kw: pytest.fail("premature reclaim"))
    def run(cmd, **kw):
        assert kw["guarded_mb"] == 8192
        return subprocess.CompletedProcess(cmd, 0, json.dumps(dict(
            exit_code=0, stdout="", stderr="", toolchain_version="fixture")), "")
    monkeypatch.setattr(v, "_run_lean", run)
    result = v._lean_runner_once("theorem t : True := trivial", "t",
                                 formal_statement="theorem t : True", memory_mb=8192)
    assert result.exit_code == 0 and waits == [.25]


@pytest.mark.parametrize("free,waits,target", [
    (2900, 0, "skip"), (2900, 4, None), (2900, 5, "skip"),
    (6000, 4, 4752), (6000, 8, None), (6000, 9, "skip"),
    (9200, 1, 1552), (9200, 4, None),
    (None, 4, "skip"), (0, 4, "skip"),
])
def test_persistent_serial_gap_fallback_still_requires_measured_ram(monkeypatch, free, waits, target):
    monkeypatch.setenv("MATH_HUB_VERIFIER_PARALLEL", "1")
    monkeypatch.setenv("MATH_HUB_WSL_CACHE_ADVICE", "1")
    monkeypatch.setattr(v, "_detect_backend", lambda: "wsl")
    monkeypatch.setattr(v, "windows_available_mb", lambda: free)
    monkeypatch.setattr(v, "_run_lean", lambda *a, **kw: pytest.fail("unmeasured launch"))
    monkeypatch.setattr(io_pressure, "defer_heavy", lambda **kw: None)
    calls = []
    def advice(cmd, before, *, target_mb=None, bounded=False):
        calls.append((target_mb, bounded))
        return dict(stage="wsl_cache_advice", status="ADVISED", host_available_after_mb=32000)
    monkeypatch.setattr(v, "_wsl_cache_advice", advice)
    result = v._lean_runner_once("theorem t : True := trivial", "t", memory_mb=8192,
                                 formal_statement="theorem t : True", prior_waits=waits)
    assert result.resource_kind == "ADMISSION_WAIT"
    assert calls == ([] if target == "skip" else [(target, target is not None)])
    if target is None:
        assert result.diagnostics[0]["trigger"] == "retry_profile"


def test_heavy_import_limits_readers_before_the_first_pressure_sample(monkeypatch):
    import json
    import subprocess
    monkeypatch.setenv("MATH_HUB_VERIFIER_PARALLEL", "1")
    monkeypatch.setenv("MATH_HUB_WSL_CACHE_ADVICE", "1")
    monkeypatch.setattr(v, "_detect_backend", lambda: "wsl")
    monkeypatch.setattr(v, "windows_available_mb", lambda: 16000)
    monkeypatch.setattr(io_pressure, "recent_io_pressure", lambda: False)
    sent = []
    def run(cmd, **kw):
        sent.append((kw["guarded_mb"], json.loads(kw["input"])["quiet_hash"]))
        return subprocess.CompletedProcess(cmd, 0, json.dumps(dict(
            exit_code=0, stdout="", stderr="", toolchain_version="fixture")), "")
    monkeypatch.setattr(v, "_run_lean", run)
    for modules in ([], [{"name": "HubDep_" + "a"*64}]):
        v._lean_runner_once("theorem t : True := trivial", "t", formal_statement="theorem t : True",
                            memory_mb=8192, modules=modules)
    assert sent == [(8192, False), (8192, True)]
    assert not v._quiet_hash("wsl", 2, heavy_import=True)
    assert not v._quiet_hash("linux", 1, heavy_import=True)
    monkeypatch.setattr(io_pressure, "recent_io_pressure", lambda: True)
    assert v._quiet_hash("wsl", 1)
