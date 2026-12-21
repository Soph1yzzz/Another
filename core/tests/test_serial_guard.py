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
