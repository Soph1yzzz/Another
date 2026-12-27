"""Bounded deferral, with no change to SQLite durability or job outcomes."""
from types import SimpleNamespace
import pytest
from math_hub import io_pressure as io, wal_maintenance as wal, memory_budget as mb


@pytest.mark.parametrize("spike", [{"queue": 60}, {"write_ms": 9500}, {"read_ms": 1500}])
def test_stall_limits_new_jobs_but_allows_probes(monkeypatch, spike):
    now = [100]
    monkeypatch.setattr(io.time, "monotonic", lambda: now[0])
    for name in ("_pause_until", "_next_probe", "_stable_samples", "_next_stall_probe", "_latest"):
        monkeypatch.setattr(io, name, {} if name == "_latest" else 0)
    io._record({"queue": 9})
    io._record({"queue": 10})
    now[0] += 2
    io._record(spike)
    now[0] += 29
    io._record(spike)
    assert io.disk_busy()
    now[0] += 2
    io._record(spike)
    assert io.disk_busy()
    for seconds in range(34, 90, 3):
        now[0] = 102 + seconds
        io._record(spike)
        assert io.disk_busy()
    now[0] = 102 + 90
    io._record(spike)
    assert not io.disk_busy()
    now[0] += 15
    io._record(spike)
    assert io.disk_busy()


def test_import_cache_hint_is_bounded():
    for available in range(10240, 32768, 256):
        ordinary = mb.steady_advice_mb(8192, available) or 0
        imports = mb.steady_advice_mb(8192, available, with_modules=True) or 0
        assert ordinary <= imports <= 10752
    assert mb.steady_advice_mb(8192, 11000, 2, with_modules=True) is None


def test_wal_high_watermark_growth_and_incomplete_pass(monkeypatch):
    tick = 0
    visits = []
    def wait(_):
        nonlocal tick
        tick += 1
        return tick == 18
    def checkpoint(*args):
        visits.append(tick)
        return tick != 15
    monkeypatch.setattr(wal, "_checkpoint", checkpoint)
    monkeypatch.setattr(wal, "_size", lambda p: 11000000 + int(tick >= 15))
    monkeypatch.setattr(io, "recent_io_pressure", lambda: False)
    db = SimpleNamespace(execute=lambda sql: SimpleNamespace(fetchone=lambda: (tick,)))
    wal._maintain(db, None, SimpleNamespace(wait=wait), 5, SimpleNamespace(is_set=lambda: True))
    assert visits == [1, 14, 15, 16]
