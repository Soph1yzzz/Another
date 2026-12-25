"""Exercise the production control loop against fake sensors, never real hardware."""
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


def load(monkeypatch, tmp_path, speeds):
    src = Path(__file__).resolve().parents[1] / "tools" / "node_cooling.py"
    spec = importlib.util.spec_from_file_location("_test_cooling", src)
    ctrl = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "fcntl", SimpleNamespace())
    spec.loader.exec_module(ctrl)
    for key in ("ROOT", "ACTIVE", "STATUS", "HOLD", "GUARD", "PENDING"):
        setattr(ctrl, key, tmp_path if key == "ROOT" else tmp_path / key.lower())
    for key in ("AC", "TURBO", "COUNTER", "SWITCH", "RAMP"):
        monkeypatch.setattr(ctrl.hw, key, tmp_path / key.lower())
    ctrl.hw.AC.write_text("1")
    ctrl.hw.COUNTER.write_text("8")
    (tmp_path / "temp1_label").write_text("Package id 0")
    (tmp_path / "temp1_input").write_text("55000")
    pairs = [(tmp_path / f"t{i}", tmp_path / f"r{i}", 5000, 2000) for i in range(2)]
    for _, rpm, _, _ in pairs:
        rpm.write_text("2000")
    monkeypatch.setattr(ctrl.hw, "device", lambda _: tmp_path)
    monkeypatch.setattr(ctrl.hw, "fans", lambda: pairs)
    monkeypatch.setattr(ctrl.hw, "sync_parent", Mock())
    monkeypatch.setattr(ctrl.hw, "idle_for_stop", lambda _: True)
    monkeypatch.setattr(ctrl.hw, "restore", Mock())
    ctrl.automatic = Mock()
    ctrl.idle = lambda _: True
    samples = []
    leases = []
    def observe(_):
        n = len(samples)
        samples.append(n)
        pairs[0][1].write_text("5000")
        pairs[1][1].write_text(str(speeds(n)))
    ctrl.notify = observe
    ctrl.time = SimpleNamespace(monotonic=lambda: len(samples) * .2, sleep=lambda _: None)
    ctrl.restrict = lambda _: leases.append(len(samples))
    return ctrl, leases


def test_transient_resets_stability(monkeypatch, tmp_path):
    ctrl, leases = load(monkeypatch, tmp_path, lambda n: 4600 if n == 8 else 5000)
    ctrl.cycle(None, 8)
    assert len(leases) == 1 and 20 <= leases[0] <= 21
    assert ctrl.STATUS.read_text() == "IDLE" and not ctrl.PENDING.exists()
    ctrl.hw.restore.assert_called_once()


@pytest.mark.parametrize("drop,expected", [(0, "ramp timeout"), (15, "below limit")])
def test_failed_feedback_blocks(monkeypatch, tmp_path, drop, expected):
    ctrl, leases = load(monkeypatch, tmp_path, lambda n: 5000 if n < drop else 4600)
    with pytest.raises(RuntimeError, match=expected):
        ctrl.cycle(None, 8)
    assert len(leases) == int(drop != 0)
    assert ctrl.HOLD.exists() and ctrl.PENDING.exists()
    ctrl.hw.restore.assert_called_once()
