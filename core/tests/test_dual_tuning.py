from test_dual_compute import Pool, draft, Mac, peer, Fake
import sys,os
from pathlib import Path
from dual_compute import Windows,Advice
import pytest

def test_prediction_is_bounded():
    win=Windows.__new__(Windows)
    mac=Mac(None,[])
    p=Pool([win,mac])
    running=[(win,[0],10.0)]
    assert not p.prefer_local(mac,running,11)
    p.cost={win:3.5,mac:7.5}
    assert p.prefer_local(mac,running,11)
    assert not p.prefer_local(mac,running,14)
    p.cost[mac]=2.5
    assert not p.prefer_local(mac,running,11)
    assert not p.prefer_local(mac,[],11)

def test_warm_budget(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1]/"tools"))
    import dual_guest as guest
    monkeypatch.setattr(os,"sysconf",lambda key:4096,raising=False)
    assert guest.cache_advice(None,24000) is None
    assert guest.cache_advice(11000,8000) is None
    assert guest.cache_advice(6800,16000) is None
    assert 0<guest.cache_advice(22000,18000)<guest.cache_advice(13000,18000)
    monkeypatch.setattr(guest.sandbox,"PROFILE_SHA256","broken")
    assert guest.cache_advice(22000,18000) is None

def test_busy_does_not_train_cost():
    w=Fake("windows")
    w.run=lambda jobs:[Advice("windows","busy")]
    p=Pool([w])
    p.run([draft()])
    assert not p.cost
