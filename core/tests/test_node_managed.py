"""Demand-gated batch checks. No access to the host sensors or Linux services."""
from contextlib import contextmanager
from types import SimpleNamespace
import sys

import pytest

from test_node_precheck import peer, DIGEST


@pytest.fixture
def managed(peer, tmp_path, monkeypatch):
    import node_capacity as cap
    events=[]
    stats=dict(temp=52, fans=[2160,2000], minimum=[2160,2000], turbo=True,
               ac=1, memory=14000, throttle=0)
    (tmp_path/"lib").mkdir()
    (tmp_path/"lib/Mathlib.olean").touch()
    @contextmanager
    def permit(_):
        events.append("permit")
        yield
    @contextmanager
    def hold(seconds):
        events.append(("request",seconds))
        yield False
    monkeypatch.setitem(sys.modules,"node_demand",SimpleNamespace(hold=hold))
    monkeypatch.setattr(cap.guard,"_permit",permit)
    monkeypatch.setattr(cap.guard,"check_idle",lambda:None)
    monkeypatch.setattr(cap.guard,"sensors",lambda:stats)
    monkeypatch.setattr(cap,"qualified",lambda s:events.append("checked"))
    def run(hashes):
        packet=dict(batch=cap.PROFILE,probe=hashes,after=0)
        return cap.managed(packet,None,tmp_path,None,{DIGEST})
    return cap,run,events


@pytest.mark.parametrize("hashes",[[],["0"*64]])
def test_no_demand_for_empty_or_denied_batch(managed,hashes):
    _,run,events=managed
    response=run(hashes)
    assert response["slots"]==0 and response["hashes"]==[]
    assert events==["permit","checked"]


def test_ramp_keeps_approved_input_local_until_ready(managed):
    _,run,events=managed
    response=run([DIGEST])
    assert response["slots"]==0 and response["hashes"]==[DIGEST]
    assert events==["permit","checked",("request",2),"permit","checked"]


def test_unqualified_boot_does_not_spin_fans(managed,monkeypatch):
    cap,run,events=managed
    def reject(_):
        raise cap.guard.SafetyHold
    monkeypatch.setattr(cap,"qualified",reject)
    with pytest.raises(cap.guard.SafetyHold):
        run([DIGEST])
    assert events==["permit"]


def test_missing_cooling_endpoint_does_not_start_child(managed,monkeypatch):
    cap,_,events=managed
    monkeypatch.setattr(cap,"parse",lambda *_:[{}])
    assert cap.managed({},None,None,None,set())=={"busy":True}
    assert events==["permit","checked",("request",1)]


def test_requires_live_full_cooling_at_launch(managed,monkeypatch):
    cap,_,events=managed
    monkeypatch.setattr(cap,"parse",lambda *_:[{}])
    monkeypatch.setattr(cap,"cooled",lambda _:False)
    monkeypatch.setattr(cap,"RAMP",cap.HERE/"absent-test-marker")
    with pytest.raises(cap.guard.SafetyHold):
        cap._serve({"throttle":0},None,None,None,set())
    assert events==["permit","checked"]


@pytest.mark.parametrize("local_fault", [False, True])
def test_client_mismatch_preserves_only_healthy_permit(managed, monkeypatch, local_fault):
    import base64
    import time
    from test_node_precheck import BODY

    cap, _, events = managed
    request = dict(job="a"*32, sha256=DIGEST, expires=int(time.time())+70,
                   profile=cap.single.PROFILE)
    packet = dict(request=request, source=base64.b64encode(BODY.encode()).decode())
    data = dict(batch=cap.PROFILE, jobs=[dict(attempt=1,packet=packet)], throttle=9)

    @contextmanager
    def lease(_):
        events.append("locked")
        yield
        events.append("released")

    monkeypatch.setattr(cap.guard, "_permit", lease)
    if local_fault:
        def reject(_):
            raise cap.guard.SafetyHold
        monkeypatch.setattr(cap, "qualified", reject)
        with pytest.raises(cap.guard.SafetyHold):
            cap.managed(data, None, None, None, {DIGEST})
        assert events == ["locked"]
    else:
        assert cap.managed(data, None, None, None, {DIGEST}) == {"busy":True}
        assert events == ["locked", "checked", "released"]
