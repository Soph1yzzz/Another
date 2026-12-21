"""Finite synthetic cases only; no WSL boot, mount, DB, or process control."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest
from math_hub import wsl_memory_shadow as s

ROOT=Path(__file__).resolve().parents[1]
ID="a"*64
ANCESTOR_A="b"*64
ANCESTOR_B="c"*64
GROUP="e"*64


def rows(i=0, epoch=100.0, *, physical=11674, commit=17408, guest=11469,
         limits=None, collection_s=.002):
    general=dict(schema="wsl-memory-observe/v1",seq=i,epoch=epoch,monotonic_s=epoch-99,
                 collection_s=collection_s)
    state="unlimited" if limits is None else "finite"
    return (dict(general,side="host",collector="host",physical_available_mib=physical,
                 commit_available_mib=commit),
            dict(general,side="guest",collector="guest",boot_id="boot",available_mib=guest,
                 cgroup_state=state,cgroup_fingerprint=GROUP,cgroup_headroom_mib=limits or {},
                 cgroup_available_mib=min(limits.values()) if limits else None))


def profile(**changes):
    return dict(dict(phase="verity_proof",cohort=ID,boot_id="boot",cgroup_id=GROUP,
                     paired_windows=20,status="SHADOW_ESTIMATE",
                     shadow_envelope_mib=dict(physical=2662,commit=3072,guest=4710,cgroup=4710)),**changes)


def job(**changes):
    return dict(dict(phase="verity_proof",cohort=ID,tier=4096,exclusive=False),**changes)


def compare(host=None,guest=None,**kw):
    h,g=rows()
    return s.compare(host or h,guest or g,**dict(
        dict(now=100.1,jobs=[job(),job()],profiles=[profile()],pressure=False),**kw))


@pytest.mark.parametrize("host,commit,guest,limits,slots,reason",[
    (11674,17408,11469,None,2,"SHADOW_FITS"),
    (9728,17408,11469,None,1,"LEGACY_FLOOR"),
    (14336,10240,12697,None,1,"DYNAMIC_BUDGET"),
    (13107,25600,12697,{ANCESTOR_A:8192},1,"LEGACY_FLOOR"),
    (11674,17408,10000,None,1,"LEGACY_FLOOR"),
    (5000,17408,11469,None,0,"HOST_WARNING_NO_NEW_WORK"),
])
def test_coordinates_are_independent(host,commit,guest,limits,slots,reason):
    h,g=rows(physical=host,commit=commit,guest=guest,limits=limits)
    want=compare(h,g)
    assert (want["new_slots"],want["reason"],want["launch_allowed"])==(slots,reason,False)


@pytest.mark.parametrize("kwargs,reason",[
    ({"now":103},"STALE_OR_MISSING_SAMPLE"),
    ({"now":99},"STALE_OR_MISSING_SAMPLE"),
    ({"profiles":[profile(boot_id="different")]},"NO_MATCHING_CALIBRATION"),
    ({"profiles":[profile(paired_windows=19)]},"INVALID_OR_UNDERSAMPLED_PROFILE"),
    ({"profiles":[profile(),profile()]},"NO_MATCHING_CALIBRATION"),
    ({"jobs":[job(phase="negative_recheck")]},"NOT_IN_LIGHT_PROOF_LANE"),
    ({"active_tokens":[job(exclusive=True)]},"EXCLUSIVE_NOT_SHAREABLE"),
    ({"active_tokens":[job(tier=8192)]},"UNKNOWN_OR_NON_LIGHT_JOB"),
    ({"active_tokens":[job(),job()]},"NO_FREE_SLOT"),
    ({"pressure":None},"PRESSURE_OR_INVALID_WATCHDOG_INPUT"),
    ({"host_decline_mib_s":float("nan")},"PRESSURE_OR_INVALID_WATCHDOG_INPUT"),
])
def test_observation_defaults_closed(kwargs,reason):
    result=compare(**kwargs)
    assert (result["new_slots"],result["reason"],result["launch_allowed"])==(0,reason,False)


def test_uncredited_active_reservation_counts_again_and_drift_is_one_way():
    h,g=rows(physical=11674,guest=11469)
    assert compare(h,g,active_tokens=[job()],jobs=[job()])["new_slots"]==1
    assert compare(h,g,active_tokens=[job()],jobs=[job()],host_decline_mib_s=600)["new_slots"]==0
    stale_host={**h,"collection_s":2.5}
    assert compare(stale_host,g)["new_slots"]==0
    bad_guest={**g,"cgroup_state":"unknown"}
    assert compare(h,bad_guest)["new_slots"]==0


def calibration_inputs():
    host,guest=[],[]
    for i in range(9):
        limits={ANCESTOR_A:10000-i*10,ANCESTOR_B:15000-i*500}
        h,g=rows(i,100+i,physical=12000-i*50,guest=12000-i*20,limits=limits)
        host.append(h)
        guest.append(g)
    windows=[dict(start=101,end=107,phase="negative_recheck",cohort=ID)]
    return host,guest,windows


def test_calibration_keeps_non_limiting_ancestor_and_insufficient_identity():
    host,guest,windows=calibration_inputs()
    report=s.calibrate(host,guest,windows)
    phase=report["profiles"][0]
    assert report["status"]=="OBSERVATION_ONLY" and phase["status"]=="INSUFFICIENT"
    assert phase["paired_windows"]==1
    assert phase["observed_max_mib"]==dict(physical=300,commit=0,guest=120,cgroup=3000)


def test_calibration_feeds_shadow_but_never_allows_launch():
    host,guest=zip(*(rows(i,100+i) for i in range(82)))
    windows=[dict(start=100+i*4,end=102+i*4,phase="verity_proof",cohort=ID) for i in range(20)]
    result=s.calibrate(list(host),list(guest),windows)
    assert result["profiles"][0]["status"]=="SHADOW_ESTIMATE"
    assert result["profiles"][0]["paired_windows"]==20
    answer=s.compare(host[-1],guest[-1],now=181,pressure=False,jobs=[job(),job()],
                     profiles=result["profiles"])
    assert answer["new_slots"]==2 and answer["launch_allowed"] is False


@pytest.mark.parametrize("mutate",["gap","clock","boot","ancestor","tail","overlap"])
def test_calibration_refuses_unsafe_trace(mutate):
    h,g,w=calibration_inputs()
    if mutate=="gap":
        h[4]["epoch"]+=10
        h[4]["monotonic_s"]+=10
    elif mutate=="clock":
        g[5]["monotonic_s"]+=.75
    elif mutate=="boot":
        g[4]["boot_id"]="someone_else"
    elif mutate=="ancestor":
        g[3]["cgroup_fingerprint"]="f"*64
    elif mutate=="tail":
        w[0]["end"]=108.1
    elif mutate=="overlap":
        w.append({**w[0],"start":102})
    with pytest.raises(ValueError):
        s.calibrate(h,g,w)


def test_read_only_cli_for_old_host_only_trace(tmp_path):
    file=tmp_path/"sample.jsonl"
    data=[dict(epoch=100,host_available_mib=16384),dict(epoch=102,host_available_mib=10240),
          dict(epoch=104,host_available_mib=9000)]
    raw="".join(json.dumps(x)+"\n" for x in data)
    file.write_text(raw)
    r=subprocess.run([sys.executable,"-B",str(ROOT/"scripts"/"wsl_memory_observe.py"),
                      "host-summary",str(file)],check=True,capture_output=True,text=True)
    out=json.loads(r.stdout)
    assert out["minimum_mib"]==9000 and out["max_sample_decline_mib_per_s"]==3072
    assert out["status"]=="HOST_ONLY_NOT_CALIBRATION" and file.read_text()==raw


def test_capture_refuses_existing_output_and_schedule_outside_bounds(tmp_path,monkeypatch):
    spec=importlib.util.spec_from_file_location("observe",ROOT/"scripts"/"wsl_memory_observe.py")
    probe=importlib.util.module_from_spec(spec);spec.loader.exec_module(probe)
    from types import SimpleNamespace
    out=tmp_path/"out.jsonl";out.write_text("do not overwrite")
    args=SimpleNamespace(side="host", interval=1, seconds=121, out=out)
    with pytest.raises(ValueError):
        probe.capture(args)
    args.seconds=2
    with pytest.raises(FileExistsError):
        probe.capture(args)
    assert out.read_text()=="do not overwrite"


@pytest.mark.parametrize("mode,elapsed,last,seen,physical,commit,want",[
    ("observe",1,1,False,12000,16000,None),
    ("request-stop",2.1,1,True,12000,16000,"DRILL_STOP"),
    ("request-stop",2.1,1,False,12000,16000,None),
    ("missed-heartbeat",5,3.5,True,12000,16000,"GUEST_TELEMETRY_LOST"),
    ("observe",5,4,True,4095,16000,"HOST_LOW_MEMORY"),
    ("observe",5,1,True,12000,4095,"HOST_LOW_MEMORY"),
])
def test_watchdog_pilot_decision_has_separate_real_and_drill_signals(mode,elapsed,last,seen,physical,commit,want):
    spec=importlib.util.spec_from_file_location("pilot",ROOT/"scripts"/"another_test_guard_pilot.py")
    pilot=importlib.util.module_from_spec(spec)
    sys.path.insert(0,str(ROOT/"scripts"))
    try:spec.loader.exec_module(pilot)
    finally:sys.path.pop(0)
    assert pilot.decision(mode,elapsed=elapsed,since_heartbeat=last,guest_seen=seen,
                          host=dict(physical_available_mib=physical,commit_available_mib=commit))==want
    assert pilot.stop_command("STOP abc\r\n","abc")=="parent_stop"
    with pytest.raises(RuntimeError):
        pilot.stop_command("STOP wrong\n","abc")
