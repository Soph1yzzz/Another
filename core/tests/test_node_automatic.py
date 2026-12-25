"""Automatic admission uses only opted-in, bounded, author-owned drafts."""
import json
import time

import pytest

from test_node_capacity import pool, reply
from test_node_precheck import hub, peer, request, outcome, IDS, DIGEST, BODY

BOOT = "12345678-1234-1234-1234-123456789012"


def configure(tmp_path, actors=None, public=None, boot=None):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(dict(actors=actors if actors is not None else [IDS[0]],
                                    public=public or [], private_boot=boot)), "utf8")
    return path


@pytest.mark.parametrize("fault", ["wrong_author", "not_public", "no_request", "tampered",
                                   "invalid_lean", "wrong_kind", "disabled"])
def test_fail_local_before_network(pool, hub, tmp_path, fault):
    body = BODY if fault != "invalid_lean" else "theorem sample : False := by sorry"
    uid, args = request(hub, body=body, opt=fault != "no_request",
                        kind="proof" if fault == "wrong_kind" else "lean_proof")
    path = configure(tmp_path, actors=[IDS[int(fault == "wrong_author")]],
                     boot=None if fault in ("not_public", "disabled") else BOOT)
    if fault == "tampered":
        with hub.db.write_tx() as conn:
            conn.execute("UPDATE artifacts SET content=? WHERE artifact_id=?", (BODY+" ",args["artifact_id"]))
    def forbidden(_):
        pytest.fail("No probe or body is authorized")
    worker = pool.Pool(hub.db, lambda:pool.AutoPolicy(path), forbidden, lambda:False)
    assert worker.step() in ("idle", "local")
    assert outcome(hub, uid)["state"] == "QUEUED"


@pytest.mark.parametrize("fault", ["empty", "wildcard", "boot", "mixed", "digest", "schema"])
def test_bad_policy(pool, tmp_path, fault):
    path = configure(tmp_path)
    invalid = dict(empty={"actors":[]},wildcard={"actors":["*"]},boot={"private_boot":"yes"},
                   mixed={"actors":[False]},digest={"public":["*"]},schema={"allow":True})
    path.write_text(json.dumps(json.loads(path.read_text()) | invalid[fault]))
    with pytest.raises(ValueError):
        pool.AutoPolicy(path)


@pytest.mark.parametrize("fault", ["revoked", "boot_changed", "no_echo", "drop", "public", "ok"])
def test_authorized_automatic_path(pool, hub, tmp_path, fault):
    uid,_ = request(hub)
    public = fault == "public"
    path = configure(tmp_path,public=[DIGEST] if public else [],boot=None if public else BOOT)
    sent = []
    def transport(msg, *, confirm=None):
        if "probe" in msg:
            assert msg["probe"] == [DIGEST]
            assert (msg.get("private_boot") == BOOT) != public
            if public:
                return reply(msg)
            result = reply(msg) | dict(private_boot=BOOT)
            if fault == "revoked":
                configure(tmp_path,actors=[IDS[1]],boot=BOOT)
            if fault == "boot_changed":
                configure(tmp_path,public=[DIGEST])
            if fault == "no_echo":
                del result["private_boot"]
            return result
        sent.append(msg)
        assert IDS[0] not in json.dumps(msg) and "formal_statement" not in json.dumps(msg)
        if not public:
            assert confirm() and msg["private_boot"] == BOOT
        if fault == "drop":
            raise ValueError("unconfirmed execution")
        return reply(msg)
    worker = pool.Pool(hub.db, lambda:pool.AutoPolicy(path), transport, lambda:False)
    result = worker.step()
    assert len(sent) == int(fault in ("public","ok","drop"))
    if fault == "drop":
        assert result == "interrupted" and worker.step() == "idle"
    elif sent:
        assert result == "advisory" and not outcome(hub,uid)["certification"]
    else:
        assert outcome(hub,uid)["state"] == "QUEUED"


@pytest.mark.parametrize("fault", ["wrong_boot", "no_ack", "revoked", "ok"])
def test_private_same_connection(pool, monkeypatch, fault):
    import io
    from types import SimpleNamespace
    class Capture(io.BytesIO):
        def close(self):
            pass
    header = json.dumps({"accept":BOOT if fault != "wrong_boot" else "stale","isolated":True}).encode()+b"\n"
    proc = SimpleNamespace(stdin=Capture(), stdout=io.BytesIO(header if fault != "no_ack" else b""))
    job = pool.job(dict(content=BODY,artifact_hash=DIGEST),int(time.time())+70)
    msg = dict(batch=pool.PROFILE,private_boot=BOOT,jobs=[job],throttle=0,isolated=True)
    def send():
        pool.client.send_packet(proc,msg,lambda:fault!="revoked")
    if fault == "ok":
        send()
    else:
        with pytest.raises(ValueError):
            send()
    lines = proc.stdin.getvalue().splitlines()
    assert json.loads(lines[0]) == {"begin":BOOT,"hashes":[DIGEST],"isolated":True}
    assert len(lines) == (2 if fault in ("ok","revoked") else 1)
    if fault == "revoked":
        assert json.loads(lines[1]) == {"cancel":True}
    if fault == "ok":
        assert json.loads(lines[1])["jobs"] == [job]


@pytest.mark.parametrize("fault", ["changed", "no_marker", "changed_boot", "ok"])
def test_private_receive(pool, monkeypatch, fault):
    import io
    import sys
    import types
    import node_capacity as cap
    job = pool.job(dict(content=BODY,artifact_hash=DIGEST),int(time.time())+70)
    payload = dict(batch=pool.PROFILE,jobs=[job],throttle=0)
    monkeypatch.setattr(cap,"check_isolated",lambda b:None)
    header = dict(isolated=True, begin=BOOT, hashes=[DIGEST if fault!="changed" else "a"*64])
    stream = io.BytesIO((json.dumps(header)+"\n"+json.dumps(payload)+"\n").encode())
    monkeypatch.setattr(sys,"stdin",types.SimpleNamespace(buffer=stream))
    monkeypatch.setattr(cap.signal,"alarm",lambda _:None,raising=False)
    monkeypatch.setattr(cap.signal,"SIGALRM",14,raising=False)
    monkeypatch.setattr(cap.signal,"signal",lambda *_:None)
    from contextlib import nullcontext
    monkeypatch.setattr(cap.guard,"_permit",lambda *a, **kw:nullcontext())
    monkeypatch.setattr(cap.guard,"check_idle",lambda:None)
    monkeypatch.setattr(cap,"admission",lambda _:nullcontext())
    monkeypatch.setattr(cap.guard,"sensors",lambda: {})
    monkeypatch.setattr(cap.guard,"safe",lambda *_:True)
    monkeypatch.setattr(cap.guard,"cooling_blocked",lambda:False)
    monkeypatch.setattr(cap,"cooled",lambda _:True)
    monkeypatch.setattr(cap,"qualified",lambda _:None)
    checks = []
    def check(b):
        checks.append(b)
        if fault=="no_marker" or (fault=="changed_boot" and len(checks)>1):
            raise cap.guard.SafetyHold
    monkeypatch.setattr(cap,"require_private",check)
    def fake(data,lean,libraries,permit,allowed):
        assert set(allowed)=={DIGEST} and allowed.boot==BOOT
        return cap.parse(data,allowed)
    monkeypatch.setattr(cap,"managed",fake)
    if fault=="ok":
        assert cap.receive(None,None,None,set())==[job]
    else:
        with pytest.raises((cap.guard.SafetyHold,ValueError)):
            cap.receive(None,None,None,set())
    if fault=="no_marker":
        assert json.loads(stream.read())==payload


def test_private_requires_local_operator_and_disabled_swap(pool, monkeypatch, tmp_path):
    import node_capacity as cap
    import types, stat
    path = tmp_path/"boot"
    path.write_text(BOOT)
    swaps = tmp_path/"swaps"
    header = "Filename Type Size Used Priority\n"
    swaps.write_text(header)
    monkeypatch.setattr(cap,"BOOT_FILE",path)
    monkeypatch.setattr(cap,"BOOT_ID",path)
    monkeypatch.setattr(cap,"SWAPS",swaps)
    def meta(p):
        return types.SimpleNamespace(st_uid=0,st_mode=stat.S_IFDIR|0o755 if p==tmp_path else stat.S_IFREG|0o644)
    with monkeypatch.context() as patch:
        patch.setattr(type(path),"lstat",meta)
        cap.require_private(BOOT)
        with pytest.raises(cap.guard.SafetyHold):
            cap.require_private("0"*8+BOOT[8:])
        swaps.write_text(header+"/swapfile file 4096 0 -1\n")
        with pytest.raises(cap.guard.SafetyHold):
            cap.require_private(BOOT)
        swaps.write_text("")
        with pytest.raises(cap.guard.SafetyHold):
            cap.require_private(BOOT)

def test_busy_probe_is_not_a_safety_hold(pool, hub, tmp_path):
    uid,_ = request(hub)
    path = configure(tmp_path, public=[DIGEST])
    seen = []
    def blocked(msg):
        seen.append(msg)
        return {"busy": True}
    worker = pool.Pool(hub.db, lambda:pool.AutoPolicy(path), blocked, lambda:False)
    assert worker.step()=="busy" and len(seen)==1 and "probe" in seen[0]
    assert outcome(hub,uid)["state"]=="QUEUED"
    worker.send=reply
    assert worker.step()=="advisory"


@pytest.mark.parametrize("late,code", [(False,5),(True,5),(False,6),(False,10)])
def test_busy_db_only_before_reservation(pool, hub, monkeypatch, late, code):
    import sqlite3
    worker = pool.Pool(hub.db,lambda:set(),reply,lambda:False)
    states = []
    def step():
        worker.reserved = late
        exc = sqlite3.OperationalError()
        exc.sqlite_errorcode = code
        raise exc
    worker.step = step
    worker.stop = lambda:bool(states)
    worker.publish = lambda state,*args: states.append(state)
    monkeypatch.setattr(pool.time,"sleep",lambda _:None)
    rc = worker.run()
    if late or code == 10:
        assert rc == 2 and states == ["hold"]
    else:
        assert rc == 0 and states == ["busy","drained"]

def test_revoke_reservation_during_admission(pool, hub, tmp_path):
    uid,_ = request(hub)
    path = configure(tmp_path,boot=BOOT)
    def send(msg,confirm=None):
        if "probe" in msg:
            return reply(msg) | dict(private_boot=BOOT)
        assert confirm()
        with hub.db.write_tx() as conn:
            conn.execute("UPDATE lean_prechecks SET state='INTERRUPTED' WHERE precheck_id=?",(uid,))
        assert not confirm()
        raise pool.client.BeforeTransfer("revoked",hold=False)
    worker = pool.Pool(hub.db,lambda:pool.AutoPolicy(path),send,lambda:False)
    assert worker.step()=="stale"
    assert outcome(hub,uid)["state"]=="INTERRUPTED"


@pytest.mark.parametrize("committing",[True,False])
def test_no_retry_after_db_entry(pool,monkeypatch,committing):
    import sqlite3
    from contextlib import contextmanager
    from types import SimpleNamespace
    attempts=[]
    @contextmanager
    def tx():
        attempts.append(1)
        exc=sqlite3.OperationalError()
        exc.sqlite_errorcode=sqlite3.SQLITE_BUSY
        if not committing and len(attempts)==1:
            raise exc
        yield "transaction"
        if committing:
            raise exc
    monkeypatch.setattr(pool.time,"sleep",lambda _:None)
    db=SimpleNamespace(write_tx=tx)
    if committing:
        with pytest.raises(sqlite3.OperationalError):
            with pool.completion_tx(db) as conn:
                assert conn=="transaction"
        assert len(attempts)==1
    else:
        with pool.completion_tx(db) as conn:
            assert conn=="transaction"
        assert len(attempts)==2

@pytest.mark.parametrize("mode",["IDLE","ARMING","RESTORING","FULL","HOLD"])
def test_admission_gap_is_not_sensor_failure(pool, tmp_path, monkeypatch, mode):
    from contextlib import contextmanager
    from types import SimpleNamespace
    import sys
    import node_capacity as cap
    (tmp_path/"status").write_text(mode)
    @contextmanager
    def hold(seconds):
        assert seconds == 0
        yield False
    monkeypatch.setitem(sys.modules,"node_demand",SimpleNamespace(hold=hold,ROOT=tmp_path))
    monkeypatch.setattr(cap.guard,"cooling_blocked",lambda:mode=="HOLD")
    with pytest.raises(cap.guard.SafetyHold) as error:
        with cap.admission(None):
            pytest.fail("A cold peer may not accept a private body")
    assert isinstance(error.value,cap.guard.PermitBusy) == (mode in ("IDLE","ARMING","RESTORING"))


def test_admission_fault_uses_full_permit(pool,tmp_path,monkeypatch):
    from contextlib import contextmanager
    from types import SimpleNamespace
    import sys
    import node_capacity as cap
    calls=[]
    @contextmanager
    def hold(seconds):
        yield True
    @contextmanager
    def permit(path):
        calls.append("reserved")
        yield
        calls.append("rearmed")
    monkeypatch.setitem(sys.modules,"node_demand",SimpleNamespace(hold=hold,ROOT=tmp_path))
    monkeypatch.setattr(cap.guard,"cooling_blocked",lambda:False)
    monkeypatch.setattr(cap.guard,"_permit",permit)
    with pytest.raises(cap.guard.SafetyHold):
        with cap.admission(None):
            raise cap.guard.SafetyHold
    assert calls == ["reserved"]


@pytest.mark.parametrize("mode",["FULL","RESTORING"])
def test_transient_ramp_is_busy_but_never_overrides_hold(pool,tmp_path,monkeypatch,mode):
    import node_capacity as cap
    from contextlib import nullcontext
    import sys,types
    (tmp_path/"status").write_text(mode)
    ramp=tmp_path/"ramping"
    ramp.touch()
    monkeypatch.setattr(cap,"RAMP",ramp)
    monkeypatch.setattr(cap.guard,"cooling_blocked",lambda:mode=="RESTORING")
    monkeypatch.setitem(sys.modules,"node_demand",types.SimpleNamespace(
        ROOT=tmp_path,hold=lambda _:nullcontext(False)))
    with pytest.raises(cap.guard.PermitBusy):
        with cap.admission(None):
            pytest.fail("no admission")
    (tmp_path/"hold").touch()
    with pytest.raises(cap.guard.SafetyHold) as exc:
        with cap.admission(None):
            pytest.fail("no admission")
    assert not isinstance(exc.value,cap.guard.PermitBusy)


@pytest.mark.parametrize("after,hold,busy", [
    ("IDLE",False,True), ("IDLE",True,False), ("FULL",False,False)])
def test_restoration_between_guard_reads(pool,tmp_path,monkeypatch,after,hold,busy):
    import node_capacity as cap
    from contextlib import nullcontext
    import sys,types
    status = tmp_path/"status"
    status.write_text("RESTORING")
    def completed(_):
        status.write_text(after)
        if hold:
            (tmp_path/"hold").touch()
        return False
    blocked = iter([True, False])
    monkeypatch.setattr(cap.guard,"cooling_blocked",lambda:next(blocked))
    monkeypatch.setattr(cap.guard,"transient_cooling",completed)
    monkeypatch.setitem(sys.modules,"node_demand",types.SimpleNamespace(
        ROOT=tmp_path,hold=lambda _:nullcontext(False)))
    with pytest.raises(cap.guard.SafetyHold) as error:
        with cap.admission(None):
            pytest.fail("no admission after a change in guard state")
    assert isinstance(error.value,cap.guard.PermitBusy) is busy


def test_abandoned_restoration_is_not_busy(pool, tmp_path):
    import node_trial as guard
    import os
    (tmp_path/"ramping").touch()
    path = tmp_path/"status"
    path.write_text("RESTORING")
    assert guard.transient_cooling(tmp_path)
    os.utime(path,(time.time()-45,)*2)
    assert not guard.transient_cooling(tmp_path)
    path.write_text("FULL")
    assert not guard.transient_cooling(tmp_path)


def test_private_decline_before_any_job(pool,hub,tmp_path):
    uid,_=request(hub)
    path=configure(tmp_path,boot=BOOT)
    def send(msg,confirm=None):
        if "probe" in msg:
            return reply(msg) | dict(private_boot=BOOT)
        raise pool.client.BeforeTransfer("cooling gap",hold=False)
    worker=pool.Pool(hub.db,lambda:pool.AutoPolicy(path),send,lambda:False)
    assert worker.step()=="queued"
    assert outcome(hub,uid)["diagnostics"]["local_only"]
