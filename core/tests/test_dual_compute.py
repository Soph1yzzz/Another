"""Synthetic drafts and isolated SQLite only; no keys, WSL or network required."""
import io
from pathlib import Path
import sys
import threading
import time
import types

import pytest

from test_node_precheck import hub, BODY, SIG, IDS, DIGEST, request, outcome, as_
from math_hub.mcp_server import dispatch_tool

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from dual_compute import Advice, Draft, Mac, Pool, windows_slots, peer
from dual_intake import Intake
from dual_scope import qualified
from math_hub.draft_ledger import Grant
sys.path.pop(0)

BOOT = "12345678-1234-1234-1234-123456789012"


def draft(text=BODY):
    return Draft(text,"sample",SIG)


class Fake:
    def __init__(self, name, width=1):
        self.width, self.name, self.work = width, name, []

    def accepts(self, d):
        return True

    def capacity(self, drafts):
        return self.width

    def run(self, drafts):
        self.work.extend(drafts)
        return [Advice(self.name,"compiled") for _ in drafts]


def test_mac_pressure_uses_idle_windows(monkeypatch):
    monkeypatch.setattr("os.cpu_count",lambda:16)
    assert windows_slots(18432,.9)==2
    assert windows_slots(18432,.02)==0
    assert windows_slots(18432,.9,14000)==0
    assert windows_slots(None,.9)==0
    win = Fake("windows",2)
    mac = Fake("mac",0)
    assert {r.host for r in Pool([mac,win]).run([draft()]*6)}=={"windows"}
    assert len(win.work)==6 and not mac.work


def test_refresh_is_independent_of_slow_peer():
    mac,win=Fake("mac"),Fake("windows")
    active = threading.Event()
    observed = threading.Event()
    def run(ds):
        active.set()
        assert observed.wait(3)
        return [Advice("windows","compiled")]
    win.run = run
    def probe(ds):
        assert active.wait(2)
        if mac.width==1:
            mac.width=2
            return 0
        observed.set()
        return 1
    mac.capacity=probe
    result=Pool([mac,win]).run([draft(),draft(BODY+" ")])
    assert observed.is_set() and sorted(r.host for r in result)==["mac","windows"]


@pytest.mark.parametrize("body",[BODY+" sorry","import HubDep_"+"b"*64+"\n"+BODY,
                                 "run_cmd pure ()\n"+BODY, "x"*262145], ids=["sorry","dependency","command","oversize"])
def test_other_path_required(body):
    with pytest.raises(ValueError):
        draft(body)


def test_loss_after_submission_never_reassigned():
    host=Fake("mac")
    def lost(ds):
        raise ConnectionError
    host.run=lost
    pool=Pool([host])
    assert pool.run([draft()])[0].state=="unconfirmed"
    assert pool.run([draft()])[0].state=="deferred"


def test_busy_and_guard():
    h=Fake("windows")
    assert Pool([h],lambda: False).run([draft()])[0].state=="deferred"
    assert not h.work


def test_private_never_probed_without_authorization():
    packets=[]
    node=Mac(packets.append,[])
    assert Pool([node]).run([draft()])[0].state=="deferred"
    assert packets==[]


@pytest.mark.parametrize("change",[dict(swaps="swap"),dict(pattern="|/usr/share/apport/apport"),
                                   dict(cores=(0,123)),dict(attested=False),dict(boot="wrong"),
                                   dict(hibernation=True),{}])
def test_ingress_gate(change):
    args=dict(boot=BOOT,expected=BOOT,swaps="Filename Type Size Used Priority",
              pattern="core",cores=(0,0),hibernation=False,attested=True)
    assert qualified(**(args|change))==(not change)


def test_grant_cannot_come_from_db_alone():
    receipt=dict(actor_id="a",artifact_id="one",content_hash=DIGEST)
    args=dict(kind="lean_proof",content=BODY)
    g=Grant.issue(["a"],"a",args,receipt)
    assert g.covers("a","one",BODY)
    for bad in [("b","one",BODY),("a","two",BODY),("a","one",BODY+" ")]:
        assert not g.covers(*bad)
    for extra in [dict(upload_id="z"),dict(content=""),dict(content=BODY+" ")]:
        assert not Grant.issue(["a"],"a",args|extra,receipt)
    d=draft()
    node=Mac(lambda p:None,[],boot=BOOT)
    assert not node.accepts(d)
    node.grants[id(d)]=g,"a","one"
    assert node.accepts(d) and not node.accepts(draft())


def test_legacy_ack_cannot_receive_isolated_bytes():
    channel=types.SimpleNamespace(stdin=io.BytesIO(),stdout=io.BytesIO(b'{"accept":"boot"}' + b'\n'))
    pkt=dict(private_boot="boot",isolated=True,jobs=[dict(packet=dict(
        request=dict(sha256=DIGEST),source="secret"))])
    with pytest.raises(peer.client.BeforeTransfer):
        peer.client.send_packet(channel,pkt,lambda:True)
    assert b"secret" not in channel.stdin.getvalue()


def call(hub,method,args):
    return dispatch_tool(hub,method,args,actor_id=IDS[0],auth_token=IDS[0],session_id="test")


def test_standalone_default_api_owner_only(hub):
    uid,args=request(hub,opt=False)
    intake=hub.draft_advice=Intake(hub.db,IDS,Pool([Fake("windows")]))
    params={k:args[k] for k in ("artifact_id","target_declaration","formal_statement")}
    assert call(hub,"request_lean_precheck",params)["precheck_id"]==uid
    intake.run_once()
    r=call(hub,"read_lean_precheck",{"precheck_id":uid})
    assert r["state"]=="QUEUED" and r["compile_hint"]["state"]=="compiled"
    assert not r["compile_hint"]["target_checked"] and not r["compile_hint"]["certification"]
    assert "compile_hint" not in outcome(hub,uid)
    assert "compile_hint" not in intake.observe(IDS[1],"read_lean_precheck",{},outcome(hub,uid))


def test_claim_linked_auto_on_commit_no_db_transition(hub):
    pid=hub.register_problem(title="p",original_statement="P",source_ref="x",idempotency_key="dual",**as_(0))["problem_id"]
    cid=hub.propose_claim(problem_id=pid,title="t",statement="id",formal_statement=SIG,
                          math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    intake=hub.draft_advice=Intake(hub.db,IDS,Pool([Fake("windows")]))
    result=call(hub,"commit_result",dict(problem_id=pid,claim_id=cid,expected_claim_version=1,
                                      kind="lean_proof",title="test",content=BODY))
    intake.run_once()
    r=call(hub,"read_artifact",{"artifact_id":result["artifact_id"]})
    assert r["compile_hint"]["state"]=="compiled"
    with hub.db.read_tx() as db:
        for table in ("verification_evidence","verification_jobs","lean_prechecks"):
            assert db.execute("SELECT count(*) FROM "+table).fetchone()[0]==0


def test_bounded_search_ignores_false_positives(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1]/"tools"))
    from dual_finite import finite_hint
    pool=Pool([Fake("windows",2)])
    monkeypatch.setattr(pool,"run",lambda *a: pytest.fail("unneeded compilation"))
    assert finite_hint(pool,"progression",(1,4,7,8))==(1,4,7)
    assert not finite_hint(pool,"progression",(1,3,8))
    assert finite_hint(pool,"transitivity",((1,2),(2,3)))==(1,2,3)
    assert not finite_hint(pool,"transitivity",((1,2),(2,3),(1,3)))
    for values in ((True,1,2),("run_cmd",2,3),tuple(range(19))):
        with pytest.raises(ValueError):
            finite_hint(pool,"progression",values)


def test_sent_busy_is_not_retried():
    seen=[]
    node=Mac(lambda packet:seen.append(packet) or {"busy":True},[DIGEST])
    node.capacity=lambda jobs:1
    p=Pool([node])
    assert p.run([draft(),draft()])[0].state=="unconfirmed"
    assert len(seen)==1 and node in p.disabled


def test_old_private_send_blocked_before_header():
    channel=types.SimpleNamespace(stdin=io.BytesIO(),stdout=io.BytesIO())
    with pytest.raises(peer.client.BeforeTransfer):
        peer.client.send_packet(channel,dict(private_boot=BOOT,jobs=[]),lambda:True)
    assert not channel.stdin.getvalue()


def test_explicit_job_withdraws_pending_hint(hub):
    intake=Intake(hub.db,IDS,Pool([Fake("windows")]))
    receipt=dict(actor_id=IDS[0],artifact_id="one",content_hash=DIGEST)
    args=dict(kind="lean_proof",content=BODY)
    intake.observe(IDS[0],"commit_result",args,receipt)
    assert len(intake.pending)==1
    intake.observe(IDS[0],"request_verification",{},receipt)
    assert not intake.pending
    intake.observe(IDS[0],"commit_result",dict(args,resource_mode="exclusive"),receipt)
    assert not intake.pending


def test_mac_idle_cpu_cap(monkeypatch):
    import node_capacity as cap
    reads=iter("".join(f"cpu{i} {used} 0 0 {idle} 0 0 0 0\n" for i in range(16))
               for used,idle in [(100,100),(175,125)])
    monkeypatch.setattr(cap,"open",lambda *a,**kw:io.StringIO(next(reads)),raising=False)
    monkeypatch.setattr(cap.os,"sched_getaffinity",lambda _:set(range(16)),raising=False)
    assert cap.idle_slots(16)==4
    assert cap.idle_slots(0)==0


@pytest.mark.parametrize("revoke",[False,True])
@pytest.mark.parametrize("use_pilot",[False,True,"inline"])
def test_attached_service_isolated_transport(hub, tmp_path, monkeypatch, revoke, use_pilot):
    import hashlib
    import json
    import dual_intake as operator
    from test_node_capacity import reply
    policy=tmp_path/"policy.json"
    config=tmp_path/"synthetic"
    config.write_bytes(b"no network")
    pin=hashlib.sha256(config.read_bytes()).hexdigest()
    policy.write_text(json.dumps(dict(actors=[IDS[0]],public=[],private_boot=BOOT)))
    seen=[]
    def offline(*a):
        raise RuntimeError("Local busy")
    def transport(cfg,packet,*,advisory,confirm):
        assert advisory and packet["isolated"] is True and packet["private_boot"]==BOOT
        if "probe" in packet:
            return dict(reply(packet),private_boot=BOOT,isolated=True)
        if revoke:
            config.write_bytes(b"withdrawn")
        if not confirm():
            raise peer.client.BeforeTransfer("Policy withdrawn")
        seen.append("sent")
        return reply(packet)
    monkeypatch.setattr(operator,"Windows",offline)
    pilot=None
    if use_pilot:
        from dual_compute import Pilot
        hello=dict(boot=BOOT,until=int(time.time())+300,pilot="trial")
        if use_pilot=="inline":
            hello["scope"]="inline"
        pilot=Pilot(config,pin,hello,[] if use_pilot=="inline" else [hashlib.sha256(DIGEST.encode()).hexdigest()])
        def dedicated(cfg,packet,advisory,confirm,proof):
            assert proof==hello
            return transport(cfg,packet,advisory=advisory,confirm=confirm)
        monkeypatch.setattr(peer.client,"exchange",lambda *a,**k:pytest.fail("wrong path"))
        monkeypatch.setattr(peer.client,"_exchange",dedicated)
    else:
        monkeypatch.setattr(peer.client,"exchange",transport)
    pid=hub.register_problem(title="p",original_statement="P",source_ref="x",
                             idempotency_key="scope",**as_(0))["problem_id"]
    cid=hub.propose_claim(problem_id=pid,title="t",statement="id",formal_statement=SIG,
                         math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    with operator.attach(hub,policy,config,pin,isolated_boot=BOOT,journal_dir=tmp_path,pilot=pilot) as monitor:
        r=call(hub,"commit_result",dict(problem_id=pid,claim_id=cid,expected_claim_version=1,
                                         kind="lean_proof",title="test",content=BODY))
        until=time.monotonic()+5
        while not (monitor.done or monitor.pool.faults) and time.monotonic()<until:
            time.sleep(.02)
        assert monitor.failures==0
        assert seen==([] if revoke else ["sent"])
        result=call(hub,"read_artifact",dict(artifact_id=r["artifact_id"]))
        if revoke:
            assert "compile_hint" not in result
        else:
            assert result["compile_hint"]["state"]=="compiled"
    assert not hasattr(hub,"draft_advice")
    # An uncertain send must not reopen on restart or cache eviction.
    ledger=operator.DispatchLog(tmp_path)
    assert ledger.reserve((IDS[0],r["artifact_id"])) is revoke


def test_guard_exception_stops_all_hosts():
    def broken():
        raise RuntimeError("cannot confirm status")
    hosts=[Fake("windows"),Fake("mac")]
    pool=Pool(hosts,broken)
    assert all(i.state=="deferred" for i in pool.run([draft()]*3))
    assert not any(h.work for h in hosts)
    assert pool.faults=={"admission":"RuntimeError"}


def test_load_uses_established_tiers():
    assert draft().tier==4096
    assert draft("import Mathlib\n"+BODY).tier==8192


def test_normal_precheck_keeps_matching_pending_grant(hub):
    intake=Intake(hub.db,IDS,Pool([Fake("windows")]))
    receipt=dict(actor_id=IDS[0],artifact_id="one",content_hash=DIGEST)
    intake.observe(IDS[0],"commit_result",dict(kind="lean_proof",content=BODY),receipt)
    intake.observe(IDS[0],"request_lean_precheck",dict(artifact_id="one"),{})
    assert intake.pending[(IDS[0],"one")][1].covers(IDS[0],"one",BODY)


def test_paired_precheck_honors_temporary_lease(hub,tmp_path):
    from dual_intake import DispatchLog
    from math_hub import prechecks
    from test_exclusive_resources import run
    uid,args=request(hub,opt=False)
    key=IDS[0],args["artifact_id"]
    journal=DispatchLog(tmp_path)
    hub.db.draft_held=journal.snapshot
    assert journal.reserve(key)
    assert prechecks.process_next(hub.db,lambda *a,**kw:pytest.fail("overlap")) is None
    assert outcome(hub,uid)["state"]=="QUEUED"
    journal.finish(key,"compiled")
    assert prechecks.process_next(hub.db,lambda *a,**kw:run())["state"]=="CHECK_COMPLETED"
    assert not journal.reserve(key)


def test_deferred_before_dispatch_is_not_charged(hub,tmp_path):
    from dual_intake import DispatchLog
    uid,args=request(hub,opt=False)
    journal=DispatchLog(tmp_path)
    intake=Intake(hub.db,IDS,Pool([]),journal)
    intake.observe(IDS[0],"request_lean_precheck",args,{})
    intake.run_once()
    assert not journal.seen((IDS[0],args["artifact_id"]))


def test_completion_between_load_and_claim_never_dispatches(hub,tmp_path):
    from dual_intake import DispatchLog
    from math_hub import prechecks
    from test_exclusive_resources import run
    uid,args=request(hub,opt=False)
    h=Fake("windows")
    def complete(ds):
        assert prechecks.process_next(hub.db,lambda *a,**kw:run())["state"]=="CHECK_COMPLETED"
        return 1
    h.capacity=complete
    journal=DispatchLog(tmp_path)
    intake=Intake(hub.db,IDS,Pool([h]),journal)
    intake.observe(IDS[0],"request_lean_precheck",args,{})
    intake.run_once()
    assert not h.work and not intake.pool.faults
    assert not journal.seen((IDS[0],args["artifact_id"]))


def test_ordinary_peer_gets_no_private_digest():
    attempts=[]
    def denied(msg):
        attempts.append(msg)
        raise ValueError("unqualified")
    node=Mac(denied,[],boot=BOOT)
    d=draft()
    node.grants[id(d)]=(Grant("actor","item",DIGEST,time.monotonic()+5),"actor","item")
    assert Pool([node]).run([d])[0].state=="deferred"
    assert len(attempts)==1 and attempts[0]["probe"]==[]


def test_live_client_rejects_both_private_paths_before_open(monkeypatch):
    monkeypatch.setattr(peer.client.subprocess,"Popen",lambda *a,**kw:pytest.fail("ssh"))
    for msg in [dict(private_boot=BOOT,probe=[DIGEST]), dict(private_boot=BOOT,jobs=[]),
                dict(isolated=True,probe=[]),dict(begin=BOOT,hashes=[DIGEST])]:
        with pytest.raises(peer.client.BeforeTransfer):
            peer.client.exchange(None,msg,advisory=True)


def test_uncertain_delivery_survives_clock_jump_and_restart(tmp_path,monkeypatch):
    from dual_intake import DispatchLog
    log=DispatchLog(tmp_path)
    key=IDS[0],"one"
    assert log.reserve(key)
    log.finish(key,"unconfirmed")
    monkeypatch.setattr(time,"time",lambda:1e12)
    recovered=DispatchLog(tmp_path)
    assert recovered.snapshot()(*key)
    assert not recovered.reserve(key)


def test_attach_cannot_replace_pending_lease_on_shared_db(tmp_path,hub):
    import dual_intake as operator
    import json
    policy=tmp_path/"policy.json"
    policy.write_text(json.dumps(dict(actors=[IDS[0]],public=[],private_boot=None)))
    existing=hub.db.draft_held=object()
    with pytest.raises(ValueError):
        with operator.attach(hub,policy,None,"",journal_dir=tmp_path):
            pytest.fail("replaced existing fence")
    assert hub.db.draft_held is existing
