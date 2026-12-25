"""Production wiring exercised on a private, synthetic hub and fake compiler."""
import hashlib
import json
import time
import sqlite3
import pytest

from test_dual_compute import hub, call, BOOT, BODY, SIG, IDS, as_, peer
from test_node_capacity import reply
import dual_intake as operator
from math_hub.draft_ledger import InlineHints, DispatchLog


@pytest.mark.parametrize("hint_locked",[False,True])
def test_login_task_and_independent_mcp_clients(hub,tmp_path,monkeypatch,hint_locked):
    if hint_locked:
        def locked(*args):
            raise sqlite3.OperationalError("hint locked")
        monkeypatch.setattr(InlineHints,"publish",locked)
    folder = tmp_path/"operator"
    folder.mkdir()
    monkeypatch.setattr(DispatchLog,"operator_dir",staticmethod(lambda source:folder))
    public = tmp_path/"public"
    public.write_bytes(b"public")
    assert InlineHints.connect(hub.db.db_path) is None
    profile = folder/"ssh_config"
    profile.write_bytes(b"inline")
    config = folder/"inline.json"
    hello=dict(boot=BOOT,scope="inline",until="persistent",pilot="trial")
    config.write_text(json.dumps(dict(hello=hello,pin=hashlib.sha256(profile.read_bytes()).hexdigest())))
    (folder/"policy.json").write_text(json.dumps(dict(actors=[IDS[0]],public=[],private_boot=BOOT)))
    packets = []
    def exchange(path,packet,advisory,confirm,proof):
        assert path==profile and proof==hello and advisory and confirm()
        packets.append("probe" if "probe" in packet else "job")
        if "probe" in packet:
            assert packet["probe"]
            return dict(reply(packet),private_boot=BOOT,isolated=True)
        return reply(packet)
    monkeypatch.setattr(peer.client,"_exchange",exchange)
    def offline(*args):
        raise RuntimeError("Local busy")
    monkeypatch.setattr(operator,"Windows",offline)
    pid=hub.register_problem(title="p",original_statement="P",source_ref="x",
                             idempotency_key="scope",**as_(0))["problem_id"]
    cid=hub.propose_claim(problem_id=pid,title="t",statement="id",formal_statement=SIG,
                          math_result_kind="PROOF_CANDIDATE",**as_(0))["claim_id"]
    ready=operator.threading.Event()
    reset=InlineHints.reset
    def signal(self):
        reset(self)
        ready.set()
    monkeypatch.setattr(InlineHints,"reset",signal)
    def existing_worker():
        assert ready.wait(5)
        source=hub.db.db_path
        hub.draft_advice=InlineHints.connect(source)
        other=InlineHints.connect(source)
        args=dict(problem_id=pid,claim_id=cid,expected_claim_version=1,
                  kind="lean_proof",title="test",content=BODY)
        r=call(hub,"commit_result",args)
        other.observe(IDS[0],"commit_result",args,r)
        key=IDS[0],r["artifact_id"]
        hub.draft_advice=other
        deadline=time.monotonic()+6
        while time.monotonic()<deadline:
            data=call(hub,"read_artifact",dict(artifact_id=key[1]))
            if hint_locked:
                try:
                    with other.ledger.open() as db:
                        if db.execute("SELECT n FROM totals WHERE host='mac' AND state='compiled'").fetchone()==(1,):
                            break
                except sqlite3.OperationalError:
                    pass
            elif "compile_hint" in data:
                break
            time.sleep(.05)
        else:
            pytest.fail("completion missing")
        if hint_locked:
            assert "compile_hint" not in data and not other.ledger.snapshot()(*key)
        else:
            assert data["compile_hint"]==dict(state="compiled",error_line=None,
                advisory=True,certification=False,target_checked=False)
        assert packets==["probe","job"]
        assert DispatchLog.for_path(source).seen(key)
        assert "compile_hint" not in other.observe(IDS[1],"read_artifact",{},r)
        assert "compile_hint" not in other.observe(IDS[0],"read_artifact",{},dict(r,content_hash="changed"))
        other.observe(IDS[0],"commit_result",args,r)
        assert not other.take()
        assert BODY.encode() not in other.ledger.path.read_bytes()
        config.unlink()
        assert "compile_hint" not in call(hub,"read_artifact",dict(artifact_id=key[1]))
        assert InlineHints.connect(source) is None
        return 7
    assert operator.run_with_inline(hub.db,public,lambda:False,existing_worker)==7


def test_stale_grants_and_unknown_delivery(tmp_path):
    ledger=DispatchLog(tmp_path)
    mail=InlineHints(ledger,IDS)
    mail.switch.touch()
    mail.reset()
    args=dict(kind="lean_proof",content=BODY)
    actor=IDS[0]
    receipt=dict(actor_id=actor,artifact_id="a",content_hash=hashlib.sha256(BODY.encode()).hexdigest())
    for bad in [dict(args,upload_id="x"),dict(args,content="tampered"),dict(args,advisory_ok=True)]:
        mail.observe(actor,"commit_result",bad,receipt)
    assert not mail.take()
    mail.observe(actor,"commit_result",args,receipt)
    mail.reset()
    assert not mail.take()
    mail.observe(actor,"commit_result",args,receipt)
    with ledger.open() as db, db:
        db.execute("UPDATE hints SET expires=0")
    assert not mail.take()
    key=actor,"a"
    assert ledger.reserve(key)
    ledger.finish(key,"unconfirmed")
    mail.reset()
    mail.observe(actor,"commit_result",args,receipt)
    assert not mail.take() and ledger.snapshot()(*key)

def test_drain_other_host_when_receipt_write_fails():
    import threading
    from test_dual_compute import Fake, draft, Pool
    from dual_compute import Advice
    first,second=draft(),draft(BODY+" ")
    mac,win=Fake("mac"),Fake("windows")
    mac.from_tail=True
    both=threading.Barrier(2,timeout=3)
    failed=threading.Event()
    def run(host,state):
        def execute(ds):
            both.wait()
            if host=='mac':
                assert failed.wait(3)
            return [Advice(host,state)]
        return execute
    mac.run=run("mac","unconfirmed")
    win.run=run("windows","compiled")
    pool=Pool([win,mac])
    results={}
    def record(d,r):
        results[d.digest]=r.state
        if r.host=="windows":
            failed.set()
            raise sqlite3.OperationalError("locked")
    with pytest.raises(sqlite3.OperationalError):
        pool.run([first,second],completed=record)
    assert list(results)==[first.digest,second.digest]
    assert results=={first.digest:"compiled",second.digest:"unconfirmed"}
    assert mac in pool.disabled


def test_windows_drain_after_claim_and_no_ssh_for_singleton():
    import io
    from types import SimpleNamespace
    from test_dual_compute import Pool, Mac, draft
    from dual_compute import Windows
    w=Windows.__new__(Windows)
    w.proc=SimpleNamespace(stdin=io.BytesIO(),kill=lambda:None)
    w.capacity=lambda *a,**kw:1
    packets=[]
    d=draft()
    mac=Mac(packets.append,[d.digest])
    checks=iter([True,False])
    result=Pool([mac,w],guard=lambda:next(checks)).run([d])
    assert result[0].state=="not_sent"
    assert not w.proc.stdin.getvalue() and not packets


def test_declined_probe_does_not_spin():
    from test_dual_compute import Fake, draft, Pool
    host=Fake("mac")
    probes=[]
    def refuse(ds):
        probes.append(1)
        raise peer.client.BeforeTransfer("revoked",hold=False)
    host.capacity=refuse
    assert Pool([host]).run([draft()],seconds=.22)[0].state=="deferred"
    assert probes==[1]
