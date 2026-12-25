"""Real SQLite and scheduler; synthetic proof text, no service identity or SSH."""
import base64
import hashlib
from pathlib import Path
import threading
import time
from concurrent.futures import ThreadPoolExecutor



def test_successful_compile_does_not_hide_bad_expected_statement(hub,peer):
    from math_hub.verifier import LeanRunResult
    # A valid source can be paired with an invalid, independently compiled target.
    uid,args=request(hub,formal="theorem sample : MissingStatementType")
    assert peer.step(hub.db,{(IDS[0], DIGEST)},answer)=="ADVISORY"
    hint=outcome(hub,uid)
    assert hint["diagnostics"]["compiled"] and not hint["diagnostics"]["target_checked"]
    assert prechecks.request_lean_precheck(hub,**args)["state"]=="QUEUED"
    def reject(source,target,seconds,statement,**kwargs):
        assert source==BODY and statement==args["formal_statement"]
        return LeanRunResult(1,"","Expected.lean:1:1: error: unknown identifier","test")
    assert prechecks.process_next(hub.db,reject)["state"]=="CHECK_FAILED"
    assert outcome(hub,uid)["certification"] is False
    with hub.db.read_tx() as db:
        for table in ("claims","verification_jobs","verification_evidence"):
            assert db.execute("SELECT count(*) FROM "+table).fetchone()[0]==0
import pytest
from math_hub import prechecks, auto_lean, v4_migration
from math_hub.mcp_server import dispatch_tool, tool_catalog
from test_v38_scheduling import hub, as_, IDS
from test_exclusive_resources import HEAVY, candidate, pre, run


@pytest.fixture
def peer(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "tools"))
    import node_precheck_worker
    return node_precheck_worker


BODY = "theorem sample (P : Prop) (h : P) : P := h"
SIG = "theorem sample (P : Prop) (h : P) : P"
DIGEST = hashlib.sha256(BODY.encode()).hexdigest()


def request(hub, *, body=BODY, opt=True, kind="lean_proof", target="sample", formal=SIG, **kw):
    pid = hub.register_problem(title="logic", original_statement="identity", source_ref="test",
                               idempotency_key="logic", **as_(0))["problem_id"]
    aid = hub.commit_result(problem_id=pid, title="Proof", content=body, kind=kind, **as_(0))["artifact_id"]
    args = dict(artifact_id=aid, target_declaration=target, formal_statement=formal, **as_(0))
    return prechecks.request_lean_precheck(hub, advisory_ok=opt, **args, **kw)["precheck_id"], args


def outcome(hub, uid):
    return prechecks.read_lean_precheck(hub, actor_id=IDS[0], precheck_id=uid)


def answer(msg):
    if "probe" in msg:
        assert set(msg) == {"probe", "sha256"}
        return {"ready": msg["probe"], "sha256": msg["sha256"]}
    req = msg["request"]
    assert set(msg) == {"request","source"} and set(req) == {"job","expires","profile","sha256"}
    assert hashlib.sha256(base64.b64decode(msg["source"])).hexdigest() == req["sha256"]
    return dict(request=req, compiled=True, line=0, peak=68.0)


def forbidden(*args, **kwargs):
    pytest.fail("unexpected execution")


def test_api_default_off_and_existing_queue_only(hub, peer, tmp_path):
    for v4 in [False, True]:
        tools = tool_catalog(v4)
        schema = next(t["inputSchema"] for t in tools if t["name"]=="request_lean_precheck")
        assert ("advisory_ok" in schema["properties"]) == v4
        assert "advisory_ok" not in schema["required"]
    uid,_ = request(hub, opt=False)
    assert peer.step(hub.db,{(IDS[0], DIGEST)},forbidden) is None
    assert outcome(hub,uid)["state"]=="QUEUED"
    with pytest.raises(FileNotFoundError):
        peer.QueueDB(tmp_path/"missing.db")
    assert not (tmp_path/"missing.db").exists()
    assert prechecks.process_next(hub.db,lambda *a,**kw:run())["state"]=="CHECK_COMPLETED"


def test_untrusted_hint_never_promotes_can_upgrade_locally(hub, peer):
    uid,args=request(hub)
    db=peer.QueueDB(hub.db.db_path)
    with pytest.raises(ValueError):
        prechecks.request_lean_precheck(hub,**args)
    assert peer.step(db,{(IDS[0], DIGEST)},answer)=="ADVISORY"
    row=outcome(hub,uid)
    assert not row["certification"] and row["diagnostics"]=={
        "advisory":True,"compiled":True,"error_line":None,"target_checked":False,"certification":False}
    with pytest.raises(ValueError):
        prechecks.read_lean_precheck(hub,actor_id=IDS[1],precheck_id=uid)
    assert prechecks.request_lean_precheck(hub,**args,advisory_ok=True)["state"]=="ADVISORY"
    with db.read_tx() as c:
        assert not c.execute("SELECT 1 FROM verification_jobs").fetchone()
        assert not c.execute("SELECT 1 FROM claims").fetchone()
        assert not c.execute("PRAGMA foreign_key_check").fetchall()
    assert prechecks.request_lean_precheck(hub,**args)["state"]=="QUEUED"
    assert peer.step(db,{(IDS[0], DIGEST)},forbidden) is None
    assert prechecks.process_next(db,lambda *a,**kw:run())["state"]=="CHECK_COMPLETED"


def test_formal_intake_untouched(hub,peer):
    v4_migration.migrate(hub.db)
    q=candidate(hub,0)
    auto_lean.Intake(hub).poll()
    assert peer.step(hub.db,{(IDS[0], hashlib.sha256(b"theorem t : True := trivial").hexdigest())},forbidden) is None
    assert prechecks.process_next(hub.db,lambda *a,**kw:run())["state"]=="CHECK_COMPLETED"
    auto_lean.Intake(hub).poll()
    with hub.db.read_tx() as c:
        assert c.execute("select count(*) from verification_jobs where artifact_id=?",(q["artifact_id"],)).fetchone()[0]==1


@pytest.mark.parametrize("mode",["attached","not_approved","wrong_owner","not_lean","digest_changed","exclusive"])
def test_reject_ineligible(hub,peer,mode):
    if mode=="attached":
        q=candidate(hub,0)
        initial = prechecks.request_lean_precheck(hub,**pre(q),advisory_ok=True)
        assert prechecks.request_lean_precheck(hub,**pre(q)) == initial
        with hub.db.read_tx() as c:
            approved={c.execute("select artifact_hash from lean_prechecks").fetchone()[0]}
    else:
        uid,_=request(hub,kind="note" if mode=="not_lean" else "lean_proof")
        if mode=="exclusive":
            another=candidate(hub,1,1)
            assert prechecks.request_lean_precheck(hub,**pre(another),**HEAVY)["resource_request"] == HEAVY
        approved=set() if mode=="not_approved" else {(IDS[0], DIGEST)}
        with hub.db.write_tx() as c:
            if mode=="wrong_owner":c.execute("update artifacts set actor_id=?",(IDS[1],))
            if mode=="digest_changed":c.execute("update artifacts set content_hash='changed'")
    assert peer.step(hub.db,approved,forbidden) is None


@pytest.mark.parametrize("kw", [{"opt":"true"},{"opt":1},{"opt":True,**HEAVY}])
def test_opt_in_strict(hub,peer,kw):
    with pytest.raises(ValueError):request(hub,**kw)


@pytest.mark.parametrize("body",["#eval IO.println 1\n"+BODY, BODY+" --\naxiom bad : False",
                                "import HubDep_"+"a"*64+"\n"+BODY,"x"*262145],
                         ids=["eval","axiom","dependency","oversize"])
def test_policy_before_transmission(hub,peer,body):
    uid,_=request(hub,body=body)
    if len(body.encode()) > peer.MAX_BYTES:
        assert outcome(hub,uid)["diagnostics"] == {}
        assert peer.step(hub.db,{(IDS[0], hashlib.sha256(body.encode()).hexdigest())},forbidden) is None
        return
    assert peer.step(hub.db,{(IDS[0], hashlib.sha256(body.encode()).hexdigest())},forbidden)=="QUEUED"
    assert peer.step(hub.db,{(IDS[0], DIGEST)},forbidden) is None
    assert outcome(hub,uid)["diagnostics"]=={"local_only":True}


@pytest.mark.parametrize("fault",["probe","bind","raw","nan","bad_line","type","disconnect","late","hold"])
def test_wrong_or_missing_response(hub,peer,fault):
    uid,_=request(hub)
    sent=[]
    def send(m):
        if fault=="probe":raise ConnectionError
        value=answer(m)
        if "request" in m:
            sent.append(m["request"]["job"])
            if fault=="bind":value["request"]["job"]="x"
            if fault=="raw":value["stdout"]="untrusted"
            if fault=="nan":value["peak"]=float("nan")
            if fault=="bad_line":value.update(compiled=False,line=888)
            if fault=="type":value["compiled"]=1
            if fault=="disconnect":raise ConnectionError
            if fault=="late":value["request"]["expires"]-=100
            if fault=="hold":raise peer.node_client.SafetyHold
        return value
    assert peer.step(hub.db,{(IDS[0], DIGEST)},send)==("OFFLINE" if fault=="probe" else "INTERRUPTED")
    assert peer.step(hub.db,{(IDS[0], DIGEST)},forbidden) is None
    if sent:assert len(sent)==1 and outcome(hub,uid)["diagnostics"]["outcome"]=="UNKNOWN"
    else:assert prechecks.process_next(hub.db,lambda *a,**kw:run())["state"]=="CHECK_COMPLETED"


def test_concurrent_fence_and_no_lock_during_ssh(hub,peer):
    uid,_=request(hub)
    started=threading.Event()
    release=threading.Event()
    def send(msg):
        if "request" in msg:
            started.set()
            assert release.wait(6)
        return answer(msg)
    with ThreadPoolExecutor() as pool:
        task=pool.submit(peer.step,hub.db,{(IDS[0], DIGEST)},send)
        try:
            assert started.wait(4)
            assert peer.step(hub.db,{(IDS[0], DIGEST)},forbidden) is None
            assert prechecks.process_next(hub.db,forbidden) is None
            with hub.db.write_tx() as c:
                c.execute("update lean_prechecks set started_at=started_at+1 where precheck_id=?",(uid,))
        finally:release.set()
        assert task.result()=="STALE"
    assert outcome(hub,uid)["state"]=="RUNNING"


def test_other_math_and_user_stop(hub,peer):
    b="theorem sum_zero (n : Nat) : n + 0 = n := rfl"
    uid,_=request(hub,body=b,target="sum_zero",formal=b.split(" :=")[0])
    allowed={(IDS[0], hashlib.sha256(b.encode()).hexdigest())}
    assert peer.step(hub.db,allowed,forbidden,lambda:True) is None
    def compile_error(packet):
        r=answer(packet)
        if "request" in packet:r.update(compiled=False,line=1)
        return r
    assert peer.step(hub.db,allowed,compile_error)=="ADVISORY"
    diag=outcome(hub,uid)["diagnostics"]
    assert not diag["compiled"] and diag["error_line"]==1 and not diag["target_checked"]


def test_linux_input_contract(peer):
    import node_precheck as n
    r=dict(profile=n.PROFILE,sha256=DIGEST,expires=int(time.time())+60,job="a"*32)
    packet=dict(request=r,source=base64.b64encode(BODY.encode()).decode())
    assert n.unpack(packet,{DIGEST})==(r,BODY.encode())
    for bad in [packet|{"command":"date"},packet|{"source":"YQ=="},
                packet|{"request":r|{"expires":True}},packet|{"request":r|{"profile":"x"}}]:
        with pytest.raises(ValueError):n.unpack(bad,{DIGEST})
    with pytest.raises(ValueError):n.unpack(packet,set())
    with pytest.raises(ValueError):peer.checked_reply(answer(packet),r,time.time(),n.MAX_TIME,1)
    with pytest.raises(ValueError):peer.checked_reply(answer(packet),r,r["expires"],0,1)



@pytest.mark.parametrize("mismatch", ["no_digest", "other_digest", "rejected", "hold"])
def test_no_body_before_specific_approval(hub,peer,mismatch):
    uid,_=request(hub)
    def probe(packet):
        assert packet=={"probe":peer.PROFILE,"sha256":DIGEST}
        if mismatch=="hold":raise peer.node_client.SafetyHold
        if mismatch=="rejected":raise ValueError
        return {"ready":peer.PROFILE} if mismatch=="no_digest" else answer(packet)|{"sha256":"b"*64}
    status=peer.step(hub.db,{(IDS[0], DIGEST)},probe)
    assert status==("HOLD" if mismatch=="hold" else "QUEUED")
    assert outcome(hub,uid)["diagnostics"] == {"local_only":True}
    assert peer.step(hub.db,{(IDS[0], DIGEST)},forbidden) is None
    assert prechecks.process_next(hub.db,lambda *a,**k:run())["state"]=="CHECK_COMPLETED"


def test_probe_only_if_remaining_eligible(hub,peer):
    uid,_=request(hub)
    def probe(msg):
        assert "source" not in msg
        assert outcome(hub,uid)["state"]=="QUEUED"
        assert prechecks.process_next(hub.db,lambda *a,**k:run())["state"]=="CHECK_COMPLETED"
        return answer(msg)
    assert peer.step(hub.db,{(IDS[0], DIGEST)},probe) is None
    assert outcome(hub,uid)["state"]=="CHECK_COMPLETED"


def test_remote_slot_does_not_block_local_or_duplicate(hub,peer):
    uid,args=request(hub)
    local,_=request(hub,body=BODY+"\n",opt=False)
    def during(packet):
        if "request" in packet:
            with pytest.raises(ValueError):
                prechecks.request_lean_precheck(hub,**args)
            assert outcome(hub,uid)["state"]=="RUNNING"
            def run_local(*a,**kw):
                assert prechecks.process_next(hub.db,forbidden) is None
                return run()
            assert prechecks.process_next(hub.db,run_local)["precheck_id"]==local
            second,_=request(hub,body=BODY+"\n\n")
            assert peer.step(hub.db,{(IDS[0], hashlib.sha256((BODY+"\n\n").encode()).hexdigest())},forbidden) is None
            assert outcome(hub,second)["state"]=="QUEUED"
        return answer(packet)
    assert peer.step(hub.db,{(IDS[0], DIGEST)},during)=="ADVISORY"
    assert outcome(hub,local)["state"]=="CHECK_COMPLETED"


def test_explicit_retry_after_lost_reply(hub,peer):
    uid,args=request(hub)
    def lost(packet):
        if "request" in packet:raise ConnectionError
        return answer(packet)
    assert peer.watch(hub.db,{(IDS[0], DIGEST)},lost,lambda:False)=="INTERRUPTED"
    assert peer.step(hub.db,{(IDS[0], DIGEST)},forbidden) is None
    assert prechecks.request_lean_precheck(hub,**args,advisory_ok=True)["precheck_id"]==uid
    assert peer.step(hub.db,{(IDS[0], DIGEST)},answer)=="ADVISORY"


def test_mac_probe_requires_approval_and_preserves_hold(peer,tmp_path,monkeypatch):
    import node_precheck as n
    assert n.MAX_BYTES==prechecks.ADVISORY_MAX_BYTES
    libs=tmp_path/"libs"
    (libs/"0").mkdir(parents=True)
    (libs/"0/Mathlib.olean").touch()
    permit=tmp_path/"permit"
    permit.write_bytes(n.guard.ARMED)
    from contextlib import contextmanager
    @contextmanager
    def permission(path):
        if path.read_bytes()!=n.guard.ARMED:
            raise n.guard.SafetyHold
        yield
    monkeypatch.setattr(n.guard,"_permit",permission)
    monkeypatch.setattr(n.guard,"check_idle",lambda:None)
    monkeypatch.setattr(n.guard,"sensors",lambda:{"temp":55})
    monkeypatch.setattr(n.guard,"safe",lambda *a: True)
    msg={"probe":n.PROFILE,"sha256":DIGEST}
    with pytest.raises(ValueError):n.ready(msg,set(),libs,permit)
    assert n.ready(msg,{DIGEST},libs,permit)==answer(msg)
    assert permit.read_bytes()==n.guard.ARMED
    permit.write_bytes(b"")
    with pytest.raises(n.guard.SafetyHold):n.ready(msg,{DIGEST},libs,permit)
    assert permit.read_bytes()==b""
    (libs/"1").mkdir()
    assert "/packages/0:/packages/1:/lean/lib/lean" in n.command(tmp_path,libs)
    (libs/"3").mkdir()
    with pytest.raises(ValueError):n.command(tmp_path,libs)


def test_operator_revocation_during_probe(hub,peer,tmp_path):
    uid,_=request(hub)
    path=tmp_path/"allow"
    path.write_text(IDS[0]+" "+DIGEST,encoding="ascii")
    def revoke(msg):
        assert msg == {"probe":peer.PROFILE,"sha256":DIGEST}
        path.write_text("a"*64,encoding="ascii")
        return answer(msg)
    assert peer.step(hub.db,lambda:peer.approved_file(path),revoke)=="QUEUED"
    assert outcome(hub,uid)["diagnostics"]=={"local_only":True}
    assert prechecks.process_next(hub.db,lambda *a,**kw:run())["state"]=="CHECK_COMPLETED"


def test_byte_bound_is_inclusive(peer):
    import node_precheck as n
    raw=BODY.encode().ljust(n.MAX_BYTES,b" ")
    for data in (raw, raw+b" "):
        digest=hashlib.sha256(data).hexdigest()
        req=dict(profile=n.PROFILE,sha256=digest,expires=int(time.time())+60,job="a"*32)
        packet=dict(request=req,source=base64.b64encode(data).decode())
        if data==raw:
            assert n.unpack(packet,{digest})==(req,raw)
        else:
            with pytest.raises(ValueError):n.unpack(packet,{digest})


def test_mcp_v4_only_and_cannot_borrow_identity(hub,peer):
    pid=hub.register_problem(title="guard",original_statement="identity",source_ref="test",
                             idempotency_key="identity",**as_(0))["problem_id"]
    aid=hub.commit_result(problem_id=pid,kind="lean_proof",title="draft",content=BODY,**as_(0))["artifact_id"]
    args=dict(artifact_id=aid,target_declaration="sample",formal_statement=SIG,advisory_ok=True)
    def submit(i):
        return dispatch_tool(hub,"request_lean_precheck",args,auth_token=IDS[i],**as_(i))
    with pytest.raises(TypeError,match="Unexpected tool arguments"):submit(0)
    v4_migration.migrate(hub.db)
    with pytest.raises(ValueError,match="own bounded"):submit(1)
    uid=submit(0)["precheck_id"]
    assert peer.step(hub.db,{(IDS[0], DIGEST)},answer)=="ADVISORY"
    row=dispatch_tool(hub,"read_lean_precheck",{"precheck_id":uid},auth_token=IDS[0],**as_(0))
    assert row["state"]=="ADVISORY" and not row["certification"]
