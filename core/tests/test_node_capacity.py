"""Isolated advisory scheduler regressions. Hardware readings are synthetic."""
import base64
import hashlib
import json
import time

import pytest
from test_node_precheck import hub, peer, request, outcome, BODY, SIG, IDS, DIGEST, run
from math_hub import prechecks


@pytest.fixture
def pool(peer):
    import node_pool
    return node_pool


def sample(**kw):
    return dict(dict(temp=60,ac=1,fans=[5900,5480],minimum=[2160,2000],
                     turbo=False,throttle=0,memory=14300), **kw)


def reply(msg):
    if "probe" in msg:
        return dict(ready=msg["batch"],hashes=msg["probe"],after=msg["after"],
                    slots=16,sample=sample())
    values=[]
    for j in msg["jobs"]:
        p=j["packet"]
        assert set(p)=={"source","request"}
        assert hashlib.sha256(base64.b64decode(p["source"])).hexdigest()==p["request"]["sha256"]
        values.append(dict(attempt=1,result=dict(request=p["request"],compiled=True,line=0,peak=61)))
    return dict(results=values,mib=120,tasks=12,sample=sample(temp=61))


def controller(pool,hub,send=reply,**kw):
    return pool.Pool(hub.db,lambda:{(IDS[0],DIGEST)},send,lambda:False,**kw)


def test_signed_off_actor_and_hash_both_required(pool,hub,tmp_path):
    uid,_=request(hub)
    path=tmp_path/"allow"
    path.write_text(IDS[1]+" "+DIGEST)
    peer=controller(pool,hub)
    peer.approved=lambda:pool.grants(path)
    assert peer.step()=="idle"
    path.write_text(IDS[0]+" "+DIGEST)
    assert peer.step()=="advisory"
    assert outcome(hub,uid)["diagnostics"]["target_checked"] is False
    path.write_text(DIGEST)
    with pytest.raises(ValueError):pool.grants(path)


def test_revoked_in_flight_and_probe_race(hub,pool):
    uid,_=request(hub)
    p=controller(pool,hub)
    def revoke(msg):
        assert "probe" in msg
        p.approved=lambda:set()
        return reply(msg)
    p.send=revoke
    assert p.step()=="queued"
    assert outcome(hub,uid)["diagnostics"]["local_only"]
    assert prechecks.process_next(hub.db,lambda *a:run())["state"]=="CHECK_COMPLETED"


def test_claimed_on_windows_before_probe_returns(hub,pool):
    uid,_=request(hub)
    def race(msg):
        assert "jobs" not in msg
        assert prechecks.process_next(hub.db,lambda *a:run())["precheck_id"]==uid
        return reply(msg)
    assert controller(pool,hub,race).step()=="idle"
    assert outcome(hub,uid)["state"]=="CHECK_COMPLETED"


def test_growth_requires_measured_capacity_and_real_backlog(pool):
    budget=pool.Budget()
    info=dict(slots=16,sample=sample())
    for n in [1,2,4,8,12,16]:
        assert budget.select([DIGEST]*16,info)==n
        budget.observe([DIGEST]*n,dict(mib=n*100,tasks=10*n,sample=sample()))
    assert budget.select([DIGEST],info)==1
    assert budget.select([DIGEST]*16,info|{"slots":1})==1
    assert budget.select(list(range(16)),info)==2
    assert budget.select([DIGEST],info|{"sample":sample(memory=2560)})==0
    budget.observe([DIGEST]*16,dict(mib=8400,tasks=311,sample=sample(temp=80)))
    assert budget.width==8


def test_mixed_peak_is_not_counted_once_per_known_item(pool):
    b=pool.Budget()
    keys=list(range(16))
    for i in range(0,16,2):
        b.observe(keys[i:i+2],dict(mib=320,tasks=19,sample=sample()))
    for width in [4,8,12]:
        b.observe(keys[:width],dict(mib=160*width,tasks=9*width+1,sample=sample()))
    assert b.select(keys,dict(slots=16,sample=sample()))==15  # 300 / 19
    assert b.cost[0]==(512,19)
    b.observe(keys[:2],dict(mib=1800,tasks=30,sample=sample()))
    assert b.cost[0]==(1800,19)
    b.observe(keys[:2],dict(mib=500,tasks=90,sample=sample()))
    assert b.cost[0]==(1800,90)
    b.observe([0,"new"],dict(mib=1200,tasks=28,sample=sample()))
    assert b.cost["new"]==(1200,28) and b.cost[0]==(1800,90)


def test_irregular_cost_is_conservative(pool):
    b=pool.Budget()
    b.observe(["x","y"],dict(mib=950,tasks=18,sample=sample()))
    assert b.cost["x"]==b.cost["y"]==(950,18)
    b.observe(["x"],dict(mib=600,tasks=9,sample=sample()))
    assert b.cost["x"]==(600,16)
    b.observe(["x","z"],dict(mib=9000,tasks=330,sample=sample()))
    assert b.select(["x","z"],dict(slots=16,sample=sample()))>=1


def pair(hub,pool,send):
    a,_=request(hub)
    text="theorem sum_zero (n : Nat) : n + 0 = n := rfl"
    b,_=request(hub,body=text,target="sum_zero",formal=text.split(" :=")[0])
    p=controller(pool,hub,send)
    p.budget.width=2
    p.approved=lambda:{(IDS[0],h) for h in [DIGEST,hashlib.sha256(text.encode()).hexdigest()]}
    return p,a,b


def test_peer_missing_one_digest_keeps_approved_sibling(hub,pool):
    import node_capacity as cap
    sent = []
    def send(msg):
        ans = reply(msg)
        if "probe" in msg:
            ans["hashes"], _ = cap.probe(msg,{DIGEST})
        else:
            sent.extend(j["packet"]["request"]["sha256"] for j in msg["jobs"])
        return ans
    p,a,b = pair(hub,pool,send)
    assert p.step()=="advisory" and sent==[DIGEST]
    assert outcome(hub,a)["state"]=="ADVISORY"
    assert outcome(hub,b)["diagnostics"]=={"local_only":True}
    assert p.step()=="idle"
    assert prechecks.process_next(hub.db,lambda *a:run())["precheck_id"]==b


def test_peer_declines_all_without_sending_or_stopping(hub,pool):
    uid,_ = request(hub)
    def send(msg):
        assert "probe" in msg
        return reply(msg) | {"hashes":[]}
    p=controller(pool,hub,send)
    assert p.step()=="local" and p.step()=="idle"
    assert outcome(hub,uid)["diagnostics"]=={"local_only":True}
    with pytest.raises(ValueError):
        pool.probe(send,[DIGEST])  # The public catalog still requires an exact match.


@pytest.mark.parametrize("bad", [["a"*64], [DIGEST], [None], ["b"*64,DIGEST], {}])
def test_peer_cannot_expand_reorder_or_split_duplicates(pool,bad):
    with pytest.raises(ValueError):
        pool.probe(lambda m:reply(m) | {"hashes":bad},[DIGEST,DIGEST,"b"*64],partial=True)


def test_per_job_timeout_no_duplicate_and_no_lost_sibling(hub,pool):
    def send(msg):
        ans=reply(msg)
        if "jobs" in msg:
            assert len(msg["jobs"])==2
            ans["results"][1]=dict(attempt=1,timeout=msg["jobs"][1]["packet"]["request"])
        return ans
    p,a,b=pair(hub,pool,send)
    assert p.step()=="advisory"
    assert outcome(hub,a)["state"]=="ADVISORY"
    assert outcome(hub,b)["diagnostics"]==dict(attempt=2,local_only=True,reason="compile_timeout")
    assert p.step()=="idle"
    assert prechecks.process_next(hub.db,lambda *a:run())["precheck_id"]==b


@pytest.mark.parametrize("fault",["attempt","job","duplicate","extra","partial","thermal","metrics"])
def test_invalid_batch_never_promotes_partial_results(hub,pool,fault):
    def send(msg):
        ans=reply(msg)
        if "jobs" in msg:
            r=ans["results"]
            if fault=="attempt":r[1]["attempt"]=2
            if fault=="job":r[0]["result"]["request"]["job"]="a"*32
            if fault=="duplicate":r[1]=r[0]
            if fault=="partial":r.pop()
            if fault=="extra":r[0]["result"]["stderr"]="ignored"
            if fault=="thermal":ans["sample"]["temp"]=85
            if fault=="metrics":ans["tasks"]=True
        return ans
    p,a,b=pair(hub,pool,send)
    assert p.step()=="interrupted"
    assert all(outcome(hub,x)["state"]=="INTERRUPTED" for x in (a,b))
    assert p.step()=="idle"


def test_confirmed_expiry_after_extended_disconnect(hub,pool,monkeypatch):
    uid,_=request(hub)
    bodies=[];checks=[]
    class Clock:
        now=1000
        def time(self):return self.now
        def monotonic(self):return self.now
        def sleep(self,n):self.now+=n
    clock=Clock()
    monkeypatch.setattr(pool,"time",clock)
    def wire(msg):
        if "jobs" in msg:
            bodies.append(msg)
            raise ConnectionError
        if msg["after"]:
            checks.append(clock.time())
            if len(checks)<4:raise ConnectionError
        return reply(msg)
    p=controller(pool,hub,wire)
    assert p.step()=="queued"
    assert checks==[1080,1095,1125,1185] and len(bodies)==1
    assert outcome(hub,uid)["diagnostics"]==dict(attempt=2,local_only=True)
    assert p.step()=="idle"


def test_offline_then_recovery_and_readonly_status(hub,pool,tmp_path,monkeypatch):
    uid,_=request(hub)
    def offline(m):raise ConnectionError
    p=controller(pool,hub,offline,status=tmp_path)
    assert p.step()=="offline"
    assert outcome(hub,uid)["diagnostics"]["local_only"]
    p.publish("offline")
    path=tmp_path/"trial-status.json"
    assert json.loads(path.read_text())["running"] is None
    assert prechecks.process_next(hub.db,lambda *a:run())["state"]=="CHECK_COMPLETED"
    p.send=reply
    other,_=request(hub,formal="theorem sample : True")
    assert p.step()=="advisory"
    p.publish("advisory",0)
    data=json.loads(path.read_text())
    assert data["completed_5m"]==1 and data["failed_5m"]==0
    assert data["schema_version"]==1 and data["running"]==0
    assert not any(v in path.read_text() for v in [IDS[0],DIGEST,BODY,uid,other])


def test_local_safety(peer,monkeypatch):
    import node_capacity as cap
    monkeypatch.setattr(cap.os,"sched_getaffinity",lambda _:range(16),raising=False)
    base=sample()
    assert cap.capacity(base,True)==16
    assert cap.capacity(base,False)==1
    assert cap.capacity(sample(temp=81),True)==0
    assert cap.capacity(sample(memory=2500),True)==0
    monkeypatch.setattr(cap,"cooled",lambda s:True)
    for kwargs in [dict(ac=0),dict(fans=[0,0]),dict(throttle=1),dict(temp=85),
                   dict(memory=2560),dict(turbo=True)]:
        assert not cap.healthy(sample(**kwargs),base,True)


def test_command_never_selects_high_load(pool,peer):
    import node_capacity as cap
    req=dict(job="c"*32,expires=int(time.time())+73,profile=cap.PROFILE,sha256=DIGEST)
    j=dict(attempt=1,packet=dict(request=req,source=base64.b64encode(BODY.encode()).decode()))
    payload=dict(batch=cap.PROFILE,jobs=[j],throttle=0)
    assert cap.parse(payload,{DIGEST})==[j]
    for wrong in [payload|{"jobs":[j,j]},payload|{"jobs":[j]*17},payload|{"quota":1600},
                  payload|{"jobs":[j|{"attempt":True}]}]:
        with pytest.raises(ValueError):cap.parse(wrong,{DIGEST})
    with pytest.raises(ValueError):cap.parse(payload,set())


def test_only_timeout_is_local_not_success(hub,pool):
    uid,_=request(hub)
    def send(msg):
        if "probe" in msg:return reply(msg)
        return dict(results=[dict(attempt=1,timeout=msg["jobs"][0]["packet"]["request"])],
                    mib=120,tasks=10,sample=sample())
    controller1=controller(pool,hub,send)
    assert controller1.step()=="queued"
    assert outcome(hub,uid)["state"]=="QUEUED"
    assert outcome(hub,uid)["diagnostics"]["local_only"]
    assert controller1.step()=="idle"
    assert prechecks.process_next(hub.db,lambda *a:run())["precheck_id"]==uid


def test_race_preserves_unclaimed_sibling(hub,pool):
    def wire(msg):
        if "probe" in msg:
            assert prechecks.process_next(hub.db,lambda *a:run())["precheck_id"]==a
        else:
            assert len(msg["jobs"])==1
            assert msg["jobs"][0]["packet"]["request"]["sha256"]!=DIGEST
        return reply(msg)
    p,a,b=pair(hub,pool,wire)
    assert p.step()=="advisory"
    assert outcome(hub,a)["state"]=="CHECK_COMPLETED"
    assert outcome(hub,b)["state"]=="ADVISORY"


def test_start_offline_reconnect_and_drain(hub,pool,tmp_path,monkeypatch):
    uid,_=request(hub)
    class Clock:
        now=time.time()
        def time(self):return self.now
        def monotonic(self):return self.now
        def sleep(self,n):self.now+=n
    clock=Clock()
    monkeypatch.setattr(pool,"time",clock)
    checks=[]
    bodies=[]
    def send(msg):
        if "probe" in msg:
            if not msg["probe"]:
                checks.append(clock.now)
                if len(checks)<4:raise ConnectionError
        else:bodies.append(msg)
        return reply(msg)
    p=controller(pool,hub,send,status=tmp_path)
    p.stop=lambda:bool(bodies) or len(checks)>5
    assert p.run()==0
    assert [b-a for a,b in zip(checks,checks[1:])]==[15,30,60]
    assert outcome(hub,uid)["state"]=="ADVISORY" and len(bodies)==1
    assert json.loads((tmp_path/"trial-status.json").read_text())["state"]=="drained"


@pytest.mark.parametrize("mode",["normal","busy","timeout","no_location","partial","bad_pin","offline"])
def test_public_adaptive_accounting(pool,tmp_path,mode):
    import threading
    import node_dispatch as jobs
    batch=tmp_path/"batch"
    digest=next(iter(jobs.inputs()))
    batch.write_text(json.dumps([digest]*6))
    gate=threading.Event()
    groups=[]
    def local(h):
        assert h==digest and gate.wait(timeout=4)
        return True
    def send(msg):
        if mode in ("bad_pin","offline"):
            gate.set()
            if mode=="bad_pin":raise ValueError
            raise ConnectionError
        ans=reply(msg)
        if "jobs" in msg:
            groups.append(len(msg["jobs"]))
            if len(groups)==2 or mode!="normal":gate.set()
            if mode=="busy":return {"busy":True}
            if mode=="timeout":
                ans["results"][0]=dict(attempt=1,timeout=msg["jobs"][0]["packet"]["request"])
            if mode=="no_location":ans["results"][0]["result"].update(compiled=False,line=None)
            if mode=="partial":ans["results"].clear()
        return ans
    result=jobs.dispatch(batch,local,send,capacity=True,min_backlog=1,status=tmp_path)
    assert result["local"]+result["remote"]+result["unconfirmed"]==6
    assert result["unconfirmed"]==int(mode=="partial")
    assert not result["failed"]
    assert result["disconnects"]==int(mode=="offline")
    if mode=="normal":assert groups[:2]==[1,2]
    if mode in ("bad_pin","offline","busy"):assert result["local"]==6
    rows=[json.loads(v) for v in (tmp_path/"batch.journal").read_text().splitlines()]
    successes=[r["job"] for r in rows if r["event"]=="finish" and r["ok"]]
    assert len(successes)==len(set(successes))==6-result["unconfirmed"]
    if mode in ("busy","timeout","no_location"):
        assert any(r["event"]=="start" and r["slot"]=="local" and r["attempt"]==2 for r in rows)
    assert digest not in (tmp_path/"trial-status.json").read_text()


def test_silent_ssh_banner_recovers_but_pin_or_auth_never_retry(pool):
    silent=b"Connection timed out during banner exchange\r\nConnection to 127.0.0.1 port 999 timed out\r\n"
    with pytest.raises(ConnectionError):pool.client.check_exit(255,silent)
    for msg in (b"Host key verification failed.\n",b"Permission denied (publickey).\n"):
        with pytest.raises(ValueError):pool.client.check_exit(255,msg+silent)
    with pytest.raises(ValueError):pool.client.check_exit(1,silent)


def test_previous_client_cannot_send_by_digest_alone(peer,hub):
    uid,_=request(hub)
    def refuse(_):pytest.fail("not approved")
    assert peer.step(hub.db,{DIGEST},refuse) is None
    assert peer.step(hub.db,{(IDS[1],DIGEST)},refuse) is None
    assert outcome(hub,uid)["state"]=="QUEUED"


def test_entry_temperature_rechecked_before_first_child(pool,monkeypatch):
    import node_capacity as cap
    monkeypatch.setattr(cap.os,"sched_getaffinity",lambda _:range(16),raising=False)
    monkeypatch.setattr(cap,"parse",lambda *a:list(range(16)))
    monkeypatch.setattr(cap,"cooled",lambda _:True)
    monkeypatch.setattr(cap.guard,"sensors",lambda:sample(temp=82))
    assert cap.run_unit([sample(temp=78),{},True],{},None,None)=={"busy":True}


def test_reaper_takes_precedence_without_preventing_reconnect(hub,pool,monkeypatch):
    uid,_=request(hub)
    class Clock:
        now=time.time()
        def time(self):return self.now
        def monotonic(self):return self.now
        def sleep(self,n):self.now+=n
    clock=Clock()
    monkeypatch.setattr(pool,"time",clock)
    monkeypatch.setattr(prechecks,"time",clock,raising=False)
    sent=[]
    def wire(msg):
        if "jobs" in msg:
            sent.append(msg)
            raise ConnectionError
        if msg["after"] and clock.time()<msg["after"]+600:raise ConnectionError
        if msg["after"]:
            # Same stale-row fence as the independent Windows runner.
            with hub.db.write_tx() as db:
                db.execute("UPDATE lean_prechecks SET state='INTERRUPTED',finished_at=? "
                           "WHERE state='RUNNING' AND started_at<?",(clock.time(),clock.time()-600))
        return reply(msg)
    p=controller(pool,hub,wire)
    assert p.step()=="reconciled"
    assert len(sent)==1 and outcome(hub,uid)["state"]=="INTERRUPTED"
    p.send=reply
    second,_=request(hub,formal="theorem sample : True")
    assert p.step()=="advisory" and outcome(hub,second)["state"]=="ADVISORY"
    assert outcome(hub,uid)["state"]=="INTERRUPTED"


def test_cooling_ramp_suspends_probe_without_claiming_a_job(pool,tmp_path,monkeypatch):
    import node_capacity as cap
    from contextlib import nullcontext
    (tmp_path/"0").mkdir()
    (tmp_path/"0/Mathlib.olean").touch()
    ramp=tmp_path/"ramping"
    ramp.touch()
    monkeypatch.setattr(cap,"RAMP",ramp)
    monkeypatch.setattr(cap,"qualified",lambda s:None)
    monkeypatch.setattr(cap.guard,"sensors",lambda:sample())
    monkeypatch.setattr(cap.guard,"_permit",lambda _:nullcontext())
    monkeypatch.setattr(cap.guard,"check_idle",lambda:None)
    monkeypatch.setattr(cap.os,"sched_getaffinity",lambda _:range(16),raising=False)
    monkeypatch.setattr(cap,"cooled",lambda _:pytest.fail("ramp in progress"))
    packet=dict(batch=cap.PROFILE,probe=[])
    assert cap.serve(packet,None,tmp_path,None,set())["slots"]==0
    ramp.unlink()
    monkeypatch.setattr(cap,"cooled",lambda _:True)
    # This Windows simulation has no /proc/stat. Model fully idle cores.
    import io
    stats=iter("".join(f"cpu{i} 100 0 0 {idle} 0 0 0 0\n" for i in range(16)) for idle in (50,150))
    monkeypatch.setattr(cap,"open",lambda *args,**kwargs:io.StringIO(next(stats)),raising=False)
    assert cap.serve(packet,None,tmp_path,None,set())["slots"]==16


def test_thermal_restore_failure_requests_max_cooling_and_disables_turbo(pool,tmp_path,monkeypatch):
    import node_thermal_trial as control
    class Switch:
        def write_text(self,value):raise OSError("failed to disengage")
        def read_text(self):return "Y"
    monkeypatch.setattr(control,"TURBO",tmp_path/"turbo")
    monkeypatch.setattr(control,"ROOT",tmp_path)
    monkeypatch.setattr(control,"withdraw",lambda:None)
    monkeypatch.setattr(control,"SWITCH",Switch())
    fans=[(tmp_path/"left",None,5500,2000),(tmp_path/"right",None,5900,2100)]
    monkeypatch.setattr(control,"fans",lambda:fans)
    monkeypatch.setattr(control,"released",lambda pair:True)
    with pytest.raises(OSError):control.restore()
    assert control.read(control.TURBO)==1
    assert all(control.read(fan)==maximum for fan,_,maximum,_ in fans)
    monkeypatch.setattr(control,"SWITCH",tmp_path/"switch")
    control.SWITCH.write_text("N")
    control.restore()
    assert control.SWITCH.read_text()=="N" and control.read(control.TURBO)==0
    assert all(control.read(fan)==0 for fan,_,_,_ in fans)


def test_fault_status_never_claims_no_throttle(pool,tmp_path):
    pool.client.publish(tmp_path,"hold",100,98,sample())
    assert json.loads((tmp_path/"trial-status.json").read_text())["thermal_throttled"] is None


def test_mixed_measurement_does_not_evict_active_cost(pool):
    b=pool.Budget()
    b.cost={i:(640,20) for i in range(512)}
    b.observe([0,513],dict(mib=800,tasks=30,sample=sample()))
    assert len(b.cost)==512 and b.cost[0]==(800,30)


def test_aggregate_does_not_erase_higher_measured_peak(pool):
    b=pool.Budget()
    b.observe(["x"],dict(mib=2200,tasks=93,sample=sample()))
    b.observe(["x"]*2,dict(mib=2600,tasks=100,sample=sample()))
    assert b.cost["x"]==(2200,93)


@pytest.mark.parametrize("msg",[b"Connection closed by remote host",
                              b"Connection closed by 192.0.2.1 port 22",
                              b"Connection reset by 192.0.2.1 port 22",
                              b"Connection to 192.0.2.1 closed by remote host.",
                              b"kex_exchange_identification: Connection closed by remote host"])
def test_closed_transport_is_retryable_not_a_pin_exception(pool,msg):
    with pytest.raises(ConnectionError):pool.client.check_exit(255,msg)
    with pytest.raises(ValueError):pool.client.check_exit(255,b"Host key verification failed.\n"+msg)


def test_larger_than_expected_singletons_do_not_share_a_full_group(pool):
    budget=pool.Budget()
    info=dict(slots=16,sample=sample())
    budget.observe(["one"],dict(mib=5500,tasks=90,sample=sample()))
    assert budget.select(["one"]*2,info)==1
    assert budget.select(["one"],info|{"slots":1})==0
    budget.observe(["two"],dict(mib=100,tasks=165,sample=sample()))
    assert budget.select(["two"]*2,info)==1


def test_counter_change_between_jobs_holds_before_transfer(hub,pool):
    uid,_=request(hub)
    def wire(msg):
        assert "probe" in msg
        return reply(msg)|{"sample":sample(throttle=1)}
    p=controller(pool,hub,wire)
    p.observe_node(sample())
    assert p.step()=="hold"
    assert outcome(hub,uid)["diagnostics"]["local_only"]


def test_single_job_outside_budget_falls_back_without_blocking_queue(hub,pool):
    uid,_=request(hub)
    p=controller(pool,hub)
    p.budget.observe([DIGEST],dict(mib=9000,tasks=111,sample=sample()))
    assert p.step()=="local"
    assert outcome(hub,uid)["diagnostics"]["local_only"]
    assert p.step()=="idle"


def test_manual_high_load_needs_live_controller_and_plausible_rpm(pool,tmp_path,monkeypatch):
    import node_capacity as cap
    from types import SimpleNamespace
    switch=tmp_path/"mode"
    switch.write_text("Y")
    chip=tmp_path/"hwmon0"
    chip.mkdir()
    (chip/"name").write_text("macsmc_hwmon")
    for i,rpm in enumerate([5927,5489],1):
        for field in ("max","target"):
            (chip/f"fan{i}_{field}").write_text(str(rpm))
    monkeypatch.setattr(cap,"Path",lambda path:switch if path.endswith("fan_control") else tmp_path)
    class Active:
        last=time.time()
        owner=0
        def stat(self):return SimpleNamespace(st_uid=self.owner,st_mode=0o644,st_mtime=self.last)
        def read_text(self):return "0"
        def __truediv__(self,name):
            assert name=="active"
            return self
    token=Active()
    monkeypatch.setattr(cap,"RAMP",SimpleNamespace(parent=token))
    assert cap.cooled(sample())
    with pytest.raises(cap.guard.SafetyHold):cap.cooled(sample(minimum=[6000,2000]))
    with pytest.raises(cap.guard.SafetyHold):cap.cooled(sample(fans=[12000,5480]))
    with pytest.raises(cap.guard.SafetyHold):cap.cooled(sample(throttle=1))
    token.owner=1000
    with pytest.raises(cap.guard.SafetyHold):cap.cooled(sample())
    token.owner=0
    token.last-=6
    with pytest.raises(cap.guard.SafetyHold):cap.cooled(sample())
    switch.write_text("N")
    assert not cap.cooled(sample(turbo=True))
    with pytest.raises(cap.guard.SafetyHold):cap.cooled(sample(fans=[12000,5480]))


def test_throttle_changed_after_probe_launch_refused(pool,monkeypatch):
    import node_capacity as cap
    from contextlib import nullcontext
    monkeypatch.setattr(cap,"parse",lambda *a:[1])
    monkeypatch.setattr(cap.guard,"_permit",lambda _:nullcontext())
    monkeypatch.setattr(cap.guard,"check_idle",lambda:None)
    monkeypatch.setattr(cap.guard,"sensors",lambda:sample(throttle=1))
    monkeypatch.setattr(cap,"cooled",lambda _:pytest.fail("counter check must come first"))
    with pytest.raises(cap.guard.SafetyHold):
        cap.serve({"throttle":0},None,None,None,set())


@pytest.mark.skipif(__import__("sys").platform!="linux", reason="Linux flock")
def test_withdraw_fences_running_lease_before_restoration(pool,tmp_path,monkeypatch):
    import node_capacity as cap
    import node_thermal_trial as control
    monkeypatch.setattr(control,"ROOT",tmp_path)
    monkeypatch.setattr(cap,"RAMP",tmp_path/"ramping")
    (tmp_path/"active").write_text("0")
    ticks=iter([0,6])
    from types import SimpleNamespace
    monkeypatch.setattr(control,"time",SimpleNamespace(monotonic=lambda:next(ticks)))
    with cap.cooling_lease(True):
        with pytest.raises(RuntimeError,match="unconfirmed"):control.withdraw()
        assert not (tmp_path/"active").exists()
        assert (tmp_path/"draining").exists()
        with pytest.raises(OSError):
            with cap.cooling_lease(True):pytest.fail("withdrawn lease")
    monkeypatch.setattr(control,"time",time)
    control.withdraw()
    assert not (tmp_path/"draining").exists()


def test_mixed_budget_keeps_actual_singleton_peaks(pool):
    b=pool.Budget()
    b.observe(["heavy"],dict(mib=5600,tasks=180,sample=sample()))
    b.observe(["heavy"],dict(mib=200,tasks=10,sample=sample()))
    assert b.cost["heavy"]==(5600,180)
    assert b.select(["heavy"]*2,dict(slots=16,sample=sample()))==1


def test_memory_limited_peer_does_not_block_head(hub,pool):
    uid,_=request(hub)
    def send(msg):
        assert "probe" in msg
        return reply(msg)|{"sample":sample(memory=6000)}
    p=controller(pool,hub,send)
    assert p.step()=="local" and p.step()=="idle"
    assert outcome(hub,uid)["diagnostics"]=={"local_only":True}


def test_no_diagnostic_requeues_only_the_affected_item(hub,pool):
    def send(msg):
        ans=reply(msg)
        if "jobs" in msg:
            ans["results"][1]["result"].update(compiled=False,line=None)
        return ans
    p,a,b=pair(hub,pool,send)
    assert p.step()=="advisory"
    assert outcome(hub,a)["state"]=="ADVISORY"
    assert outcome(hub,b)["diagnostics"]==dict(local_only=True,attempt=2,reason="diagnostic_unavailable")
    assert p.step()=="idle"


def test_swap_policy_fails_closed_before_ingress(pool,monkeypatch,tmp_path):
    import node_precheck as endpoint
    monkeypatch.setattr(endpoint,"HERE",tmp_path)
    monkeypatch.setattr(endpoint,"Path",lambda _ :tmp_path/"swaps")
    public=next(iter(endpoint.guard.inputs()))
    (tmp_path/"approved.sha256").write_text(DIGEST+"\n"+public)
    assert endpoint.approved_hashes()=={public}
    header="Filename Type Size Used Priority\n"
    (tmp_path/"swaps").write_text(header+"/swapfile file 2048 0 -1\n")
    assert endpoint.approved_hashes()=={public}
    (tmp_path/"public.sha256").write_text("e"*64)
    assert endpoint.approved_hashes()=={public}
    (tmp_path/"swaps").write_text(header)
    assert endpoint.approved_hashes()=={public}
    (tmp_path/"swaps").write_text("")
    assert endpoint.approved_hashes()=={public}


@pytest.mark.parametrize("clean",[True,False,None])
def test_cooling_fault_is_latched_even_at_idle(pool,tmp_path,monkeypatch,clean):
    import node_thermal_trial as control
    monkeypatch.setattr(control,"ROOT",tmp_path)
    def run():
        if clean is None:raise OSError
        return clean
    restored=[]
    def restoring():
        assert (tmp_path/"ramping").exists()
        restored.append(True)
    monkeypatch.setattr(control,"run",run)
    monkeypatch.setattr(control,"restore",restoring)
    if clean is None:
        with pytest.raises(OSError):control.supervised()
    else:control.supervised()
    assert (tmp_path/"hold").exists()==(not clean)
    assert not (tmp_path/"guarded").exists()
    assert restored==[True,True]
    assert (tmp_path/"clean").exists()==bool(clean)


def test_pending_survives_runtime_loss(pool,tmp_path,monkeypatch):
    import node_thermal_trial as control
    import node_trial as guard
    runtime=tmp_path/"run"
    runtime.mkdir()
    pending=tmp_path/"pending"
    pending.mkdir()
    monkeypatch.setattr(guard,"PENDING",pending)
    monkeypatch.setattr(guard,"COOLING",runtime)
    monkeypatch.setattr(control,"ROOT",runtime)
    monkeypatch.setattr(control,"PENDING",pending)
    monkeypatch.setattr(control,"sync_parent",lambda:None)
    control.finish()
    assert pending.exists() and guard.cooling_blocked()
    (runtime/"guarded").touch()
    assert not guard.cooling_blocked()
    (runtime/"guarded").unlink()
    runtime.rmdir()
    assert guard.cooling_blocked()
    runtime.mkdir()
    (runtime/"clean").touch()
    control.finish()
    assert not pending.exists() and not guard.cooling_blocked()


def test_unconfirmed_release_keeps_turbo_off(pool,tmp_path,monkeypatch):
    import node_thermal_trial as c
    from types import SimpleNamespace
    monkeypatch.setattr(c,"ROOT",tmp_path)
    monkeypatch.setattr(c,"SWITCH",tmp_path/"mode")
    c.SWITCH.write_text("Y")
    monkeypatch.setattr(c,"TURBO",tmp_path/"turbo")
    monkeypatch.setattr(c,"time",SimpleNamespace(sleep=lambda dt:None))
    pair=[(tmp_path/f"target{i}",tmp_path/f"rpm{i}",5900,2000) for i in (1,2)]
    for t,r,high,low in pair:
        t.write_text(str(low))
        r.write_text(str(high))
    assert c.released(pair)
    pair[1][0].write_text("5900")
    assert not c.released(pair)
    monkeypatch.setattr(c,"fans",lambda:pair)
    with pytest.raises(RuntimeError,match="readback"):c.restore()
    assert c.read(c.TURBO)==1 and all(c.read(t)==high for t,_,high,_ in pair)


@pytest.mark.parametrize("fault",["read","switch","rpm"])
def test_turbo_final_readback_fault_is_fail_closed(pool,tmp_path,monkeypatch,fault):
    import node_thermal_trial as c
    class Turbo:
        value="1"
        def write_text(self,value):self.value=value
        def read_text(self):
            if self.value=="0":
                if fault=="read":raise OSError("readback")
                if fault=="switch":c.SWITCH.write_text("Y")
            return self.value
    monkeypatch.setattr(c,"ROOT",tmp_path)
    monkeypatch.setattr(c,"TURBO",Turbo())
    monkeypatch.setattr(c,"SWITCH",tmp_path/"switch")
    c.SWITCH.write_text("N")
    pair=[(tmp_path/f"target{i}",None,5600,2000) for i in (1,2)]
    monkeypatch.setattr(c,"fans",lambda:pair)
    monkeypatch.setattr(c,"released",lambda pair:fault!="rpm" or c.TURBO.value=="1")
    with pytest.raises((OSError,RuntimeError)):c.restore()
    assert c.TURBO.value=="1" and c.SWITCH.read_text()=="Y"
    assert all(c.read(t)==high for t,_,high,_ in pair)


def test_stuck_launcher_requests_emergency_cooling(pool,tmp_path,monkeypatch):
    import node_thermal_trial as c
    def stuck():
        raise RuntimeError("stuck")
    monkeypatch.setattr(c,"withdraw",stuck)
    monkeypatch.setattr(c,"TURBO",tmp_path/"turbo")
    monkeypatch.setattr(c,"SWITCH",tmp_path/"switch")
    monkeypatch.setattr(c,"device",lambda name:tmp_path)
    for i in (1,2):(tmp_path/f"fan{i}_max").write_text("5600")
    with pytest.raises(RuntimeError,match="stuck"):c.restore()
    assert c.read(c.TURBO)==1 and c.SWITCH.read_text()=="Y"
    assert all(c.read(tmp_path/f"fan{i}_target")==5600 for i in (1,2))


def test_pinned_counter_survives_windows_restart(pool,tmp_path,monkeypatch):
    import node_capacity as cap
    monkeypatch.setattr(cap,"HERE",tmp_path)
    (tmp_path/"boot").write_text("existing")
    monkeypatch.setattr(cap,"Path",lambda s:tmp_path/"boot")
    (tmp_path/"thermal.baseline").write_text("existing 0")
    cap.qualified(sample())
    with pytest.raises(cap.guard.SafetyHold):cap.qualified(sample(throttle=1))
    (tmp_path/"boot").write_text("new")
    with pytest.raises(cap.guard.SafetyHold):cap.qualified(sample())


def test_too_late_at_group_entry_declines_without_work(pool,monkeypatch):
    import node_capacity as cap
    def late(*args):raise cap.TooLate
    monkeypatch.setattr(cap,"parse",late)
    assert cap.run_unit([sample(),{},False],set(),None,None)=={"busy":True}


def test_failed_channel_does_not_suppress_other_fan(pool,tmp_path,monkeypatch):
    import node_thermal_trial as c
    import node_trial as guard
    monkeypatch.setattr(c,"device",lambda name:tmp_path)
    (tmp_path/"fan2_max").write_text("5900")
    c.emergency(None)
    assert (tmp_path/"fan2_target").read_text()=="5900"
    for i in (1,2):
        (tmp_path/f"fan{i}_min").write_text("2000")
        (tmp_path/f"fan{i}_max").write_text("5900")
        (tmp_path/f"fan{i}_target").write_text("5800")
    assert not guard.tracking(tmp_path,[2200,5800])
    assert guard.tracking(tmp_path,[5500,5800])
    (tmp_path/"rpm").write_text("2200")
    assert not c.released([(tmp_path/f"fan{i}_target",tmp_path/"rpm",5900,2000) for i in (1,2)])


def test_automatic_slowdown_needs_corroboration(pool,tmp_path,monkeypatch):
    import node_trial as guard
    from pathlib import Path
    switch=tmp_path/"mode"
    switch.write_text("N")
    (tmp_path/"name").write_text("macsmc_hwmon")
    for i in (1,2):(tmp_path/f"fan{i}_target").write_text("2500")
    monkeypatch.setattr(guard,"Path",lambda p:switch if p.endswith("fan_control") else tmp_path)
    monkeypatch.setattr(Path,"glob",lambda self,pattern:[tmp_path/"name"])
    initial=sample(fans=[3000,3000])
    current=sample(fans=[2600,2600],temp=55)
    assert guard.safe(current,initial)
    assert not guard.safe(dict(current,temp=62),initial)
    assert not guard.safe(dict(current,fans=[1700,2600]),initial)
    switch.write_text("Y")
    assert not guard.safe(current,initial)
    switch.write_text("N")
    (tmp_path/"fan1_target").write_text("3000")
    assert not guard.safe(current,initial)


def test_dns_retry_requires_a_recognized_transient_error(pool):
    with pytest.raises(ConnectionError):
        pool.client.check_exit(255,b"ssh: Could not resolve hostname test.local: Temporary failure in name resolution")
    with pytest.raises(ValueError):
        pool.client.check_exit(255,b"Host key verification failed.")
