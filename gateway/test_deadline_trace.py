"""Exercise the real pool class with an intentionally stalled close."""
from pathlib import Path
import subprocess

import pytest
from textwrap import dedent


def pool_source(root, server):
    # Keep deterministic time in these fault simulations. The socket fixtures
    # exercise the real imports, startup and both family-specific launchers.
    assert "from './backend_pool.mjs'" in (root / server).read_text("utf8")
    source = (root / "backend_pool.mjs").read_text("utf8")
    return dedent(source[source.index("  class BackendPool {"):source.index("  return BackendPool;")])


@pytest.mark.parametrize("server", ["server_gpt_repaired_keyed.mjs", "server_neon_repaired_normal.mjs"])
def test_deadline_quarantines_slot_before_reply(server):
    root = Path(__file__).resolve().parent
    pool = pool_source(root, server)
    script = """
import assert from 'node:assert/strict';
import {searchBudgetExceeded} from './call_trace.mjs';
const poolLimit=1, lifecycle={backend_failed:0}, failedBackends=new Set();
const name='search_research_knowledge';
const err={isError:true,content:[{text:'{"code":"SEARCH_BUDGET_EXCEEDED"}'}]};
assert.equal(searchBudgetExceeded(name,err),true);
assert.equal(searchBudgetExceeded('commit_result',err),false);
assert.equal(searchBudgetExceeded(name,{...err,isError:false}),false);
assert.equal(searchBudgetExceeded(name,{isError:true,content:[{text:'bad json'}]}),false);
""" + pool + """
const terminalStdioFaults=new WeakSet();
for(const write of [false,true])for(const code of [-32001,-32000]){
  const failure=Object.assign(new Error(),{code});
  if(code===-32000)terminalStdioFaults.add(failure);
  const p=new BackendPool('stub');
  let finish, replies=0, closes=0, sends=0;
  const closed=new Promise(resolve=>{finish=resolve;});
  p.slots.push({client:{close:()=>{closes++;return closed;}},pipe:{run:fn=>fn()},
                idleSince:performance.now(),busy:false,dead:false});
  const phases=[];
  const action=p.run(async()=>{sends++;throw failure;},
                     null,write,t=>phases.push(t)).catch(e=>{assert.equal(e,failure);replies++;});
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(replies,write?0:1);
  assert.equal(closes,1);
  assert.equal(p.slots.length,1);
  assert.equal(p.take(),undefined);
  finish();
  await action;
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(p.slots.length,0);
  assert.equal(replies,1);
  assert.equal(sends,1);
  assert.ok(phases.indexOf('retire_started')>=0);
  assert.ok(phases.indexOf('retire_finished')>phases.indexOf('retire_started'));
}
"""
    subprocess.run(["node", "--input-type=module"], cwd=root, input=script,
                   text=True, check=True, timeout=10)

@pytest.mark.parametrize("server", ["server_gpt_repaired_keyed.mjs", "server_neon_repaired_normal.mjs"])
def test_backend_open_gate(server):
    root = Path(__file__).resolve().parent
    pool = pool_source(root, server)
    script = """
import assert from 'node:assert/strict';
const lifecycle={backend_started:0,backend_failed:0,queue_rejected:0};
const failedBackends=new Set(), terminalStdioFaults=new WeakSet();
const poolLimit=3, queueLimit=32, queueWaitMs=15000;
class PoolBusy extends Error {}
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const pipe={onFault(){},run:fn=>fn()};
const opens=[];
function openBackend(){
  return new Promise(resolve=>opens.push(()=>resolve({
    pipe,client:{close:async()=>{}},digest:'good',tools:[]
  })));
}
""" + pool + """
// A normal cold pool scales immediately. Only an observed outage gates recovery.
const p=new BackendPool('stub');
const initial=[1,2,3].map(()=>p.run(()=>42,'good'));
await tick();
assert.equal(opens.length,3);
for(const open of opens.splice(0))open();
await Promise.all(initial);
for(const slot of [...p.slots])slot.client.onclose();
await tick();
assert.equal(p.slots.length,0);
assert.ok(failedBackends.has('stub'));
const sends=[];
let releaseFirst;
const blocked=new Promise(resolve=>{releaseFirst=resolve;});
const run=(n)=>p.run(async ()=>{sends.push(n); if(n===1) await blocked;},'good',true);
const calls=[run(1),run(2),run(3),run(4)];
await tick();
assert.deepEqual([opens.length,p.waiters.length],[1,3]);
opens.shift()();
await tick();
assert.deepEqual([opens.length,p.waiters.length],[2,1]);
assert.deepEqual(sends,[1]);
releaseFirst();
await tick();
assert.deepEqual(sends,[1,4]); // fourth call reuses the healthy first slot
opens.shift()();
opens.shift()();
await Promise.all(calls);
assert.deepEqual(sends,[1,4,2,3]);
assert.equal(lifecycle.backend_started,6);

// An idle failure never acquires an unrelated pipe.
function idlePool(failures=1){
  const pool=new BackendPool('stub');
  const probes=[0,0,0],closed=[0,0,0],writes=[0,0,0];
  for(let i=0;i<3;i++) pool.slots.push({
    pipe,client:{
      ping:async()=>{probes[i]++; if(i<failures)throw {code:-32001};},
      close:async()=>{closed[i]++;}
    },idleSince:performance.now()-6000,digest:'good'
  });
  const write=i=>pool.run(async()=>{writes[i]++;},'good',true);
  return {pool,probes,closed,writes,write};
}
const single=idlePool();
const one=single.write(0);
await tick();
assert.deepEqual(single.probes,[1,0,0]);
assert.deepEqual(single.closed,[1,0,0]);
assert.deepEqual(single.writes,[0,0,0]);
assert.equal(opens.length,1);
const firstSlot=single.pool.slots[0];
await single.write(1);
assert.deepEqual(single.writes,[0,1,0]);
opens.shift()();
await one;
assert.equal(single.pool.slots[0],firstSlot);
assert.deepEqual(single.writes,[1,1,0]);

// Three expired idles may replace their three existing clients. A
// confirmed initialization failure is gated separately below.
const wave=idlePool(3);
const all=[0,1,2].map(wave.write);
await tick();
assert.deepEqual(wave.probes,[1,1,1]);
assert.deepEqual(wave.closed,[1,1,1]);
assert.deepEqual(wave.writes,[0,0,0]);
assert.deepEqual([opens.length,wave.pool.waiters.length],[3,0]);
for(const open of opens.splice(0))open();
await Promise.all(all);
assert.deepEqual(wave.writes,[1,1,1]);
assert.equal(opens.length,0);

// A late notification from the client being replaced must not kill
// the renewed connection. A failed renewal sends no application data.
{
  const p=new BackendPool('late');
  const first=p.metadata();await tick();opens.shift()();await first;
  const slot=p.slots[0],stale=slot.client;
  stale.ping=async()=>{throw {code:-32001};};
  slot.idleSince-=6000;
  const next=p.run(s=>s.client,'good',true);
  await tick();
  assert.equal(opens.length,1);
  opens.shift()();
  const renewed=await next;
  stale.onclose();
  assert.notEqual(renewed,stale);
  assert.equal(p.slots[0],slot);
  assert.equal(await p.run(s=>s.client,'good'),renewed);
}
// A failed handshake clears its reservation. Never dispatch the failed writer.
const r=new BackendPool('stub');
const failed=r.run(()=>assert.fail('mismatched catalog'),'bad',true);
await tick();
assert.equal(opens.length,1);
opens.shift()();
await assert.rejects(failed,/catalog mismatch/);
const next=r.run(()=>42,'good',false);
await tick();
assert.equal(opens.length,1);
opens.shift()();
assert.equal(await next,42);
"""
    subprocess.run(["node", "--input-type=module"], cwd=root, input=script,
                   text=True, check=True, timeout=15)


@pytest.mark.parametrize("server", ["server_gpt_repaired_keyed.mjs", "server_neon_repaired_normal.mjs"])
def test_slow_healthy_cold_start(server):
    """15 s is the queue limit, not an extension of the tool deadline."""
    root = Path(__file__).resolve().parent
    pool = pool_source(root, server)
    script = """
import assert from 'node:assert/strict';
const lifecycle={backend_started:0,backend_failed:0,queue_rejected:0};
const failedBackends=new Set(), terminalStdioFaults=new WeakSet();
const queueLimit=32,queueWaitMs=15000;
class PoolBusy extends Error {}
let now=0;
const performance={now:()=>now};
const timers=new Set();
function setTimeout(fn,ms){
  const item={fn,due:now+ms};
  timers.add(item);
  return item;
}
const clearTimeout=item=>timers.delete(item);
const wait=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const pipe={onFault(){},run:fn=>fn()};
async function drain(){
  await tick();
  while(timers.size){
    const item=[...timers].sort((a,b)=>a.due-b.due)[0];
    timers.delete(item);
    now=item.due;
    item.fn();
    await tick();
  }
}
// A failed ping must keep the original order and deadline ahead of later calls.
for(const failed of [1,2]){
  const poolLimit=3, sends=[];
  now=0;
  async function openBackend(){
    await wait(8000);
    return {pipe,client:{close:async()=>{}},digest:'good',tools:[]};
  }
""" + pool + """
  const p=new BackendPool('stub');
  p.catalog={digest:'good'};
  for(let j=0;j<poolLimit;j++) p.slots.push({
    pipe,digest:'good',idleSince:j<poolLimit-failed?0:-6000,
    client:{ping:async()=>{await wait(2000);throw {code:-32001};},close:async()=>{}}
  });
  const all=Promise.allSettled(Array.from({length:poolLimit+failed},(_,i)=>p.run(async()=>{
    sends.push([i,now]);
    await wait(i>=poolLimit-failed && i<poolLimit?1000:20000);
  },'good',true)));
  await drain();
  const rejected=(await all).filter(x=>x.status==='rejected').length;
  console.log(JSON.stringify({failed,sends,rejected}));
  assert.equal(rejected,0);
  assert.deepEqual(sends,Array.from({length:poolLimit+failed},(_,i)=>
    [i,i<poolLimit-failed?0:i<poolLimit?10000:11000]));
}
for(const name of ['all100','all500','orphan','hole','healthyFast','stuckClose']){
  const hole=name==='hole', orphan=name==='orphan', all=name.startsWith('all'), spare=!(all||orphan||hole);
  const poolLimit=all||orphan?4:3,sends=[],starts=[],pings=[];
  failedBackends.clear();
  now=0;
  const closeMs=hole?0:name==='all500'?500:name==='stuckClose'?14000:spare?0:100;
  const first=hole?0:1;
  let count=0;
  const dead=id=>id>=first && id<poolLimit && (all || id===first || !spare && id===poolLimit-1);
  async function openBackend(){
    const id=count++;
    if(id>=poolLimit){starts.push(now-6000);await wait(8000);}
    return {id,pipe,digest:'good',client:{
      ping:async()=>{pings.push([id,now-6000]);await wait(dead(id)?2000:orphan?1800:100);if(dead(id))throw {code:-32001};},
      close:async()=>{if(closeMs)await wait(closeMs);}
    }};
  }
""" + pool + """
  const p=new BackendPool('stub');
  await Promise.all(Array.from({length:poolLimit},()=>p.run(()=>0,'good')));
  now=6000;
  if(!hole)Object.assign(p.slots[0],{busy:true,verifiedAtDispatch:true,idleSince:now});
  const arrive=hole?[0,11000,11000]:orphan?[0,2200]:spare?[0]:name==='all500'?[0,2100,4100,4100]:[0,2050,4200,4200];
  const jobs=Promise.allSettled(arrive.map(async(t,i)=>{
    if(t)await wait(t);
    return p.run(async s=>{
      sends.push([i,now-6000,s.id]);
      if(dead(s.id)){await wait(60000);throw {code:-32001};}
      await wait(i?20000:hole?100:orphan?15000:8000);
    },'good',all||i===0);
  }));
  await drain();
  const outcomes=await jobs;
  const errors=outcomes.filter(x=>x.status==='rejected').map(x=>x.reason.code??x.reason.message);
  console.log(JSON.stringify({name,sends,starts,pings,errors}));
  assert.deepEqual(errors,[]);
  assert.equal(sends.length,arrive.length);
  assert.equal(new Set(sends.map(r=>r[0])).size,arrive.length);
  // Each call retains the position it received before ping. A stale
  // transport can never get the application call.
  assert.ok(sends.every(s=>!dead(s[2])));
  if(all)assert.deepEqual(sends.map(x=>x[1]),closeMs===100?[10100,12150,14300,18100]:[10500,12600,14600,18500]);
  if(hole)assert.deepEqual(sends,[[0,10000,3],[1,11000,3],[2,11000,1]]);
  if(orphan)assert.deepEqual(sends,[[1,2200,2],[0,10100,4]]);
  if(spare)assert.deepEqual(sends,[[0,10000+closeMs,3]]);
}
for(const ms of [100,1800,2000]){
  const poolLimit=2,sends=[],starts=[];
  failedBackends.clear();
  now=0;
  async function openBackend(){
    starts.push(now);await wait(8000);
    return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('stub');

  for(let i=0;i<2;i++)p.slots.push({pipe,digest:'good',idleSince:-6000,client:{
    ping:async()=>{await wait(i?ms:2000);if(!i || ms===2000)throw {code:-32001};},close:async()=>{}
  }});
  const all=Promise.allSettled([20000,6000,1000].map(async(duration,i)=>{
    if(i===2)await wait(2000);
    return p.run(async()=>{sends.push([i,now,p.slots.length]);await wait(duration);},'good',true);
  }));
  await drain();
  const outcomes=await all;
  assert.ok(outcomes.every(x=>x.status==='fulfilled'));
  assert.deepEqual(sends.map(v=>v[0]).sort(),[0,1,2]);
  assert.deepEqual(starts,ms===2000?[2000,2000]:[2000]);
  if(ms===2000)assert.deepEqual(sends,[[0,10000,2],[1,10000,2],[2,16000,2]]);
}
// A failed idle preflight can unblock an unrelated free position even
// when its own transport still needs a long time to close.
const recoveries=[];
{
  const poolLimit=2,starts=[],sends=[];
  failedBackends.clear();
  now=0;
  async function openBackend(){
    starts.push(now); await wait(8000);
    return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('prior');
  p.slots.push({pipe,digest:'good',idleSince:0,client:{close:async()=>{}}});
  const busy={pipe,digest:'good',idleSince:-6000,client:{
    ping:async()=>{await wait(2000);throw {code:-32001};},close:()=>wait(14000)}};
  p.slots.push(busy);
  await assert.rejects(p.run(()=>{throw {code:-32001};},'good',true));
  const all=Promise.allSettled([0,100].map(async(t,i)=>{
    if(t)await wait(t);
    await p.run(s=>sends.push([i,now,s===busy]),'good',true);
  }));
  await drain();
  const rejected=(await all).filter(v=>v.status==='rejected').length;
  recoveries.push({starts,sends,rejected});
}
// A new call may keep its original deadline while waiting for the
// existing cooldown timer. Never repeat the original failed call.
{
  const poolLimit=2,starts=[],sends=[];
  failedBackends.clear();
  now=0;
  async function openBackend(actor,reserveRetry){
    starts.push(now);
    if(starts.length===1){
      await wait(1000);assert.ok(reserveRetry(true));
      await wait(6000);reserveRetry(false);throw new Error('lost child');
    }
    return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('cooling');
  p.catalog={digest:'good'};
  const original={pipe,digest:'good',idleSince:0,client:{
    ping:async()=>{await wait(100);throw {code:-32000};},close:async()=>{}}};
  p.slots.push(original);
  const all=Promise.allSettled([p.run(()=>wait(1000),'good'),
    p.run(()=>sends.push('lost'),'good',true),
    wait(7100).then(()=>p.run(s=>sends.push(['first',now,s===original]),'good',true)),
    wait(7300).then(()=>p.run(s=>sends.push(['next',now,s===original]),'good',true))]);
  await drain();
  const rejected=(await all).filter(v=>v.status==='rejected').length;
  recoveries.push({starts,sends,rejected});
}
console.log(JSON.stringify({recoveries}));
assert.deepEqual(recoveries,[{starts:[2000,16000],sends:[[1,10000,false],[0,24000,true]],rejected:0},
  {starts:[0,9000,9000],sends:[['first',9000,true],['next',9000,false]],rejected:1}]);
// An older renewal can lose its permit while pinging or closing.
// Its retirement frees the pool for a later, independent request.
for(const probeAt of [0,6800]){
  const poolLimit=2,starts=[],sends=[];
  now=0;failedBackends.clear();
  async function openBackend(actor,notify){
    starts.push(now);
    if(starts.length===1){
      await wait(1000);assert.ok(notify(true));
      await wait(6000);notify(false);throw new Error('replacement failed');
    }
    await wait(8000);
    return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('retirement');
  p.catalog={digest:'good'};
  const old={pipe,digest:'good',idleSince:-6000,client:{
    ping:async()=>{await wait(2000);throw {code:-32001};},
    close:()=>wait(probeAt?500:8000)}};
  p.slots.push(old);
  const jobs=probeAt?[p.run(()=>wait(1000),'good')]:[];
  const issue=tag=>p.run(()=>sends.push([tag,now]),'good',true);
  jobs.push(probeAt?wait(probeAt).then(()=>issue('old')):issue('old'),
    issue('failed'), wait(7300).then(()=>issue('new')));
  const all=Promise.allSettled(jobs);
  await drain();
  const rejected=(await all).filter(v=>v.status==='rejected').length;
  const freedAt=probeAt?9300:10000;
  console.log(JSON.stringify({freedAt,starts,sends,rejected}));
  assert.deepEqual([starts,sends,rejected,p.waiters.length],
    [[0,freedAt],[['new',freedAt+8000]],2,0]);
}
// Owned idle renewals must not serialize a previously vacant position.
const admissionChecks=[];
for(const poolLimit of [2,3]){
  const starts=[],sends=[];
  now=0;failedBackends.clear();
  async function openBackend(){
    starts.push(now);await wait(8000);
    return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('partial');
  while(p.slots.length<poolLimit-1)p.slots.push({pipe,digest:'good',idleSince:-6000,
    client:{ping:async()=>{await wait(2000);throw {code:-32001};},close:async()=>{}}});
  const all=Promise.allSettled(Array.from({length:poolLimit+1},async(_,i)=>{
    if(i>=poolLimit-1)await wait(2100);
    await p.run(async()=>{sends.push(now);await wait(i<poolLimit-1?20000:6000);},'good',true);
  }));
  await drain();
  admissionChecks.push([starts,sends,(await all).filter(x=>x.status==='rejected').length]);
}
// A separate child may still be closing, or there may be an unused
// idle peer. Neither is a reason to lose a new in-place request.
for(const closing of [true,false]){
  const poolLimit=closing?2:3,starts=[],sends=[];
  now=0;failedBackends.clear();
  async function openBackend(actor,retry){
    starts.push(now);
    if(starts.length===1){
      await wait(1000);assert.ok(retry(true));
      await wait(closing?6000:1000);retry(false);
      if(closing)await wait(1000);
      throw new Error('failed replacement');
    }
    await wait(8000);
    return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('reset');
  p.catalog={digest:'good'};
  while(p.slots.length<poolLimit-1)p.slots.push({pipe,digest:'good',idleSince:0,client:{
    ping:async()=>{await wait(closing?100:2000);throw {code:-32000};},close:async()=>{}}});
  const jobs=p.slots.map(()=>p.run(()=>wait(closing?1000:5000),'good'));
  jobs.push(p.run(()=>sends.push('lost'),'good',true),
    wait(closing?7100:11000).then(()=>p.run(()=>sends.push(now),'good',true)));
  const all=Promise.allSettled(jobs);
  await drain();
  admissionChecks.push([starts,sends,(await all).filter(x=>x.status==='rejected').length]);
}
// A child whose startup has already failed still holds its position
// during close, but no longer counts as a pending initialization.
for(const poolLimit of [2,3]){
  const starts=[],sends=[];
  now=0;failedBackends.clear();
  async function openBackend(actor,notify){
    starts.push(now);
    if(starts.length===1){
      await wait(poolLimit===2?6000:1000);
      assert.equal(notify(false),false);
      await wait(14000);
      throw new Error('catalog failed');
    }
    await wait(8000);
    return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('teardown');
  const old={pipe,digest:'good',idleSince:-6000,client:{
    ping:async()=>{await wait(2000);throw {code:-32001};},close:async()=>{}}};
  p.slots.push(old);
  const arrival=poolLimit===2?[0,6100,6200]:[500,0,1600];
  if(poolLimit===2)old.busy=true;
  const all=Promise.allSettled(arrival.map(async(t,i)=>{
    if(t)await wait(t);
    if(i===1)old.busy=false;
    return p.run(s=>sends.push([i,now]),'good',true);
  }));
  await drain();
  admissionChecks.push([starts,sends,(await all).filter(x=>x.status==='rejected').length]);
}
console.log(JSON.stringify({admissionChecks}));
assert.deepEqual(admissionChecks,[
  [[2000,2100],[10000,10100,16100],0],
  [[2000,2000,2100],[10000,10000,10100,16100],0],
  [[0,9000],[17000],1],[[0,13000],[21000],1],
  [[0,8100],[[1,16100],[2,16100]],1],
  [[500,2000,10000],[[2,10000],[1,18000]],1]]);
// A read needs no ping. Preserve its original allocation order so
// simultaneous writes can use already verified peers without a delay.
{
  const poolLimit=3,sends=[];
  failedBackends.clear();
  now=0;
  let probes=0;
  async function openBackend(){throw new Error('unexpected startup');}
""" + pool + """
  const p=new BackendPool('stub');
  for(const idleSince of [-6000,0,0])p.slots.push({pipe,digest:'good',idleSince,
    client:{ping:async()=>{probes++;await wait(1800);},close:async()=>{}}});
  const all=Promise.allSettled([false,true,true,false,false,false].map((write,i)=>
    p.run(async()=>{sends.push([i,now]);await wait(14000);},'good',write)));
  await drain();
  const rejected=(await all).filter(v=>v.status==='rejected').length;
  console.log(JSON.stringify({healthyMixed:true,sends,rejected,probes}));
  assert.deepEqual([rejected,probes],[0,0]);
  assert.deepEqual(sends,[[0,0],[1,0],[2,0],[3,14000],[4,14000],[5,14000]]);
}
// Normal write-first traffic keeps first-free order as well. A stale
// unresponsive peer can be quarantined before the write, never replayed.
const mixedResults=[];
for(const poolLimit of [2,3]){
  const sends=[];
  failedBackends.clear();
  now=0;
  async function openBackend(){
    await wait(8000);return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('stub');
  const stale={pipe,digest:'good',idleSince:-6000,
    client:{ping:async()=>{await wait(2000);throw {code:-32001};},close:async()=>{}}};
  const staleClient=stale.client;
  p.slots.push(stale);
  while(p.slots.length<poolLimit)p.slots.push({pipe,digest:'good',idleSince:0,client:{close:async()=>{}}});
  const all=Promise.allSettled((poolLimit===2?[0,100]:[0,0,0]).map(async(t,i)=>{
    if(t)await wait(t);
    return p.run(async s=>{
      sends.push([i,now]);
      if(s.client===staleClient){await wait(60000);throw {code:-32001};}
      await wait(15000);
    },'good',i!==1);
  }));
  await drain();
  const rejected=(await all).filter(v=>v.status==='rejected').length;
  console.log(JSON.stringify({writeFirst:poolLimit,sends,rejected}));
  mixedResults.push({sends,rejected});
}
assert.deepEqual(mixedResults,[{sends:[[1,100],[0,10000]],rejected:0},
  {sends:[[1,0],[2,0],[0,10000]],rejected:0}]);
// Restoring a freed position must not add one more 2s idle timeout
// when a verified sibling is active. Match the baseline admission window.
for(const closeMs of [0,100,250,500]){
  const poolLimit=3,sends=[],starts=[];
  failedBackends.clear();
  now=0;
  async function openBackend(){
    starts.push(now);await wait(8000);
    return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('stub');
  p.slots.push({pipe,digest:'good',busy:true,verifiedAtDispatch:true,idleSince:0,client:{},position:0});
  for(let i=0;i<2;i++)p.slots.push({pipe,position:i+1,digest:'good',idleSince:-6000,client:{
    ping:async()=>{await wait(2000);throw {code:-32001};},close:async()=>{if(closeMs)await wait(closeMs);}
  }});
  const all=Promise.allSettled([8000,20000,20000].map(async(duration,i)=>{
    if(i)await wait(4100);
    return p.run(async()=>{sends.push([i,now,p.slots.length]);await wait(duration);},'good',true);
  }));
  await drain();
  const rejected=(await all).filter(v=>v.status==='rejected').length;
  console.log(JSON.stringify({restoreMs:closeMs,starts,sends,rejected}));
  assert.equal(rejected,0);
  assert.deepEqual(sends.map(v=>v[0]).sort(),[0,1,2]);
  assert.equal(starts[0],2000+closeMs);
  assert.ok(sends.every(v=>v[2]<=poolLimit));
}
// An observed startup error has already begun cooldown during cleanup.
{
  const poolLimit=3,starts=[],sends=[];
  failedBackends.clear();
  now=0;
  async function openBackend(actor,signal){
    starts.push(now);
    if(starts.length<3){
      await wait(1000);
      signal(false);
      if(starts.length===2)await wait(5000);
      throw new Error('open');
    }
    await wait(8000);
    return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('stub');
  for(let i=0;i<2;i++)p.slots.push({pipe,digest:'good',idleSince:0,client:{close:async()=>{}}});
  const jobs=Promise.allSettled([2200,30000,1,1,30000,1].map(async(ms,i)=>{
    if(i>=4)await wait(2300);
    return p.run(async()=>{sends.push([i,now]);await wait(ms);},'good');
  }));
  await drain();
  await jobs;
  assert.deepEqual(starts,[0,1000,7000]);
  assert.deepEqual(sends,[[0,0],[1,0],[4,2300],[5,15000]]);
}
// A peer's ping belongs to a different request. It cannot hold a free slot.
for(const healthy of [false,true]){
  const poolLimit=3,starts=[],sends=[];
  now=0;
  failedBackends.clear();
  async function openBackend(){
    starts.push(now);await wait(8000);
    return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('stub');
  p.slots.push({pipe,digest:'good',busy:true,verifiedAtDispatch:true,idleSince:0,client:{}});
  for(let i=0;i<2;i++)p.slots.push({pipe,digest:'good',idleSince:-6000,client:{
    ping:async()=>{await wait(healthy?(i?1500:50):(i?2000:100));if(!healthy)throw {code:-32001};},
    close:async()=>{}
  }});
  const all=Promise.allSettled((healthy?[20000,14000,10]:[6000,6000,10]).map(async(ms,i)=>{
    if(healthy && i)await wait(i*100);
    return p.run(async()=>{sends.push([i,now]);await wait(ms);},'good',!healthy || !i);
  }));
  await drain();
  await all;
  assert.deepEqual(starts,healthy?[]:[100,2000]);
  assert.deepEqual(sends,healthy?[[0,50],[1,100],[2,14100]]:[[0,8100],[1,10000],[2,14100]]);
}
// A waiting burst cannot extend a single EOF retry into a third client.
for(const poolLimit of [1,2]){
  const starts=[],sends=[];
  failedBackends.clear();
  now=0;
  async function openBackend(actor,reserveRetry){
    starts.push(now);
    assert.equal(reserveRetry(true),true);
    starts.push(now);
    await wait(2000);
    reserveRetry(false);
    throw new Error('second child lost');
  }
""" + pool + """
  const p=new BackendPool('stub');
  p.catalog={digest:'good'};
  if(poolLimit===2)p.slots.push({pipe,digest:'good',busy:true,verifiedAtDispatch:true,
    idleSince:0,client:{close:async()=>{}}});
  const issue=i=>p.run(async()=>{sends.push(i);await wait(10000);},'good',true);
  const all=Promise.allSettled([issue(0),wait(1000).then(()=>issue(1)),wait(1100).then(()=>issue(2))]);
  if(poolLimit===2)wait(2100).then(()=>p.release(p.slots[0]));
  await drain();
  await all;
  assert.deepEqual(starts,[0,0]);
  assert.deepEqual(sends,poolLimit===2?[1,2]:[]);
}
// A full ordinary queue must not evict its tail on pre-dispatch reentry.
{
  const poolLimit=2,sends=[];
  failedBackends.clear();
  now=0;
  async function openBackend(){
    await wait(8000);
    return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('stub');
  p.slots.push({pipe,digest:'good',idleSince:0,busy:true,verifiedAtDispatch:true,client:{}},
    {pipe,digest:'good',idleSince:-6000,
      client:{ping:async()=>{await wait(2000);throw {code:-32001};},close:async()=>{}}});
  const all=Promise.allSettled(Array.from({length:queueLimit+1},(_,i)=>p.run(async()=>{
    sends.push(i);await wait(50);
  },'good',true)));
  await drain();
  assert.ok((await all).every(v=>v.status==='fulfilled'));
  assert.deepEqual(sends,Array.from({length:queueLimit+1},(_,i)=>i));
}
// New demand can open the shared recovery slot for the original FIFO head.
{
  const poolLimit=2,starts=[],sends=[];
  failedBackends.clear();
  now=0;
  async function openBackend(){
    starts.push(now);
    await wait(8000);
    return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('stub');
  for(let i=0;i<2;i++)p.slots.push({pipe,digest:'good',idleSince:-6000,client:{close:async()=>{}}});
  const issue=(i,ms)=>p.run(async()=>{
    sends.push([i,now]);await wait(ms);
    if(i===1)throw {code:-32000};
  },'good');
  const batch=Promise.allSettled([issue(0,30000),issue(1,1000),issue(2,500),
    wait(2000).then(()=>issue(3,500))]);
  await drain();
  assert.deepEqual((await batch).map(v=>v.status),['fulfilled','rejected','fulfilled','fulfilled']);
  assert.deepEqual(starts,[2000]);
  assert.deepEqual(sends,[[0,0],[1,0],[2,10000],[3,10500]]);
}
// A catalog failure is observed before close. Do not slide the boundary
// past an independent arrival while the original client is closing.
{
  const poolLimit=1,starts=[],sends=[];
  failedBackends.clear();
  now=0;
  async function openBackend(actor,reserveRetry){
    starts.push(now);
    if(starts.length===1){
      await wait(500);
      reserveRetry(false);
      await wait(5000);
      throw new Error('catalog read failed');
    }
    return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('stub');
  const issue=i=>p.run(()=>sends.push(i),'good',true);
  const all=Promise.allSettled([issue(0),wait(1000).then(()=>issue(1))]);
  await drain();
  assert.deepEqual((await all).map(v=>v.status),['rejected','fulfilled']);
  assert.deepEqual(starts,[0,5500]);
  assert.deepEqual(sends,[1]);
}
// After a real tool loss, a stale long read does not have to finish before
// a new, independent request can spend the one unused recovery attempt.
for(const during of [false,true]){
  const poolLimit=3, starts=[], sends=[];
  failedBackends.clear();
  now=0;
  async function openBackend(){
    starts.push(now);await wait(8000);
    return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('stub');
  for(let i=0;i<2;i++)p.slots.push({pipe,digest:'good',idleSince:during?-6000:0,client:{close:async()=>{}}});
  const read=i=>p.run(async()=>{sends.push(i);await wait(20000);},'good');
  const long=during?read(0):null;
  await assert.rejects(p.run(()=>{sends.push('lost');throw {code:-32000};},'good'));
  now=during?2000:6000;
  const start=now;
  const all=Promise.all([long||read(0),read(1),read(2)]);
  await drain();
  await all;
  assert.deepEqual(starts,[start,start+8000]);
  assert.deepEqual(sends,during?[0,'lost',1,2]:['lost',0,1,2]);
}
// A timeout quarantines capacity. Only an independent new call can use it
// once the old client exits. Previously queued work is never replayed.
{
  const poolLimit=1,starts=[],sends=[];
  failedBackends.clear();
  now=0;
  async function openBackend(){
    starts.push(now);
    return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('stub');
  p.slots.push({pipe,digest:'good',idleSince:0,client:{close:()=>wait(100)}});
  await assert.rejects(p.run(()=>{sends.push('old');throw {code:-32001};},'good'));
  const next=p.run(()=>sends.push('new'),'good',true);
  await drain();
  await next;
  assert.deepEqual(starts,[100]);
  assert.deepEqual(sends,['old','new']);
}
// A health probe already owns the last idle pipe at arrival. It cannot
// consume the new caller's one pre-dispatch recovery attempt.
{
  const poolLimit=2, starts=[], sends=[];
  failedBackends.clear();
  now=0;
  async function openBackend(){
    starts.push(now);await wait(8000);
    return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('stub');
  for(let i=0;i<2;i++)p.slots.push({pipe,digest:'good',idleSince:0,
    client:{ping:async()=>{await wait(2000);throw {code:-32001};},close:async()=>{}}});
  await Promise.all([assert.rejects(p.run(()=>{throw {code:-32001};},'good')),p.run(()=>42,'good')]);
  now=6000;
  const probe=assert.rejects(p.probe(p.slots[0]));
  const calls=p.run(()=>sends.push(1),'good',true);
  await drain();
  await Promise.all([probe,calls]);
  assert.deepEqual(starts,[8000]);
  assert.deepEqual(sends,[1]);
}
// A second stale probe must not add another 2s when a working sibling
// allows us to replace the first stale pipe immediately.
for(const closeMs of [0,100]){
  const poolLimit=3, starts=[],sends=[];
  failedBackends.clear();
  now=0;
  async function openBackend(){
    starts.push(now);await wait(8000);
    return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('stub');
  p.slots.push({pipe,digest:'good',idleSince:0,busy:true,verifiedAtDispatch:true,client:{}});
  for(let i=0;i<2;i++)p.slots.push({pipe,digest:'good',idleSince:-6000,
    client:{ping:async()=>{await wait(2000);throw {code:-32001};},close:async()=>{if(closeMs)await wait(closeMs);}}});
  const all=Promise.all([6000,20000,20000].map(async(ms,i)=>{
    if(i)await wait(2500);
    return p.run(async()=>{sends.push([i,now]);await wait(ms);},'good',true);
  }));
  await drain();
  await all;
  assert.deepEqual(starts,[2000+closeMs,4500+closeMs]);
  assert.deepEqual(sends,[[0,10000+closeMs],[1,12500+closeMs],[2,16000+closeMs]]);
}
// Real SDK ordering: the close/fault listener fires before ping rejects.
for(const fault of ['close','fault']){
  const poolLimit=1;
  let starts=0, sent=0, notify;
  now=0;
  failedBackends.clear();
  async function openBackend(){
    starts++;
    return {digest:'good',tools:[],pipe:{run:f=>f(),onFault:f=>{notify=f;}},
      client:{close:async()=>{},async ping(){
        if(fault==='close')this.onclose();else notify();
        throw {code:-32000};
      }}};
  }
""" + pool + """
  const p=new BackendPool('stub');
  await p.metadata();
  now=6000;
  await p.run(()=>sent++,'good',true);
  assert.deepEqual([starts,sent,p.slots.length],[2,1,1]);
}
// Health-only probe losses and foreground ping expiry keep spare capacity.
for(const health of [false,true]){
  const poolLimit=3, starts=[], sends=[];
  now=0;
  failedBackends.clear();
  async function openBackend(){
    starts.push(now);
    await wait(8000);
    return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('stub');
  p.slots.push({pipe,digest:'good',idleSince:0,busy:true,verifiedAtDispatch:true,client:{}});
  for(let i=0;i<(health?2:1);i++)p.slots.push({pipe,digest:'good',idleSince:-6000,
    client:{ping:async()=>{await wait(2000);throw {code:-32001};},close:async()=>{}}});
  if(health){
    const probes=Promise.allSettled(p.slots.slice(1).map(s=>p.probe(s)));
    await drain();
    assert.ok((await probes).every(x=>x.status==='rejected'));
  }
  const batch=Promise.all((health?[5000,5000,5000,5000]:[20000,6000,6000]).map(async(ms,i)=>{
    if(!health && i)await wait(2100);
    return p.run(async()=>{sends.push(now);await wait(ms);},'good',true);
  }));
  await drain();
  await batch;
  assert.deepEqual(starts,health?[2000,2000]:[2000,2100]);
  assert.deepEqual(sends,health?[10000,10000,15000,15000]:[10000,10100,16100]);
}
// A dispatched loss while a long-running sibling survives allows just one
// initializer until a fresh catalog has been established.
for(const poolLimit of [3,6]){
  failedBackends.clear();
  now=0;
  const starts=[],sends=[];
  async function openBackend(){
    starts.push(now);
    await wait(1000);
    return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('stub');
  p.catalog={digest:'good'};
  for(let i=0;i<2;i++)p.slots.push({pipe,digest:'good',idleSince:0,client:{close:async()=>{}}});
  const long=p.run(()=>wait(20000),'good');
  await assert.rejects(p.run(()=>{sends.push('lost');throw {code:-32001};},'good',true));
  const burst=Promise.all(Array.from({length:poolLimit-1},(_,i)=>p.run(()=>sends.push(i),'good',true)));
  await tick();
  assert.deepEqual(starts,[0]);
  await drain();
  await Promise.all([burst,long]);
  assert.deepEqual(sends,['lost',...Array.from({length:poolLimit-1},(_,i)=>i)]);
}
// After a failed replacement, a successful ping on new demand verifies
// a peer even if both long-running calls exceed the queue budget.
{
  const poolLimit=3, sends=[],starts=[];
  failedBackends.clear();
  now=10000;
  async function openBackend(){
    starts.push(now);
    return {pipe,digest:'good',client:{close:async()=>{}}};
  }
""" + pool + """
  const p=new BackendPool('stub');
  p.failure={order:4,cooled:true};
  p.sequence=4;
  for(let i=0;i<2;i++)p.slots.push({pipe,digest:'good',idleSince:0,
    client:{ping:()=>wait(100),close:async()=>{}}});
  const all=Promise.all([0,1,2].map(i=>p.run(async()=>{
    sends.push([i,now]);if(i<2)await wait(20000);
  },'good',i<2)));
  await drain();
  await all;
  assert.deepEqual(starts,[10100]);
  assert.deepEqual(sends.sort(),[[0,10100],[1,10100],[2,10100]]);
}
// Two already running peers permit one early replacement for the FIFO head.
// Later arrival or completion is no longer required to start replenishment.
const observed=[];
for(const trigger of ['busy','doubleFailure','arrival','sibling','success','success30',
                       'cooldown','noDemand','noSuccess']){
  const sibling=trigger==='sibling';
  const poolLimit=3, starts=[], sends=[];
  now=0;
  failedBackends.clear();
  async function openBackend(){
    starts.push(now);
    const n=starts.length;
    const failReplacement=n===2 && ['cooldown','noDemand','noSuccess'].includes(trigger);
    if(n===(sibling?3:1)||trigger==='doubleFailure'||failReplacement){
      await wait(1000);
      throw new Error('failed to open');
    }
    await wait(sibling && n<3 ? 2000 : 8000);
    return {pipe,client:{close:async()=>{}},digest:'good',tools:[]};
  }
""" + pool + """
  const p=new BackendPool('stub');
  p.catalog={digest:'good'};
  if(!sibling)for(let i=0;i<2;i++)p.slots.push({
    pipe,digest:'good',idleSince:0,client:{close:async()=>{}}
  });
  const durations={
    busy:[30000,30000,0,1000], doubleFailure:[30000,30000,0,1000,1000,1000],
    cooldown:[2200,30000,0,0,30000,1000], noDemand:[2200,30000,0,0,30000,1000],
    noSuccess:[30000,30000,0,0,1000],
    arrival:[30000,30000,0,1000,1000], sibling:[20000,20000,0,1000],
    success:[2000,30000,0,20000,20000], success30:[2000,30000,0,30000,30000]
  }[trigger];
  const all=Promise.allSettled(durations.map(async(ms,i)=>{
    if(i===4 && trigger==='arrival')await wait(2000);
    if(i===durations.length-1 && ['cooldown','noSuccess'].includes(trigger))await wait(2300);
    return p.run(async()=>{
      sends.push([i,now]);
      await wait(ms);
    },'good',true);
  }));
  await drain();
  const rejected=(await all).flatMap((x,i)=>x.status==='rejected'?[i]:[]);
  observed.push({trigger,starts,sends,rejected,queued:p.waiters.length});
}
// Event-loop stall: a release runs before the 15 s timer callback.
{
  const poolLimit=1;
  now=0;
  failedBackends.clear();
""" + pool + """
  const p=new BackendPool('stub');
  const busy={pipe,digest:'good',idleSince:0,client:{},busy:true};
  p.slots.push(busy);
  let sent=0;
  const all=Promise.allSettled([p.run(()=>sent++,'good',true)]);
  now=15001;
  p.release(busy);
  const [outcome]=await all;
  observed.push({sent,expired:outcome.reason instanceof PoolBusy,queued:p.waiters.length,timers:timers.size});
}
console.log(JSON.stringify(observed));
assert.deepEqual(observed,[
  {trigger:'busy',starts:[0,1000],sends:[[0,0],[1,0],[3,9000]],rejected:[2],queued:0},
  {trigger:'doubleFailure',starts:[0,1000],sends:[[0,0],[1,0]],rejected:[2,3,4,5],queued:0},
  {trigger:'arrival',starts:[0,1000],sends:[[0,0],[1,0],[3,9000],[4,10000]],rejected:[2],queued:0},
  {trigger:'sibling',starts:[0,0,0,2000],sends:[[0,2000],[1,2000],[3,10000]],rejected:[2],queued:0},
  // Writer 3 reserves the replacement first. Writer 4 uses the earlier free pipe.
  {trigger:'success',starts:[0,1000],sends:[[0,0],[1,0],[4,2000],[3,9000]],rejected:[2],queued:0},
  {trigger:'success30',starts:[0,1000],sends:[[0,0],[1,0],[4,2000],[3,9000]],rejected:[2],queued:0},
  // The 2 s cooldown ends at t=4 s. Neither condition alone can rearm it.
  {trigger:'cooldown',starts:[0,1000,4000],sends:[[0,0],[1,0],[4,2200],[5,12000]],rejected:[2,3],queued:0},
  {trigger:'noDemand',starts:[0,1000],sends:[[0,0],[1,0],[4,2200]],rejected:[2,3,5],queued:0},
  {trigger:'noSuccess',starts:[0,1000],sends:[[0,0],[1,0]],rejected:[2,3,4],queued:0},
  {sent:0,expired:true,queued:0,timers:0}
]);
// Two failed cold starts and one successful sibling leave only one
// replenishment. Further demand must await that replenishment's success.
{
  const poolLimit=3, starts=[], sends=[];
  now=0;
  failedBackends.clear();
  async function openBackend(){
    starts.push(now);
    const n=starts.length;
    if(n<=2){await wait(1000);throw new Error('startup failed');}
    await wait(n===3?2000:4000);
    return {pipe,client:{close:async()=>{}},digest:'good',tools:[]};
  }
""" + pool + """
  const p=new BackendPool('stub');
  p.catalog={digest:'good'};
  const all=Promise.allSettled([0,1,2,3,4].map(i=>p.run(async()=>{
    sends.push([i,now]);
    await wait(20000);
  },'good',true)));
  await drain();
  const rejected=(await all).flatMap((x,i)=>x.status==='rejected'?[i]:[]);
  console.log(JSON.stringify({twoFailed:starts,sends,rejected}));
  assert.deepEqual(starts,[0,0,0,2000,6000]);
  assert.deepEqual(sends,[[2,2000],[3,6000],[4,10000]]);
  assert.deepEqual(rejected,[0,1]);
}
// Old failures, a drained queue and 5 s idle. A lone successful ping or a
// tool dispatch ends the all-probes-lost exception, even on a lost reply.
const restarts=[];
for(const mode of ['pending','spent','early','slowClose','mixed','mixedRead'])for(const fail of [false,true]){
  const spent=mode!=='pending', slow=mode==='slowClose';
  const mixed=mode==='mixed'||mode==='mixedRead';
  if(mixed && fail)continue;
  const poolLimit=3, starts=[], sends=[];
  let probes=0;
  now=0;
  failedBackends.clear();
  async function openBackend(){
    starts.push(now);
    await wait(1000);
    if(fail || starts.length<=(spent?2:1))throw new Error('startup failed');
    return {pipe,client:{close:async()=>{}},digest:'good',tools:[]};
  }
""" + pool + """
  const p=new BackendPool('stub');
  p.catalog={digest:'good'};
  for(let i=0;i<2;i++)p.slots.push({
    pipe,digest:'good',idleSince:0,client:{
      ping:async()=>{
        probes++;
        if(mixed && i===0)return;
        if(mixed)await wait(1000);
        throw {code:-32001};
      },close:async()=>{if(slow)await wait(1000);}
    }
  });
  const run=i=>p.run(async()=>{
    sends.push([i,now]);
    if(mixed && i===4)throw {code:-32000};
    await wait((mode==='early'||mixed) && i<2?1500:5000);
  },'good',!(mode==='mixedRead' && i===4));
  const old=Promise.allSettled((spent?[0,1,2,3]:[0,1,2]).map(run));
  await drain();
  assert.deepEqual((await old).map(x=>x.status),['fulfilled','fulfilled','rejected','rejected'].slice(0,spent?4:3));
  assert.deepEqual(starts,spent?[0,1000]:[0]);
  assert.equal(p.waiters.length,0);
  assert.ok(p.failure && !p.failure.owner);
  assert.equal(!!p.failure.order,spent);
  if(mode==='early'||mixed)assert.ok(!p.failure.success); // peers completed before replacement failed
  now=10001;
  const writers=(slow?[4,5,6]:[4,5]).map(run);
  if(slow)writers.push(wait(500).then(()=>run(7))); // one queued, one arrives mid-close
  const fresh=Promise.allSettled(writers);
  await drain();
  const rejected=(await fresh).filter(x=>x.status==='rejected').length;
  console.log(JSON.stringify({mode,fail,idleRestart:starts,sends,rejected,probes}));
  restarts.push([{starts:starts.slice(spent?2:1),sends:sends.slice(2),rejected,probes},
    mixed?{starts:[],sends:[[4,10001]],rejected:2,probes:mode==='mixed'?2:1}:
    fail?{starts:[slow?11001:10001],sends:[],rejected:writers.length,probes:2}:
    slow?{starts:[11001,12001,12001],sends:[[4,12001],[5,13001],[6,13001],[7,17001]],rejected:0,probes:2}:
    {starts:[10001,11001],sends:[[4,11001],[5,12001]],rejected:0,probes:2}]);
}
// A read sent to an unverified stale pipe is not a liveness signal.
for(const reply of [false,true]){
  const poolLimit=3, starts=[], sends=[];
  now=0;
  failedBackends.add('stub');
  async function openBackend(){
    starts.push(now);
    await wait(1000);
    throw new Error('failed to open');
  }
""" + pool + """
  const p=new BackendPool('stub');
  p.catalog={digest:'good'};
  p.slots.push({pipe,digest:'good',idleSince:-6000,client:{close:async()=>{}}});
  const all=Promise.allSettled([0,1,2].map(i=>p.run(async()=>{
    sends.push([i,now]);
    if(i===0){await wait(3000);if(!reply)throw {code:-32000};}
  },'good',i!==0)));
  await drain();
  const rejected=(await all).flatMap((x,i)=>x.status==='rejected'?[i]:[]);
  console.log(JSON.stringify({staleReadReply:reply,starts,sends,rejected}));
  restarts.push([{starts,sends,rejected},{starts:[0],sends:reply?[[0,0],[2,3000]]:[[0,0]],
                 rejected:reply?[1]:[0,1,2]}]);
}
for(const [actual,expected] of restarts)assert.deepEqual(actual,expected);
// A sibling that started before the two failures may serve the queue, but
// its handshake must not clear a replacement's spent allowance.
for(const siblingMs of [2100,3000]){
  const poolLimit=3, starts=[], sends=[];
  now=0;
  failedBackends.clear();
  async function openBackend(){
    starts.push(now);
    if(starts.length!==2){await wait(1000);throw new Error('startup failed');}
    await wait(siblingMs);
    return {pipe,client:{close:async()=>{}},digest:'good',tools:[]};
  }
""" + pool + """
  const p=new BackendPool('stub');
  p.catalog={digest:'good'};
  p.slots.push({pipe,digest:'good',idleSince:0,client:{close:async()=>{}}});
  const all=Promise.allSettled([0,1,2,3,4].map(i=>p.run(async()=>{
    sends.push([i,now]);
    await wait(i===0?30000:1000);
  },'good',true)));
  await drain();
  const rejected=(await all).flatMap((x,i)=>x.status==='rejected'?[i]:[]);
  console.log(JSON.stringify({siblingMs,starts,sends,rejected}));
  assert.deepEqual(starts,[0,0,1000]);
  assert.deepEqual(sends,[[0,0],[2,siblingMs],[4,siblingMs+1000]]);
  assert.deepEqual(rejected,[1,3]);
  assert.equal(p.waiters.length,0);
}
// A successful catalog handshake counts like a ping only if it
// finishes after the recovery failure. It cannot bypass the cooldown.
for(const readyAt of [1500,3000])for(const pending of [0,queueLimit]){
  const poolLimit=3,starts=[],sends=[];
  now=0;failedBackends.clear();
  async function openBackend(actor,retry){
    starts.push(now);
    const attempt=starts.length;
    if(attempt===1){
      await wait(1000);assert.ok(retry(true));
      await wait(1000);retry(false);throw new Error('replacement failed');
    }
    await wait(attempt===2?readyAt:8000);
    return {pipe,client:{close:async()=>{}},digest:'good',tools:[]};
  }
""" + pool + """
  const p=new BackendPool('sibling');
  p.catalog={digest:'good'};
  p.slots.push({pipe,digest:'good',idleSince:0,client:{close:async()=>{}}});
  const last=3+pending;
  const all=Promise.allSettled(Array.from({length:last+1},async(_,i)=>{
    if(i===last)await wait(4100);
    await p.run(async()=>{sends.push([i,now]);await wait(i<3?20000:50);},'good',true);
  }));
  await drain();
  const rejected=(await all).flatMap((x,i)=>x.status==='rejected'?[i]:[]);
  console.log(JSON.stringify({readyAt,pending,starts,sends,rejected}));
  const queued=Array.from({length:pending+1},(_,i)=>i+3);
  const after=queued.map((id,i)=>[id,12100+i*50]);
  assert.deepEqual([starts,sends,rejected,p.waiters.length],readyAt===3000?
    [[0,0,4100],[[0,0],[2,3000],...after],[1],0]:
    [[0,0],[[0,0],[2,1500]],[1,...queued],0]);
}
// Keep the queue nonempty through both failures. Replenishment needs new
// demand plus real success after the second failure, even with a long backlog.
{
  const poolLimit=3, starts=[], sends=[];
  now=0;
  failedBackends.clear();
  async function openBackend(){
    starts.push(now);
    if(starts.length<=2){await wait(1000);throw new Error('startup failed');}
    await wait(8000);
    return {pipe,client:{close:async()=>{}},digest:'good',tools:[]};
  }
""" + pool + """
  const p=new BackendPool('stub');
  p.catalog={digest:'good'};
  for(let i=0;i<2;i++)p.slots.push({pipe,digest:'good',idleSince:0,client:{close:async()=>{}}});
  const all=Promise.allSettled(Array.from({length:53},async(_,i)=>{
    if(i>=6)await wait((i-5)*2500); // 2.5 s cadence until 120 s
    return p.run(async()=>{sends.push(i);await wait(6000);},'good',true);
  }));
  await drain();
  const rejected=(await all).flatMap((x,i)=>x.status==='rejected'?[i]:[]);
  console.log(JSON.stringify({continuous:120,starts,rejected,sends:sends.length,slots:p.slots.length}));
  assert.deepEqual(starts,[0,1000,6000]);
  assert.deepEqual(rejected,[2,3]);
  assert.deepEqual([sends.length,new Set(sends).size,p.slots.length,p.waiters.length],[51,51,3,0]);
}
const cases=[
  {name:'cold5',poolLimit:3,requests:5,work:6000},
  {name:'cold3',poolLimit:3}, {name:'cold6',poolLimit:6},
  {name:'restoring3',poolLimit:3,outage:true}, {name:'restoring6',poolLimit:6,outage:true},
  {name:'two dead',idle:3,failed:2,boot:30000},
  {name:'one good',idle:1,boot:16000,outage:true},
  {name:'late arrival',idle:1,boot:30000,late:6000},
  {name:'read burst',idle:1,boot:16000,read:true}
];
for (const {name,poolLimit=3,requests=poolLimit,idle=0,failed=0,boot=8000,late=0,
            read=false,outage=false,work=late?30000:idle?20000:10000} of cases){
  now=0;
  const starts=[],sends=[],completed=[];
  let active=0,peak=0,probes=0;
  async function openBackend(){
    starts.push(now);
    peak=Math.max(peak,++active);
    await wait(boot);
    active--;
    return {pipe,client:{close:async()=>{}},digest:'good',tools:[]};
  }
""" + pool + """
  const p=new BackendPool('stub');
  p.catalog={digest:'good'};
  if(outage)failedBackends.add(p.actor);else failedBackends.delete(p.actor);
  for(let j=0;j<idle;j++)p.slots.push({
    pipe,digest:'good',idleSince:-6000,
    client:{ping:async()=>{probes++;if(j<failed)throw {code:-32001};await wait(100);},
            close:async()=>{}}
  });
  const all=Promise.allSettled(Array.from({length:requests},async(_,i)=>{
    if(i===2 && late)await wait(late);
    return p.run(async()=>{
      sends.push(i);
      await wait(work);
      completed.push(now);
    },'good',!read);
  }));
  await drain();
  const rejected=(await all).filter(x=>x.status==='rejected').length;
  console.log(JSON.stringify({name,poolLimit,starts,peak,sends,completed,rejected,probes}));
  assert.equal(rejected,0);
  assert.deepEqual(starts,idle?[0,late || (read || failed?0:100)]:[0,...Array(poolLimit-1).fill(outage?8000:0)]);
  assert.equal(peak,idle || outage ? poolLimit-1 : poolLimit);
  assert.equal(probes,read?0:idle);
  assert.deepEqual(sends.sort(),Array.from({length:requests},(_,i)=>i));
  if(name==='cold5')assert.deepEqual(completed,[14000,14000,14000,20000,20000]);
  else if(!idle)assert.deepEqual(completed,[18000,...Array(poolLimit-1).fill(outage?26000:18000)]);
  assert.equal(p.waiters.length,0);
}
"""
    subprocess.run(["node", "--input-type=module"], cwd=root, input=script,
                   text=True, check=True, timeout=10)


@pytest.mark.parametrize("server", ["server_gpt_repaired_keyed.mjs", "server_neon_repaired_normal.mjs"])
def test_failed_recovery_is_shared_before_dispatch(server):
    root = Path(__file__).resolve().parent
    source = (root / server).read_text(encoding="utf8")
    backend = source[source.index("const terminalStdioFaults="):source.index("import {createPoolClass}")] + pool_source(root, server)
    script = '''
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
const lifecycle={backend_started:0,backend_failed:0,queue_rejected:0};
const failedBackends=new Set(['stub']);
const root='stub',poolLimit=3,queueLimit=32,queueWaitMs=15000;
class PoolBusy extends Error {}
let starts=0,sends=0;
let finishClose;
class StdioClientTransport { async close(){if(finishClose)await finishClose;} }
class Client {
  async connect(){
    starts++;
    this.onclose();
    throw {code:-32000};
  }
}
''' + backend + '''
const p=new BackendPool('stub');
p.catalog={digest:'good'};
const run=()=>p.run(()=>{sends++;},'good',true);
const outcomes=await Promise.allSettled(Array.from({length:10},run));
console.log(JSON.stringify({starts,sends,rejected:outcomes.filter(r=>r.status==='rejected').length}));
assert.ok(outcomes.every(x=>x.status==='rejected'));
assert.deepEqual([starts,sends,p.waiters.length,p.slots.length],[1,0,0,0]);
// A later independent request can try recovery, without replaying earlier calls.
await assert.rejects(run());
assert.deepEqual([starts,sends],[2,0]);
// Live peers permit one additional initializer, even on immediate EOF. After
// its failure, only existing pipes can drain this cohort. No further spawns.
const peer=new BackendPool('stub');
peer.catalog={digest:'good'};
for(let i=0;i<2;i++)peer.slots.push({client:{},pipe:{run:fn=>fn()},
  digest:'good',idleSince:performance.now(),busy:true,verifiedAtDispatch:true});
const group=Promise.allSettled(Array.from({length:4},()=>peer.run(()=>sends++,'good',true)));
await new Promise(resolve=>setImmediate(resolve));
assert.deepEqual([starts,sends,peer.waiters.length],[4,0,2]);
peer.release(peer.slots[0]);
assert.equal((await group).filter(x=>x.status==='fulfilled').length,2);
assert.deepEqual([starts,sends,peer.waiters.length],[4,2,0]);
// A catalog with no prior fault permits the original pre-handshake EOF retry.
// That child consumes the SAME single replacement as the queued path.
const clean=new BackendPool('clean');
clean.catalog={digest:'good'};
const before=starts;
const sent=[];
for(let i=0;i<2;i++)clean.slots.push({client:{},pipe:{run:fn=>fn()},
  digest:'good',idleSince:performance.now(),busy:true,verifiedAtDispatch:true});
const wave=Promise.allSettled([0,1,2].map(i=>clean.run(()=>sent.push(i),'good',true)));
await new Promise(resolve=>setImmediate(resolve));
console.log(JSON.stringify({cleanEOF:starts-before,sent,queued:clean.waiters.length}));
assert.deepEqual([starts-before,sent.length,clean.waiters.length],[2,0,2]);
clean.release(clean.slots[0]);
assert.deepEqual((await wave).map(x=>x.status),['rejected','fulfilled','fulfilled']);
assert.deepEqual([starts-before,sent],[2,[1,2]]);
// Reserve the handshake retry before awaiting a delayed child close.
const blocked=new BackendPool('blocked');
blocked.catalog={digest:'good'};
blocked.slots.push({client:{},pipe:{run:f=>f()},digest:'good',idleSince:performance.now(),busy:true});
let end;
finishClose=new Promise(resolve=>{end=resolve;});
const n=starts;
const issue=()=>blocked.run(()=>42,'good',true);
const original=assert.rejects(issue());
await new Promise(resolve=>setImmediate(resolve));
const queued=[issue(),issue()];
await new Promise(resolve=>setImmediate(resolve));
assert.equal(starts-n,1);
end();
await original;
assert.equal(starts-n,2);
blocked.release(blocked.slots[0]);
assert.deepEqual(await Promise.all(queued),[42,42]);
assert.equal(starts-n,2);
'''
    subprocess.run(["node", "--input-type=module"], cwd=root, input=script,
                   text=True, check=True, timeout=10)
