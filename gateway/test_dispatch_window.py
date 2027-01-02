"""Disconnect and expiry races with disposable stdio and HTTP peers."""
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import time

import pytest
from test_gateway_polish import BACKEND

BASE = Path(__file__).resolve().parent


def test_idle_replacement_cannot_revive_expired_request():
    script = """
import assert from 'node:assert/strict';
import {createPoolClass, dispatchWindow} from './backend_pool.mjs';
let now=100;
globalThis.performance={now:()=>now};
const pipe={run:fn=>fn(),onFault(){}};
for (const mode of ['elapsed','abort','closed','socket','end']) {
  const signal={}, res={socket:{}};
  const alive=dispatchWindow({}, res, 15000);
  const counts={backend_started:0,backend_failed:0,queue_rejected:0};
  const Pool=createPoolClass({
    terminalStdioFaults:new WeakSet(), lifecycle:counts, failedBackends:new Set(),
    PoolBusy:Error, poolLimit:1, queueLimit:3, queueWaitMs:15000,
    openBackend:async()=>{
      if(mode==='elapsed')now+=15000;
      if(mode==='abort')signal.aborted=true;
      if(mode==='closed')res.destroyed=true;
      if(mode==='socket')res.socket.destroyed=true;
      if(mode==='end')res.writableEnded=true;
      return {pipe,client:{},digest:'same',tools:[]};
    }
  });
  const pool=new Pool('fixture');
  pool.slots.push({pipe,client:{ping:async()=>{throw {code:-32001}}, close:async()=>{}},
                   idleSince:now-6000,digest:'same'});
  let sent=0;
  await assert.rejects(pool.run(()=>sent++,'same',true,null,alive(signal)),/before dispatch/);
  assert.equal(sent,0);
  assert.equal(pool.slots[0].busy,false);
  assert.equal(counts.backend_failed,0);
  await pool.run(()=>sent++,'same',true,null,()=>true);
  assert.equal(sent,1);
  // An expired read must not refresh an old slot and skip the next write probe.
  const stale=pool.slots[0];
  stale.idleSince=now-6000;
  let checks=0, probes=0;
  stale.client.ping=async()=>{probes++};
  await assert.rejects(pool.run(()=>sent++,'same',false,null,()=>++checks<4),/before dispatch/);
  await pool.run(()=>sent++,'same',true,null,()=>true);
  assert.deepEqual([probes,sent],[1,2]);
}
"""
    subprocess.run(["node","--input-type=module"], cwd=BASE, input=script,
                   text=True, check=True, timeout=15)


@pytest.mark.parametrize("family,server,launcher", [
    ("gpt","server_gpt_repaired_keyed.mjs","stdio_gpt.py"),
    ("neon","server_neon_repaired_normal.mjs","stdio.py"),
])
def test_closed_queued_request_never_sent_but_sent_write_finishes(family,server,launcher):
    with tempfile.TemporaryDirectory(dir=BASE) as folder:
        d=Path(folder)
        for name in (server,"call_trace.mjs","backend_pool.mjs","copy_catalog.mjs"):
            shutil.copy2(BASE/name,d/name)
        stub=BACKEND.replace("sys.exit(7)", """import time
        for _ in range(600):
            if (root/'release').exists(): break
            time.sleep(.02)
        with (root/'completed').open('a') as f: f.write('1')
        result=dict(content=[dict(type='text',text='ok')],isError=False)""")
        (d/launcher).write_text(stub,encoding="utf8")
        token=secrets.token_hex(32)
        (d/(family+".http.token")).write_text(token)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        env=dict(os.environ,MATH_GATEWAY_PORT=str(port),MATH_GATEWAY_TOKEN_DIR=folder,
                 MATH_GATEWAY_BACKENDS_PER_FAMILY="1",MATH_HUB_ROOT=folder,MATH_GATEWAY_PRIME="0")
        env.pop("MATH_GATEWAY_TRACE_DIR",None)
        headers={"Authorization":"Bearer "+token,"Accept":"application/json, text/event-stream",
                 "Content-Type":"application/json"}
        def submit(i):
            c=HTTPConnection("127.0.0.1",port,timeout=8)
            c.request("POST","/"+family+"/mcp",json.dumps(dict(jsonrpc="2.0",id=i,
                      method="tools/call",params=dict(name="commit_result",arguments={}))),headers)
            return c
        def wait_for(predicate):
            limit=time.monotonic()+6
            while time.monotonic()<limit:
                c=HTTPConnection("127.0.0.1",port,timeout=5)
                c.request("GET","/metrics",headers=headers)
                data=json.loads(c.getresponse().read())
                c.close()
                if predicate(data): return data
                time.sleep(.03)
            pytest.fail("expected gateway phase not observed")
        proc=subprocess.Popen(["node",server],cwd=d,env=env,stdout=subprocess.PIPE)
        try:
            assert b"ready" in proc.stdout.readline()
            first=submit(1)
            wait_for(lambda m:(d/"writes").exists())
            second=submit(2)
            wait_for(lambda m:m["backends"][0]["queued"]==1)
            first.close()
            second.close()
            wait_for(lambda m:m["disconnectedRequests"]==2)
            wait_for(lambda m:m["backends"][0]["queued"]==0)
            (d/"release").touch()
            m=wait_for(lambda m:m["activeRequests"]==0)
            assert m["calls"]==1
            assert (d/"completed").read_text()=="1"
            assert (d/"writes").read_text()=="1"
            third=submit(3)
            assert not json.loads(third.getresponse().read())["result"].get("isError")
            third.close()
            assert (d/"completed").read_text()=="11"
        finally:
            (d/"release").touch()
            proc.terminate()
            proc.wait(timeout=10)
            time.sleep(.25)

def test_ingress_budget_and_abort_release_waiters_before_renewal():
    script = """
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {createPoolClass,dispatchWindow} from './backend_pool.mjs';
let now=500;
globalThis.performance={now:()=>now};
const res=new EventEmitter();
let opened=0, sent=0;
const Pool=createPoolClass({
  lifecycle:{queue_rejected:0},terminalStdioFaults:new WeakSet(),failedBackends:new Set(),
  PoolBusy:Error,poolLimit:1,queueLimit:1,queueWaitMs:15000,
  openBackend:async()=>{opened++;throw Error('unexpected renewal');}
});
const pool=new Pool('fixture');
const slot={busy:true,client:{},pipe:{run:fn=>fn()},idleSince:0};
pool.slots.push(slot);
for(const mode of ['abort','expired']){
  const controller=new AbortController();
  const start=now;
  const allowed=dispatchWindow({},res,15000)(controller.signal);
  now+=14000;
  const pending=pool.run(()=>sent++,null,true,null,allowed);
  assert.equal(pool.waiters[0].deadline,start+15000);
  if(mode==='abort')controller.abort();
  else {now+=1000;pool.pump();}
  assert.equal(pool.waiters.length,0);
  assert.equal(res.listenerCount('close'),0);
  await assert.rejects(pending,/no tool executed/);
}
slot.busy=false;
slot.client={ping:async()=>{throw {code:-32001}},close:async()=>{now+=16000}};
await assert.rejects(pool.run(()=>sent++,null,true,null,dispatchWindow({},res,15000)()),/before dispatch/);
assert.deepEqual([opened,sent,pool.slots.length],[0,0,0]);
"""
    subprocess.run(["node","--input-type=module"], cwd=BASE, input=script,
                   text=True, check=True, timeout=15)


def test_cancelled_fifo_head_preserves_failure_fence():
    script = """
import assert from 'node:assert/strict';
import {createPoolClass} from './backend_pool.mjs';
let opens=0, sends=0, cancelled=false;
const Pool=createPoolClass({
  lifecycle:{backend_started:0},terminalStdioFaults:new WeakSet(),failedBackends:new Set(),
  PoolBusy:Error,poolLimit:1,queueLimit:3,queueWaitMs:15000,
  openBackend:async()=>{opens++;return {client:{},pipe:{run:fn=>fn(),onFault(){}},digest:'d'};}
});
const pool=new Pool('fixture');
const old={busy:true,client:{}};
pool.slots.push(old);
const head=pool.run(()=>sends++,null,false,null,()=>!cancelled);
pool.connectionFailed(old);
const later=pool.run(()=>++sends);
pool.slots=[];
pool.pump();
assert.ok(pool.failure.owner);
cancelled=true;
await assert.rejects(head,/before dispatch/);
assert.equal(await later,1);
assert.deepEqual([opens,sends,pool.failure],[1,1,null]);
"""
    subprocess.run(["node","--input-type=module"], cwd=BASE, input=script,
                   text=True, check=True, timeout=15)
