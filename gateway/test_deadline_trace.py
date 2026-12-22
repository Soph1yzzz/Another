"""Exercise the real pool class with an intentionally stalled close."""
from pathlib import Path
import subprocess

import pytest


@pytest.mark.parametrize("server", ["server_gpt_repaired_keyed.mjs", "server_neon_repaired_normal.mjs"])
def test_deadline_quarantines_slot_before_reply(server):
    root = Path(__file__).resolve().parent
    source = (root / server).read_text(encoding="utf8")
    pool = source[source.index("class BackendPool {"):source.index("\n}", source.index("class BackendPool {")) + 2]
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
for(const write of [false,true]){
  const p=new BackendPool('stub');
  let finish, replies=0, closes=0, sends=0;
  const closed=new Promise(resolve=>{finish=resolve;});
  p.slots.push({client:{close:()=>{closes++;return closed;}},pipe:{run:fn=>fn()},
                idleSince:performance.now(),busy:false,dead:false});
  const phases=[];
  const action=p.run(async()=>{sends++;throw Object.assign(new Error(),{code:-32001});},
                     null,write,t=>phases.push(t)).catch(e=>{assert.equal(e.code,-32001);replies++;});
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
