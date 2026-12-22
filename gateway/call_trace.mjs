// Opt-in local observations, not an execution journal or a delivery receipt.
// Never write request/response payloads, URLs, headers, upstream IDs or errors.
import { createHash, randomUUID } from 'node:crypto';
import { createServer } from 'node:net';
import { constants } from 'node:fs';
import { lstat, open, realpath, unlink } from 'node:fs/promises';
import { isAbsolute, join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';

// Match Python's sorted compact JSON, including ASCII escapes, after HTTP annotations.
export function catalogDigest(tools) {
  const sorted = JSON.stringify(tools, (_, value) =>
    value && typeof value === 'object' && !Array.isArray(value)
      ? Object.fromEntries(Object.keys(value).sort().map(k => [k,value[k]])) : value);
  const ascii = sorted.replace(/[^ -~]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4,'0'));
  return createHash('sha256').update(ascii).digest('hex');
}

// Volatile, authenticated operator diagnostics only. Never store args, results,
// backend messages, stacks or caller identifiers. Not a transaction journal.
export function searchBudgetExceeded(name, result) {
  if(name!=='search_research_knowledge' || result?.isError!==true)return false;
  const text=result.content?.[0]?.text;
  if(typeof text!=='string' || text.length>2048)return false;
  try {return JSON.parse(text)?.code==='SEARCH_BUDGET_EXCEEDED';}
  catch {return false;}
}

export function createCallTrace() {
  const rows=[], epoch=randomUUID().slice(0,8);
  let seq=0;
  const timelines=new WeakMap();
  const phases=new Set(['queue_entered','slot_acquired','connect_started','connect_finished','first_handshake','idle_probe','probe_complete','catalog_received','sdk_invoked','sdk_reply','sdk_rejected','pool_failed']);
  function mark(row,phase) {
    const t=timelines.get(row);
    if(t && phases.has(phase) && !(phase in t.offset_ms))
      t.offset_ms[phase]=Math.round(performance.now()-t.start);
  }
  function finish(row,stage) {
    row.stage=stage;
    row.finished_at_ms=Date.now();
    const t=timelines.get(row);
    if(t) {
      const total_ms=Math.round(performance.now()-t.start);
      if(stage!=='tool_result' || total_ms>=5000) row.timing={total_ms,offset_ms:t.offset_ms};
      timelines.delete(row);
    }
  }
  return {
    begin(name) {
      // Called only after a server-catalog membership check.
      const row={ref:epoch+':'+(++seq), tool:name, started_at_ms:Date.now(), stage:'admitted'};
      if(rows.length===64) rows.shift();
      timelines.set(row,{start:performance.now(),offset_ms:Object.create(null)});
      rows.push(row); return row;
    },
    mark,finish,
    failure(row,dispatched,error,terminalStdio=false) {
      finish(row,dispatched?'outcome_unknown':'not_dispatched');
      const code=error?.code;
      if(Number.isSafeInteger(code)) row.rpc_code=code;
      // A reported timeout code is not independently observed stdout/commit.
      // Only the gateway private error identity labels terminal stdio.
      row.failure_kind=terminalStdio ? 'terminal_stdio' : code===-32001 ? 'sdk_deadline_code' : 'other_backend_error';
      const msg=dispatched?'Backend call failed; execution outcome may be unknown. Check existing result before retrying.':'Backend unavailable before tool dispatch; no tool executed.';
      return msg+' Diagnostic ref: '+row.ref;
    },
    recent() {return rows;}
  };
}

// Two bounded segments per family. Observed overnight GPT traffic was ~16 MiB.
const SEGMENT_BYTES = 64 * 1024 * 1024, MAX_QUEUE = 256, LINE_BYTES = 320;
const HTTP = new Set([
  'http_entered','origin_rejected','auth_rejected','method_rejected','media_rejected',
  'gateway_busy','body_start','body_rejected','batch_rejected','catalog_wait',
  'sdk_ready','sdk_returned','gateway_error','http_finished_local','http_closed_early',
  'uncatalogued_tool','response_unusable',
]);
const TOOL = new Set([
  'queue_entered','pool_failed','retire_started','retire_finished','search_budget_exceeded',
  'slot_acquired','connect_started','connect_finished','catalog_received',
  'first_handshake','sdk_reply','idle_probe','probe_complete',
  'tool_admitted','backend_send_started','backend_reply','backend_tool_error',
  'backend_outcome_unknown','backend_not_dispatched','backend_queue_rejected','sdk_abort_signal','backend_sdk_rejected',
]);
const RPC = new Map([
  ['server/discover','server_discover'],['initialize','initialize'],['ping','ping'],['tools/list','tools_list'],
  ['resources/list','resources_list'],['resources/templates/list','resource_templates'],
  ['prompts/list','prompts_list'],['completion/complete','completion'],
  ['logging/setLevel','logging_level'],['roots/list','roots_list'],
  ['tools/get','tools_get'],['capabilities/list','capabilities_list'],
  ['tools/call','tools_call'],['notifications/cancelled','cancel_notification'],
  ['notifications/initialized','initialized_notification'],
]);
// Fixed names only; future/unknown catalogue names remain generic in this file.
const NAMED = new Set([
  'archive_research','append_artifact_chunk','begin_artifact_upload','reserve_work','read_state','read_changes','get_team_state','list_incomplete_work','list_team_messages',
  'next_research_problem','propose_claim','commit_result','record_lane_review',
  'record_lane_audit','submit_formalization','request_verification','record_formal_alignment',
  'get_research_identity','get_hub_capabilities','get_verification_profile','search_research_knowledge',
  'get_finalization_target','get_lane_target','read_lane_review', 'request_lean_precheck','read_lean_precheck',
]);
const RPC_ERRORS = new Set([-32603,-32600,-32601,-32602,-32000,-32001]);
const allowedCode = x => Number.isInteger(x) && x >= 100 && x <= 599;
const safePriorRef = x => typeof x === 'string' && /^[0-9a-f]{8}:[1-9][0-9]{0,13}$/.test(x);
const privateMode = s => process.platform === 'win32' || (s.uid === BigInt(process.getuid()) && (s.mode & 0o077n) === 0n);
const same = (a,b) => a.dev === b.dev && a.ino === b.ino;
const canonical = path => process.platform === 'win32' ? resolve(path).toLowerCase() : resolve(path);
const off = () => ({observe:()=>null,metrics:()=>({state:'off'}),close:async()=>{}});

export function createTransportTrace(family, directory=process.env.MATH_GATEWAY_TRACE_DIR,
                                     {segmentBytes=SEGMENT_BYTES,maxQueue=MAX_QUEUE}={}) {
  if (!directory || !['gpt','neon'].includes(family)) return off();
  // Limits may be made *smaller* for isolated fixture tests, never enlarged.
  const cap = Number.isInteger(segmentBytes) && segmentBytes >= LINE_BYTES ? Math.min(segmentBytes,SEGMENT_BYTES) : SEGMENT_BYTES;
  const queueCap = Number.isInteger(maxQueue) && maxQueue > 0 ? Math.min(maxQueue,MAX_QUEUE) : MAX_QUEUE;
  const log = {state:'pending',written:0,possibly_dropped:0,rotations:0,sink_errors:0,observer_errors:0,torn_tails:0};
  const epoch = randomUUID().replaceAll('-',''), queue=[];
  let ordinal=0,requests=0,running=null,dirStat,lockStat,slot=0,closing=false,activated=false;
  const names=[0,1].map(i=>join(directory,`another-${family}-local.${i}.jsonl`));
  const lock=join(directory,`another-${family}-local.writer`);

  // Windows releases a named pipe on process death. Keep the file sentinel
  // for compatibility with older writers, which don't know about this guard.
  // Never take over an unmarked legacy sentinel, even if it looks old.
  const marker='another-trace-v2\n';
  let guard, nextProbe=0;
  async function acquireGuard() {
    const key=createHash('sha256').update(canonical(lock)).digest('hex');
    const server=createServer(socket=>socket.destroy());
    await new Promise((ok,fail)=>{
      server.once('error',fail);
      server.listen({path:'\\\\.\\pipe\\another-trace-'+key,exclusive:true},ok);
    });
    guard=server;
    guard.unref();
  }
  async function claim() {
    const windows=process.platform==='win32';
    if(windows)await acquireGuard();
    let handle;
    try {handle=await open(lock,'wx',0o600);}
    catch(e) {
      if(!windows || e.code!=='EEXIST')throw e;
      const old=await lstat(lock,{bigint:true});
      if(!old.isFile() || old.isSymbolicLink() || old.nlink!==1n ||
         old.size!==BigInt(marker.length) || !privateMode(old))throw e;
      const existing=await open(lock,'r');
      try {
        if(!same(old,await existing.stat({bigint:true})) ||
           await existing.readFile('utf8')!==marker)throw e;
        lockStat=old;
      } finally {await existing.close();}
      return;
    }
    try {
      lockStat=await handle.stat({bigint:true});
      if(windows)await handle.writeFile(marker);
    } finally {await handle.close();}
  }
  async function checkedDirectory() {
    const s=await lstat(directory,{bigint:true});
    if (!s.isDirectory() || s.isSymbolicLink() || !privateMode(s) || (dirStat && !same(dirStat,s)))
      throw new Error('unsafe diagnostic directory');
    return s;
  }
  async function segment(path) {
    let s;
    try {s=await lstat(path,{bigint:true});}
    catch(e) {if(e?.code==='ENOENT')return null;throw e;}
    if (!s.isFile() || s.isSymbolicLink() || s.nlink!==1n || !privateMode(s) || s.size>BigInt(cap))
      throw new Error('unsafe diagnostic segment');
    return s;
  }
  async function init() {
    // Windows requires a private owner/SYSTEM/Administrators DACL and
    // reparse/backup preflight by the operator; POSIX also checks owner/mode.
    if (!isAbsolute(directory) || (process.platform==='win32' && !/^[a-z]:[\\/]/i.test(directory))
        || canonical(await realpath(directory))!==canonical(directory)) throw new Error('diagnostic directory must be a local physical path');
    dirStat=await checkedDirectory();
    await claim();
    const [zero,one]=await Promise.all(names.map(segment));
    slot=one && (!zero || one.mtimeNs>zero.mtimeNs)?1:0;
    log.state='ready';
  }
  async function put(buffer) {
    await checkedDirectory();
    const owns=await lstat(lock,{bigint:true});
    if(!owns.isFile() || !same(owns,lockStat) || owns.nlink!==1n || !privateMode(owns))
      throw new Error('changed diagnostic lock');
    // Keep one byte spare if an old interrupted append needs a separator.
    let info=await segment(names[slot]), rotate=Boolean(info && Number(info.size)>0 && Number(info.size)+1+buffer.length>cap);
    if (rotate) {slot=1-slot;info=await segment(names[slot]);}
    const flag=constants.O_RDWR|(constants.O_NOFOLLOW||0);
    const fd=await open(names[slot],info?flag:'wx',0o600);
    try {
      const current=await fd.stat({bigint:true});
      if (!current.isFile() || current.nlink!==1n || !privateMode(current)
          || (info && (!same(info,current) || current.size!==info.size)))
        throw new Error('changed diagnostic segment');
      if (rotate) {await fd.truncate(0);log.rotations++;}
      const offset=rotate?0:Number(current.size);
      if (offset>0) {
        const last=Buffer.alloc(1);
        if ((await fd.read(last,0,1,offset-1)).bytesRead!==1) throw new Error('diagnostic tail changed');
        if(last[0]!==10) {
          log.torn_tails++;
          // Preserve the old possibly damaged record, but never concatenate
          // it with a good new row. Readers must report/skip malformed tails.
          buffer=Buffer.concat([Buffer.from('\n'),buffer]);
        }
      }
      if (offset+buffer.length>cap) throw new Error('diagnostic size race');
      const {bytesWritten}=await fd.write(buffer,0,buffer.length,offset);
      if (bytesWritten!==buffer.length) throw new Error('partial diagnostic append');
    } finally {await fd.close();}
  }
  async function release() {
    try {await releaseFile();}
    finally {
      lockStat=null; // A later retry must never unlink a previous generation.
      if(guard) {
        const owner=guard;
        guard=null;
        await new Promise(done=>owner.close(done));
      }
    }
  }
  async function releaseFile() {
    if (!lockStat)return;
    await checkedDirectory();
    let current;
    try {current=await lstat(lock,{bigint:true});}catch(e){if(e?.code==='ENOENT')return;throw e;}
    if (!current.isFile() || !same(lockStat,current) || current.nlink!==1n || !privateMode(current))
      throw new Error('changed diagnostic lock');
    await unlink(lock);
    lockStat=null;
  }
  // Single asynchronous writer. No caller waits on any filesystem operation.
  async function drain() {
    let beingWritten=0;
    try {
      if(log.state==='pending')await init();
      while(queue.length) {
        let bytes=0;
        while(beingWritten<queue.length && beingWritten<64 && bytes+queue[beingWritten].length<=cap)
          bytes+=queue[beingWritten++].length;
        await put(Buffer.concat(queue.splice(0,beingWritten),bytes));
        log.written+=beingWritten;beingWritten=0;
      }
    } catch(e) {
      const safe=['EACCES','EPERM','ENOSPC','EEXIST','EADDRINUSE','ENOENT','EBUSY'];
      log.last_failure=safe.includes(e?.code)?e.code:'TRACE_IO';
      log.failed_phase=log.state==='pending'?'init':'append';
      nextProbe=performance.now()+30000;
      log.state='unavailable';log.sink_errors++;log.possibly_dropped+=queue.length+beingWritten;queue.length=0;
      try {await release();}catch{/* stale lock: fail off until operator confirms writer exit */}
    }
  }
  function kick() {
    if(!running && queue.length)
      running=new Promise(done=>setImmediate(done)).then(drain).finally(()=>{running=null;kick();});
  }
  function record(start,stage,fields={}) {
    const n=++ordinal;
    try {
      if(!closing && !running && log.state==='unavailable' && performance.now()>=nextProbe)
        log.state='pending';
      if (log.state==='unavailable'||queue.length>=queueCap) {log.possibly_dropped++;return;}
      const row=Buffer.from(JSON.stringify({v:1,family,epoch,n,at_ms:Date.now(),stage,
        elapsed_ms:Math.round(performance.now()-start),...fields})+'\n');
      if(row.length>LINE_BYTES) {log.possibly_dropped++;return;}
      queue.push(row);
      kick();
    } catch {log.possibly_dropped++;} // instrumentation cannot fail an RPC
  }
  const epochStarted=performance.now();
  function isolated(effect) {
    return (...args)=>{
      try {return effect(...args);}
      catch {log.observer_errors++;return undefined;}
    };
  }
  return {
    observe:isolated((requestID)=>{
      if(closing)return null;
      // Only a process with an actual matching routed request can open a sink.
      if(!activated) {activated=true;record(epochStarted,'epoch_start');}
      const req=++requests, requestStarted=performance.now();
      const fp = typeof requestID==='string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(requestID) ? createHash('sha256').update(requestID.toLowerCase()).digest('hex').slice(0,24) : null; record(requestStarted,'http_entered',fp?{req,request_fp:fp}:{req});
      let toolSequence=0;
      return {
        phase:isolated((stage,status)=>{
          if(HTTP.has(stage))record(requestStarted,stage,allowedCode(status)?{req,status}:{req});
        }),
        envelope:isolated(value=>{
          const type=Array.isArray(value)?'batch':RPC.get(value?.method)||
            (value===null||typeof value!=='object'?'non_object':
             typeof value.method==='string'?(value.method.startsWith('notifications/')?'other_notice':'unknown_method'):
             Object.hasOwn(value,'result')?'response_result':Object.hasOwn(value,'error')?'response_error':
             Object.keys(value).length===0?'empty_object':'missing_method');
          record(requestStarted,'envelope_parsed',{req,type});
        }),
        tool:isolated((name,priorRef)=>{
          const call=++toolSequence, start=performance.now();
          const fields={req,call,tool:NAMED.has(name)?name:'other_catalogued_tool'};
          if(safePriorRef(priorRef))fields.call_ref=priorRef;
          record(start,'tool_admitted',fields);
          return isolated((stage,code)=>{
            if(TOOL.has(stage))record(start,stage,RPC_ERRORS.has(code)?{...fields,rpc_code:code}:fields);
          });
        }),
      };
    }),
    metrics() {return {...log,queued:queue.length,event_attempts:ordinal};},
    async close() {
      if(closing)return;
      closing=true;
      if(activated)record(epochStarted,'epoch_end');
      while(running)await running;
      try {await release();}catch{log.sink_errors++;}
    },
  };
}
