import http from 'node:http';
import { catalogDigest, createCallTrace, createTransportTrace, searchBudgetExceeded } from './call_trace.mjs';
import { timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { ListToolsRequestSchema, CallToolRequestSchema, isInitializeRequest } from '@modelcontextprotocol/sdk/types.js';

const HUB_VERSION = "4.0.0";
const actors = new Set(['gpt']);
const readOnly = new Set(['list_problems','list_artifacts','read_artifact','list_skills','read_skill','read_claim_revision','read_changes','compare_branches','list_incomplete_work','read_verification','get_research_identity','get_lane_target','list_lane_queue','read_literature_text','list_research_archive','read_research_archive','get_research_vote','get_novelty_status','list_research_messages','read_lane_review','read_artifact_attachment','get_hub_capabilities','get_research_portfolio','list_research_directions','search_research_knowledge','get_verification_profile','get_research_health','get_team_state','list_topic_proposals','list_team_messages','get_audit_target','list_audit_findings','list_deferred_revalidation','list_finalization_queue','get_finalization_target']);
const maxBody = 2 * 1024 * 1024;
readOnly.add('read_artifact_upload');
readOnly.add('read_lean_precheck');
const port = Number(process.env.MATH_GATEWAY_PORT || 19870);
const maxRequests = Number(process.env.MATH_GATEWAY_MAX_REQUESTS || 48);
const root = process.env.MATH_HUB_ROOT;
const tokenDir = process.env.MATH_GATEWAY_TOKEN_DIR;
if (!root || !tokenDir || !Number.isInteger(port) || port < 1 || port > 65535 || !Number.isInteger(maxRequests) || maxRequests < 6 || maxRequests > 128) throw new Error('Explicit root, token directory and valid gateway limits required');
let activeRequests=0, peakRequests=0, totalRequests=0, completedRequests=0, rejectedRequests=0, disconnectedRequests=0;
const poolLimit=Number(process.env.MATH_GATEWAY_BACKENDS_PER_FAMILY || 6);
const queueLimit=32;
let activeCalls=0, peakCalls=0, calls=0, errors=0;
const queueWaitMs=15000;
if (!Number.isInteger(poolLimit) || poolLimit<1 || poolLimit>6) throw new Error("Invalid backend pool limit");
const pools=new Map();
const callTrace=createCallTrace();
const transportTrace=createTransportTrace('gpt');
class PoolBusy extends Error {}
const lifecycle = {initialized:0, backend_closed:0, backend_started:0, backend_failed:0, queue_rejected:0};
const failedBackends = new Set();

async function health(res) {
  const live=[...pools.values()].flatMap(p=>p.slots);
  const probes=live.filter(s=>s.client && !s.busy && !s.dead).map(s=>s.pool.probe(s));
  const replies=await Promise.allSettled(probes);
  const failed=replies.some(r=>r.status==='rejected') || failedBackends.size>0;
  const responsive=replies.some(r=>r.status==='fulfilled');
  const busy=[...pools.values()].some(p=>p.slots.some(s=>s.busy&&!s.dead));
  const backend=failed?(responsive||busy?'degraded':'unavailable'):responsive?'ready':busy?'busy':'idle';
  return json(res,backend==='unavailable'?503:200,{ok:backend!=='unavailable',version:HUB_VERSION,backend});
}

const tokens = new Map([...actors].map(actor => [actor, readFileSync(resolve(tokenDir,`${actor}.http.token`), 'utf8').trim()]));
if ([...tokens.values()].some(t => !/^[a-f0-9]{64}$/.test(t))) throw new Error('Invalid HTTP credentials');

function json(res, status, value) {
  if (res.headersSent) return res.end();
  res.writeHead(status, {'content-type':'application/json', 'cache-control':'no-store'});
  res.end(JSON.stringify(value));
}
function auth(req, actor) {
  const match = /^Bearer ([a-f0-9]{64})$/i.exec(req.headers.authorization || '');
  return !!match && timingSafeEqual(Buffer.from(match[1]), Buffer.from(tokens.get(actor)));
}
async function body(req) {
  let length = 0; const parts = [];
  for await (const chunk of req) { length += chunk.length; if (length > maxBody) throw new Error('body too large'); parts.push(chunk); }
  return JSON.parse(Buffer.concat(parts).toString('utf8'));
}
// A replacement child may be started once after EOF before any initialize
// response, only after this pool has previously opened a valid catalog.
// Only a reported terminal stream fault may interrupt a pending request.
// A silent application, JSON-RPC error, and ordinary SDK deadline are unchanged.
const terminalStdioFaults=new WeakSet();
function createStdioFaultFence() {
  let fault, rejectPending, onFault;
  return {
    observe(error) {
      if (fault || !['EPIPE','ECONNRESET','EBADF','ERR_STREAM_DESTROYED','ERR_STREAM_PREMATURE_CLOSE'].includes(error?.code)) return;
      fault=Object.assign(new Error('Backend stdio transport failed'),{code:-32000});
      terminalStdioFaults.add(fault);
      rejectPending?.(fault);
      onFault?.();
    },
    onFault(fn) { onFault=fn; if(fault) fn(); },
    run(fn) {
      if (fault) return Promise.reject(fault);
      if (rejectPending) return Promise.reject(new Error('Backend stdio slot is already busy'));
      let rejectThis;
      return new Promise((resolve,reject)=>{
        rejectPending=rejectThis=reject;
        Promise.resolve().then(()=>{if(fault) throw fault; return fn();}).then(resolve,reject);
      }).finally(()=>{if(rejectPending===rejectThis) rejectPending=null;});
    }
  };
}

// Backend startup may initialize its DB. No worker tools/call has been sent.
async function openBackend(actor, recoverHandshake=false, timing) {
  timing?.("connect_started");
  const pipe=createStdioFaultFence();
  const client = new Client({name:'math-gateway-backend',version:'1.0.0'});
  let closed=false,receivedHandshakeMessage=false,handshakeTransportError=false;
  client.onclose=()=>{closed=true;};
  const child = new StdioClientTransport({command:process.env.ANOTHER_PYTHON || 'python',args:['-u',fileURLToPath(new URL('./stdio_gpt.py',import.meta.url)),actor],env:{MATH_HUB_ROOT:root,...Object.fromEntries(['MATH_HUB_VOTING_MINUTES','MATH_HUB_PROPOSING_MINUTES','MATH_HUB_LEAN_BACKEND','MATH_HUB_WORKER_VAULT_REQUIRED','MATH_HUB_WORKER_VAULT_DIR','MATH_HUB_NEXT_KEY_REQUIRED_ACTORS'].filter(k=>process.env[k]!==undefined).map(k=>[k,process.env[k]]))},stderr:'inherit'});
  // Protocol.connect preserves the transport's existing message callback.
  // A JSON-RPC rejection with the same numeric code is not an EOF.
  let firstMessage=timing;
  child.onmessage=()=>{
    if (!receivedHandshakeMessage) {
      receivedHandshakeMessage=true;
      firstMessage?.("first_handshake");
      firstMessage=null;
    }
  };
  child.onerror=error=>{handshakeTransportError=true;pipe.observe(error);};
  try { await pipe.run(()=>client.connect(child)); }
  catch (error) {
    const lost=closed && !receivedHandshakeMessage && !handshakeTransportError && error?.code===-32000;
    await child.close();
    if (recoverHandshake && lost) return openBackend(actor,false,timing);
    throw error;
  }
  timing?.("connect_finished");
  if (client.getServerVersion()?.version !== HUB_VERSION) { await client.close(); throw new Error("Backend version mismatch"); }
  try {
    const listed=await pipe.run(()=>client.listTools());
    timing?.("catalog_received");
    const tools=listed.tools.map(t=>({...t,annotations:{...t.annotations,readOnlyHint:readOnly.has(t.name)}}));
    return {client,pipe,tools,digest:catalogDigest(tools),instructions:client.getInstructions()};
  } catch(e) { await client.close(); throw e; }
}
class BackendPool {
  constructor(actor) { this.actor=actor; this.slots=[]; this.waiters=[]; this.catalog=null; }
  take() {
    // Reuse a connected backend before paying for another initialization.
    const available=s=>!s.busy&&!s.dead;
    let slot=this.slots.find(s=>available(s)&&s.client) || this.slots.find(available);
    if (!slot && this.slots.length<poolLimit) {
      slot={pool:this,busy:false,dead:false,client:null};
      this.slots.push(slot);
    }
    if(slot) slot.busy=true;
    return slot;
  }
  pump() {
    while(this.waiters.length) {
      const slot=this.take();
      if(!slot) return;
      const w=this.waiters.shift();
      clearTimeout(w.timer);
      w.resolve(slot);
    }
  }
  acquire() {
    const slot=this.take();
    if(slot) return Promise.resolve(slot);
    if(this.waiters.length>=queueLimit) { lifecycle.queue_rejected++; return Promise.reject(new PoolBusy("Backend queue full; no tool executed")); }
    return new Promise((resolve,reject)=>{
      const w={resolve,reject};
      w.timer=setTimeout(()=>{
        const i=this.waiters.indexOf(w);
        if(i>=0) {this.waiters.splice(i,1);lifecycle.queue_rejected++;reject(new PoolBusy("Backend queue wait expired; no tool executed"));}
      },queueWaitMs);
      this.waiters.push(w);
    });
  }
  async retire(slot) {
    slot.dead=true;
    if(!slot.retiring) slot.retiring=(async()=>{
      if(slot.client) await slot.client.close().catch(()=>{});
      this.slots=this.slots.filter(s=>s!==slot);
      this.pump();
    })();
    await slot.retiring;
  }
  release(slot) {
    if(slot.dead) {void this.retire(slot);return;}
    slot.idleSince=performance.now();
    slot.busy=false;
    this.pump();
  }
  async run(fn,expectedDigest=null,freshWrite=false,timing) {
    timing?.("queue_entered");
    const slot=await this.acquire();
    timing?.("slot_acquired");
    try {
      // Only probe a reusable idle pipe, before any application request.
      // Ping has no worker payload and performs no database operation.
      if(freshWrite && slot.client && performance.now()-slot.idleSince>=5000) {
        timing?.("idle_probe");
        try { await slot.pipe.run(()=>slot.client.ping({timeout:2000})); timing?.("probe_complete"); }
        catch(e) {
          if(![-32000,-32001].includes(e?.code)) throw e;
          // Keep exclusive ownership and pool capacity while replacing this
          // idle pipe. Do not reacquire another possibly stale idle slot.
          const stale=slot.client;
          slot.client=null;
          await stale.close();
          slot.dead=false;
        }
      }
      if(!slot.client) {
        const opened=await openBackend(this.actor,this.catalog!==null,timing);
        Object.assign(slot,opened);
        lifecycle.backend_started++;
        // No per-chat auth state is cached here. Backend still authenticates
        // each call's explicit worker_handle and fences mutations in Python.
        const invalidate=closed=>{
          if(slot.dead || slot.client!==opened.client)return;
          if(closed)lifecycle.backend_closed++;
          failedBackends.add(this.actor);
          slot.dead=true;
          if(!slot.busy)void this.retire(slot);
        };
        slot.client.onclose=()=>invalidate(true);
        opened.pipe.onFault(()=>invalidate(false));
        if(this.catalog && this.catalog.digest!==slot.digest) throw new Error("Backend catalog mismatch");
        this.catalog={tools:slot.tools,digest:slot.digest,instructions:slot.instructions};
      }
      if(slot.dead || (expectedDigest&&expectedDigest!==slot.digest))throw new Error("Backend unavailable or catalog mismatch");
      const result=await slot.pipe.run(()=>fn(slot));
      if(!slot.dead)failedBackends.delete(this.actor);
      return result;
    } catch(e) {
      timing?.("pool_failed");
      lifecycle.backend_failed++;
      failedBackends.add(this.actor);
      // Quarantine the slot synchronously. Capacity stays occupied until
      // close settles. A timed-out read need not wait for child teardown.
      timing?.("retire_started");
      const retiring=this.retire(slot).then(()=>timing?.("retire_finished"));
      if(!freshWrite && e?.code===-32001) void retiring.catch(()=>{});
      else await retiring;
      throw e; // never replay an ambiguous call
    } finally {this.release(slot);}
  }
  async metadata() {
    if(this.catalog) return this.catalog;
    if(!this.catalogPromise)this.catalogPromise=this.run(()=>this.catalog).finally(()=>{this.catalogPromise=null;});
    return this.catalogPromise;
  }
  async probe(slot) {
    if(slot.busy||slot.dead)return;
    slot.busy=true;
    try {await slot.pipe.run(()=>slot.client.ping({timeout:2000}));if(!slot.dead)failedBackends.delete(this.actor);}
    catch(e){failedBackends.add(this.actor);await this.retire(slot);throw e;}
    finally{this.release(slot);}
  }
}
function poolFor(actor) {
  if(!pools.has(actor))pools.set(actor,new BackendPool(actor));
  return pools.get(actor);
}
// One SDK Server + transport per HTTP POST. The Python worker handle is
// independently authenticated on every tool call; no identity is stored here.
async function createRequestServer(actor,observation) {
  const pool=poolFor(actor);
  const {tools,digest,instructions}=await pool.metadata();
  const server = new Server({name:`Another-${actor}`,version:HUB_VERSION},{capabilities:{tools:{}},instructions});
  const names = new Set(tools.map(t => t.name));
  const tasks=new Set();
  server.setRequestHandler(ListToolsRequestSchema, async () => ({tools}));
  server.setRequestHandler(CallToolRequestSchema, async ({params},extra) => {
    const task=(async()=>{
    if (!names.has(params.name)) {observation?.phase('uncatalogued_tool');return {content:[{type:'text',text:'Unknown research tool'}],isError:true};}
    const trace=callTrace.begin(params.name);
    const note=observation?.tool(params.name,trace.ref);
    // Observe this SDK envelope only; do not pass the signal to the backend or
    // change dispatch, cancellation, retries, or task lifetime.
    const signal=note?extra?.signal:null;
    const onAbort=()=>note?.('sdk_abort_signal');
    if (signal?.aborted)onAbort();
    else signal?.addEventListener('abort',onAbort,{once:true});
    let result, dispatched=false;
    try {result=await pool.run(async s=>{dispatched=true;callTrace.mark(trace,"sdk_invoked");trace.stage="dispatched";note?.('backend_send_started');activeCalls++;peakCalls=Math.max(peakCalls,activeCalls);calls++;try{const response=await s.client.callTool({name:params.name,arguments:params.arguments || {},_meta:{"another/call_ref":trace.ref}});callTrace.mark(trace,"sdk_reply");note?.("sdk_reply");return response;}catch(e){callTrace.mark(trace,"sdk_rejected");note?.('backend_sdk_rejected',e?.code);throw e;}finally{activeCalls--; }},digest,!readOnly.has(params.name),phase=>{callTrace.mark(trace,phase);note?.(phase);});}
    catch(e) {
      if(e instanceof PoolBusy) {note?.('backend_queue_rejected');callTrace.finish(trace,'queue_rejected');return {content:[{type:'text',text:e.message}],isError:true};}
      note?.(dispatched?'backend_outcome_unknown':'backend_not_dispatched',e?.code);
      errors++;
      return {content:[{type:'text',text:callTrace.failure(trace,dispatched,e,terminalStdioFaults.has(e))}],isError:true};
    } finally {signal?.removeEventListener('abort',onAbort);}
    if(searchBudgetExceeded(params.name,result))note?.('search_budget_exceeded');
    note?.(result.isError?'backend_tool_error':'backend_reply');
    callTrace.finish(trace,result.isError?'tool_error':'tool_result');
    if (params.name === 'get_hub_capabilities' && !result.isError) {
      const content=result.content[0];
      content.text=content.text.replace(/("catalog_digest"\s*:\s*")[a-f0-9]{64}"/,(_,prefix)=>prefix+digest+'"');
    }
    return result;
    })();
    tasks.add(task);try{return await task;}finally{tasks.delete(task);}
  });
  const transport=new StreamableHTTPServerTransport({sessionIdGenerator:undefined,enableJsonResponse:true});
  try { await server.connect(transport); return {server,transport,tasks}; }
  catch(error) { await server.close(); throw error; }
}

function rpcError(res,status,code,message,id=null) {
  return json(res,status,{jsonrpc:'2.0',id,error:{code,message}});
}
// Bootstrap only SDK handshakes and catalog reads. The second slot opens
// after the first has passed validation. No application request is replayed.
const warmup = {state:'off', phases:[]};
async function primeBackends() {
  if(process.env.MATH_GATEWAY_PRIME !== '1')return;
  const pool=poolFor('gpt');
  const start=performance.now();
  const mark=stage=>warmup.phases.push([stage,Math.round(performance.now()-start)]);
  warmup.state='running';
  try {
    await pool.run(async () => {
      if(poolLimit>1 && pool.slots.length===1 && !pool.waiters.length)
        await pool.run(async ()=>{
          // Serial startup, bounded by configured capacity. Yield to real waiters.
          if(process.env.MATH_GATEWAY_PRIME_THIRD==='1' && poolLimit>2 && pool.slots.length===2 && !pool.waiters.length)
            await pool.run(async ()=>{
              if(process.env.MATH_GATEWAY_PRIME_FOURTH==='1' && poolLimit>3 &&
                 pool.slots.length===3 && !pool.waiters.length)
                await pool.run(()=>undefined,null,false,mark);
            },null,false,mark);
        },null,false,mark).catch(()=>{warmup.state='partial';});
    },null,false,mark);
    if(warmup.state==='running')warmup.state='ready';
  } catch {warmup.state='failed';}
}
const inflight=new Set();
const listener=http.createServer(async(req,res)=>{
  let reserved=false, pair, done, observation;
  try {
    const url=new URL(req.url,'http://127.0.0.1');
    if(url.pathname==='/healthz' && req.method==='GET')return await health(res);
    if(url.pathname==='/metrics' && req.method==='GET'){
      if(!auth(req,'gpt'))return json(res,401,{error:'unauthorized'});
      const diagnostic=transportTrace.metrics();
      return json(res,200,{mode:'stateless',sessions:0,activeRequests,peakRequests,totalRequests,completedRequests,rejectedRequests,disconnectedRequests,max_requests:maxRequests,pending:0,activeCalls,peakCalls,calls,errors,createdSessions:0,retiredSessions:0,rss_bytes:process.memoryUsage().rss,backend_limit_per_family:poolLimit,backends:[...pools.values()].map(p=>({family:p.actor,slots:p.slots.length,busy:p.slots.filter(s=>s.busy).length,queued:p.waiters.length})),recent_calls:callTrace.recent(),lifecycle,warmup,...(diagnostic.state==='off'?{}:{transport_trace:diagnostic})});
    }
    if(url.pathname!=='/gpt/mcp')return json(res,404,{error:'not_found'});
    observation=transportTrace.observe(req.headers['x-request-id']);
    if(observation) {
      res.once('finish',()=>observation.phase('http_finished_local',res.headersSent?res.statusCode:undefined));
      res.once('close',()=>{if(!res.writableFinished)observation.phase('http_closed_early',res.headersSent?res.statusCode:undefined);});
    }
    if(req.headers.origin && ![`http://127.0.0.1:${port}`,`http://localhost:${port}`].includes(req.headers.origin)){observation?.phase('origin_rejected',403);return rpcError(res,403,-32000,'Origin denied');}
    if(!auth(req,'gpt')){observation?.phase('auth_rejected',401);res.setHeader('WWW-Authenticate','Bearer');return rpcError(res,401,-32000,'Unauthorized');}
    // No server-push or session deletion in stateless mode. MCP clients can
    // continue using POST; a 405 GET is explicitly supported by the protocol.
    if(req.method!=='POST'){observation?.phase('method_rejected',405);res.setHeader('Allow','POST');return rpcError(res,405,-32000,'Method not allowed');}
    if(!String(req.headers['content-type']).toLowerCase().startsWith('application/json')){observation?.phase('media_rejected',415);return rpcError(res,415,-32000,'Unsupported media type');}
    if(activeRequests>=maxRequests){observation?.phase('gateway_busy',503);rejectedRequests++;res.setHeader('Retry-After','1');return rpcError(res,503,-32000,'Gateway busy; no tool executed');}
    reserved=true;activeRequests++;totalRequests++;peakRequests=Math.max(peakRequests,activeRequests);
    res.once('close',()=>{if(!res.writableFinished)disconnectedRequests++;});
    let finish;done=new Promise(resolve=>{finish=resolve;});inflight.add(done);done.finish=finish;
    observation?.phase('body_start');
    let parsed;try{parsed=await body(req);}catch{observation?.phase('body_rejected');return rpcError(res,400,-32700,'Invalid JSON or size');}
    observation?.envelope(parsed);
    // Limit legacy JSON-RPC batches and reject duplicate request IDs; no
    // request can occupy unbounded backend queue slots or collide in SDK maps.
    if(Array.isArray(parsed)){
      const ids=parsed.filter(x=>x && typeof x==='object' && Object.hasOwn(x,'id')).map(x=>x.id);
      if(!parsed.length||parsed.length>16||new Set(ids).size!==ids.length){observation?.phase('batch_rejected',400);return rpcError(res,400,-32600,'Invalid or oversized batch');}
    }
    if(res.destroyed){observation?.phase('response_unusable');return;}
    observation?.phase('catalog_wait');
    pair=await createRequestServer('gpt',observation);
    if(res.destroyed){observation?.phase('response_unusable');return;}
    observation?.phase('sdk_ready');
    await pair.transport.handleRequest(req,res,parsed);
    observation?.phase('sdk_returned',res.headersSent?res.statusCode:undefined);
    if(isInitializeRequest(parsed)&&res.statusCode===200)lifecycle.initialized++;
  }catch(error){observation?.phase('gateway_error');if(error instanceof PoolBusy){res.setHeader('Retry-After','1');rpcError(res,503,-32000,error.message);}else{console.error('Gateway request failed:',error?.message);rpcError(res,500,-32603,'Gateway error; verify existing result before retrying');}}
  finally{
    if(pair){await Promise.allSettled([...pair.tasks]);await pair.server.close().catch(()=>{});}
    if(reserved){activeRequests--;completedRequests++;inflight.delete(done);done.finish();}
  }
});
listener.requestTimeout=30000;
listener.headersTimeout=15000;
listener.listen(port,'127.0.0.1',()=>{
  console.log('Math MCP gateway ready on 127.0.0.1:'+port+' (stateless)');
  const task=primeBackends();
  inflight.add(task);
  task.finally(()=>inflight.delete(task));
});
async function closeDiagnostics() {
  let timer;
  try {await Promise.race([transportTrace.close(),new Promise(resolve=>{timer=setTimeout(resolve,250);})]);}
  finally {clearTimeout(timer);}
}
for(const sig of ['SIGINT','SIGTERM'])process.on(sig,()=>{listener.close();void Promise.allSettled([...inflight]).then(()=>Promise.allSettled([...pools.values()].flatMap(p=>p.slots.map(s=>p.retire(s))))).then(closeDiagnostics).then(()=>process.exit(0));});
