// Separate per-family pools. Only initialization and idle ping may be retried.
// Captured at HTTP ingress, including body, catalog and idle reconnect time.
// Do not pass this signal into an in-flight call: execution may already have begun.
export function transportLimit(configured, queueWaitMs) {
  // Configured only by the operator after measuring the complete route.
  if (configured != null && !/^[1-9][0-9]{0,5}$/.test(String(configured)))
    throw new Error("Invalid Next transport limit");
  const limit = Number(configured ?? 60000);
  if (!Number.isSafeInteger(limit) || limit <= queueWaitMs || limit > 300000)
    throw new Error("Invalid Next transport limit");
  return limit;
}

export function nextTimeout(limit, started, now=performance.now(), wall=Date.now()) {
  if (!Number.isFinite(now) || !Number.isFinite(started) || now < started)
    throw new Error("Invalid Next transport clock");
  const timeout = Math.floor(limit - (now - started));
  if (!Number.isSafeInteger(timeout) || timeout <= 0) throw new Error("Next transport expired before dispatch");
  return { timeout, until: wall + timeout };
}

export function dispatchWindow(req, res, budgetMs) {
  const deadline=performance.now()+budgetMs;
  return signal => {
    const allowed=()=>!signal?.aborted && !req.aborted && !res.destroyed &&
      !res.closed && !res.writableEnded && !res.socket?.destroyed && performance.now()<deadline;
    allowed.deadline=deadline;
    allowed.watch=cancel=>{
      res.once('close',cancel);
      signal?.addEventListener('abort',cancel,{once:true});
      return ()=>{
        res.off('close',cancel);
        signal?.removeEventListener('abort',cancel);
      };
    };
    return allowed;
  };
}

export function createPoolClass({
  openBackend, terminalStdioFaults, lifecycle, failedBackends, PoolBusy, poolLimit, queueLimit, queueWaitMs
}) {
  class BackendPool {
    constructor(actor) {
      this.actor=actor; this.slots=[]; this.waiters=[]; this.catalog=null;
      this.sequence=0;
      // One gate per family. An empty gate allows one replacement, an owner
      // holds it, a failed replacement waits for fresh evidence.
      this.failure=null;
    }
    idle(slot) { return performance.now()-slot.idleSince>=5000; }
    canReplace(live,order,reserved) {
      if(!reserved && this.slots.length>=poolLimit)return false;
      const gate=this.failure;
      const starting=this.slots.some(s=>s.starting && s.failedThrough===undefined);
      // An idle timeout alone cannot collapse several existing positions
      // into one. Each may replace its own client once, as on initial use.
      if(!gate)return !!reserved || live || !failedBackends.has(this.actor) || !starting;
      if(gate.owner)return false;
      // An independent call that already owns a dead pipe can renew
      // after cooldown. An unrelated idle peer may never be touched.
      if(gate.order)return gate.cooled && this.sequence>gate.order &&
        ((reserved && order>gate.through) || (gate.success && live));
      if(live)return true;
      // A later request may enable an opening for the original FIFO head.
      return !starting && !this.slots.some(s=>s.probing) && (order>gate.through ||
        this.waiters.some(w=>w.order>gate.through && w.deadline>performance.now()));
    }
    connectionFailed(slot) {
      if(slot.failedThrough!==undefined)return;
      failedBackends.add(this.actor);
      this.failure??={};
      // onclose, the SDK rejection and cleanup may report the same loss.
      // Record arrival order at first detection, never at cleanup time.
      slot.failedThrough=this.sequence;
      this.failure.through=Math.max(this.failure.through??0,slot.failedThrough);
      if(this.failure.owner!==slot)return;
      const gate=this.failure={order:this.failure.through,through:this.failure.through};
      setTimeout(()=>{
        if(this.failure===gate){gate.cooled=true;this.pump();}
      },2000).unref?.();
    }
    take(order,reserved=null) {
      // A failed preflight keeps exclusive ownership of its original
      // position. It cannot take a different request's pipe.
      if(!reserved) {
        const idle=this.slots.find(s=>!s.busy&&!s.dead&&s.client);
        if(idle){idle.busy=true;return idle;}
      }
      const live=this.slots.some(s=>s.client&&!s.dead&&!s.starting&&
        (s.verifiedAtDispatch || !this.idle(s)));
      if(!this.canReplace(live,order,reserved))return;
      const slot=reserved || {pool:this,busy:true,client:null};
      slot.dead=false;
      slot.starting=true;
      // A cancelled reservation must leave the original failure fence intact.
      if(this.failure)this.failure.owner=slot;
      if(!reserved)this.slots.push(slot);
      return slot;
    }
    pump() {
      // A waiter for a specific slot never holds up a free sibling.
      for(let i=0;i<this.waiters.length;) {
        const w=this.waiters[i];
        if(performance.now()>=w.deadline || (w.allowed && !w.allowed())){this.waiters.splice(i,1);w.expire();continue;}
        if(!this.slots.length && w.order>this.failure?.through)this.failure=null;
        const slot=this.take(w.order,w.reserved);
        if(!slot) {
          const gate=this.failure;
          // Ordinary callers can still use capacity freed by retirement.
          // Only a renewal can be stranded while its slot is still held.
          const pending=w.reserved
            ? this.slots.some(s=>!s.closedForRenewal || s.starting)
            : this.slots.length>0;
          const cooling=gate?.order && !gate.cooled && w.order>gate.through;
          if(!gate || pending || (w.reserved && cooling)){i++;continue;}
        }
        this.waiters.splice(i,1);
        w.clear();
        if(slot)w.resolve(slot);
        else w.reject(new Error("Backend startup failed before dispatch"));
      }
    }
    acquire(order,queuedAt,reserved=null,allowed) {
      if(allowed && !allowed())throw new Error("Request ended before dispatch");
      if(!this.waiters.length || (reserved && this.waiters[0].order>order)) {
        const slot=this.take(order,reserved);
        if(slot)return Promise.resolve(slot);
      }
      const deadline=Math.min(queuedAt+queueWaitMs,allowed?.deadline??Infinity);
      return new Promise((resolve,reject)=>{
        const w={resolve,reject,order,deadline,reserved,allowed};
        w.clear=()=>{clearTimeout(w.timer);w.unwatch?.();};
        w.expire=()=>{
          w.clear();
          lifecycle.queue_rejected++;
          reject(new PoolBusy("Backend queue wait expired; no tool executed"));
        };
        const cancel=()=>{
          const i=this.waiters.indexOf(w);
          if(i>=0){this.waiters.splice(i,1);w.expire();this.pump();}
        };
        w.timer=setTimeout(cancel,Math.max(0,deadline-performance.now()));
        w.unwatch=allowed?.watch?.(cancel);
        this.waiters.push(w);
        if(reserved)this.waiters.sort((a,b)=>a.order-b.order);
        // A new arrival can enable recovery for the FIFO head. Drain
        // synchronously before deciding whether the new tail still fits.
        this.pump();
        if(!reserved && this.waiters.length>queueLimit &&
           this.waiters.filter(item=>!item.reserved).length>queueLimit){
          this.waiters.pop();
          w.clear();
          lifecycle.queue_rejected++;
          reject(new PoolBusy("Backend queue full; no tool executed"));
        }
      });
    }
    async retire(slot) {
      slot.dead=true;
      if(!slot.retiring) slot.retiring=(async()=>{
        if(slot.client)try {await slot.client.close();} catch {}
        this.slots=this.slots.filter(s=>s!==slot);
        this.pump();
      })();
      await slot.retiring;
    }
    release(slot,refresh=true) {
      if(slot.dead) {void this.retire(slot);return;}
      // A refused stale read supplied no liveness evidence for the next write.
      if(refresh)slot.idleSince=performance.now();
      slot.busy=false;
      this.pump();
    }
    confirmed() {
      failedBackends.delete(this.actor);
      if(this.failure?.order)this.failure.success=true;
    }
    async ping(slot) {
      slot.probing=true;
      try {
        await slot.pipe.run(()=>slot.client.ping({timeout:2000}));
        if(slot.dead)throw Object.assign(new Error("Backend closed during ping"),{code:-32000});
        this.confirmed();
      } finally {slot.probing=false;}
    }
    async run(fn,expectedDigest=null,freshWrite=false,timing,canStart) {
      if(canStart && !canStart())throw new Error("Request ended before dispatch");
      let refused=false;
      timing?.("queue_entered");
      const order=++this.sequence, queuedAt=performance.now();
      if(!this.waiters.length && !this.slots.length)this.failure=null;
      const slot=await this.acquire(order,queuedAt,null,canStart);
      const check=()=>{
        if(canStart && !canStart()){
          refused=true;
          // An unused opening has no client to return to the pool.
          if(!slot.client){
            slot.dead=true;
            if(this.failure?.owner===slot)delete this.failure.owner;
          }
          throw new Error("Request ended before dispatch");
        }
      };
      timing?.("slot_acquired");
      try {
        check();
        // Only probe a reusable idle pipe, before any application request.
        // Ping has no worker payload and performs no database operation.
        if(freshWrite && slot.client && this.idle(slot)) {
          timing?.("idle_probe");
          try {
            await this.ping(slot);
            slot.idleSince=performance.now();
            timing?.("probe_complete");
          } catch(e) {
            if(![-32000,-32001].includes(e?.code))throw e;
            const stale=slot.client;
            slot.dead=true;
            slot.client=null;
            this.pump(); // The probe no longer blocks independent positions.
            await stale.close();
            slot.closedForRenewal=true;
            // A close may outlast the queue budget. The position is still
            // owned; any additional wait for the gate uses the original deadline.
            check();
            await this.acquire(order,queuedAt,slot,canStart);
            check();
          }
        }
        if(!slot.client) {
          // The recovery itself is already the replacement. No nested EOF retry.
          const reserveRetry=lost=>{
            const retry=lost && (!canStart || canStart()) && !slot.closedForRenewal && !this.failure && this.catalog!==null &&
              !failedBackends.has(this.actor);
            // A reserved retry has its own failure boundary. Its later
            // loss must include arrivals during the second handshake.
            if(retry){this.failure={owner:slot};failedBackends.add(this.actor);}
            else this.connectionFailed(slot);
            return retry;
          };
          const opened=await openBackend(this.actor,reserveRetry,timing);
          Object.assign(slot,opened);
          lifecycle.backend_started++;
          // No per-chat auth state is cached here. Backend still authenticates
          // each call's explicit worker_handle and fences mutations in Python.
          const invalidate=closed=>{
            if(slot.dead || slot.client!==opened.client)return;
            if(closed)lifecycle.backend_closed++;
            // An idle probe carries no application data. Only a real
            // startup or tool failure should trip the stronger gate.
            if(slot.busy && !slot.probing)this.connectionFailed(slot);
            else if(!slot.busy)failedBackends.add(this.actor);
            slot.dead=true;
            if(!slot.busy)void this.retire(slot);
          };
          slot.client.onclose=()=>invalidate(true);
          opened.pipe.onFault(()=>invalidate(false));
          if(this.catalog && this.catalog.digest!==slot.digest) throw new Error("Backend catalog mismatch");
          this.catalog={tools:slot.tools,digest:slot.digest,instructions:slot.instructions};
        }
        if(slot.dead || (expectedDigest&&expectedDigest!==slot.digest))throw new Error("Backend unavailable or catalog mismatch");
        if(slot.starting) {
          // A sibling handshake cannot release another slot's reservation.
          if(this.failure?.owner===slot)this.failure=null;
          this.confirmed();
          delete slot.failedThrough;
          delete slot.closedForRenewal;
          slot.starting=false;
          slot.idleSince=performance.now();
        }
        const result=await slot.pipe.run(()=>{
          // An unprobed stale read proves liveness only on completion.
          slot.verifiedAtDispatch=!this.idle(slot);
          this.pump(); // Let waiters progress before this tool completes.
          // Last synchronous check after all queue/probe/handshake awaits.
          check();
          return fn(slot);
        });
        if(!slot.dead)this.confirmed();
        return result;
      } catch(e) {
        // A cancelled renewal still owns a dead slot. The finally block
        // retires it without counting a second backend failure.
        if(refused || (slot.closedForRenewal && e instanceof PoolBusy))throw e;
        timing?.("pool_failed");
        lifecycle.backend_failed++;
        if(!slot.closedForRenewal || slot.starting)this.connectionFailed(slot);
        // Quarantine the slot synchronously. Capacity stays occupied until
        // close settles. A timed-out or disconnected read can reply meanwhile.
        timing?.("retire_started");
        const retiring=this.retire(slot).then(()=>timing?.("retire_finished"));
        if(!freshWrite && (e?.code===-32001 || terminalStdioFaults.has(e))) void retiring.catch(()=>{});
        else await retiring;
        throw e; // never replay an ambiguous call
      } finally {slot.verifiedAtDispatch=false;this.release(slot,!refused);}
    }
    isBusy(error) { return error instanceof PoolBusy; }
    async metadata() {
      if(this.catalog) return this.catalog;
      if(!this.catalogPromise)this.catalogPromise=this.run(()=>this.catalog).finally(()=>{this.catalogPromise=null;});
      return this.catalogPromise;
    }
    async probe(slot) {
      if(slot.busy||slot.dead)return;
      slot.busy=true;
      try {
        await this.ping(slot);
      }
      catch(e){
        failedBackends.add(this.actor);
        const closing=this.retire(slot);
        this.pump(); // Use other free capacity while this slot closes.
        await closing;
        throw e;
      }
      finally{this.release(slot);}
    }
  }
  return BackendPool;
}
