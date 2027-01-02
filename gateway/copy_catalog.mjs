import { catalogDigest } from './call_trace.mjs';

// One per Gateway family. The private schema is compared in full by the pool.
// Readiness only controls discovery. Python still checks every operation.
const copies = new Set(['save_request_copy', 'read_request_copy']);
export function createCopyCatalog(readOnly) {
  let confirmed;
  function inspect(listed, expected) {
    const tools=listed.tools.map(t=>({...t,annotations:{...t.annotations,readOnlyHint:readOnly.has(t.name)}}));
    const digest=catalogDigest(tools);
    if (expected && expected!==digest) throw new Error('Backend catalog mismatch');
    if (listed._meta?.['another/copyReady']===true &&
        [...copies].every(name=>tools.some(t=>t.name===name))) confirmed=digest;
    return {tools,digest};
  }
  function visible(meta) {
    return confirmed===meta.digest ? meta.tools : meta.tools.filter(t=>!copies.has(t.name));
  }
  async function list(pool,meta,canStart) {
    // Cold, configured but never ready. Recheck only on explicit discovery.
    if (confirmed!==meta.digest && meta.tools.some(t=>copies.has(t.name))) {
      try {
        await pool.run(async s=>inspect(await s.client.listTools(),meta.digest),meta.digest,false,undefined,canStart);
      } catch (error) {
        // Discovery only. Never hide a schema mismatch, cancellation or unknown fault.
        if ((canStart && !canStart()) || (!pool.isBusy?.(error) && ![-32000,-32001].includes(error?.code)))
          throw error;
      }
    }
    return {tools:visible(meta)};
  }
  function describe(content,tools) {
    const info=JSON.parse(content.text);
    const ordinary=names=>names.filter(n=>!copies.has(n));
    const names=tools.map(t=>t.name);
    if (JSON.stringify(ordinary(info.tools))!==JSON.stringify(ordinary(names)))
      throw new Error('Backend catalog mismatch');
    // Keep unrelated JSON values intact, including integers beyond Number.MAX_SAFE_INTEGER.
    const digest=catalogDigest(tools);
    const text=content.text
      .replace(/("tools"\s*:\s*)\[[^\]]*\]/,(_,prefix)=>prefix+JSON.stringify(names))
      .replace(/("catalog_digest"\s*:\s*")[a-f0-9]{64}"/,(_,prefix)=>prefix+digest+'"');
    const checked=JSON.parse(text);
    if (JSON.stringify(checked.tools)!==JSON.stringify(names) || checked.features.catalog_digest!==digest)
      throw new Error('Backend catalog mismatch');
    content.text=text;
  }
  return {inspect,visible,list,describe};
}
