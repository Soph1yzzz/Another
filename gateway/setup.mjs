import { mkdirSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
const dir = new URL('./data/', import.meta.url);
mkdirSync(dir, { recursive: true });
for (const actor of ['gpt', 'neon']) {
  try { writeFileSync(new URL(`${actor}.http.token`, dir), randomBytes(32).toString('hex'), { flag: 'wx', mode: 0o600 }); }
  catch (e) { if (e.code !== 'EEXIST') throw e; }
}
console.log(`HTTP credentials ready: ${fileURLToPath(dir)} (not printed)`);
