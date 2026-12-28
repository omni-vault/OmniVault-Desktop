// Writes testvectors/link.json, or checks with `--check` that the file is what this code gives.
// The Rust test in crates/link answers the same messages with the same numbers and has to give the same bytes.
import { readFileSync, writeFileSync } from 'node:fs';
import { code, commitment, concat, importPsk, startLink, startPairing } from './link.mjs';

const file = new URL('./link.json', import.meta.url);
const hex = (b) => Buffer.from(b).toString('hex');
const bytes = (n, from) => Uint8Array.from({ length: n }, (_, i) => (from + i * 7) & 0xff);
const same = (a, b) => { if (hex(a) !== hex(b)) throw new Error('the two sides differ'); };
const digest = async (b) => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', b)));

const seeds = { extension: bytes(32, 1), app: bytes(32, 90) };
const numbers = { extension: bytes(32, 33), app: bytes(32, 120) };
const paired = { id: bytes(16, 200), key: bytes(32, 5) };

const ext = await startPairing(seeds.extension);
const app = await startPairing(seeds.app);
const first = await ext.first();
const second = await app.answer(first);
await ext.finish(second);
same(ext.h, app.h);
const [e, a] = [await ext.channel(true), await app.channel(false)];
const commit = await e.seal(await commitment(ext.h, numbers.extension));
await a.open(commit);
const number = await a.seal(numbers.app);
same(await e.open(number), numbers.app);
const reveal = await e.seal(numbers.extension);
await a.open(reveal);
const keys = await a.seal(concat(paired.id, paired.key));
same(await e.open(keys), concat(paired.id, paired.key));
const pairing = { first, second, commit, number, reveal, keys };

const ext2 = await startLink(paired.id, await importPsk(paired.key), seeds.extension);
const app2 = await startLink(paired.id, await importPsk(paired.key), seeds.app);
const first2 = await ext2.first();
const second2 = await app2.answer(first2);
await ext2.finish(second2);
const [e2, a2] = [await ext2.channel(true), await app2.channel(false)];
const question = new TextEncoder().encode('{"op":"status"}');
const ask = await e2.seal(question);
same(await a2.open(ask), question);
const long = Uint8Array.from({ length: 150000 }, (_, i) => i & 0xff);
const answer = await a2.seal(long);
same(await e2.open(answer), long);

const all = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, hex(v)]));
const out = `${JSON.stringify({
  seeds: all(seeds),
  numbers: all(numbers),
  paired: all(paired),
  pairing: { ...all(pairing), code: await code(ext.h, numbers.app, numbers.extension) },
  link: { first: hex(first2), second: hex(second2), ask: hex(ask), question: hex(question), longAnswerSha256: await digest(answer) },
}, null, 2)}\n`;
if (process.argv[2] === '--check') {
  if (readFileSync(file, 'utf8') !== out) { console.error('testvectors/link.json is out of date'); process.exit(1); }
  console.log('link vectors match');
} else writeFileSync(file, out);
