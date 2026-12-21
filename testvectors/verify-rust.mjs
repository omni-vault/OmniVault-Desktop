// Verifies signatures produced by the Rust crate (testvectors/rust-assertions.json) with WebCrypto.
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
const v = JSON.parse(readFileSync(new URL('./passkeys.json', import.meta.url)));
const r = JSON.parse(readFileSync(new URL('./rust-assertions.json', import.meta.url)));
const u = (s) => new Uint8Array(Buffer.from(s, 'base64url'));
const key = await webcrypto.subtle.importKey('spki', u(v.spki), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
// DER -> P1363
function derToP1363(d) {
  let p = 2; const out = new Uint8Array(64);
  for (let i = 0; i < 2; i++) { let n = d[p + 1]; let b = d.slice(p + 2, p + 2 + n); p += 2 + n; while (b.length > 32) b = b.slice(1); out.set(b, i * 32 + 32 - b.length); }
  return out;
}
let ok = 0;
for (const a of r) {
  const auth = u(a.authenticatorData);
  const hash = new Uint8Array(await webcrypto.subtle.digest('SHA-256', u(a.clientDataJSON)));
  const signed = new Uint8Array([...auth, ...hash]);
  const good = await webcrypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, derToP1363(u(a.signature)), signed);
  if (!good) { console.error('FAIL'); process.exit(1); }
  ok++;
}
console.log(`WebCrypto verified ${ok}/${r.length} Rust signatures`);
