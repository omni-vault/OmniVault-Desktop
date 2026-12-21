// The extension's own signAssertion must work with a passkey created by the Rust core, and WebCrypto must accept it.
// Usage: node testvectors/verify-created.mjs <path to OmniVault checkout>
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { webcrypto } from 'node:crypto';
globalThis.crypto ??= webcrypto;
const wa = await import(pathToFileURL(`${process.argv[2]}/src/lib/webauthn.js`).href);
const c = JSON.parse(readFileSync(new URL('./rust-created.json', import.meta.url)));
const u = (s) => new Uint8Array(Buffer.from(s, 'base64url'));
const cd = wa.clientDataJSON({ type: 'webauthn.get', challenge: 'YWJj', origin: 'https://example.com' });
const r = await wa.signAssertion({ record: c.record, clientData: cd, userVerified: true });
const key = await webcrypto.subtle.importKey('spki', u(c.spki), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
const der = u(r.signature); let p = 2; const sig = new Uint8Array(64);
for (let i = 0; i < 2; i++) { let b = der.slice(p + 2, p + 2 + der[p + 1]); p += 2 + der[p + 1]; while (b.length > 32) b = b.slice(1); sig.set(b, i * 32 + 32 - b.length); }
const hash = new Uint8Array(await webcrypto.subtle.digest('SHA-256', cd));
const ok = await webcrypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig, new Uint8Array([...u(r.authenticatorData), ...hash]));
if (!ok) { console.error('FAIL: extension signature on Rust-created passkey does not verify'); process.exit(1); }
console.log('extension signs with the Rust-created passkey; WebCrypto verifies');
