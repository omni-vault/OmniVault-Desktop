// Generates testvectors/passkeys.json from the extension's own WebAuthn code (reference implementation).
// Usage: node testvectors/generate.mjs <path to OmniVault repo> > testvectors/passkeys.json
import { pathToFileURL } from 'node:url';
import { webcrypto } from 'node:crypto';
const repo = process.argv[2];
globalThis.crypto ??= webcrypto;
const m = (f) => import(pathToFileURL(`${repo}/src/lib/${f}`).href);
const wa = await m('webauthn.js');
const { b64url, fromB64 } = await m('bytes.js');
const subtle = webcrypto.subtle;

// Fixed key pair (generated once, pinned here so the vectors are reproducible).
const FIXED_PKCS8 = process.env.FIXED_PKCS8 || 'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgwqsStBBd_SAIvwAOpw-kbQg3yEt8ZN65YgAoWEabLOahRANCAAQV4aHLQ_ALLl0gFqTs5LMi6TFLik5hVcHj8toI7Y4NIDeJrFBxjPM3gw_vHwp1Th3cLjkYAGHHXn3fd9wsAVbJ';
let pkcs8 = FIXED_PKCS8 ? fromB64(FIXED_PKCS8) : null;
if (!pkcs8) {
  const p = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  pkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', p.privateKey));
  console.error('FIXED_PKCS8=' + b64url(pkcs8));
}
const priv = await subtle.importKey('pkcs8', pkcs8, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
const jwkPriv = await subtle.exportKey('jwk', priv);
const jwk = { kty: 'EC', crv: 'P-256', x: jwkPriv.x, y: jwkPriv.y };
const pub = await subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
const spki = new Uint8Array(await subtle.exportKey('spki', pub));
const hex = (u) => Buffer.from(u).toString('hex');
const enc = new TextEncoder();

const out = { description: 'OmniVault passkey test vectors (reference: src/lib/webauthn.js)', pkcs8: b64url(pkcs8), spki: b64url(spki), jwk, ids: [], cose: null, authData: [], clientData: [], attestation: [], der: [], assertion: [] };

// credential id conversions
for (const bytes of [new Uint8Array(16).map((_, i) => i * 17), new Uint8Array(32).map((_, i) => i), new Uint8Array(1).fill(7)]) {
  const s = wa.credentialIdString(bytes);
  out.ids.push({ bytes: hex(bytes), string: s });
}
out.ids.push({ bytes: null, string: 'not-a-guid', valid: false });

out.cose = hex(wa.coseKey(jwk));

const idBytes = new Uint8Array(16).map((_, i) => 0xa0 + i);
for (const c of [
  { rpId: 'example.com', userVerified: true, counter: 0 },
  { rpId: 'webauthn.io', userVerified: false, counter: 5 },
  { rpId: 'sub.example.co.uk', userVerified: true, counter: 0x01020304 },
]) {
  out.authData.push({ ...c, hex: hex(await wa.authenticatorData(c)) });
}
const att = { rpId: 'example.com', userVerified: true, counter: 0, attested: { credentialId: idBytes, publicKey: wa.coseKey(jwk) } };
const attAuth = await wa.authenticatorData(att);
out.attestation.push({ rpId: 'example.com', userVerified: true, credentialIdHex: hex(idBytes), authDataHex: hex(attAuth), attestationObjectHex: hex(wa.cbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', attAuth]]))) });

for (const c of [
  { type: 'webauthn.get', challenge: 'dGVzdC1jaGFsbGVuZ2U', origin: 'https://example.com' },
  { type: 'webauthn.create', challenge: 'YWJj', origin: 'https://example.com', crossOrigin: true, topOrigin: 'https://top.example' },
  { type: 'webauthn.get', challenge: 'YWJj', origin: 'https://a.example', crossOrigin: false, topOrigin: 'https://ignored.example' },
]) out.clientData.push({ ...c, json: new TextDecoder().decode(wa.clientDataJSON(c)) });

// P1363 -> DER edge cases (leading zeros, high bit)
const mk = (r, s) => { const u = new Uint8Array(64); u.set(r, 32 - r.length); u.set(s, 64 - s.length); return u; };
for (const [r, s] of [[[1], [2]], [[0x80], [0x7f]], [new Array(32).fill(0xff), new Array(32).fill(0x01)], [[0, 0, 5], [0x90, 0x00]]]) {
  const sig = mk(r, s);
  out.der.push({ p1363: hex(sig), der: hex(wa.p1363ToDer(sig)) });
}

// Assertions: JS signs; Rust must verify. Signature itself is not deterministic, so only the verification is fixed.
const record = { credentialId: wa.credentialIdString(idBytes), keyType: 'public-key', keyAlgorithm: 'ECDSA', keyCurve: 'P-256', keyValue: b64url(pkcs8), rpId: 'example.com', userHandle: b64url(enc.encode('user-1')), counter: '0' };
for (const [uv, counter] of [[true, 0], [false, 9]]) {
  const cd = wa.clientDataJSON({ type: 'webauthn.get', challenge: 'dGVzdC1jaGFsbGVuZ2U', origin: 'https://example.com' });
  const r = await wa.signAssertion({ record, clientData: cd, userVerified: uv, counter });
  out.assertion.push({ record, userVerified: uv, counter, clientDataHex: hex(cd), response: r });
}
console.log(JSON.stringify(out, null, 2));
