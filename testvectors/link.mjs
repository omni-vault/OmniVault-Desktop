// The extension's side of the encrypted channel (crates/link), on WebCrypto only. Both roles are here so that the
// shared vectors can be written without the Rust code.
const subtle = globalThis.crypto.subtle;
const te = new TextEncoder();
const EMPTY = new Uint8Array();
const NOISE_MAX = 65535;
const TAG = 16;
const PART = NOISE_MAX - TAG - 1;
export const MAX_MESSAGE = 700 * 1024;

export const concat = (...l) => {
  const out = new Uint8Array(l.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of l) { out.set(p, at); at += p.length; }
  return out;
};
const sha256 = async (...l) => new Uint8Array(await subtle.digest('SHA-256', concat(...l)));

/** The pairing key as a CryptoKey that cannot be read again. */
export const importPsk = (raw) => subtle.importKey('raw', raw, 'HKDF', false, ['deriveBits']);

async function hkdf(salt, ikm, count) {
  const key = ikm instanceof Uint8Array ? await importPsk(ikm) : ikm;
  const bits = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: EMPTY }, key, count * 256));
  return Array.from({ length: count }, (_, i) => bits.slice(i * 32, i * 32 + 32));
}

/** An X25519 key pair; `seed` fixes the private key and is meant for the vectors only. */
async function keyPair(seed) {
  if (!seed) {
    const k = await subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']);
    return { priv: k.privateKey, pub: new Uint8Array(await subtle.exportKey('raw', k.publicKey)) };
  }
  const der = concat(Uint8Array.from([0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x6e, 4, 0x22, 4, 0x20]), seed);
  const jwk = await subtle.exportKey('jwk', await subtle.importKey('pkcs8', der, { name: 'X25519' }, true, ['deriveBits']));
  return {
    priv: await subtle.importKey('pkcs8', der, { name: 'X25519' }, false, ['deriveBits']),
    pub: Uint8Array.from(atob(jwk.x.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)),
  };
}

/** One direction: AES-256-GCM with a counter as nonce. */
class Cipher {
  constructor(raw) {
    this.key = subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
    this.n = 0;
  }

  params(ad) {
    const iv = new Uint8Array(12);
    new DataView(iv.buffer).setBigUint64(4, BigInt(this.n++));
    return { name: 'AES-GCM', iv, additionalData: ad, tagLength: TAG * 8 };
  }

  async seal(plain, ad = EMPTY) { return new Uint8Array(await subtle.encrypt(this.params(ad), await this.key, plain)); }

  async open(sealed, ad = EMPTY) { return new Uint8Array(await subtle.decrypt(this.params(ad), await this.key, sealed)); }
}

/** Noise NN, with `psk` NNpsk0. Two messages, both without content. */
class Handshake {
  static async start(prologue, psk, seed) {
    const s = new Handshake();
    const name = te.encode(`Noise_NN${psk ? 'psk0' : ''}_25519_AESGCM_SHA256`);
    s.h = concat(name, new Uint8Array(32 - name.length));
    s.ck = s.h;
    s.psk = psk;
    s.own = await keyPair(seed);
    await s.mixHash(prologue);
    return s;
  }

  async mixHash(data) { this.h = await sha256(this.h, data); }

  async mixKey(ikm) {
    const [ck, k] = await hkdf(this.ck, ikm, 2);
    this.ck = ck;
    this.cipher = new Cipher(k);
  }

  async ephemeral(pub) {
    await this.mixHash(pub);
    if (this.psk) await this.mixKey(pub);
  }

  async pskToken() {
    if (!this.psk) return;
    const [ck, h, k] = await hkdf(this.ck, this.psk, 3);
    this.ck = ck;
    await this.mixHash(h);
    this.cipher = new Cipher(k);
  }

  async write() {
    const body = this.cipher ? await this.cipher.seal(EMPTY, this.h) : EMPTY;
    await this.mixHash(body);
    return body;
  }

  async read(body) {
    if (body.length !== (this.cipher ? TAG : 0)) throw new Error('refused');
    if (this.cipher) await this.cipher.open(body, this.h);
    await this.mixHash(body);
  }

  async dh(theirs) {
    const pub = await subtle.importKey('raw', theirs, { name: 'X25519' }, false, []);
    await this.mixKey(new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: pub }, this.own.priv, 256)));
  }

  async first() {
    await this.pskToken();
    await this.ephemeral(this.own.pub);
    return concat(this.own.pub, await this.write());
  }

  async answer(first) {
    await this.pskToken();
    const theirs = first.slice(0, 32);
    await this.ephemeral(theirs);
    await this.read(first.slice(32));
    await this.ephemeral(this.own.pub);
    await this.dh(theirs);
    return concat(this.own.pub, await this.write());
  }

  async finish(second) {
    const theirs = second.slice(0, 32);
    await this.ephemeral(theirs);
    await this.dh(theirs);
    await this.read(second.slice(32));
  }

  async channel(initiator) {
    const [a, b] = (await hkdf(this.ck, EMPTY, 2)).map((k) => new Cipher(k));
    return initiator ? new Channel(a, b) : new Channel(b, a);
  }
}

/** Messages after the handshake; after the first failure the channel stays closed. */
export class Channel {
  constructor(out, inp) { this.out = out; this.in = inp; this.dead = false; }

  async guard(work) {
    if (this.dead) throw new Error('refused');
    this.dead = true;
    const r = await work();
    this.dead = false;
    return r;
  }

  seal(plain) {
    if (plain.length > MAX_MESSAGE) throw new Error('too long');
    return this.guard(async () => {
      const parts = Math.max(1, Math.ceil(plain.length / PART));
      const out = [];
      for (let i = 0; i < parts; i++) {
        out.push(await this.out.seal(concat([i + 1 < parts ? 1 : 0], plain.slice(i * PART, (i + 1) * PART))));
      }
      return concat(...out);
    });
  }

  open(sealed) {
    return this.guard(async () => {
      const out = [];
      let more = true;
      for (let at = 0; at < sealed.length; at += NOISE_MAX) {
        const p = await this.in.open(sealed.slice(at, at + NOISE_MAX));
        if (!more || !(p[0] === 0 || p[0] === 1)) throw new Error('refused');
        more = p[0] === 1;
        out.push(p.slice(1));
      }
      if (more) throw new Error('refused');
      return concat(...out);
    });
  }
}

const PAIR = te.encode('OmniVault pair v1');
const LINK = te.encode('OmniVault link v1');

export async function startPairing(seed) { return Handshake.start(PAIR, null, seed); }

export async function startLink(id, psk, seed) { return Handshake.start(concat(LINK, id), psk, seed); }

export const commitment = (h, number) => sha256(te.encode('OmniVault pair commit v1'), h, number);

/** The six digits that both sides show. */
export async function code(h, app, extension) {
  const d = await sha256(te.encode('OmniVault pair code v1'), h, app, extension);
  return String(new DataView(d.buffer).getBigUint64(0) % 1000000n).padStart(6, '0');
}
