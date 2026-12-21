//! Authenticator side of WebAuthn for passkeys kept in a vault (ES256, "none" attestation, Bitwarden's
//! Fido2Credential storage format). Mirrors `src/lib/webauthn.js` of the browser extension; both are checked
//! against the same test vectors (`testvectors/passkeys.json`).

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;
use sha2::{Digest, Sha256};

pub const ES256: i64 = -7;
/// "none" attestation names no maker: AAGUID stays all zeros.
pub const AAGUID: [u8; 16] = [0; 16];

pub const UP: u8 = 0x01;
pub const UV: u8 = 0x04;
pub const BE: u8 = 0x08;
pub const BS: u8 = 0x10;
pub const AT: u8 = 0x40;

#[derive(Debug)]
pub enum Error {
    Unsupported(String),
    Invalid(&'static str),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Unsupported(s) => write!(f, "unsupported: {s}"),
            Error::Invalid(s) => write!(f, "invalid: {s}"),
        }
    }
}
impl std::error::Error for Error {}

pub fn b64url(b: &[u8]) -> String {
    B64.encode(b)
}
/// Accepts base64url with or without padding and the standard alphabet (like the extension's `fromB64`).
pub fn from_b64(s: &str) -> Result<Vec<u8>, Error> {
    let t: String = s.trim_end_matches('=').chars().map(|c| match c { '+' => '-', '/' => '_', c => c }).collect();
    B64.decode(t).map_err(|_| Error::Invalid("base64"))
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/* ---------- CBOR (the subset WebAuthn and COSE need) ---------- */

/// Minimal CBOR value; maps keep insertion order (callers list keys in CTAP2 canonical order).
pub enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Map(Vec<(Cbor, Cbor)>),
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n < 0x100 {
        out.extend([m | 24, n as u8]);
    } else if n < 0x10000 {
        out.extend([m | 25, (n >> 8) as u8, n as u8]);
    } else {
        out.extend([m | 26, (n >> 24) as u8, (n >> 16) as u8, (n >> 8) as u8, n as u8]);
    }
}

pub fn cbor(v: &Cbor) -> Vec<u8> {
    let mut out = Vec::new();
    enc(v, &mut out);
    out
}
fn enc(v: &Cbor, out: &mut Vec<u8>) {
    match v {
        Cbor::Int(n) if *n >= 0 => head(out, 0, *n as u64),
        Cbor::Int(n) => head(out, 1, (-1 - *n) as u64),
        Cbor::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend(b);
        }
        Cbor::Text(s) => {
            head(out, 3, s.len() as u64);
            out.extend(s.as_bytes());
        }
        Cbor::Map(m) => {
            head(out, 5, m.len() as u64);
            for (k, x) in m {
                enc(k, out);
                enc(x, out);
            }
        }
    }
}

/* ---------- credential ids ---------- */

fn is_guid(s: &str) -> bool {
    let p: Vec<&str> = s.split('-').collect();
    p.len() == 5
        && [8, 4, 4, 4, 12].iter().zip(&p).all(|(n, x)| x.len() == *n && x.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Stored credential id → the bytes a site sees (`None` if it is neither form).
pub fn credential_id_bytes(id: &str) -> Option<Vec<u8>> {
    if let Some(rest) = id.strip_prefix("b64.") {
        return from_b64(rest).ok();
    }
    if !is_guid(id) {
        return None;
    }
    let hex: String = id.chars().filter(|c| *c != '-').collect();
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok()).collect()
}

/// Bytes → stored form: a UUID for 16 bytes (like Bitwarden), otherwise `b64.` + base64url.
pub fn credential_id_string(bytes: &[u8]) -> String {
    if bytes.len() != 16 {
        return format!("b64.{}", b64url(bytes));
    }
    let h: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

/* ---------- building blocks ---------- */

/// COSE_Key for an ES256 public key from its affine coordinates.
pub fn cose_key(x: &[u8], y: &[u8]) -> Vec<u8> {
    cbor(&Cbor::Map(vec![
        (Cbor::Int(1), Cbor::Int(2)),
        (Cbor::Int(3), Cbor::Int(ES256)),
        (Cbor::Int(-1), Cbor::Int(1)),
        (Cbor::Int(-2), Cbor::Bytes(x.to_vec())),
        (Cbor::Int(-3), Cbor::Bytes(y.to_vec())),
    ]))
}

pub struct Attested<'a> {
    pub credential_id: &'a [u8],
    pub public_key: &'a [u8],
}

/// SHA-256(rpId) ‖ flags ‖ signCount (big-endian) ‖ attested credential data. BE and BS are always set.
pub fn authenticator_data(rp_id: &str, user_verified: bool, counter: u32, attested: Option<Attested>) -> Vec<u8> {
    let mut flags = UP | BE | BS;
    if user_verified {
        flags |= UV;
    }
    if attested.is_some() {
        flags |= AT;
    }
    let mut out = sha256(rp_id.as_bytes()).to_vec();
    out.push(flags);
    out.extend(counter.to_be_bytes());
    if let Some(a) = attested {
        out.extend(AAGUID);
        out.extend((a.credential_id.len() as u16).to_be_bytes());
        out.extend(a.credential_id);
        out.extend(a.public_key);
    }
    out
}

pub struct ClientData<'a> {
    pub kind: &'a str,
    pub challenge: &'a str,
    pub origin: &'a str,
    pub cross_origin: bool,
    pub top_origin: Option<&'a str>,
}

/// clientDataJSON as the browser writes it (member order: type, challenge, origin, crossOrigin, topOrigin).
pub fn client_data_json(c: &ClientData) -> Vec<u8> {
    let q = |s: &str| serde_json::to_string(s).unwrap();
    let mut s = format!("{{\"type\":{},\"challenge\":{},\"origin\":{},\"crossOrigin\":{}", q(c.kind), q(c.challenge), q(c.origin), c.cross_origin);
    if let (true, Some(t)) = (c.cross_origin, c.top_origin) {
        s.push_str(&format!(",\"topOrigin\":{}", q(t)));
    }
    s.push('}');
    s.into_bytes()
}

/// ECDSA r‖s (IEEE P1363) → ASN.1 DER, as WebAuthn wants it.
pub fn p1363_to_der(sig: &[u8]) -> Vec<u8> {
    fn int(b: &[u8]) -> Vec<u8> {
        let mut i = 0;
        while i + 1 < b.len() && b[i] == 0 {
            i += 1;
        }
        let mut v = b[i..].to_vec();
        if v[0] & 0x80 != 0 {
            v.insert(0, 0);
        }
        let mut o = vec![0x02, v.len() as u8];
        o.extend(v);
        o
    }
    let half = sig.len() / 2;
    let mut body = int(&sig[..half]);
    body.extend(int(&sig[half..]));
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
}

/* ---------- storage record and assertions ---------- */

/// Bitwarden's Fido2Credential fields as used here (all strings).
#[derive(Clone, Debug, Default)]
pub struct Record {
    pub credential_id: String,
    pub key_algorithm: String,
    pub key_curve: String,
    pub key_value: String, // PKCS #8, base64url
    pub rp_id: String,
    pub user_handle: String, // base64url
}

pub struct Assertion {
    pub id: String,
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
    pub user_handle: Option<String>,
}

pub fn sign_assertion(rec: &Record, client_data: &[u8], user_verified: bool, counter: u32) -> Result<Assertion, Error> {
    if !rec.key_algorithm.is_empty() && rec.key_algorithm != "ECDSA" {
        return Err(Error::Unsupported(format!("algorithm {}", rec.key_algorithm)));
    }
    if !rec.key_curve.is_empty() && rec.key_curve != "P-256" {
        return Err(Error::Unsupported(format!("curve {}", rec.key_curve)));
    }
    let key = SigningKey::from_pkcs8_der(&from_b64(&rec.key_value)?).map_err(|_| Error::Invalid("pkcs8 key"))?;
    let auth = authenticator_data(&rec.rp_id, user_verified, counter, None);
    let mut signed = auth.clone();
    signed.extend(sha256(client_data));
    let sig: Signature = key.sign(&signed); // SHA-256 over `signed`, fixed-size r‖s
    let id = credential_id_bytes(&rec.credential_id).ok_or(Error::Invalid("credential id"))?;
    Ok(Assertion {
        id: b64url(&id),
        client_data_json: b64url(client_data),
        authenticator_data: b64url(&auth),
        signature: b64url(&p1363_to_der(&sig.to_bytes())),
        user_handle: if rec.user_handle.is_empty() { None } else { Some(b64url(&from_b64(&rec.user_handle)?)) },
    })
}

/// Attestation object ("none") for a registration with a known key and credential id.
pub fn attestation_object(rp_id: &str, user_verified: bool, credential_id: &[u8], x: &[u8], y: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let auth = authenticator_data(rp_id, user_verified, 0, Some(Attested { credential_id, public_key: &cose_key(x, y) }));
    let obj = cbor(&Cbor::Map(vec![
        (Cbor::Text("fmt".into()), Cbor::Text("none".into())),
        (Cbor::Text("attStmt".into()), Cbor::Map(vec![])),
        (Cbor::Text("authData".into()), Cbor::Bytes(auth.clone())),
    ]));
    (obj, auth)
}

/* ---------- creating passkeys ---------- */

/// What a site asked for in a registration.
pub struct NewPasskey<'a> {
    pub rp_id: &'a str,
    pub rp_name: Option<&'a str>,
    pub user_id: &'a [u8],
    pub user_name: &'a str,
    pub user_display_name: &'a str,
    pub discoverable: bool,
    pub user_verified: bool,
}

/// Record to store, in Bitwarden's Fido2Credential fields (all strings, as in the extension).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct StoredPasskey {
    pub credential_id: String,
    pub key_type: String,
    pub key_algorithm: String,
    pub key_curve: String,
    pub key_value: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_handle: String,
    pub user_name: String,
    pub user_display_name: String,
    pub counter: String,
    pub discoverable: String,
}

/// What the site gets back (all base64url, as the browser API wants them).
pub struct Registration {
    pub id: String,
    pub attestation_object: String,
    pub authenticator_data: String,
    pub public_key: String, // SPKI DER
    pub public_key_algorithm: i64,
}

/// A random version-4 UUID as 16 bytes.
fn random_id() -> [u8; 16] {
    use p256::elliptic_curve::rand_core::{OsRng, RngCore};
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    b
}

/// New ES256 passkey: fresh key pair and credential id (a UUID, like Bitwarden), "none" attestation.
/// "none" attestation signs nothing, so no client data is needed here.
pub fn create_passkey(n: &NewPasskey) -> Result<(StoredPasskey, Registration), Error> {
    use p256::elliptic_curve::rand_core::OsRng;
    use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
    let key = SigningKey::random(&mut OsRng);
    let pkcs8 = key.to_pkcs8_der().map_err(|_| Error::Invalid("pkcs8 export"))?;
    let point = key.verifying_key().to_encoded_point(false);
    let (x, y) = (point.x().ok_or(Error::Invalid("point"))?, point.y().ok_or(Error::Invalid("point"))?);
    let spki = key.verifying_key().to_public_key_der().map_err(|_| Error::Invalid("spki export"))?;
    let id = random_id();
    let (obj, auth) = attestation_object(n.rp_id, n.user_verified, &id, x, y);
    let stored = StoredPasskey {
        credential_id: credential_id_string(&id),
        key_type: "public-key".into(),
        key_algorithm: "ECDSA".into(),
        key_curve: "P-256".into(),
        key_value: b64url(pkcs8.as_bytes()),
        rp_id: n.rp_id.into(),
        rp_name: n.rp_name.unwrap_or(n.rp_id).into(),
        user_handle: b64url(n.user_id),
        user_name: n.user_name.into(),
        user_display_name: n.user_display_name.into(),
        counter: "0".into(),
        discoverable: n.discoverable.to_string(),
    };
    let reg = Registration {
        id: b64url(&id),
        attestation_object: b64url(&obj),
        authenticator_data: b64url(&auth),
        public_key: b64url(spki.as_bytes()),
        public_key_algorithm: ES256,
    };
    Ok((stored, reg))
}
