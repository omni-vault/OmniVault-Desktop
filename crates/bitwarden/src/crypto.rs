//! Bitwarden client-side cryptography (also used by Vaultwarden): EncString types 0, 2 (symmetric), 3, 4 (RSA-OAEP)
//! and, for reading, 7 (encryption v2, see `cose`). The format is implemented independently from the extension's `src/providers/bitwarden/crypto.js`
//! and the published security whitepaper; no code from the official clients.

use crate::{cose, Error};
use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hmac::{Hmac, KeyInit, Mac};
use rsa::{pkcs8::DecodePrivateKey, Oaep, PrivateKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;

/// Symmetric key: 32-byte encryption key and, for authenticated EncStrings, a 32-byte MAC key.
#[derive(Clone)]
pub struct SymKey {
    pub enc: Zeroizing<[u8; 32]>,
    pub mac: Option<Zeroizing<[u8; 32]>>,
    /// Set for keys of encryption v2, which open EncStrings of type 7 only.
    pub cose: Option<AeadId>,
}

/// What a key of encryption v2 is for: COSE algorithm and key id.
#[derive(Clone, Debug, PartialEq)]
pub struct AeadId {
    pub alg: i64,
    pub kid: Option<Vec<u8>>,
}

pub(crate) fn read_only() -> Error {
    Error::Unsupported("this account uses Bitwarden's new encryption format, which this app can only read".into())
}

impl SymKey {
    /// 64 bytes = enc‖mac, 32 bytes = encryption key only. Longer ones are padded COSE keys (encryption v2).
    pub fn from_bytes(b: &[u8]) -> Result<SymKey, Error> {
        match b.len() {
            64 => Ok(SymKey { enc: Zeroizing::new(b[..32].try_into().unwrap()), mac: Some(Zeroizing::new(b[32..].try_into().unwrap())), cose: None }),
            32 => Ok(SymKey { enc: Zeroizing::new(b.try_into().unwrap()), mac: None, cose: None }),
            n if n > 64 => cose::parse_key(cose::unpad(b)?),
            n => Err(Error::Crypto(format!("unexpected key length {n}"))),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum KdfConfig {
    Pbkdf2 { iterations: u32 },
    Argon2id { iterations: u32, memory_mib: u32, parallelism: u32 },
}

impl KdfConfig {
    /// Checks settings that a server sent, before anything is derived from the master password with them. Whoever
    /// controls the server receives the resulting hash and could ask for a cheap derivation to guess the password.
    /// README.md documents these limits; keep both in step.
    pub fn check(&self) -> Result<(), Error> {
        let (weak, excessive) = match *self {
            KdfConfig::Pbkdf2 { iterations } => (iterations < 5_000, iterations > 2_000_000),
            KdfConfig::Argon2id { iterations, memory_mib, parallelism } => {
                (iterations < 2 || memory_mib < 16 || parallelism < 1, iterations > 10 || memory_mib > 1024 || parallelism > 16)
            }
        };
        if weak {
            Err(Error::WeakKdf)
        } else if excessive {
            Err(Error::Unsupported("key derivation settings above the usual limits".into()))
        } else {
            Ok(())
        }
    }
}

impl KdfConfig {
    /// Whether these settings make guessing the password cheaper than `before` did.
    pub fn is_weaker_than(&self, before: &KdfConfig) -> bool {
        match (self, before) {
            (KdfConfig::Pbkdf2 { iterations: a }, KdfConfig::Pbkdf2 { iterations: b }) => a < b,
            (KdfConfig::Argon2id { iterations: a, memory_mib: m, .. }, KdfConfig::Argon2id { iterations: b, memory_mib: n, .. }) => a < b || m < n,
            (KdfConfig::Pbkdf2 { .. }, KdfConfig::Argon2id { .. }) => true,
            (KdfConfig::Argon2id { .. }, KdfConfig::Pbkdf2 { .. }) => false,
        }
    }
}

impl std::fmt::Display for KdfConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KdfConfig::Pbkdf2 { iterations } => write!(f, "PBKDF2, {iterations}"),
            KdfConfig::Argon2id { iterations, memory_mib, .. } => write!(f, "Argon2id, {iterations} × {memory_mib} MiB"),
        }
    }
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> HmacSha256 {
    let mut m = HmacSha256::new_from_slice(key).expect("hmac accepts any key length");
    for p in parts {
        m.update(p);
    }
    m
}

/// Master key from password and e-mail (e-mail trimmed and lower-cased) with the account's KDF settings.
pub fn derive_master_key(password: &str, email: &str, kdf: &KdfConfig) -> Result<Zeroizing<[u8; 32]>, Error> {
    derive_key(password, &email.trim().to_lowercase(), kdf)
}

/// The same derivation with any salt text (password-protected exports).
pub fn derive_key(password: &str, email: &str, kdf: &KdfConfig) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut out = Zeroizing::new([0u8; 32]);
    match kdf {
        KdfConfig::Pbkdf2 { iterations } => pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), email.as_bytes(), *iterations, &mut *out),
        KdfConfig::Argon2id { iterations, memory_mib, parallelism } => {
            let salt = Sha256::digest(email.as_bytes());
            let params = argon2::Params::new(memory_mib * 1024, *iterations, *parallelism, Some(32)).map_err(|e| Error::Crypto(e.to_string()))?;
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
                .hash_password_into(password.as_bytes(), &salt, &mut *out)
                .map_err(|e| Error::Crypto(e.to_string()))?;
        }
    }
    Ok(out)
}

/// Server-side authentication hash: PBKDF2(masterKey, salt = password, 1 iteration), base64.
pub fn master_password_hash(master_key: &[u8; 32], password: &str) -> String {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(master_key, password.as_bytes(), 1, &mut out);
    B64.encode(out)
}

/// HKDF-Expand (RFC 5869 §2.3) with SHA-256, one block (Bitwarden uses it only for 32 bytes).
fn hkdf_expand32(prk: &[u8], info: &str) -> Zeroizing<[u8; 32]> {
    let out = hmac(prk, &[info.as_bytes(), &[1u8]]).finalize().into_bytes();
    Zeroizing::new(out.into())
}

/// HKDF-Expand with SHA-256 for up to 255 blocks.
pub fn hkdf_expand(prk: &[u8], info: &str, len: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(len + 32));
    let mut block: Vec<u8> = Vec::new();
    let mut n = 1u8;
    while out.len() < len {
        block = hmac(prk, &[&block, info.as_bytes(), &[n]]).finalize().into_bytes().to_vec();
        out.extend_from_slice(&block);
        n += 1;
    }
    out.truncate(len);
    out
}

/// Upper-case SHA-1 (the breach service is indexed by it; nothing else uses SHA-1 here).
pub fn sha1_hex(text: &str) -> String {
    sha1::Sha1::digest(text.as_bytes()).iter().map(|b| format!("{b:02X}")).collect()
}

/// HMAC-SHA256 (used as HKDF-Extract for Sends).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(hmac(key, &[data]).finalize().into_bytes().into())
}

/// Stretched master key: encryption key and MAC key.
pub fn stretch_master_key(master_key: &[u8; 32]) -> SymKey {
    SymKey { enc: hkdf_expand32(master_key, "enc"), mac: Some(hkdf_expand32(master_key, "mac")), cose: None }
}

/// A parsed EncString.
pub enum EncString {
    Aes { iv: Vec<u8>, ct: Vec<u8>, mac: Option<Vec<u8>> }, // types 0 and 2
    Rsa { ct: Vec<u8>, sha256: bool },                       // types 3 (SHA-256) and 4 (SHA-1)
    Cose(Vec<u8>),                                           // type 7 (encryption v2)
}

pub fn parse_enc_string(s: &str) -> Result<EncString, Error> {
    let (t, rest) = s.split_once('.').ok_or_else(|| Error::Crypto("invalid EncString".into()))?;
    let parts: Vec<Vec<u8>> = rest.split('|').map(|p| B64.decode(p)).collect::<Result<_, _>>().map_err(|_| Error::Crypto("invalid base64 in EncString".into()))?;
    let at = |i: usize| parts.get(i).cloned().ok_or_else(|| Error::Crypto("incomplete EncString".into()));
    match t {
        "0" => Ok(EncString::Aes { iv: at(0)?, ct: at(1)?, mac: None }),
        "2" => Ok(EncString::Aes { iv: at(0)?, ct: at(1)?, mac: Some(at(2)?) }),
        "3" => Ok(EncString::Rsa { ct: at(0)?, sha256: true }),
        "4" => Ok(EncString::Rsa { ct: at(0)?, sha256: false }),
        "7" => Ok(EncString::Cose(at(0)?)),
        other => Err(Error::Unsupported(format!("EncString type {other}"))),
    }
}

/// Decrypts a symmetric EncString (AES-256-CBC; type 2 is HMAC-SHA256 authenticated, checked in constant time; type 7
/// see `cose`).
pub fn decrypt_sym(enc: &str, key: &SymKey) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (iv, ct, mac) = match parse_enc_string(enc)? {
        EncString::Cose(m) => return Ok(cose::open(&m, key)?.0),
        // Type 0 has no MAC, so whoever controls the server could change such a value unnoticed. Only accounts whose key
        // has no MAC part (very old ones) still have them.
        EncString::Aes { mac: None, .. } if key.mac.is_some() => return Err(Error::Crypto("the value is not protected against changes".into())),
        EncString::Aes { iv, ct, mac } if key.cose.is_none() => (iv, ct, mac),
        _ => return Err(Error::Crypto("this EncString does not fit the key".into())),
    };
    if let Some(mac) = mac {
        let k = key.mac.as_ref().ok_or_else(|| Error::Crypto("MAC key missing".into()))?;
        hmac(&**k, &[&iv, &ct]).verify_slice(&mac).map_err(|_| Error::Crypto("MAC check failed".into()))?;
    }
    let iv: [u8; 16] = iv.as_slice().try_into().map_err(|_| Error::Crypto("invalid IV".into()))?;
    let dec = Aes256CbcDec::new(&(*key.enc).into(), &iv.into());
    dec.decrypt_padded_vec_mut::<Pkcs7>(&ct).map(Zeroizing::new).map_err(|_| Error::Crypto("decryption failed".into()))
}

pub fn decrypt_string(enc: &str, key: &SymKey) -> Result<Zeroizing<String>, Error> {
    let b = decrypt_sym(enc, key)?;
    String::from_utf8(b.to_vec()).map(Zeroizing::new).map_err(|_| Error::Crypto("not UTF-8".into()))
}

/// Decrypts a key that is stored encrypted under another one (of an item, an attachment, an item's content).
pub fn decrypt_key(enc: &str, key: &SymKey) -> Result<SymKey, Error> {
    if let EncString::Cose(m) = parse_enc_string(enc)? {
        let (bytes, is_cose) = cose::open(&m, key)?;
        return if is_cose { cose::parse_key(&bytes) } else { SymKey::from_bytes(&bytes) };
    }
    SymKey::from_bytes(&decrypt_sym(enc, key)?)
}

/// Decrypts an RSA-OAEP EncString (organization keys) with the user's PKCS #8 private key.
pub fn decrypt_rsa(enc: &str, pkcs8: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let EncString::Rsa { ct, sha256 } = parse_enc_string(enc)? else { return Err(Error::Crypto("not an RSA EncString".into())) };
    let key = PrivateKey::from_pkcs8_der(pkcs8).map_err(|_| Error::Crypto("invalid RSA key".into()))?;
    let plain = if sha256 { key.decrypt(Oaep::<sha2::Sha256>::new(), &ct) } else { key.decrypt(Oaep::<sha1::Sha1>::new(), &ct) };
    plain.map(Zeroizing::new).map_err(|_| Error::Crypto("RSA decryption failed".into()))
}

/// Decrypts the protected user key from the login response. A wrong master password shows up as a failed MAC.
pub fn decrypt_user_key(protected: &str, master_key: &[u8; 32]) -> Result<SymKey, Error> {
    let key = match parse_enc_string(protected)? {
        EncString::Aes { mac: None, .. } => SymKey { enc: Zeroizing::new(*master_key), mac: None, cose: None }, // very old accounts
        _ => stretch_master_key(master_key),
    };
    let bytes = decrypt_sym(protected, &key).map_err(|e| match e {
        Error::Crypto(m) if m == "MAC check failed" => Error::BadPassword,
        other => other,
    })?;
    SymKey::from_bytes(&bytes)
}

/// Encrypts to an EncString of type 2 (AES-256-CBC, random IV, HMAC-SHA256 over IV and ciphertext).
pub fn encrypt_sym(plain: &[u8], key: &SymKey) -> Result<String, Error> {
    if key.cose.is_some() {
        return Err(read_only());
    }
    let mac_key = key.mac.as_ref().ok_or_else(|| Error::Crypto("MAC key missing".into()))?;
    let mut iv = [0u8; 16];
    getrandom::getrandom(&mut iv).map_err(|e| Error::Crypto(e.to_string()))?;
    let ct = Aes256CbcEnc::new(&(*key.enc).into(), &iv.into()).encrypt_padded_vec_mut::<Pkcs7>(plain);
    let mac = hmac(&**mac_key, &[&iv, &ct]).finalize().into_bytes();
    Ok(format!("2.{}|{}|{}", B64.encode(iv), B64.encode(ct), B64.encode(mac)))
}

/// Attachment files and other binary blobs: `[2][iv 16][mac 32][ciphertext]`, the binary form of EncString type 2.
pub fn decrypt_bytes(data: &[u8], key: &SymKey) -> Result<Zeroizing<Vec<u8>>, Error> {
    if data.len() < 49 || data[0] != 2 {
        return Err(Error::Crypto("unsupported binary format".into()));
    }
    let (iv, mac, ct) = (&data[1..17], &data[17..49], &data[49..]);
    let mac_key = key.mac.as_ref().ok_or_else(|| Error::Crypto("MAC key missing".into()))?;
    hmac(&**mac_key, &[iv, ct]).verify_slice(mac).map_err(|_| Error::Crypto("MAC check failed".into()))?;
    let iv: [u8; 16] = iv.try_into().unwrap();
    Aes256CbcDec::new(&(*key.enc).into(), &iv.into()).decrypt_padded_vec_mut::<Pkcs7>(ct).map(Zeroizing::new).map_err(|_| Error::Crypto("decryption failed".into()))
}

pub fn encrypt_bytes(plain: &[u8], key: &SymKey) -> Result<Vec<u8>, Error> {
    let mac_key = key.mac.as_ref().ok_or_else(|| Error::Crypto("MAC key missing".into()))?;
    let mut iv = [0u8; 16];
    getrandom::getrandom(&mut iv).map_err(|e| Error::Crypto(e.to_string()))?;
    let ct = Aes256CbcEnc::new(&(*key.enc).into(), &iv.into()).encrypt_padded_vec_mut::<Pkcs7>(plain);
    let mac = hmac(&**mac_key, &[&iv, &ct]).finalize().into_bytes();
    let mut out = Vec::with_capacity(49 + ct.len());
    out.push(2);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&mac);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// A fresh random 64-byte key (encryption + MAC), e.g. for one attachment.
pub fn random_key() -> Result<SymKey, Error> {
    let mut b = [0u8; 64];
    getrandom::getrandom(&mut b).map_err(|e| Error::Crypto(e.to_string()))?;
    let k = SymKey::from_bytes(&b);
    b.iter_mut().for_each(|x| *x = 0);
    k
}

impl SymKey {
    /// enc‖mac as 64 bytes (what is stored encrypted as an item or attachment key), or a padded COSE key.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        if let Some(id) = &self.cose {
            return cose::key_bytes(&self.enc, id);
        }
        let mut v = self.enc.to_vec();
        if let Some(m) = &self.mac {
            v.extend_from_slice(&**m);
        }
        Zeroizing::new(v)
    }
}
