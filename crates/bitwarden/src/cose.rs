//! Bitwarden "encryption v2": COSE keys and EncString type 7 (COSE_Encrypt0, RFC 9052) with XAES-256-GCM,
//! XChaCha20-Poly1305 or AES-256-GCM. The format was read from Bitwarden's public sources, no code was taken.
//! Reading only: accounts in this format are not changed by this app.

use crate::crypto::{AeadId, SymKey};
use crate::Error;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes_gcm::aead::{Aead, Payload};
use ciborium::Value as Cbor;
use zeroize::Zeroizing;

pub const XAES_256_GCM: i64 = -70010;
pub const XCHACHA20_POLY1305: i64 = -70000;
pub const A256GCM: i64 = 3;

const UTF8_PADDED: &str = "application/x.bitwarden.utf8-padded";
const CBOR_PADDED: &str = "application/x.bitwarden.cbor-padded";
/// Content type of a message that holds a COSE key.
const COSE_KEY: i64 = 101;

fn bad(what: &str) -> Error {
    Error::Crypto(what.into())
}

fn nonce_len(alg: i64) -> Option<usize> {
    match alg {
        XAES_256_GCM | XCHACHA20_POLY1305 => Some(24),
        A256GCM => Some(12),
        _ => None,
    }
}

pub(crate) fn decode(bytes: &[u8]) -> Result<Cbor, Error> {
    let mut rest = bytes;
    let v = ciborium::from_reader(&mut rest).map_err(|_| bad("invalid CBOR"))?;
    if rest.is_empty() { Ok(v) } else { Err(bad("invalid CBOR")) }
}

fn encode(v: &Cbor) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).expect("writing to memory");
    out
}

/// The entry of a COSE map with an integer label.
fn entry(map: &Cbor, label: i64) -> Option<&Cbor> {
    map.as_map()?.iter().find(|(k, _)| k.as_integer().map(i128::from) == Some(label.into())).map(|(_, v)| v)
}

fn int(v: Option<&Cbor>) -> Option<i64> {
    i64::try_from(i128::from(v?.as_integer()?)).ok()
}

/// Removes Bitwarden's padding: the last byte N says how many bytes, all equal to N, are to be dropped.
pub fn unpad(b: &[u8]) -> Result<&[u8], Error> {
    let n = b.last().map_or(0, |n| *n as usize);
    if n == 0 || n > b.len() || b[b.len() - n..].iter().any(|x| *x as usize != n) {
        return Err(bad("invalid padding"));
    }
    Ok(&b[..b.len() - n])
}

/// Reads a symmetric COSE_Key `{1: 4, 2: kid, 3: alg, -1: k}`.
pub fn parse_key(b: &[u8]) -> Result<SymKey, Error> {
    let m = decode(b)?;
    let alg = int(entry(&m, 3)).filter(|a| nonce_len(*a).is_some());
    let k = entry(&m, -1).and_then(Cbor::as_bytes).and_then(|k| <[u8; 32]>::try_from(k.as_slice()).ok());
    let (Some(4), Some(alg), Some(k)) = (int(entry(&m, 1)), alg, k) else { return Err(bad("unknown key format")) };
    Ok(SymKey { enc: Zeroizing::new(k), mac: None, cose: Some(AeadId { alg, kid: entry(&m, 2).and_then(Cbor::as_bytes).cloned() }) })
}

/// The key as a padded COSE_Key, always longer than 64 bytes: what `SymKey::from_bytes` reads back.
pub(crate) fn key_bytes(key: &[u8; 32], id: &AeadId) -> Zeroizing<Vec<u8>> {
    let mut map = vec![(1.into(), 4.into())];
    if let Some(kid) = &id.kid {
        map.push((2.into(), Cbor::Bytes(kid.clone())));
    }
    map.push((3.into(), id.alg.into()));
    map.push((Cbor::from(-1), Cbor::Bytes(key.to_vec())));
    let mut out = Zeroizing::new(encode(&Cbor::Map(map)));
    let n = 65usize.saturating_sub(out.len()).max(1);
    let len = out.len() + n;
    out.resize(len, n as u8);
    out
}

/// XAES-256-GCM key derivation (https://c2sp.org/XAES-256-GCM): the AES-256-GCM key for the first half of the nonce.
fn xaes_key(key: &[u8; 32], nonce: &[u8]) -> Zeroizing<[u8; 32]> {
    let aes = aes::Aes256::new(key.into());
    let block = |b: [u8; 16]| {
        let mut b = b.into();
        aes.encrypt_block(&mut b);
        <[u8; 16]>::from(b)
    };
    let l = u128::from_be_bytes(block([0; 16]));
    let k1 = ((l << 1) ^ if l >> 127 == 1 { 0x87 } else { 0 }).to_be_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    for i in 0..2 {
        let mut m = [0u8; 16];
        m[..4].copy_from_slice(&[0, i as u8 + 1, 0x58, 0]);
        m[4..].copy_from_slice(&nonce[..12]);
        m.iter_mut().zip(k1).for_each(|(a, b)| *a ^= b);
        out[i * 16..][..16].copy_from_slice(&block(m));
    }
    out
}

fn open_aead(alg: i64, key: &[u8; 32], nonce: &[u8], aad: &[u8], msg: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let p = Payload { msg, aad };
    let size = |_| bad("wrong nonce size");
    match alg {
        XAES_256_GCM => aes_gcm::Aes256Gcm::new((&*xaes_key(key, nonce)).into()).decrypt(nonce[12..].try_into().map_err(size)?, p),
        A256GCM => aes_gcm::Aes256Gcm::new(key.into()).decrypt(nonce.try_into().map_err(size)?, p),
        _ => chacha20poly1305::XChaCha20Poly1305::new(key.into()).decrypt(nonce.try_into().map_err(size)?, p),
    }
    .map(Zeroizing::new)
    .map_err(|_| bad("MAC check failed"))
}

/// Opens a COSE_Encrypt0 message; the padding is removed. The second value tells whether the content is a COSE key.
pub fn open(message: &[u8], key: &SymKey) -> Result<(Zeroizing<Vec<u8>>, bool), Error> {
    let id = key.cose.as_ref().ok_or_else(|| bad("this value needs a key of encryption v2"))?;
    let m = decode(message)?;
    let Some([Cbor::Bytes(protected), unprotected, Cbor::Bytes(ct)]) = m.as_array().map(Vec::as_slice) else { return Err(bad("invalid EncString")) };
    let header = decode(protected)?;
    if int(entry(&header, 1)) != Some(id.alg) {
        return Err(bad("the algorithm does not fit the key"));
    }
    if let (Some(a), Some(b)) = (entry(&header, 4).and_then(Cbor::as_bytes), &id.kid) {
        if a != b {
            return Err(bad("encrypted with another key"));
        }
    }
    let nonce = entry(unprotected, 5).and_then(Cbor::as_bytes).filter(|n| Some(n.len()) == nonce_len(id.alg)).ok_or_else(|| bad("invalid EncString"))?;
    // the original bytes of the header are authenticated, not a new encoding of it
    let aad = encode(&Cbor::Array(vec!["Encrypt0".into(), Cbor::Bytes(protected.clone()), Cbor::Bytes(vec![])]));
    let plain = open_aead(id.alg, &key.enc, nonce, &aad, ct)?;
    let content = entry(&header, 3);
    let padded = matches!(content.and_then(Cbor::as_text), Some(UTF8_PADDED | CBOR_PADDED));
    let plain = if padded { Zeroizing::new(unpad(&plain)?.to_vec()) } else { plain };
    Ok((plain, int(content) == Some(COSE_KEY)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use shake::digest::{ExtendableOutput, Update, XofReader};

    fn xaes_seal(key: &[u8; 32], nonce: &[u8], msg: &[u8], aad: &[u8]) -> Vec<u8> {
        aes_gcm::Aes256Gcm::new((&*xaes_key(key, nonce)).into()).encrypt(nonce[12..].try_into().unwrap(), Payload { msg, aad }).unwrap()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn xaes_vectors_of_the_specification() {
        let nonce = b"ABCDEFGHIJKLMNOPQRSTUVWX";
        assert_eq!(hex(&xaes_seal(&[1; 32], nonce, b"XAES-256-GCM", b"")), "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271");
        assert_eq!(hex(&xaes_seal(&[3; 32], nonce, b"XAES-256-GCM", b"c2sp.org/XAES-256-GCM")), "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d");
    }

    #[test]
    fn xaes_accumulated_test_of_the_specification() {
        let mut input = shake::Shake128::default().finalize_xof();
        let mut out = shake::Shake128::default();
        let mut take = |n: usize| {
            let mut b = vec![0; n];
            input.read(&mut b);
            b
        };
        for _ in 0..10_000 {
            let key: [u8; 32] = take(32).try_into().unwrap();
            let nonce = take(24);
            let n = take(1)[0] as usize;
            let msg = take(n);
            let n = take(1)[0] as usize;
            let aad = take(n);
            let ct = xaes_seal(&key, &nonce, &msg, &aad);
            assert_eq!(*open_aead(XAES_256_GCM, &key, &nonce, &aad, &ct).unwrap(), msg);
            out.update(&ct);
        }
        let mut sum = [0; 32];
        out.finalize_xof().read(&mut sum);
        assert_eq!(hex(&sum), "e6b9edf2df6cec60c8cbd864e2211b597fb69a529160cd040d56c0c210081939");
    }

    fn seal(plain: &[u8], key: &SymKey, content: Cbor) -> Vec<u8> {
        let id = key.cose.as_ref().unwrap();
        let protected = encode(&Cbor::Map(vec![(1.into(), id.alg.into()), (3.into(), content), (4.into(), Cbor::Bytes(id.kid.clone().unwrap()))]));
        let aad = encode(&Cbor::Array(vec!["Encrypt0".into(), Cbor::Bytes(protected.clone()), Cbor::Bytes(vec![])]));
        let nonce = vec![9u8; nonce_len(id.alg).unwrap()];
        let ct = match id.alg {
            XAES_256_GCM => xaes_seal(&key.enc, &nonce, plain, &aad),
            A256GCM => aes_gcm::Aes256Gcm::new((&*key.enc).into()).encrypt(nonce.as_slice().try_into().unwrap(), Payload { msg: plain, aad: &aad }).unwrap(),
            _ => chacha20poly1305::XChaCha20Poly1305::new((&*key.enc).into()).encrypt(nonce.as_slice().try_into().unwrap(), Payload { msg: plain, aad: &aad }).unwrap(),
        };
        encode(&Cbor::Array(vec![Cbor::Bytes(protected), Cbor::Map(vec![(5.into(), Cbor::Bytes(nonce))]), Cbor::Bytes(ct)]))
    }

    fn key(alg: i64) -> SymKey {
        SymKey { enc: Zeroizing::new([7; 32]), mac: None, cose: Some(AeadId { alg, kid: Some(vec![1; 16]) }) }
    }

    #[test]
    fn messages_open_only_unchanged_and_with_their_key() {
        for alg in [XAES_256_GCM, XCHACHA20_POLY1305, A256GCM] {
            let k = key(alg);
            let m = seal(b"text\x02\x02", &k, UTF8_PADDED.into());
            assert_eq!(&**open(&m, &k).unwrap().0, b"text");
            for i in 0..m.len() {
                let mut t = m.clone();
                t[i] ^= 1;
                assert!(open(&t, &k).is_err(), "changed byte {i} accepted, algorithm {alg}");
            }
            let mut other = k.clone();
            other.cose.as_mut().unwrap().kid = Some(vec![2; 16]);
            assert!(open(&m, &other).is_err());
            assert!(open(&m, &key(if alg == A256GCM { XAES_256_GCM } else { A256GCM })).is_err());
        }
    }

    #[test]
    fn keys_and_padding() {
        let k = key(XAES_256_GCM);
        let b = k.to_bytes();
        assert!(b.len() > 64);
        let r = SymKey::from_bytes(&b).unwrap();
        assert!(*r.enc == *k.enc && r.cose == k.cose);
        assert_eq!(unpad(&[9, 9, 2, 2]).unwrap(), [9, 9]);
        for b in [&[9, 3, 2][..], &[1, 0], &[5], &[]] {
            assert!(unpad(b).is_err());
        }
        let signing = encode(&Cbor::Map(vec![(1.into(), 1.into()), (3.into(), Cbor::from(-8))]));
        assert!(parse_key(&signing).is_err());
    }
}
