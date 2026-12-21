//! TOTP (RFC 6238) from a stored secret or an `otpauth://` URI. Steam codes use their own alphabet.

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Algo {
    Sha1,
    Sha256,
    Sha512,
}

struct Params {
    secret: Vec<u8>,
    algo: Algo,
    digits: u32,
    period: u64,
    steam: bool,
}

fn base32(s: &str) -> Option<Vec<u8>> {
    let mut bits = 0u32;
    let mut acc = 0u32;
    let mut out = Vec::new();
    for c in s.chars().filter(|c| !c.is_whitespace() && *c != '=') {
        let v = match c.to_ascii_uppercase() {
            'A'..='Z' => c.to_ascii_uppercase() as u32 - 'A' as u32,
            '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return None,
        };
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse(input: &str) -> Option<Params> {
    let input = input.trim();
    let mut p = Params { secret: Vec::new(), algo: Algo::Sha1, digits: 6, period: 30, steam: false };
    if let Some(rest) = input.strip_prefix("steam://") {
        p.secret = base32(rest)?;
        p.digits = 5;
        p.steam = true;
        return Some(p);
    }
    if let Some(rest) = input.strip_prefix("otpauth://") {
        let query = rest.split_once('?')?.1;
        for kv in query.split('&') {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            let v = percent_decode(v);
            match k.to_ascii_lowercase().as_str() {
                "secret" => p.secret = base32(&v)?,
                "algorithm" => {
                    p.algo = match v.to_ascii_uppercase().as_str() {
                        "SHA256" => Algo::Sha256,
                        "SHA512" => Algo::Sha512,
                        _ => Algo::Sha1,
                    }
                }
                "digits" => p.digits = v.parse().ok().filter(|d| (4..=10).contains(d))?,
                "period" => p.period = v.parse().ok().filter(|d| *d > 0)?,
                _ => {}
            }
        }
        return if p.secret.is_empty() { None } else { Some(p) };
    }
    p.secret = base32(input)?;
    if p.secret.is_empty() { None } else { Some(p) }
}

fn mac<M: Mac + hmac::digest::KeyInit>(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = <M as Mac>::new_from_slice(key).expect("hmac key");
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}

fn code_at(p: &Params, unix: u64) -> String {
    let counter = (unix / p.period).to_be_bytes();
    let h = match p.algo {
        Algo::Sha1 => mac::<Hmac<Sha1>>(&p.secret, &counter),
        Algo::Sha256 => mac::<Hmac<Sha256>>(&p.secret, &counter),
        Algo::Sha512 => mac::<Hmac<Sha512>>(&p.secret, &counter),
    };
    let off = (h[h.len() - 1] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
    if p.steam {
        const A: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";
        let mut n = bin;
        return (0..5).map(|_| { let c = A[(n % 26) as usize] as char; n /= 26; c }).collect();
    }
    format!("{:0width$}", bin as u64 % 10u64.pow(p.digits), width = p.digits as usize)
}

/// Current code and the seconds until it changes, or `None` if the secret cannot be read.
pub fn current(secret_or_uri: &str, unix: u64) -> Option<(String, u64)> {
    let p = parse(secret_or_uri)?;
    Some((code_at(&p, unix), p.period - unix % p.period))
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 appendix B: secrets are the ASCII strings below; 8 digits, T = 59 s.
    fn rfc(algo: Algo, secret: &[u8]) -> String {
        code_at(&Params { secret: secret.to_vec(), algo, digits: 8, period: 30, steam: false }, 59)
    }

    #[test]
    fn rfc6238_vectors() {
        assert_eq!(rfc(Algo::Sha1, b"12345678901234567890"), "94287082");
        assert_eq!(rfc(Algo::Sha256, b"12345678901234567890123456789012"), "46119246");
        assert_eq!(rfc(Algo::Sha512, b"1234567890123456789012345678901234567890123456789012345678901234"), "90693936");
    }

    #[test]
    fn uri_and_plain_secret_agree() {
        // base32 of "12345678901234567890"
        let s = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let plain = current(s, 59).unwrap();
        let uri = current(&format!("otpauth://totp/x?secret={s}&issuer=y"), 59).unwrap();
        assert_eq!(plain, uri);
        assert_eq!(plain, ("287082".into(), 1));
        assert!(current("not base32 !!", 0).is_none());
    }
}
