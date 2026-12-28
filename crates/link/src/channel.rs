use snow::TransportState;

use crate::{responder, Error};

const PATTERN: &str = "Noise_NNpsk0_25519_AESGCM_SHA256";
const PROLOGUE: &[u8] = b"OmniVault link v1";

/// Longest Noise message and its authentication tag.
const NOISE_MAX: usize = 65535;
const TAG: usize = 16;
/// Plain bytes per Noise message, after the tag and the byte that tells whether more follows.
const PART: usize = NOISE_MAX - TAG - 1;

/// Longest message in either direction. In base64 and wrapped in JSON it stays below the 1 MiB that browsers accept.
pub const MAX_MESSAGE: usize = 700 * 1024;

/// Messages after the handshake. Every message counts, so a repeated, reordered or missing one is refused, and after
/// the first refusal the channel stays closed.
pub struct Channel(Option<TransportState>);

impl Channel {
    pub(crate) fn new(t: TransportState) -> Channel {
        Channel(Some(t))
    }

    pub fn seal(&mut self, plain: &[u8]) -> Result<Vec<u8>, Error> {
        if plain.len() > MAX_MESSAGE {
            return Err(Error::TooLong);
        }
        let mut t = self.0.take().ok_or(Error::Refused)?;
        let parts = plain.len().div_ceil(PART).max(1);
        let mut out = Vec::with_capacity(plain.len() + parts * (TAG + 1));
        let mut part = zeroize::Zeroizing::new(Vec::with_capacity(PART + 1));
        for i in 0..parts {
            part.clear();
            part.push(u8::from(i + 1 < parts));
            part.extend_from_slice(&plain[i * PART..plain.len().min((i + 1) * PART)]);
            let at = out.len();
            out.resize(at + part.len() + TAG, 0);
            t.write_message(&part, &mut out[at..])?;
        }
        self.0 = Some(t);
        Ok(out)
    }

    pub fn open(&mut self, sealed: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, Error> {
        let mut t = self.0.take().ok_or(Error::Refused)?;
        let parts = sealed.len().div_ceil(NOISE_MAX);
        if sealed.len() > MAX_MESSAGE + parts * (TAG + 1) {
            return Err(Error::TooLong);
        }
        let mut out = zeroize::Zeroizing::new(Vec::with_capacity(sealed.len()));
        let mut buf = zeroize::Zeroizing::new(vec![0u8; sealed.len().min(NOISE_MAX)]);
        let mut more = true;
        for part in sealed.chunks(NOISE_MAX) {
            let n = t.read_message(part, &mut buf)?;
            // the flag shows a message whose end was cut off, and one that goes on after its end
            more = match buf[..n].first() {
                Some(1) if more => true,
                Some(0) if more => false,
                _ => return Err(Error::Refused),
            };
            out.extend_from_slice(&buf[1..n]);
        }
        if more {
            return Err(Error::Refused);
        }
        self.0 = Some(t);
        Ok(out)
    }
}

/// Answers the first message of a paired extension. Both sides prove that they have `key`; a recorded connection stays
/// closed even if the key is stolen later. Returns the answer and the channel.
pub fn accept(id: &[u8; 16], key: &[u8; 32], first: &[u8]) -> Result<(Vec<u8>, Channel), Error> {
    accept_with(id, key, first, None)
}

pub(crate) fn accept_with(id: &[u8; 16], key: &[u8; 32], first: &[u8], ephemeral: Option<&[u8; 32]>) -> Result<(Vec<u8>, Channel), Error> {
    let mut hs = responder(PATTERN, &[PROLOGUE, id].concat(), Some(key), ephemeral)?;
    let mut none = [0u8; 64];
    if first.len() > none.len() || hs.read_message(first, &mut none)? != 0 {
        return Err(Error::Refused);
    }
    let mut out = vec![0u8; 64];
    let n = hs.write_message(&[], &mut out)?;
    out.truncate(n);
    Ok((out, Channel::new(hs.into_transport_mode()?)))
}
