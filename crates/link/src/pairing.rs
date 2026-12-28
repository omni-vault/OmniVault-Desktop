use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{random, responder, Channel, Error};

const PATTERN: &str = "Noise_NN_25519_AESGCM_SHA256";
const PROLOGUE: &[u8] = b"OmniVault pair v1";
const COMMIT: &[u8] = b"OmniVault pair commit v1";
const CODE: &[u8] = b"OmniVault pair code v1";

/// How long the app accepts a pairing after the user asked for it, and how many attempts it answers in that time.
const OPEN_FOR: Duration = Duration::from_secs(120);
const ATTEMPTS: u8 = 3;

/// The time in which the app accepts a pairing. Closed until the user chooses to connect a browser.
#[derive(Default)]
pub struct Window(Option<(Instant, u8)>);

impl Window {
    pub fn open(&mut self, now: Instant) {
        self.0 = Some((now + OPEN_FOR, ATTEMPTS));
    }

    pub fn close(&mut self) {
        self.0 = None;
    }

    pub fn is_open(&self, now: Instant) -> bool {
        matches!(self.0, Some((until, left)) if now < until && left > 0)
    }

    /// Takes one attempt. Each one gives a program in the middle another chance to hit the six digits, so an attempt
    /// counts from its first message and not only when the user refuses the code.
    pub fn attempt(&mut self, now: Instant) -> Result<(), Error> {
        if !self.is_open(now) {
            self.close();
            return Err(Error::Closed);
        }
        if let Some((_, left)) = &mut self.0 {
            *left -= 1;
        }
        Ok(())
    }
}

/// What both sides keep after a pairing.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Paired {
    pub id: [u8; 16],
    pub key: [u8; 32],
}

/// One pairing attempt, seen from the app. The extension first commits to a random number, then the app sends its
/// own, and only then the extension shows the number it had chosen. So nobody between the two can pick numbers until
/// both codes match.
pub struct Pairing {
    channel: Channel,
    transcript: Vec<u8>,
    own: [u8; 32],
    step: Step,
}

enum Step {
    Commit,
    Reveal([u8; 32]),
    Confirm,
    Over,
}

impl Pairing {
    /// Answers the extension's first message.
    pub fn start(first: &[u8]) -> Result<(Pairing, Vec<u8>), Error> {
        Pairing::start_with(first, random()?, None)
    }

    pub(crate) fn start_with(first: &[u8], own: [u8; 32], ephemeral: Option<&[u8; 32]>) -> Result<(Pairing, Vec<u8>), Error> {
        let mut hs = responder(PATTERN, PROLOGUE, None, ephemeral)?;
        let mut none = [0u8; 64];
        if first.len() > none.len() || hs.read_message(first, &mut none)? != 0 {
            return Err(Error::Refused);
        }
        let mut out = vec![0u8; 64];
        let n = hs.write_message(&[], &mut out)?;
        out.truncate(n);
        let transcript = hs.get_handshake_hash().to_vec();
        let channel = Channel::new(hs.into_transport_mode()?);
        Ok((Pairing { channel, transcript, own, step: Step::Commit }, out))
    }

    /// Takes the extension's commitment and returns the app's random number.
    pub fn commit(&mut self, sealed: &[u8]) -> Result<Vec<u8>, Error> {
        let Step::Commit = std::mem::replace(&mut self.step, Step::Over) else { return Err(Error::Refused) };
        let commitment = self.number(sealed)?;
        let out = self.channel.seal(&self.own)?;
        self.step = Step::Reveal(commitment);
        Ok(out)
    }

    /// Takes the extension's random number and returns the six digits to compare.
    pub fn reveal(&mut self, sealed: &[u8]) -> Result<String, Error> {
        let Step::Reveal(commitment) = std::mem::replace(&mut self.step, Step::Over) else { return Err(Error::Refused) };
        let theirs = self.number(sealed)?;
        let expected = hash(&[COMMIT, &self.transcript, &theirs]);
        if !bool::from(expected.ct_eq(&commitment)) {
            return Err(Error::Refused);
        }
        let h = hash(&[CODE, &self.transcript, &self.own, &theirs]);
        let n = u64::from_be_bytes(h[..8].try_into().expect("eight bytes"));
        self.step = Step::Confirm;
        Ok(format!("{:06}", n % 1_000_000))
    }

    /// Call only after the user confirmed that both codes are the same. Returns what the app keeps and the message
    /// that hands it to the extension.
    pub fn confirm(self) -> Result<(Paired, Vec<u8>), Error> {
        self.confirm_with(Paired { id: random()?, key: random()? })
    }

    pub(crate) fn confirm_with(mut self, paired: Paired) -> Result<(Paired, Vec<u8>), Error> {
        let Step::Confirm = self.step else { return Err(Error::Refused) };
        let mut both = zeroize::Zeroizing::new([0u8; 48]);
        both[..16].copy_from_slice(&paired.id);
        both[16..].copy_from_slice(&paired.key);
        let out = self.channel.seal(&both[..])?;
        Ok((paired, out))
    }

    fn number(&mut self, sealed: &[u8]) -> Result<[u8; 32], Error> {
        self.channel.open(sealed)?.as_slice().try_into().map_err(|_| Error::Refused)
    }
}

/// All inputs except the label have a fixed length, so joining them is unambiguous.
fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}
