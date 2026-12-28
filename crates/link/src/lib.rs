//! The encrypted channel between the browser extension and the app, and the one-time pairing before it.
//!
//! Only the app's side (the Noise responder) lives here; the extension has its own on top of WebCrypto. The bytes of
//! both sides are held against `testvectors/link.json`, which is written by the JavaScript side.
//!
//! * [`Window`] decides whether the app accepts a pairing at all.
//! * [`Pairing`] runs `Noise_NN` and derives the six digits that the user compares on both sides.
//! * [`accept`] opens a paired connection with `Noise_NNpsk0` and gives a [`Channel`].

mod channel;
mod pairing;

pub use channel::{accept, Channel, MAX_MESSAGE};
pub use pairing::{Paired, Pairing, Window};

/// Every failure ends the pairing or the connection. The reason stays inside the app: a peer that is told why it was
/// refused learns something about the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A message was altered, repeated, cut off or made with another key.
    Refused,
    /// A message is longer than the protocol allows.
    TooLong,
    /// No pairing is open: never started, timed out or used up.
    Closed,
    /// The system gave no random numbers.
    Random,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self {
            Error::Refused => "message refused",
            Error::TooLong => "message too long",
            Error::Closed => "no pairing is open",
            Error::Random => "no random numbers available",
        })
    }
}

impl std::error::Error for Error {}

impl From<snow::Error> for Error {
    fn from(_: snow::Error) -> Error {
        Error::Refused
    }
}

fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|_| Error::Random)?;
    Ok(b)
}

/// Starts the responder. `ephemeral` is set only by the test that replays the shared vectors.
fn responder(pattern: &str, prologue: &[u8], psk: Option<&[u8; 32]>, ephemeral: Option<&[u8; 32]>) -> Result<snow::HandshakeState, Error> {
    let mut b = snow::Builder::new(pattern.parse().map_err(|_| Error::Refused)?).prologue(prologue)?;
    if let Some(psk) = psk {
        b = b.psk(0, psk)?;
    }
    if let Some(e) = ephemeral {
        b = b.fixed_ephemeral_key_for_testing_only(e);
    }
    Ok(b.build_responder()?)
}

#[cfg(test)]
mod tests;
