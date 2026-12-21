//! Bitwarden / Vaultwarden client for the OmniVault core: key derivation, login, sync, decryption.
//! Read-only for now; encryption v1 accounts only (v2 accounts are refused with a clear error).

pub mod api;
pub mod cache;
pub mod crypto;
pub mod totp;
pub mod vault;

pub use api::{Client, Endpoints, Session};
pub use vault::{Fields, Item, Summary, Vault};

#[derive(Debug)]
pub enum Error {
    /// Server not reachable, TLS or timeout.
    Network(String),
    /// The server refused with an HTTP status and message.
    Server { status: u16, message: String },
    /// Wrong master password (the protected key does not authenticate).
    BadPassword,
    /// A second factor is needed; the providers offered by the server (numbers as strings).
    TwoFactor(Vec<String>),
    /// Something this version does not read yet.
    Unsupported(String),
    Crypto(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Network(m) => write!(f, "server not reachable: {m}"),
            Error::Server { status, message } => write!(f, "server error {status}: {message}"),
            Error::BadPassword => write!(f, "wrong master password"),
            Error::TwoFactor(p) => write!(f, "second factor required (providers: {})", p.join(", ")),
            Error::Unsupported(m) => write!(f, "not supported yet: {m}"),
            Error::Crypto(m) => write!(f, "crypto error: {m}"),
        }
    }
}
impl std::error::Error for Error {}
