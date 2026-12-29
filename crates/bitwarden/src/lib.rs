//! Bitwarden / Vaultwarden client for the OmniVault core: key derivation, login, sync, decryption.
//! Accounts with encryption v2 can be read but not changed.

pub mod api;
pub mod cache;
pub mod cose;
pub mod crypto;
pub mod send;
pub mod signin;
pub mod totp;
pub mod vault;

pub use api::{Client, Endpoints, Extra, Session};
pub use vault::{strength, Summary, Vault};

#[derive(Debug)]
pub enum Error {
    /// Server not reachable, TLS or timeout.
    Network(String),
    /// The server refused with an HTTP status and message.
    Server { status: u16, message: String },
    /// Wrong master password (the protected key does not authenticate).
    BadPassword,
    /// A second factor is needed.
    TwoFactor(TwoFactor),
    /// The server does not know this device yet and sent a code by e-mail.
    NewDevice,
    /// Duo, a security key or the organization's sign-in did not succeed.
    SignIn(String),
    /// The user stopped the sign-in.
    Cancelled,
    /// Something this version does not read yet.
    Unsupported(String),
    Crypto(String),
    /// The server asked for a key derivation below the minimum (see `crypto::KdfConfig::check`).
    WeakKdf,
    /// The server asked for a weaker key derivation than the account had before (`Client::known_kdf`).
    LoweredKdf { before: crypto::KdfConfig, now: crypto::KdfConfig },
}

/// The second factors the server offers.
#[derive(Debug)]
pub struct TwoFactor {
    /// Numbers as strings.
    pub providers: Vec<String>,
    /// What a method needs, by provider: Duo's address, the request for a security key.
    pub data: serde_json::Value,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Network(m) => write!(f, "server not reachable: {m}"),
            Error::Server { status, message } => write!(f, "server error {status}: {message}"),
            Error::BadPassword => write!(f, "wrong master password"),
            Error::TwoFactor(p) => write!(f, "second factor required (providers: {})", p.providers.join(", ")),
            Error::NewDevice => write!(f, "new device: the server sent a verification code by e-mail"),
            Error::SignIn(m) => write!(f, "{m}"),
            Error::Cancelled => write!(f, "Sign-in cancelled"),
            Error::Unsupported(m) => write!(f, "not supported yet: {m}"),
            Error::Crypto(m) => write!(f, "crypto error: {m}"),
            Error::LoweredKdf { before, now } => write!(f, "The server asks for a weaker key derivation than before ({now} instead of {before})"),
            Error::WeakKdf => write!(f, "The server asks for a key derivation that is too weak to protect your master password. Sign-in was stopped before the password was used. If the account is very old, raise its KDF settings in the web vault first."),
        }
    }
}
impl std::error::Error for Error {}
