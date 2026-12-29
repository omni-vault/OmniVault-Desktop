//! Offline snapshot: the last sync response (all secrets are still EncStrings), the KDF settings and the user key
//! encrypted under the master key. Unlocking offline needs the master password, exactly like online.
//! The file holds no key material that works without the password, but item ids, folder ids and sizes are visible,
//! so the app stores it with mode 0600.

use crate::crypto::{self, KdfConfig};
use crate::{Error, Session, Vault};
use serde_json::{json, Value};

pub struct Snapshot {
    pub server: String,
    pub email: String,
    kdf: KdfConfig,
    protected_key: String,
    sync: Value,
}

impl Snapshot {
    /// Snapshot of an account opened offline, from its verifier.
    pub fn from_verifier(server: &str, v: &Verifier, sync: Value) -> Snapshot {
        Snapshot { server: server.into(), email: v.email.clone(), kdf: v.kdf.clone(), protected_key: v.protected_key.clone(), sync }
    }

    pub fn new(server: &str, session: &Session, sync: Value) -> Snapshot {
        Snapshot { server: server.into(), email: session.email.clone(), kdf: session.kdf.clone(), protected_key: session.protected_key.clone(), sync }
    }

    pub fn kdf(&self) -> &KdfConfig {
        &self.kdf
    }

    pub fn to_json(&self) -> Value {
        let kdf = match &self.kdf {
            KdfConfig::Pbkdf2 { iterations } => json!({ "kdf": 0, "iterations": iterations }),
            KdfConfig::Argon2id { iterations, memory_mib, parallelism } => json!({ "kdf": 1, "iterations": iterations, "memory": memory_mib, "parallelism": parallelism }),
        };
        json!({ "version": 1, "server": self.server, "email": self.email, "kdf": kdf, "key": self.protected_key, "sync": self.sync })
    }

    pub fn from_json(v: &Value) -> Result<Snapshot, Error> {
        let bad = || Error::Crypto("unreadable cache".into());
        if v["version"] != 1 {
            return Err(bad());
        }
        let k = &v["kdf"];
        let n = |key: &str| k[key].as_u64().map(|x| x as u32);
        let kdf = match k["kdf"].as_u64() {
            Some(0) => KdfConfig::Pbkdf2 { iterations: n("iterations").ok_or_else(bad)? },
            Some(1) => KdfConfig::Argon2id { iterations: n("iterations").ok_or_else(bad)?, memory_mib: n("memory").ok_or_else(bad)?, parallelism: n("parallelism").ok_or_else(bad)? },
            _ => return Err(bad()),
        };
        Ok(Snapshot {
            server: v["server"].as_str().ok_or_else(bad)?.into(),
            email: v["email"].as_str().ok_or_else(bad)?.into(),
            kdf,
            protected_key: v["key"].as_str().ok_or_else(bad)?.into(),
            sync: v["sync"].clone(),
        })
    }

    /// Unlocks without a network: wrong password gives `Error::BadPassword`.
    pub fn unlock(&self, password: &str) -> Result<Vault, Error> {
        let master_key = crypto::derive_master_key(password, &self.email, &self.kdf)?;
        let user_key = crypto::decrypt_user_key(&self.protected_key, &master_key)?;
        Vault::from_sync(&self.sync, &user_key)
    }
}

impl Snapshot {
    /// Opens the vault and the session again with keys kept from before (PIN unlock).
    pub fn resume(&self, user_key: crypto::SymKey, tokens: &Value) -> Result<(Vault, Session), Error> {
        let v = Vault::from_sync(&self.sync, &user_key)?;
        Ok((v, Session::import(tokens, user_key, &self.email, self.kdf.clone(), &self.protected_key)))
    }
}

/// Checks a master password without the network (for "ask for the master password again" items).
#[derive(Clone)]
pub struct Verifier {
    email: String,
    kdf: KdfConfig,
    protected_key: String,
}

impl Verifier {
    pub fn from_session(s: &Session) -> Verifier {
        Verifier { email: s.email.clone(), kdf: s.kdf.clone(), protected_key: s.protected_key.clone() }
    }

    pub fn clone_data(&self) -> Verifier {
        self.clone()
    }

    pub fn check(&self, password: &str) -> bool {
        crypto::derive_master_key(password, &self.email, &self.kdf).and_then(|mk| crypto::decrypt_user_key(&self.protected_key, &mk)).is_ok()
    }
}

impl Snapshot {
    pub fn verifier(&self) -> Verifier {
        Verifier { email: self.email.clone(), kdf: self.kdf.clone(), protected_key: self.protected_key.clone() }
    }
}
