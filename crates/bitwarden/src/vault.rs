//! Decrypts a sync response into items. Lists carry no secrets; secrets are read per item on demand.

use crate::crypto::{decrypt_rsa, decrypt_string, decrypt_sym, SymKey};
use crate::{Error, Session};
use serde_json::Value;
use std::collections::HashMap;
use zeroize::Zeroizing;

/// What a list may show: no secrets.
#[derive(Clone, Debug, PartialEq)]
pub struct Summary {
    pub id: String,
    pub title: String,
    pub user: String,
    pub folder: Option<String>,
    pub uris: Vec<String>,
    pub deleted: bool,
    pub organization: bool,
    pub has_password: bool,
    pub has_totp: bool,
}

/// A decrypted item, secrets wrapped so they are wiped when dropped.
pub struct Item {
    pub summary: Summary,
    pub kind: u64, // 1 login, 2 note, 3 card, 4 identity, 5 ssh key
    pub password: Option<Zeroizing<String>>,
    pub totp: Option<Zeroizing<String>>,
    pub notes: Option<Zeroizing<String>>,
}

pub struct Vault {
    items: Vec<Item>,
    /// Ciphers this version could not read (encryption v2 blobs, unknown types) and why.
    pub skipped: Vec<(String, String)>,
}

fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

fn dec(v: &Value, k: &str, key: &SymKey) -> Result<Option<Zeroizing<String>>, Error> {
    match s(v, k) {
        Some(e) => decrypt_string(e, key).map(Some),
        None => Ok(None),
    }
}

impl Vault {
    /// Decrypts a normalized sync response with the session's user key.
    pub fn from_sync(sync: &Value, session: &Session) -> Result<Vault, Error> {
        let user_key = &session.user_key;
        // organization keys: RSA-OAEP under the user's private key
        let mut org_keys: HashMap<String, SymKey> = HashMap::new();
        if let (Some(pk), Some(orgs)) = (sync.pointer("/profile/privateKey").and_then(Value::as_str), sync.pointer("/profile/organizations").and_then(Value::as_array)) {
            let pkcs8 = decrypt_sym(pk, user_key)?;
            for o in orgs {
                if let (Some(id), Some(k)) = (s(o, "id"), s(o, "key")) {
                    if let Ok(bytes) = decrypt_rsa(k, &pkcs8) {
                        if let Ok(key) = SymKey::from_bytes(&bytes) {
                            org_keys.insert(id.to_string(), key);
                        }
                    }
                }
            }
        }
        let mut folders = HashMap::new();
        for f in sync.get("folders").and_then(Value::as_array).into_iter().flatten() {
            if let (Some(id), Some(name)) = (s(f, "id"), s(f, "name")) {
                if let Ok(n) = decrypt_string(name, user_key) {
                    folders.insert(id.to_string(), n.to_string());
                }
            }
        }
        let mut items = Vec::new();
        let mut skipped = Vec::new();
        for c in sync.get("ciphers").and_then(Value::as_array).into_iter().flatten() {
            let id = s(c, "id").unwrap_or_default().to_string();
            match Self::decrypt_cipher(c, user_key, &org_keys, &folders) {
                Ok(i) => items.push(i),
                Err(e) => skipped.push((id, e.to_string())),
            }
        }
        Ok(Vault { items, skipped })
    }

    fn decrypt_cipher(c: &Value, user_key: &SymKey, org_keys: &HashMap<String, SymKey>, folders: &HashMap<String, String>) -> Result<Item, Error> {
        let org = s(c, "organizationId");
        let mut key = match org {
            Some(o) => org_keys.get(o).ok_or_else(|| Error::Crypto("organization key not available".into()))?.clone(),
            None => user_key.clone(),
        };
        if let Some(item_key) = s(c, "key") {
            key = SymKey::from_bytes(&decrypt_sym(item_key, &key)?)?; // per-item key
        }
        if c.get("data").map_or(false, |d| !d.is_null()) && s(c, "name").is_none() {
            return Err(Error::Unsupported("cipher blob (encryption v2)".into()));
        }
        let kind = c.get("type").and_then(Value::as_u64).unwrap_or(0);
        let login = c.get("login").filter(|l| !l.is_null());
        let name = dec(c, "name", &key)?.map(|n| n.to_string()).unwrap_or_default();
        let user = match login { Some(l) => dec(l, "username", &key)?.map(|u| u.to_string()).unwrap_or_default(), None => String::new() };
        let mut uris = Vec::new();
        for u in login.and_then(|l| l.get("uris")).and_then(Value::as_array).into_iter().flatten() {
            if let Some(d) = dec(u, "uri", &key)? {
                uris.push(d.to_string());
            }
        }
        Ok(Item {
            summary: Summary {
                id: s(c, "id").unwrap_or_default().to_string(),
                title: name,
                user,
                folder: s(c, "folderId").and_then(|f| folders.get(f).cloned()),
                uris,
                deleted: c.get("deletedDate").map_or(false, |d| !d.is_null()),
                organization: org.is_some(),
                has_password: login.map_or(false, |l| s(l, "password").is_some()),
                has_totp: login.map_or(false, |l| s(l, "totp").is_some()),
            },
            kind,
            password: match login { Some(l) => dec(l, "password", &key)?, None => None },
            totp: match login { Some(l) => dec(l, "totp", &key)?, None => None },
            notes: dec(c, "notes", &key)?,
        })
    }

    /// Summaries without secrets, trash excluded, optionally filtered by a case-insensitive search.
    pub fn list(&self, query: &str) -> Vec<Summary> {
        let q = query.to_lowercase();
        self.items
            .iter()
            .filter(|i| !i.summary.deleted)
            .filter(|i| q.is_empty() || i.summary.title.to_lowercase().contains(&q) || i.summary.user.to_lowercase().contains(&q) || i.summary.uris.iter().any(|u| u.to_lowercase().contains(&q)))
            .map(|i| i.summary.clone())
            .collect()
    }

    pub fn get(&self, id: &str) -> Option<&Item> {
        self.items.iter().find(|i| i.summary.id == id)
    }
}
