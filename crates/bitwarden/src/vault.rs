//! Decrypts a sync response into items. Lists carry no secrets; secrets are read per item on demand.

use crate::crypto::{decrypt_rsa, decrypt_string, decrypt_sym, encrypt_sym, SymKey};
use crate::Error;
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
    /// The cipher as the server sent it (still encrypted); the base for updates.
    raw: Value,
}

/// The editable fields of a login. Empty strings mean "not set".
pub struct Fields {
    pub name: String,
    pub username: String,
    pub password: String,
    pub uri: String,
    pub totp: String,
    pub notes: String,
}

pub struct Vault {
    items: Vec<Item>,
    user_key: SymKey,
    user_id: Option<String>,
    org_keys: HashMap<String, SymKey>,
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
    /// Decrypts a normalized sync response with the user key.
    pub fn from_sync(sync: &Value, user_key: &SymKey) -> Result<Vault, Error> {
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
        Ok(Vault { items, user_key: user_key.clone(), user_id: sync.pointer("/profile/id").and_then(Value::as_str).map(String::from), org_keys, skipped })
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
            raw: c.clone(),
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

fn enc_opt(v: &str, key: &SymKey) -> Result<Value, Error> {
    if v.is_empty() { Ok(Value::Null) } else { Ok(Value::String(encrypt_sym(v.as_bytes(), key)?)) }
}

impl Vault {
    /// The key that protects one cipher: organization key or user key, then the item's own key if it has one.
    fn cipher_key(&self, raw: &Value) -> Result<SymKey, Error> {
        let mut key = match s(raw, "organizationId") {
            Some(o) => self.org_keys.get(o).ok_or_else(|| Error::Crypto("organization key not available".into()))?.clone(),
            None => self.user_key.clone(),
        };
        if let Some(k) = s(raw, "key") {
            key = SymKey::from_bytes(&decrypt_sym(k, &key)?)?;
        }
        Ok(key)
    }

    /// Decrypted fields for an edit form (the password does leave the core here, on request of the user).
    pub fn editable(&self, id: &str) -> Option<Fields> {
        let i = self.get(id)?;
        if i.kind != 1 {
            return None;
        }
        Some(Fields {
            name: i.summary.title.clone(),
            username: i.summary.user.clone(),
            password: i.password.as_ref().map(|p| p.to_string()).unwrap_or_default(),
            uri: i.summary.uris.first().cloned().unwrap_or_default(),
            totp: i.totp.as_ref().map(|p| p.to_string()).unwrap_or_default(),
            notes: i.notes.as_ref().map(|p| p.to_string()).unwrap_or_default(),
        })
    }

    /// The cipher JSON for `PUT /ciphers/{id}`: the server's own object with the edited fields re-encrypted.
    pub fn build_update(&self, id: &str, f: &Fields) -> Result<Value, Error> {
        let item = self.get(id).ok_or_else(|| Error::Crypto("no such item".into()))?;
        if item.kind != 1 {
            return Err(Error::Unsupported("editing items other than logins".into()));
        }
        let mut c = item.raw.clone();
        let key = self.cipher_key(&c)?;
        c["name"] = enc_opt(&f.name, &key)?;
        c["notes"] = enc_opt(&f.notes, &key)?;
        let login = c.get_mut("login").and_then(Value::as_object_mut).ok_or_else(|| Error::Crypto("login data missing".into()))?;
        login.insert("username".into(), enc_opt(&f.username, &key)?);
        login.insert("password".into(), enc_opt(&f.password, &key)?);
        login.insert("totp".into(), enc_opt(&f.totp, &key)?);
        // first address is edited, further addresses stay as they are
        let mut uris: Vec<Value> = login.get("uris").and_then(Value::as_array).cloned().unwrap_or_default();
        let first_match = uris.first().and_then(|u| u.get("match")).cloned().unwrap_or(Value::Null);
        if !uris.is_empty() {
            uris.remove(0);
        }
        if !f.uri.is_empty() {
            uris.insert(0, serde_json::json!({ "uri": encrypt_sym(f.uri.as_bytes(), &key)?, "match": first_match }));
        }
        login.insert("uris".into(), Value::Array(uris));
        if let Some(u) = &self.user_id {
            c["encryptedFor"] = Value::String(u.clone()); // current servers require it on writes
        }
        Ok(c)
    }

    /// The cipher JSON for `POST /ciphers`: a personal login encrypted with the user key.
    pub fn build_new(&self, f: &Fields) -> Result<Value, Error> {
        let key = &self.user_key;
        let uris = if f.uri.is_empty() { vec![] } else { vec![serde_json::json!({ "uri": encrypt_sym(f.uri.as_bytes(), key)?, "match": null })] };
        let mut c = serde_json::json!({
            "type": 1,
            "folderId": null,
            "favorite": false,
            "name": enc_opt(&f.name, key)?,
            "notes": enc_opt(&f.notes, key)?,
            "login": {
                "username": enc_opt(&f.username, key)?,
                "password": enc_opt(&f.password, key)?,
                "totp": enc_opt(&f.totp, key)?,
                "uris": uris,
            },
        });
        if let Some(u) = &self.user_id {
            c["encryptedFor"] = Value::String(u.clone());
        }
        Ok(c)
    }
}
