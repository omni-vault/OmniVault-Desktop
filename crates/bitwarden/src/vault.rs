//! Decrypts a sync response into items and builds the encrypted objects for changes.
//! Lists carry no secrets; an item is decrypted completely only when asked for (`view`) and single secrets
//! on demand (`secret`). Nothing but the ciphertext is kept in memory.
//!
//! Item types: 1 login, 2 secure note, 3 card, 4 identity, 5 SSH key.

use crate::crypto::{decrypt_rsa, decrypt_string, decrypt_sym, encrypt_sym, SymKey};
use crate::Error;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use zeroize::Zeroizing;

/// The encrypted string fields of each item type's own section.
const LOGIN: &[&str] = &["username", "password", "totp"];
const CARD: &[&str] = &["cardholderName", "brand", "number", "expMonth", "expYear", "code"];
const IDENTITY: &[&str] = &[
    "title", "firstName", "middleName", "lastName", "address1", "address2", "address3", "city", "state", "postalCode", "country", "company",
    "email", "phone", "ssn", "username", "passportNumber", "licenseNumber",
];
const SSH: &[&str] = &["privateKey", "publicKey", "keyFingerprint"];

fn section(kind: u64) -> Option<(&'static str, &'static [&'static str])> {
    match kind {
        1 => Some(("login", LOGIN)),
        3 => Some(("card", CARD)),
        4 => Some(("identity", IDENTITY)),
        5 => Some(("sshKey", SSH)),
        _ => None,
    }
}

/// What a list may show: no secrets.
#[derive(Clone, Debug, PartialEq)]
pub struct Summary {
    pub id: String,
    pub kind: u64,
    pub title: String,
    /// Login: user name; card: brand and last four digits; identity: full name; otherwise empty.
    pub subtitle: String,
    pub folder_id: Option<String>,
    pub uris: Vec<String>,
    pub deleted: bool,
    pub organization: bool,
    pub favorite: bool,
    pub has_password: bool,
    pub has_totp: bool,
    pub has_attachments: bool,
    /// The item asks for the master password before it is shown or copied.
    pub reprompt: bool,
}

struct Item {
    summary: Summary,
    /// The server's cipher as compact JSON text: a parsed `Value` tree takes several times more memory,
    /// so items are parsed one at a time when they are opened.
    raw: String,
}

fn parse_raw(raw: &str) -> Result<Value, Error> {
    serde_json::from_str(raw).map_err(|e| Error::Crypto(format!("stored item unreadable: {e}")))
}

pub struct Vault {
    items: Vec<Item>,
    folders: Vec<(String, String)>,
    user_key: SymKey,
    user_id: Option<String>,
    org_keys: HashMap<String, SymKey>,
    /// The sync response's `profile` and the folders as the server sent them, kept to rebuild the offline snapshot.
    profile: Value,
    folder_raw: Vec<Value>,
    collection_raw: Vec<Value>,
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

fn dec_or_empty(v: &Value, k: &str, key: &SymKey) -> Result<String, Error> {
    Ok(dec(v, k, key)?.map(|x| x.to_string()).unwrap_or_default())
}

fn enc_opt(v: &str, key: &SymKey) -> Result<Value, Error> {
    if v.is_empty() { Ok(Value::Null) } else { Ok(Value::String(encrypt_sym(v.as_bytes(), key)?)) }
}

fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

/// RFC 3339 timestamp (UTC, milliseconds) of now, without a date library.
fn now_iso() -> String {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let (secs, ms) = (d.as_secs() as i64, d.subsec_millis());
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // civil-from-days (H. Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{ms:03}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// Encrypted fields of a stored passkey (`login.fido2Credentials[]`); `creationDate` is plain.
const PASSKEY_FIELDS: &[&str] = &["credentialId", "keyType", "keyAlgorithm", "keyCurve", "keyValue", "rpId", "userHandle", "userName", "counter", "rpName", "userDisplayName", "discoverable"];

/// Re-encrypts every EncString inside a JSON value; everything else is copied.
fn reencrypt(v: &Value, from: &SymKey, to: &SymKey) -> Result<Value, Error> {
    Ok(match v {
        Value::String(t) if t.starts_with("2.") && t.matches('|').count() == 2 => json!(encrypt_sym(&decrypt_sym(t, from)?, to)?),
        Value::Array(a) => Value::Array(a.iter().map(|x| reencrypt(x, from, to)).collect::<Result<_, _>>()?),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| Ok((k.clone(), reencrypt(x, from, to)?))).collect::<Result<_, Error>>()?),
        x => x.clone(),
    })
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
        let mut folders = Vec::new();
        for f in sync.get("folders").and_then(Value::as_array).into_iter().flatten() {
            if let (Some(id), Some(name)) = (s(f, "id"), s(f, "name")) {
                if let Ok(n) = decrypt_string(name, user_key) {
                    folders.push((id.to_string(), n.to_string()));
                }
            }
        }
        folders.sort_by(|a, b| a.1.to_lowercase().cmp(&b.1.to_lowercase()));
        let mut v = Vault { items: Vec::new(), folders, user_key: user_key.clone(), user_id: sync.pointer("/profile/id").and_then(Value::as_str).map(String::from), org_keys, profile: sync.get("profile").cloned().unwrap_or(Value::Null), folder_raw: sync.get("folders").and_then(Value::as_array).cloned().unwrap_or_default(), collection_raw: sync.get("collections").and_then(Value::as_array).cloned().unwrap_or_default(), skipped: Vec::new() };
        for c in sync.get("ciphers").and_then(Value::as_array).into_iter().flatten() {
            let id = s(c, "id").unwrap_or_default().to_string();
            match v.summarize(c) {
                Ok(summary) => v.items.push(Item { summary, raw: c.to_string() }),
                Err(e) => v.skipped.push((id, e.to_string())),
            }
        }
        Ok(v)
    }

    /// The key that protects one cipher: organization key or user key, then the item's own key if it has one.
    fn cipher_key(&self, raw: &Value) -> Result<SymKey, Error> {
        let mut key = match s(raw, "organizationId") {
            Some(o) => self.org_keys.get(o).ok_or_else(|| Error::Crypto("organization key not available".into()))?.clone(),
            None => self.user_key.clone(),
        };
        if let Some(k) = s(raw, "key") {
            key = SymKey::from_bytes(&decrypt_sym(k, &key)?)?; // per-item key
        }
        Ok(key)
    }

    fn summarize(&self, c: &Value) -> Result<Summary, Error> {
        if c.get("data").map_or(false, |d| !d.is_null()) && s(c, "name").is_none() {
            return Err(Error::Unsupported("cipher blob (encryption v2)".into()));
        }
        let key = self.cipher_key(c)?;
        let kind = c.get("type").and_then(Value::as_u64).unwrap_or(0);
        let sub = |k: &str| c.get(k).filter(|x| !x.is_null());
        let login = sub("login");
        let mut uris = Vec::new();
        for u in login.and_then(|l| l.get("uris")).and_then(Value::as_array).into_iter().flatten() {
            if let Some(d) = dec(u, "uri", &key)? {
                uris.push(d.to_string());
            }
        }
        let subtitle = match kind {
            1 => login.map(|l| dec_or_empty(l, "username", &key)).transpose()?.unwrap_or_default(),
            3 => match sub("card") {
                Some(card) => {
                    let brand = dec_or_empty(card, "brand", &key)?;
                    let number = dec_or_empty(card, "number", &key)?;
                    let last4: String = number.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
                    [brand, if last4.is_empty() { String::new() } else { format!("*{last4}") }].iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join(" ")
                }
                None => String::new(),
            },
            4 => match sub("identity") {
                Some(i) => [dec_or_empty(i, "firstName", &key)?, dec_or_empty(i, "lastName", &key)?].iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join(" "),
                None => String::new(),
            },
            _ => String::new(),
        };
        Ok(Summary {
            id: s(c, "id").unwrap_or_default().to_string(),
            kind,
            title: dec_or_empty(c, "name", &key)?,
            subtitle,
            folder_id: s(c, "folderId").map(String::from),
            uris,
            deleted: c.get("deletedDate").map_or(false, |d| !d.is_null()),
            organization: s(c, "organizationId").is_some(),
            favorite: c.get("favorite").and_then(Value::as_bool).unwrap_or(false),
            has_password: login.map_or(false, |l| s(l, "password").is_some()),
            has_totp: login.map_or(false, |l| s(l, "totp").is_some()),
            has_attachments: c.get("attachments").and_then(Value::as_array).map_or(false, |a| !a.is_empty()),
            reprompt: c.get("reprompt").and_then(Value::as_u64).unwrap_or(0) == 1,
        })
    }

    /// Summaries without secrets. `trash` selects deleted items instead of live ones. The search is a
    /// case-insensitive substring match on title, subtitle and addresses.
    pub fn list(&self, query: &str, trash: bool) -> Vec<Summary> {
        let q = query.to_lowercase();
        let mut out: Vec<Summary> = self
            .items
            .iter()
            .map(|i| &i.summary)
            .filter(|i| i.deleted == trash)
            .filter(|i| q.is_empty() || i.title.to_lowercase().contains(&q) || i.subtitle.to_lowercase().contains(&q) || i.uris.iter().any(|u| u.to_lowercase().contains(&q)))
            .cloned()
            .collect();
        out.sort_by(|a, b| b.favorite.cmp(&a.favorite).then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase())));
        out
    }

    /// All summaries, live and deleted, in no particular order.
    pub fn summaries(&self) -> impl Iterator<Item = &Summary> {
        self.items.iter().map(|i| &i.summary)
    }

    pub fn summary(&self, id: &str) -> Option<&Summary> {
        self.items.iter().find(|i| i.summary.id == id).map(|i| &i.summary)
    }

    fn raw(&self, id: &str) -> Result<Value, Error> {
        parse_raw(&self.items.iter().find(|i| i.summary.id == id).ok_or_else(|| Error::Crypto("no such item".into()))?.raw)
    }

    /// Adds or replaces one cipher as the server returned it after a write, without a full sync.
    pub fn upsert_cipher(&mut self, c: &Value) -> Result<(), Error> {
        let summary = self.summarize(c)?;
        let item = Item { summary, raw: c.to_string() };
        match self.items.iter().position(|i| i.summary.id == item.summary.id) {
            Some(n) => self.items[n] = item,
            None => self.items.push(item),
        }
        Ok(())
    }

    /// Removes a cipher after it was deleted for good on the server.
    pub fn remove_cipher(&mut self, id: &str) {
        self.items.retain(|i| i.summary.id != id);
    }

    /// Mirrors a trash or restore on the server (`when` is the deletion time, `None` restores).
    pub fn set_deleted(&mut self, id: &str, when: Option<&str>) -> Result<(), Error> {
        let mut c = self.raw(id)?;
        c["deletedDate"] = when.map_or(Value::Null, |w| json!(w));
        self.upsert_cipher(&c)
    }

    /// The current time as the server writes it, for `set_deleted`.
    pub fn now() -> String {
        now_iso()
    }

    /// The vault as a sync response (normalized), to store as the offline snapshot after incremental changes.
    pub fn to_sync(&self) -> Value {
        let ciphers: Vec<Value> = self.items.iter().filter_map(|i| parse_raw(&i.raw).ok()).collect();
        json!({ "profile": self.profile, "folders": self.folder_raw, "collections": self.collection_raw, "ciphers": ciphers })
    }

    pub fn user_key(&self) -> &SymKey {
        &self.user_key
    }

    /// Organizations whose key is available, with the collections the user can see:
    /// `[{id, name, collections: [{id, name, readOnly}]}]`.
    pub fn organizations(&self) -> Value {
        let mut out = Vec::new();
        for o in self.profile.get("organizations").and_then(Value::as_array).into_iter().flatten() {
            let Some((id, key)) = s(o, "id").and_then(|id| Some((id, self.org_keys.get(id)?))) else { continue };
            let mut cols: Vec<(String, Value)> = self
                .collection_raw
                .iter()
                .filter(|c| s(c, "organizationId") == Some(id))
                .map(|c| {
                    let name = dec_or_empty(c, "name", key).ok().filter(|n| !n.is_empty()).unwrap_or_else(|| s(c, "id").unwrap_or("?").to_string());
                    (name.to_lowercase(), json!({ "id": c["id"], "name": name, "readOnly": c.get("readOnly").and_then(Value::as_bool).unwrap_or(false) }))
                })
                .collect();
            cols.sort_by(|a, b| a.0.cmp(&b.0));
            out.push(json!({ "id": id, "name": s(o, "name").unwrap_or(id), "collections": cols.into_iter().map(|c| c.1).collect::<Vec<_>>() }));
        }
        Value::Array(out)
    }

    /// The cipher JSON for `PUT /ciphers/{id}/share`: a personal item under the organization's key. An item with its
    /// own key keeps its values, only that key moves; otherwise every value is re-encrypted.
    pub fn build_share(&self, id: &str, org: &str) -> Result<Value, Error> {
        let raw = self.raw(id)?;
        if s(&raw, "organizationId").is_some() {
            return Err(Error::Unsupported("the item already belongs to an organization".into()));
        }
        let org_key = self.org_keys.get(org).ok_or_else(|| Error::Crypto("organization key not available".into()))?;
        let field_key = self.cipher_key(&raw)?;
        let own_key = s(&raw, "key").is_some();
        let mut c = json!({ "organizationId": org, "lastKnownRevisionDate": raw["revisionDate"], "key": Value::Null });
        for k in ["type", "folderId", "favorite", "reprompt"] {
            c[k] = raw[k].clone();
        }
        for k in ["name", "notes", "login", "card", "identity", "secureNote", "sshKey", "fields", "passwordHistory"] {
            c[k] = if own_key { raw[k].clone() } else { reencrypt(&raw[k], &field_key, org_key)? };
        }
        if own_key {
            c["key"] = json!(encrypt_sym(&field_key.to_bytes(), org_key)?);
        }
        if let Some(list) = raw.get("attachments").and_then(Value::as_array).filter(|a| !a.is_empty()) {
            let mut m = Map::new();
            for a in list {
                if s(a, "key").is_none() && !own_key {
                    return Err(Error::Unsupported("this item has attachments in the old format; move it with an official app".into()));
                }
                let pick = |k: &str| if own_key { Ok(a[k].clone()) } else { reencrypt(&a[k], &field_key, org_key) };
                m.insert(s(a, "id").unwrap_or_default().into(), json!({ "fileName": pick("fileName")?, "key": pick("key")? }));
            }
            c["attachments2"] = Value::Object(m);
        }
        if let Some(u) = &self.user_id {
            c["encryptedFor"] = json!(u);
        }
        Ok(c)
    }

    /// `view` plus the complete passkeys (`login.fido2`, with private keys) for copies and exports.
    pub fn full(&self, id: &str) -> Result<Value, Error> {
        let mut v = self.view(id)?;
        let raw = self.raw(id)?;
        let key = self.cipher_key(&raw)?;
        if let Some(list) = raw.pointer("/login/fido2Credentials").and_then(Value::as_array).filter(|a| !a.is_empty()) {
            let mut out = Vec::new();
            for f in list {
                let mut o = Map::new();
                for k in PASSKEY_FIELDS {
                    o.insert((*k).into(), if f.get(*k).map_or(true, Value::is_null) { Value::Null } else { json!(dec_or_empty(f, k, &key)?) });
                }
                o.insert("creationDate".into(), f["creationDate"].clone());
                out.push(Value::Object(o));
            }
            v["login"]["fido2"] = Value::Array(out);
        }
        Ok(v)
    }

    /// Opens an export encrypted with this account's key or with the key of one of its organizations.
    pub fn open_export(&self, doc: &Value) -> Result<Vault, Error> {
        let check = s(doc, "encKeyValidation_DO_NOT_EDIT").ok_or_else(|| Error::Crypto("not an encrypted Bitwarden export".into()))?;
        let fits = |k: &&SymKey| decrypt_sym(check, k).is_ok();
        let key = std::iter::once(&self.user_key).chain(self.org_keys.values()).find(fits)
            .ok_or_else(|| Error::Unsupported("this export belongs to another Bitwarden account".into()))?;
        let mut items: Vec<Value> = doc.get("items").and_then(Value::as_array).cloned().unwrap_or_default();
        let folders = doc.get("folders").or_else(|| doc.get("collections")).cloned().unwrap_or(Value::Null);
        for (n, c) in items.iter_mut().enumerate() {
            c["id"] = json!(format!("export-{n}"));
            if c["folderId"].is_null() {
                c["folderId"] = c["collectionIds"][0].clone();
            }
            c["organizationId"] = Value::Null; // the key was found above
        }
        items.retain(|c| c["deletedDate"].is_null());
        Vault::from_sync(&json!({ "ciphers": items, "folders": folders }), key)
    }

    /// Vault of an account that granted emergency access: its own live items, read only.
    pub fn from_emergency(&self, reply: &Value) -> Result<Vault, Error> {
        let pk = s(&self.profile, "privateKey").ok_or_else(|| Error::Crypto("no private key in the profile".into()))?;
        let wrapped = s(reply, "keyEncrypted").ok_or_else(|| Error::Crypto("the server sent no key for the emergency access".into()))?;
        let key = SymKey::from_bytes(&decrypt_rsa(wrapped, &decrypt_sym(pk, &self.user_key)?)?)?;
        let ciphers: Vec<Value> = reply.get("ciphers").and_then(Value::as_array).into_iter().flatten().filter(|c| c["deletedDate"].is_null() && c["organizationId"].is_null()).cloned().collect();
        Vault::from_sync(&json!({ "ciphers": ciphers }), &key)
    }

    /// `(id, name)` of all folders, sorted by name.
    pub fn folders(&self) -> &[(String, String)] {
        &self.folders
    }

    /// One secret by path: `notes`, `<section>.<field>` (e.g. `login.password`, `card.number`) or `field.<index>`.
    pub fn secret(&self, id: &str, path: &str) -> Result<Zeroizing<String>, Error> {
        let raw = self.raw(id)?;
        let raw = &raw;
        let key = self.cipher_key(raw)?;
        let missing = || Error::Crypto("not set".into());
        let enc = if path == "notes" {
            s(raw, "notes")
        } else if let Some(i) = path.strip_prefix("field.") {
            let i: usize = i.parse().map_err(|_| missing())?;
            raw.get("fields").and_then(Value::as_array).and_then(|a| a.get(i)).and_then(|f| s(f, "value"))
        } else {
            let (sec, field) = path.split_once('.').ok_or_else(missing)?;
            raw.get(sec).and_then(|o| s(o, field))
        };
        decrypt_string(enc.ok_or_else(missing)?, &key)
    }

    /// The whole item decrypted, for display and editing (the one place where all secrets leave the core).
    pub fn view(&self, id: &str) -> Result<Value, Error> {
        let item = self.items.iter().find(|i| i.summary.id == id).ok_or_else(|| Error::Crypto("no such item".into()))?;
        let (raw, sum) = (parse_raw(&item.raw)?, &item.summary);
        let raw = &raw;
        let key = self.cipher_key(raw)?;
        let mut out = json!({
            "id": sum.id, "type": sum.kind, "name": sum.title, "notes": dec_or_empty(raw, "notes", &key)?,
            "favorite": sum.favorite, "folderId": sum.folder_id, "deleted": sum.deleted, "organization": sum.organization,
            "reprompt": sum.reprompt, "revisionDate": raw.get("revisionDate").cloned().unwrap_or(Value::Null),
            "organizationId": raw["organizationId"], "collectionIds": raw["collectionIds"], "canEdit": raw["edit"].as_bool().unwrap_or(true),
        });
        if let Some((name, fields)) = section(sum.kind) {
            let mut o = Map::new();
            let src = raw.get(name).filter(|x| !x.is_null()).cloned().unwrap_or(Value::Null);
            for f in fields {
                o.insert((*f).into(), Value::String(dec_or_empty(&src, f, &key)?));
            }
            if sum.kind == 1 {
                o.insert("uris".into(), json!(sum.uris));
                let mut fido = Vec::new();
                for f in src.get("fido2Credentials").and_then(Value::as_array).into_iter().flatten() {
                    fido.push(json!({ "credentialId": dec_or_empty(f, "credentialId", &key)?, "rpId": dec_or_empty(f, "rpId", &key)?, "userName": dec_or_empty(f, "userName", &key)?, "userDisplayName": dec_or_empty(f, "userDisplayName", &key)?, "creationDate": f["creationDate"] }));
                }
                o.insert("passkeys".into(), Value::Array(fido));
            }
            out[name] = Value::Object(o);
        }
        let mut fields = Vec::new();
        for f in raw.get("fields").and_then(Value::as_array).into_iter().flatten() {
            let kind = f.get("type").and_then(Value::as_u64).unwrap_or(0);
            fields.push(json!({ "name": dec_or_empty(f, "name", &key)?, "value": dec_or_empty(f, "value", &key)?, "type": kind, "linkedId": f.get("linkedId").cloned().unwrap_or(Value::Null) }));
        }
        out["fields"] = Value::Array(fields);
        let mut history = Vec::new();
        for h in raw.get("passwordHistory").and_then(Value::as_array).into_iter().flatten() {
            history.push(json!({ "password": dec_or_empty(h, "password", &key)?, "lastUsedDate": h.get("lastUsedDate").cloned().unwrap_or(Value::Null) }));
        }
        out["history"] = Value::Array(history);
        let mut att = Vec::new();
        for a in raw.get("attachments").and_then(Value::as_array).into_iter().flatten() {
            att.push(json!({ "id": a.get("id").cloned().unwrap_or(Value::Null), "fileName": dec_or_empty(a, "fileName", &key)?, "size": a.get("size").cloned().unwrap_or(Value::Null), "sizeName": a.get("sizeName").cloned().unwrap_or(Value::Null) }));
        }
        out["attachments"] = Value::Array(att);
        Ok(out)
    }

    /// Writes the edited fields of `plain` (same shape as `view`) into `raw`, encrypted with `key`.
    fn apply(&self, raw: &mut Value, plain: &Value, key: &SymKey) -> Result<(), Error> {
        let kind = raw.get("type").and_then(Value::as_u64).unwrap_or(0);
        raw["name"] = enc_opt(text(plain, "name"), key)?;
        raw["notes"] = enc_opt(text(plain, "notes"), key)?;
        if let Some(r) = plain.get("reprompt").and_then(Value::as_bool) {
            raw["reprompt"] = json!(r as u8);
        }
        raw["favorite"] = json!(plain.get("favorite").and_then(Value::as_bool).unwrap_or(false));
        raw["folderId"] = match plain.get("folderId").and_then(Value::as_str) {
            Some(f) if !f.is_empty() => json!(f),
            _ => Value::Null,
        };
        if let Some((name, fields)) = section(kind) {
            let empty = json!({});
            let src = plain.get(name).unwrap_or(&empty);
            let mut o = raw.get(name).and_then(Value::as_object).cloned().unwrap_or_default();
            // a changed login password goes to the history, as the official apps do
            if kind == 1 {
                let old_enc = o.get("password").and_then(Value::as_str).map(String::from);
                let new_pw = text(src, "password");
                if let Some(old) = old_enc {
                    let old_plain = decrypt_string(&old, key)?;
                    if !old_plain.is_empty() && *old_plain != new_pw {
                        let mut hist: Vec<Value> = raw.get("passwordHistory").and_then(Value::as_array).cloned().unwrap_or_default();
                        hist.push(json!({ "password": enc_opt(&old_plain, key)?, "lastUsedDate": now_iso() }));
                        let n = hist.len();
                        if n > 5 {
                            hist.drain(0..n - 5);
                        }
                        raw["passwordHistory"] = Value::Array(hist);
                        o.insert("passwordRevisionDate".into(), json!(now_iso()));
                    }
                }
            }
            for f in fields {
                o.insert((*f).into(), enc_opt(text(src, f), key)?);
            }
            if kind == 1 {
                // keep each address's match setting when the address itself is unchanged
                let old: Vec<(String, Value)> = o
                    .get("uris")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|u| Some((decrypt_string(s(u, "uri")?, key).ok()?.to_string(), u.get("match").cloned().unwrap_or(Value::Null))))
                    .collect();
                let mut uris = Vec::new();
                for u in src.get("uris").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).filter(|u| !u.is_empty()) {
                    let m = old.iter().find(|(x, _)| x == u).map(|(_, m)| m.clone()).unwrap_or(Value::Null);
                    uris.push(json!({ "uri": encrypt_sym(u.as_bytes(), key)?, "match": m }));
                }
                o.insert("uris".into(), Value::Array(uris));
                // passkeys: complete ones of a copied or imported item, and the removal of single ones
                if let Some(list) = src.get("fido2").and_then(Value::as_array) {
                    let mut out = Vec::new();
                    for f in list {
                        let mut e = Map::new();
                        for k in PASSKEY_FIELDS {
                            e.insert((*k).into(), match f.get(*k) {
                                Some(Value::String(t)) => json!(encrypt_sym(t.as_bytes(), key)?),
                                Some(Value::Bool(b)) => json!(encrypt_sym(b.to_string().as_bytes(), key)?),
                                Some(Value::Number(n)) => json!(encrypt_sym(n.to_string().as_bytes(), key)?),
                                _ => Value::Null,
                            });
                        }
                        e.insert("creationDate".into(), f.get("creationDate").filter(|d| d.is_string()).cloned().unwrap_or_else(|| json!(now_iso())));
                        out.push(Value::Object(e));
                    }
                    o.insert("fido2Credentials".into(), Value::Array(out));
                }
                let remove: Vec<&str> = src.get("removePasskeys").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
                if !remove.is_empty() {
                    if let Some(list) = o.get_mut("fido2Credentials").and_then(Value::as_array_mut) {
                        list.retain(|f| !dec_or_empty(f, "credentialId", key).map_or(false, |c| remove.contains(&c.as_str())));
                    }
                }
            }
            raw[name] = Value::Object(o);
        } else if kind == 2 && raw.get("secureNote").map_or(true, Value::is_null) {
            raw["secureNote"] = json!({ "type": 0 });
        }
        let mut fields = Vec::new();
        for f in plain.get("fields").and_then(Value::as_array).into_iter().flatten() {
            let kind = f.get("type").and_then(Value::as_u64).unwrap_or(0);
            if text(f, "name").is_empty() && text(f, "value").is_empty() {
                continue;
            }
            fields.push(json!({
                "name": enc_opt(text(f, "name"), key)?,
                "value": if kind == 3 { Value::Null } else { enc_opt(text(f, "value"), key)? },
                "type": kind,
                "linkedId": f.get("linkedId").cloned().unwrap_or(Value::Null),
            }));
        }
        raw["fields"] = Value::Array(fields);
        if let Some(u) = &self.user_id {
            raw["encryptedFor"] = Value::String(u.clone()); // current servers require it on writes
        }
        Ok(())
    }

    /// The cipher JSON for `PUT /ciphers/{id}`: the server's own object with the edited fields re-encrypted.
    pub fn build_update(&self, id: &str, plain: &Value) -> Result<Value, Error> {
        let mut c = self.raw(id)?;
        let key = self.cipher_key(&c)?;
        self.apply(&mut c, plain, &key)?;
        // the server refuses the write if someone else changed the item in the meantime
        c["lastKnownRevisionDate"] = c["revisionDate"].clone();
        Ok(c)
    }

    /// The cipher JSON for `POST /ciphers`: a personal item of the type in `plain`, encrypted with the user key.
    pub fn build_new(&self, plain: &Value) -> Result<Value, Error> {
        let kind = plain.get("type").and_then(Value::as_u64).unwrap_or(1);
        if !(1..=5).contains(&kind) {
            return Err(Error::Unsupported(format!("item type {kind}")));
        }
        let mut c = json!({ "type": kind, "reprompt": 0 });
        let key = self.user_key.clone();
        self.apply(&mut c, plain, &key)?;
        Ok(c)
    }

    /// Decrypts a downloaded attachment (`data` as the server stores it).
    pub fn decrypt_attachment(&self, id: &str, attachment_id: &str, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let raw = self.raw(id)?;
        let raw = &raw;
        let key = self.cipher_key(raw)?;
        let att = raw.get("attachments").and_then(Value::as_array).and_then(|a| a.iter().find(|x| s(x, "id") == Some(attachment_id))).ok_or_else(|| Error::Crypto("no such attachment".into()))?;
        // old attachments have no key of their own and use the item's key
        let att_key = match s(att, "key") {
            Some(k) => SymKey::from_bytes(&decrypt_sym(k, &key)?)?,
            None => key,
        };
        crate::crypto::decrypt_bytes(data, &att_key)
    }

    /// Encrypts a file for upload: returns `(encrypted file name, encrypted attachment key, encrypted bytes)`.
    pub fn encrypt_attachment(&self, id: &str, file_name: &str, data: &[u8]) -> Result<(String, String, Vec<u8>), Error> {
        let key = self.cipher_key(&self.raw(id)?)?;
        let att_key = crate::crypto::random_key()?;
        Ok((encrypt_sym(file_name.as_bytes(), &key)?, encrypt_sym(&att_key.to_bytes(), &key)?, crate::crypto::encrypt_bytes(data, &att_key)?))
    }

    /// A folder name encrypted for `POST /folders` (folders belong to the user, not to organizations).
    pub fn encrypt_folder_name(&self, name: &str) -> Result<String, Error> {
        encrypt_sym(name.as_bytes(), &self.user_key)
    }

    /// Weak, reused and duplicate-looking logins. Passwords are decrypted one by one and only compared.
    pub fn report(&self) -> Result<Value, Error> {
        let mut by_pw: HashMap<String, Vec<String>> = HashMap::new();
        let mut weak = Vec::new();
        let mut http = Vec::new();
        let mut no_totp = Vec::new();
        for i in self.items.iter().filter(|i| i.summary.kind == 1 && !i.summary.deleted) {
            let raw = parse_raw(&i.raw)?;
            let key = self.cipher_key(&raw)?;
            let pw = raw.get("login").and_then(|l| s(l, "password")).map(|p| decrypt_string(p, &key)).transpose()?;
            if let Some(pw) = pw.filter(|p| !p.is_empty()) {
                if strength(&pw) < 3 {
                    weak.push(i.summary.id.clone());
                }
                by_pw.entry(pw.to_string()).or_default().push(i.summary.id.clone());
            }
            if i.summary.uris.iter().any(|u| u.starts_with("http://")) {
                http.push(i.summary.id.clone());
            }
            if !i.summary.has_totp && i.summary.has_password && i.summary.uris.iter().any(|u| u.starts_with("http")) {
                no_totp.push(i.summary.id.clone());
            }
        }
        let reused: Vec<Vec<String>> = by_pw.into_values().filter(|g| g.len() > 1).collect();
        Ok(json!({ "weak": weak, "reused": reused, "unsecured": http, "withoutTotp": no_totp }))
    }
}

/// A rough 0–4 strength score: length and character variety, with penalties for runs and common words. Not a
/// substitute for a real estimator, but enough to flag clearly weak passwords.
pub fn strength(p: &str) -> u8 {
    let lower = p.to_lowercase();
    const COMMON: &[&str] = &["password", "passwort", "123456", "qwerty", "letmein", "welcome", "admin", "iloveyou", "abc123", "111111"];
    if COMMON.iter().any(|c| lower.contains(c)) {
        return 0;
    }
    let n = p.chars().count();
    let classes = [p.chars().any(|c| c.is_ascii_lowercase()), p.chars().any(|c| c.is_ascii_uppercase()), p.chars().any(|c| c.is_ascii_digit()), p.chars().any(|c| !c.is_alphanumeric())].iter().filter(|x| **x).count();
    let distinct = { let mut v: Vec<char> = p.chars().collect(); v.sort_unstable(); v.dedup(); v.len() };
    let bits = (distinct.min(n) as f64) * (match classes { 1 => 4.0, 2 => 5.0, 3 => 5.7, _ => 6.3 });
    match bits as u32 {
        0..=35 => 0,
        36..=50 => 1,
        51..=64 => 2,
        65..=89 => 3,
        _ => 4,
    }
}
