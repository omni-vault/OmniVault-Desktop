//! Bitwarden Send: format read from the public sources of the servers, implemented independently (see the browser
//! extension's `send.js`).
//!
//! Every Send has its own 16 random bytes. The server stores them encrypted with the user key; the link carries them
//! in the fragment, which browsers never send. Content key: HKDF-SHA256 (salt "bitwarden-send", info "send", 64 bytes).
//! Password: PBKDF2-HMAC-SHA256 with the Send key as salt, 100 000 rounds.

use crate::crypto::{decrypt_string, decrypt_sym, encrypt_bytes, encrypt_sym, hkdf_expand, hmac_sha256, SymKey};
use crate::{Endpoints, Error};
use base64::{engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD}, Engine};
use serde_json::{json, Value};
use zeroize::Zeroizing;

pub const PASSWORD_ITERATIONS: u32 = 100_000;
/// Both servers refuse deletion dates further away.
pub const MAX_DELETION_DAYS: u64 = 31;

pub fn new_key() -> Result<Zeroizing<[u8; 16]>, Error> {
    let mut k = Zeroizing::new([0u8; 16]);
    getrandom::getrandom(&mut *k).map_err(|e| Error::Crypto(e.to_string()))?;
    Ok(k)
}

pub fn content_key(send_key: &[u8]) -> SymKey {
    let prk = hmac_sha256(b"bitwarden-send", send_key);
    SymKey::from_bytes(&hkdf_expand(&*prk, "send", 64)).expect("64 bytes")
}

/// What the server and recipients see instead of the password.
pub fn password_hash(password: &str, send_key: &[u8]) -> String {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), send_key, PASSWORD_ITERATIONS, &mut out);
    B64.encode(out)
}

pub fn link(ep: &Endpoints, access_id: &str, send_key: &[u8]) -> String {
    let base = if ep.vault == "https://vault.bitwarden.com" { "https://send.bitwarden.com/#".to_string() } else { format!("{}/#/send/", ep.vault) };
    format!("{base}{access_id}/{}", URL_SAFE_NO_PAD.encode(send_key))
}

/// The Send key of an own Send (stored under the user key).
pub fn owner_key(raw: &Value, user_key: &SymKey) -> Result<Zeroizing<Vec<u8>>, Error> {
    let k = decrypt_sym(raw["key"].as_str().unwrap_or_default(), user_key)?;
    if k.len() == 16 { Ok(k) } else { Err(Error::Crypto("unknown Send format".into())) }
}

/// An own Send, decrypted for the list and the editor.
pub fn view(raw: &Value, user_key: &SymKey, ep: &Endpoints) -> Result<Value, Error> {
    let send_key = owner_key(raw, user_key)?;
    let key = content_key(&send_key);
    let dec = |p: &str| raw.pointer(p).and_then(Value::as_str).and_then(|e| decrypt_string(e, &key).ok()).map(|x| x.to_string()).unwrap_or_default();
    let file = raw["type"].as_u64() == Some(1);
    let access_id = raw["accessId"].as_str().unwrap_or_default();
    Ok(json!({
        "id": raw["id"], "type": if file { "file" } else { "text" }, "name": dec("/name"), "notes": dec("/notes"),
        "text": if file { String::new() } else { dec("/text/text") }, "hidden": raw.pointer("/text/hidden").and_then(Value::as_bool).unwrap_or(false),
        "fileName": if file { dec("/file/fileName") } else { String::new() }, "sizeName": raw.pointer("/file/sizeName").cloned().unwrap_or(Value::Null),
        "maxAccessCount": raw["maxAccessCount"], "accessCount": raw["accessCount"], "expirationDate": raw["expirationDate"], "deletionDate": raw["deletionDate"],
        "revisionDate": raw["revisionDate"], "disabled": raw["disabled"].as_bool().unwrap_or(false), "hideEmail": raw["hideEmail"].as_bool().unwrap_or(false),
        // Bitwarden names the protection (authType 1 = password); Vaultwarden returns the stored hash
        "hasPassword": raw["authType"].as_u64() == Some(1) || (raw["authType"].is_null() && raw["password"].as_str().map_or(false, |p| !p.is_empty())),
        "link": link(ep, access_id, &send_key),
    }))
}

/// Request body. `existing` keeps its type, its key (the link stays valid) and, without a new `password`, its password.
/// `file` is `(name, encrypted length)` for a new file Send.
pub fn request(data: &Value, user_key: &SymKey, send_key: &[u8], existing: Option<&Value>, file: Option<(&str, usize)>) -> Result<Value, Error> {
    let bad = |m: &str| Error::Unsupported(m.to_string());
    let t = |k: &str| data[k].as_str().unwrap_or("");
    let key = content_key(send_key);
    let enc = |v: &str| if v.is_empty() { Ok(Value::Null) } else { encrypt_sym(v.as_bytes(), &key).map(Value::String) };
    if t("name").trim().is_empty() {
        return Err(bad("a Send needs a name"));
    }
    if t("deletionDate").is_empty() {
        return Err(bad("a Send needs a deletion date"));
    }
    if !t("expirationDate").is_empty() && t("expirationDate") > t("deletionDate") {
        return Err(bad("the expiration date must not be after the deletion date"));
    }
    let max = data["maxAccessCount"].as_u64().filter(|n| *n > 0);
    let kind = existing.map_or(if file.is_some() { 1 } else { 0 }, |e| e["type"].as_u64().unwrap_or(0));
    let date = |k: &str| if t(k).is_empty() { Value::Null } else { json!(t(k)) };
    let mut b = json!({
        "type": kind, "name": enc(t("name").trim())?, "notes": enc(t("notes"))?, "key": encrypt_sym(send_key, user_key)?,
        "maxAccessCount": max, "expirationDate": date("expirationDate"), "deletionDate": date("deletionDate"),
        "disabled": data["disabled"].as_bool().unwrap_or(false), "hideEmail": data["hideEmail"].as_bool().unwrap_or(false),
        "password": if t("password").is_empty() { Value::Null } else { json!(password_hash(t("password"), send_key)) },
    });
    match (kind, existing, file) {
        (0, _, _) => b["text"] = json!({ "text": enc(t("text"))?, "hidden": data["hidden"].as_bool().unwrap_or(false) }),
        (_, Some(e), _) => b["file"] = json!({ "fileName": e.pointer("/file/fileName") }), // the file itself cannot be changed
        (_, None, Some((name, len))) => {
            b["file"] = json!({ "fileName": enc(name)? });
            b["fileLength"] = json!(len);
        }
        _ => return Err(bad("no file")),
    }
    Ok(b)
}

pub fn encrypt_file(data: &[u8], send_key: &[u8]) -> Result<Vec<u8>, Error> {
    encrypt_bytes(data, &content_key(send_key))
}
