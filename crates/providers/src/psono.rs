//! Psono over its REST API, end-to-end encrypted as its server's sources describe: NaCl box and secretbox, scrypt for the
//! login key and for the key that opens the account's keys. The password datastore is a tree of folders and entries;
//! every entry points to a secret with its own key; shared folders ("shares") are trees with a key of their own.

use crate::{hcvault::parallel, login, summarize, text, uris, Caps, Provider, Result, Summary};
use crypto_box::aead::{Aead, AeadCore, KeyInit, OsRng};
use crypto_box::{PublicKey, SalsaBox, SecretKey};
use crypto_secretbox::XSalsa20Poly1305;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;
use std::time::Duration;
use zeroize::Zeroizing;

const CONFLICT: &str = "The entry was changed on the server in the meantime. Synchronize and repeat the change.";
const BROKEN: &str = "Data of the server could not be decrypted";
const SESSION_SECONDS: u64 = 12 * 3600;
const MAX_ENTRIES: usize = 5000;

type Hex = Zeroizing<String>;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 == 1 || !s.is_ascii() {
        return Err("invalid hex".into());
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "invalid hex".to_string())).collect()
}

fn key32(s: &str) -> Result<[u8; 32]> {
    unhex(s)?.try_into().map_err(|_| "invalid key".into())
}

fn random_key() -> Result<Hex> {
    let mut b = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *b).map_err(|e| e.to_string())?;
    Ok(Zeroizing::new(hex(&*b)))
}

fn uuid() -> Result<String> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|e| e.to_string())?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex(&b);
    Ok(format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]))
}

/// Secretbox under a hex key → `(text, nonce)` in hex.
fn seal(key: &str, plain: &str) -> Result<(String, String)> {
    let c = XSalsa20Poly1305::new(&key32(key)?.into());
    let n = XSalsa20Poly1305::generate_nonce(&mut OsRng);
    Ok((hex(&c.encrypt(&n, plain.as_bytes()).map_err(|_| "encryption failed")?), hex(&n)))
}

fn open(key: &str, text: &str, nonce: &str) -> Result<Hex> {
    let n: [u8; 24] = unhex(nonce)?.try_into().map_err(|_| BROKEN)?;
    let b = XSalsa20Poly1305::new(&key32(key)?.into()).decrypt(&n.into(), &unhex(text)?[..]).map_err(|_| BROKEN)?;
    String::from_utf8(b).map(Zeroizing::new).map_err(|_| BROKEN.into())
}

fn box_seal(plain: &str, theirs: &str, mine: &SecretKey) -> Result<(String, String)> {
    let b = SalsaBox::new(&PublicKey::from(key32(theirs)?), mine);
    let n = SalsaBox::generate_nonce(&mut OsRng);
    Ok((hex(&b.encrypt(&n, plain.as_bytes()).map_err(|_| "encryption failed")?), hex(&n)))
}

fn box_open(v: &Value, k: &str, theirs: &str, mine: &SecretKey) -> Result<Hex> {
    let n: [u8; 24] = unhex(text(v, &format!("{k}_nonce")))?.try_into().map_err(|_| BROKEN)?;
    let b = SalsaBox::new(&PublicKey::from(key32(theirs)?), mine).decrypt(&n.into(), &unhex(text(v, k))?[..]).map_err(|_| BROKEN)?;
    String::from_utf8(b).map(Zeroizing::new).map_err(|_| BROKEN.into())
}

/// hex(scrypt(password, salt = hex(sha512(salt)))), with bounds on what a server may ask for.
fn scrypt_hex(password: &str, salt: &str, algorithm: &Value, params: &Value) -> Result<Hex> {
    if algorithm.as_str().unwrap_or("scrypt") != "scrypt" {
        return Err(format!("unsupported key derivation {algorithm}"));
    }
    let n = |k: &str, d: u64, lo: u64, hi: u64| match params[k].as_u64().unwrap_or(d) { v if (lo..=hi).contains(&v) => Ok(v), _ => Err(format!("key derivation parameter {k} is out of range")) };
    let p = scrypt::Params::new(n("u", 14, 10, 20)? as u8, n("r", 8, 1, 32)? as u32, n("p", 1, 1, 16)? as u32, 32).map_err(|e| e.to_string())?;
    let mut out = Zeroizing::new(vec![0u8; n("l", 64, 16, 128)? as usize]);
    scrypt::scrypt(password.as_bytes(), hex(&Sha512::digest(salt.as_bytes())).as_bytes(), &p, &mut out).map_err(|e| e.to_string())?;
    Ok(Zeroizing::new(hex(&out)))
}

#[derive(Clone)]
struct Session {
    token: Hex,
    secret: Hex,
    device: String,
    /// Opens datastores.
    user_secret: Hex,
}

struct Container {
    key: Hex,
    tree: Value,
    write_date: Value,
    writable: bool,
}

#[derive(Clone)]
struct Rec {
    id: String,
    name: String,
    kind: String,
    secret_id: String,
    secret_key: Hex,
    /// `ds:<id>` or `sh:<id>`.
    container: String,
    path: Vec<String>,
    /// `false`: an entry shared on its own; its name sits in the share.
    in_tree: bool,
    writable: bool,
    folder: Option<String>,
    deleted: bool,
    content: Value,
    write_date: Value,
}

pub struct Psono {
    base: String,
    username: String,
    verify_key: String,
    agent: ureq::Agent,
    s: Session,
    datastore: Option<String>,
    shares: BTreeMap<String, Hex>,
    recs: Vec<Rec>,
    items: Vec<Summary>,
    folders: Vec<(String, String)>,
}

struct Fail {
    message: String,
    code: String,
    status: u16,
}

impl From<Fail> for String {
    fn from(f: Fail) -> String {
        f.message
    }
}

impl From<String> for Fail {
    fn from(message: String) -> Fail {
        Fail { message, code: String::new(), status: 0 }
    }
}

fn error_code(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a.first().map(error_code).unwrap_or_default(),
        Value::Object(o) => o.get("detail").or_else(|| o.get("message")).or_else(|| o.values().next()).map(error_code).unwrap_or_default(),
        _ => String::new(),
    }
}

fn request(agent: &ureq::Agent, base: &str, method: &str, path: &str, body: Option<Value>, s: Option<(&str, &str, &str)>) -> std::result::Result<Value, Fail> {
    let mut req = agent.request(method, &format!("{base}/{path}")).set("Accept", "application/json");
    let mut payload = body;
    if let Some((token, secret, device)) = s {
        let v = seal(secret, &json!({ "request_time": omnivault_bitwarden::Vault::now(), "request_device_fingerprint": device }).to_string())?;
        req = req.set("Authorization", &format!("Token {token}")).set("Authorization-Validator", &json!({ "text": v.0, "nonce": v.1 }).to_string());
        if let Some(b) = payload {
            let (t, n) = seal(secret, &b.to_string())?;
            payload = Some(json!({ "text": t, "nonce": n }));
        }
    }
    let r = match payload { Some(b) => req.send_json(b), None => req.call() };
    let (status, r) = match r {
        Ok(r) => (r.status(), r),
        Err(ureq::Error::Status(c, r)) => (c, r),
        Err(ureq::Error::Transport(t)) => return Err(format!("server not reachable: {t}").into()),
    };
    let raw = r.into_string().map_err(|e| e.to_string())?;
    let mut v: Value = if raw.is_empty() { Value::Null } else { serde_json::from_str(&raw).map_err(|_| Fail { message: format!("There is no Psono API at {base}"), code: "not_psono".into(), status })? };
    if let (Some((_, secret, _)), true) = (s, v["text"].is_string() && v["nonce"].is_string()) {
        v = serde_json::from_str(&open(secret, text(&v, "text"), text(&v, "nonce"))?).map_err(|_| BROKEN.to_string())?;
    }
    if (200..300).contains(&status) {
        return Ok(v);
    }
    let code = error_code(&v);
    let message = match (code.as_str(), status) {
        ("USERNAME_OR_PASSWORD_WRONG", _) => "Wrong user name or password".into(),
        ("USER_DISABLED_ASK_ADMIN_TO_ENABLE", _) => "This account is disabled".into(),
        ("ACCOUNT_NOT_VERIFIED", _) => "The e-mail address of this account is not confirmed yet".into(),
        ("GA_TOKEN_INCORRECT" | "YUBIKEY_OTP_INCORRECT" | "YUBIKEY_TOKEN_INCORRECT", _) => "Wrong code".into(),
        ("WRITE_DATE_MISMATCH", _) => CONFLICT.into(),
        ("NO_PERMISSION_OR_NOT_EXIST", _) => "No permission, or it does not exist".into(),
        (_, 401) => "The session has expired; lock and unlock the account".into(),
        (_, 429) => "Too many requests; wait a minute".into(),
        (c, s) => format!("server error {s}: {c}"),
    };
    Err(Fail { message, code, status })
}

/// The signed self-description of the server → `(info, verify key)`.
fn server_info(agent: &ureq::Agent, base: &str) -> std::result::Result<(Value, String), Fail> {
    let r = request(agent, base, "GET", "info/", None, None)?;
    let bad = || Fail { message: format!("There is no Psono API at {base}"), code: "not_psono".into(), status: 0 };
    let (info, sig, key) = (r["info"].as_str().ok_or_else(bad)?, r["signature"].as_str().ok_or_else(bad)?, r["verify_key"].as_str().ok_or_else(bad)?);
    let ok = (|| {
        let k = ed25519_dalek::VerifyingKey::from_bytes(&key32(key).ok()?).ok()?;
        let s: [u8; 64] = unhex(sig).ok()?.try_into().ok()?;
        k.verify_strict(info.as_bytes(), &ed25519_dalek::Signature::from_bytes(&s)).ok()
    })();
    if ok.is_none() {
        return Err("The signature of the server's description is invalid".to_string().into());
    }
    Ok((serde_json::from_str(info).map_err(|_| bad())?, key.to_lowercase()))
}

const FACTORS: &[(&str, &str, &str)] = &[
    ("google_authenticator_2fa", "authentication/ga-verify/", "ga_token"),
    ("yubikey_otp_2fa", "authentication/yubikey-otp-verify/", "yubikey_otp"),
    ("duo_2fa", "authentication/duo-verify/", "duo_token"),
];

impl Psono {
    /// `c`: `server`, `username`, `password`, `code` (second factor, if the account has one), `verifyKey` (pinned).
    pub fn open(c: &Value) -> Result<Psono> {
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).build();
        if c["session"].is_object() {
            let g = |k: &str| Zeroizing::new(text(&c["session"], k).to_string());
            let s = Session { token: g("token"), secret: g("secret"), device: g("device").to_string(), user_secret: g("userSecret") };
            let mut p = Psono { base: text(c, "server").into(), username: text(c, "username").into(), verify_key: text(c, "verifyKey").into(), agent, s, datastore: None, shares: BTreeMap::new(), recs: vec![], items: vec![], folders: vec![] };
            p.sync()?;
            return Ok(p);
        }
        let mut base = text(c, "server").trim().trim_end_matches('/').to_string();
        if !(base.starts_with("https://") || base.starts_with("http://")) {
            return Err("Enter the full server address (https://…)".into());
        }
        let username = text(c, "username").trim().to_lowercase();
        let password = Zeroizing::new(text(c, "password").to_string());
        if username.is_empty() || password.is_empty() {
            return Err("Enter user name and password".into());
        }
        // most installations have the API under /server
        let (info, verify_key) = match server_info(&agent, &base) {
            Err(f) if (f.code == "not_psono" || f.status == 404) && !base.ends_with("/server") => {
                base.push_str("/server");
                server_info(&agent, &base)?
            }
            r => r?,
        };
        if let Some(p) = c["verifyKey"].as_str().filter(|p| !p.trim().is_empty()) {
            if !p.trim().eq_ignore_ascii_case(&verify_key) {
                return Err(format!("The key of the server has changed (now {verify_key}). Not signed in."));
            }
        }
        let call = |method: &str, path: &str, body: Value| request(&agent, &base, method, path, Some(body), None);
        // servers before the prelogin endpoint use the default parameters
        let pre = call("POST", "authentication/prelogin/", json!({ "username": username })).unwrap_or(Value::Null);
        let authkey = scrypt_hex(&password, &username, &pre["hashing_algorithm"], &pre["hashing_parameters"])?;
        let mine = SecretKey::generate(&mut OsRng);
        let device = uuid()?;
        let server_key = text(&info, "public_key");
        let li = box_seal(&json!({ "username": username, "authkey": authkey.as_str(), "device_time": omnivault_bitwarden::Vault::now(), "device_fingerprint": device, "device_description": "OmniVault Desktop" }).to_string(), server_key, &mine)?;
        let r = call("POST", "authentication/login/", json!({ "login_info": li.0, "login_info_nonce": li.1, "public_key": hex(mine.public_key().as_bytes()), "session_duration": SESSION_SECONDS }))?;
        let d: Value = serde_json::from_str(&box_open(&r, "login_info", server_key, &mine)?).map_err(|_| BROKEN)?;
        let user = &d["user"];
        if let Some(m) = user["authentication"].as_str().filter(|m| *m != "AUTHKEY") {
            return Err(format!("This account signs in through {m}, which is not supported"));
        }
        let pw = scrypt_hex(&password, text(user, "user_sauce"), &user["hashing_algorithm"], &user["hashing_parameters"])?;
        let pw_key = Zeroizing::new(hex(&Sha256::digest(pw.as_bytes())));
        let private = open(&pw_key, text(user, "private_key"), text(user, "private_key_nonce"))?;
        let session_key = text(&d, "session_public_key");
        let secret = box_open(&d, "session_secret_key", session_key, &mine)?;
        // only the holder of the account's private key can read this; sending it back activates the session
        let validator = box_open(&d, "user_validator", session_key, &SecretKey::from(key32(&private)?))?;
        let token = Zeroizing::new(text(&d, "token").to_string());
        let auth = |path: &str, body: Value| request(&agent, &base, "POST", path, Some(body), Some((&token, &secret, &device)));
        let need: Vec<&str> = d["required_multifactors"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        if !need.is_empty() {
            let code: String = text(c, "code").chars().filter(|x| !x.is_whitespace()).collect();
            if code.is_empty() {
                return Err("This account has a second factor. Enter its code as well.".into());
            }
            let wanted = if code.len() > 20 { "yubikey_otp_2fa" } else { "google_authenticator_2fa" };
            let f = FACTORS.iter().filter(|f| need.contains(&f.0)).max_by_key(|f| f.0 == wanted).ok_or_else(|| format!("Second factors not supported: {}", need.join(", ")))?;
            auth(f.1, json!({ f.2: code })).map_err(|e| if e.status == 400 || e.status == 403 { "Wrong code".to_string() } else { e.message })?;
        }
        let v = seal(&secret, &validator)?;
        let a = auth("authentication/activate-token/", json!({ "verification": v.0, "verification_nonce": v.1 })).map_err(|e| if e.code.ends_with("_CHALLENGE_UNSOLVED") { "This server wants every second factor of the account, which is not supported".to_string() } else { e.message })?;
        let user_secret = open(&pw_key, text(&a["user"], "secret_key"), text(&a["user"], "secret_key_nonce"))?;
        let s = Session { token: token.clone(), secret: secret.clone(), device: device.clone(), user_secret };
        let mut p = Psono { base: base.clone(), username, verify_key, agent, s, datastore: None, shares: BTreeMap::new(), recs: vec![], items: vec![], folders: vec![] };
        p.sync()?;
        Ok(p)
    }

    fn call(&self, method: &str, path: &str, body: Option<Value>) -> std::result::Result<Value, Fail> {
        request(&self.agent, &self.base, method, path, body, Some((&self.s.token, &self.s.secret, &self.s.device)))
    }

    fn read_container(&self, c: &str, share_key: Option<&Hex>) -> std::result::Result<Container, Fail> {
        let (kind, id) = c.split_once(':').ok_or_else(|| "no such folder".to_string())?;
        let r = self.call("GET", &format!("{}/{id}/", if kind == "ds" { "datastore" } else { "share" }), None)?;
        let key = match kind {
            "ds" => open(&self.s.user_secret, text(&r, "secret_key"), text(&r, "secret_key_nonce"))?,
            _ => share_key.cloned().ok_or_else(|| "the key of this shared folder is missing; synchronize".to_string())?,
        };
        let tree = if text(&r, "data").is_empty() { json!({}) } else { serde_json::from_str(&open(&key, text(&r, "data"), text(&r, "data_nonce"))?).map_err(|_| BROKEN.to_string())? };
        Ok(Container { key, tree, write_date: r["write_date"].clone(), writable: kind == "ds" || r["rights"]["write"].as_bool().unwrap_or(false) })
    }

    /// Edits the tree of a container on a fresh copy, with the server's write-date check; one retry on a conflict.
    fn change<T>(&self, c: &str, f: impl Fn(&mut Value) -> Result<T>) -> Result<T> {
        for attempt in 0.. {
            let mut k = self.read_container(c, self.shares.get(c))?;
            if !k.writable {
                return Err("No permission to change this folder".into());
            }
            let out = f(&mut k.tree)?;
            let (d, n) = seal(&k.key, &k.tree.to_string())?;
            let (kind, id) = c.split_once(':').unwrap();
            let mut b = json!({ "data": d, "data_nonce": n, "old_write_date": k.write_date });
            b[if kind == "ds" { "datastore_id" } else { "share_id" }] = json!(id);
            match self.call(if kind == "ds" { "POST" } else { "PUT" }, if kind == "ds" { "datastore/" } else { "share/" }, Some(b)) {
                Ok(_) => return Ok(out),
                Err(e) if e.code == "WRITE_DATE_MISMATCH" && attempt == 0 => continue,
                Err(e) => return Err(e.into()),
            }
        }
        unreachable!()
    }

    fn secret(&self, r: &Rec) -> std::result::Result<Option<(Value, Value)>, Fail> {
        let s = match self.call("GET", &format!("secret/{}/", r.secret_id), None) {
            Ok(s) => s,
            Err(e) if e.status == 403 => return Ok(None),
            Err(e) => return Err(e),
        };
        let content = serde_json::from_str(&open(&r.secret_key, text(&s, "data"), text(&s, "data_nonce"))?).map_err(|_| BROKEN.to_string())?;
        Ok(Some((content, s["write_date"].clone())))
    }

    #[allow(clippy::too_many_arguments)]
    fn walk(&self, node: &Value, container: &str, path: &[String], names: &[String], writable: bool, depth: usize, w: &mut Walk) -> Result<()> {
        if depth > 24 {
            return Ok(());
        }
        let share = |w: &mut Walk, id: &str, key: &str| -> Result<Option<Container>> {
            let c = format!("sh:{id}");
            if w.shares.contains_key(&c) {
                return Ok(None); // linked twice: shown once
            }
            let key = Zeroizing::new(key.to_string());
            w.shares.insert(c.clone(), key.clone());
            match self.read_container(&c, Some(&key)) {
                Ok(k) => Ok(Some(k)),
                Err(e) if e.status == 403 || e.status == 400 => Ok(None), // the right was taken away
                Err(e) => Err(e.into()),
            }
        };
        for f in node["folders"].as_array().into_iter().flatten().filter(|f| f.is_object() && f["deleted"] != true) {
            let mut n = names.to_vec();
            n.push(Some(text(f, "name")).filter(|x| !x.is_empty()).unwrap_or("?").into());
            if let (Some(id), Some(key)) = (f["share_id"].as_str(), f["share_secret_key"].as_str()) {
                if let Some(k) = share(w, id, key)? {
                    let c = format!("sh:{id}");
                    w.folders.push((c.clone(), n.join("/")));
                    self.walk(&k.tree, &c, &[], &n, k.writable, depth + 1, w)?;
                }
            } else {
                let mut p = path.to_vec();
                p.push(text(f, "id").into());
                w.folders.push((folder_ref(container, &p), n.join("/")));
                self.walk(f, container, &p, &n, writable, depth + 1, w)?;
            }
        }
        for it in node["items"].as_array().into_iter().flatten().filter(|i| i.is_object()) {
            let (mut entry, mut c, mut in_tree, mut wr) = (it.clone(), container.to_string(), true, writable);
            if let (Some(id), Some(key)) = (it["share_id"].as_str(), it["share_secret_key"].as_str()) {
                let Some(k) = share(w, id, key)? else { continue };
                (entry, c, in_tree, wr) = (k.tree, format!("sh:{id}"), false, k.writable);
            }
            let (Some(sid), Some(skey)) = (entry["secret_id"].as_str(), entry["secret_key"].as_str()) else { continue };
            if w.recs.len() >= MAX_ENTRIES {
                return Ok(());
            }
            let pick = |k: &str| Some(text(&entry, k)).filter(|x| !x.is_empty()).unwrap_or(text(it, k)).to_string();
            w.recs.push(Rec {
                id: text(it, "id").into(), name: pick("name"), kind: pick("type"), secret_id: sid.into(), secret_key: Zeroizing::new(skey.into()), container: c, path: if in_tree { path.to_vec() } else { vec![] }, in_tree, writable: wr,
                folder: if names.is_empty() { None } else { Some(folder_ref(container, path)) }, deleted: it["deleted"] == true || entry["deleted"] == true, content: Value::Null, write_date: Value::Null,
            });
        }
        Ok(())
    }

    fn rec(&self, id: &str) -> Result<&Rec> {
        self.recs.iter().find(|r| r.id == id).ok_or_else(|| "no such item".into())
    }

    fn index(&mut self) {
        self.items = self.recs.iter().map(|r| summarize(&view(r))).collect();
    }

    /// Where a folder id points to; none is the top level of the datastore, which is created on first use.
    fn target(&mut self, folder: Option<&str>) -> Result<(String, Vec<String>)> {
        if let Some(f) = folder {
            let mut p = f.split('/').map(String::from);
            return Ok((p.next().unwrap_or_default(), p.collect()));
        }
        if self.datastore.is_none() {
            let key = random_key()?;
            let (k, n) = seal(&self.s.user_secret, &key)?;
            let r = self.call("PUT", "datastore/", Some(json!({ "type": "password", "description": "default", "data": "", "data_nonce": "", "secret_key": k, "secret_key_nonce": n, "is_default": true })))?;
            self.datastore = Some(text(&r, "datastore_id").into());
        }
        Ok((format!("ds:{}", self.datastore.as_deref().unwrap_or("")), vec![]))
    }
}

#[derive(Default)]
struct Walk {
    recs: Vec<Rec>,
    folders: Vec<(String, String)>,
    shares: BTreeMap<String, Hex>,
}

fn folder_ref(container: &str, path: &[String]) -> String {
    std::iter::once(container).chain(path.iter().map(String::as_str)).collect::<Vec<_>>().join("/")
}

fn folder_at<'a>(tree: &'a mut Value, path: &[String]) -> Result<&'a mut Value> {
    let mut n = tree;
    for id in path {
        n = n["folders"].as_array_mut().and_then(|l| l.iter_mut().find(|f| f["id"] == id.as_str())).ok_or("This folder no longer exists; synchronize")?;
    }
    Ok(n)
}

fn as_text(v: &Value) -> String {
    match v { Value::Null => String::new(), Value::String(s) => s.clone(), x => x.to_string() }
}

/// Psono's one-time-code fields → a plain key or an `otpauth` address.
fn totp_from(code: &str, period: &Value, algorithm: &Value, digits: &Value) -> String {
    let s: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if s.is_empty() || s.to_lowercase().starts_with("otpauth://") {
        return s;
    }
    let num = |v: &Value, d: u64| v.as_u64().or_else(|| v.as_str().and_then(|x| x.parse().ok())).filter(|n| *n > 0).unwrap_or(d);
    let (p, d, a) = (num(period, 30), num(digits, 6), as_text(algorithm).to_uppercase().replace('-', ""));
    if p == 30 && d == 6 && (a.is_empty() || a == "SHA1") { s.to_uppercase() } else { format!("otpauth://totp/OTP?secret={}&period={p}&digits={d}&algorithm={}", s.trim_end_matches('=').to_uppercase(), if a.is_empty() { "SHA1" } else { &a }) }
}

fn totp_to(t: &str) -> (String, u64, String, u64) {
    let clean = |s: &str| s.chars().filter(|c| !c.is_whitespace() && *c != '=').collect::<String>().to_uppercase();
    if !t.to_lowercase().starts_with("otpauth://") {
        return (clean(t), 30, "SHA1".into(), 6);
    }
    let q: BTreeMap<String, String> = t.split_once('?').map_or("", |x| x.1).split('&').filter_map(|p| p.split_once('=')).map(|(k, v)| (k.to_lowercase(), v.replace("%3D", "").replace("%20", ""))).collect();
    let g = |k: &str| q.get(k).cloned().unwrap_or_default();
    (clean(&g("secret")), g("period").parse().unwrap_or(30), Some(g("algorithm").to_uppercase().replace('-', "")).filter(|a| !a.is_empty()).unwrap_or("SHA1".into()), g("digits").parse().unwrap_or(6))
}

const ROLES: &[&str] = &["title", "username", "password", "url", "notes", "url_filter", "auto_submit", "allow_http", "totp_code", "totp_period", "totp_algorithm", "totp_digits", "code", "period", "algorithm", "digits"];

fn editable(r: &Rec) -> bool {
    r.writable && matches!(r.kind.as_str(), "website_password" | "application_password" | "note")
}

fn view(r: &Rec) -> Value {
    let (c, k) = (&r.content, r.kind.as_str());
    let raw = |s: &str| &c[format!("{k}_{s}").as_str()];
    let f = |s: &str| as_text(raw(s));
    let mut fields: Vec<Value> = Vec::new();
    if k == "credit_card" && !f("pin").is_empty() {
        fields.push(json!({ "name": "PIN", "value": f("pin"), "type": 1 }));
    }
    if !matches!(k, "website_password" | "application_password" | "totp" | "bookmark" | "note" | "credit_card" | "identity") {
        // other types (keys, connections, …) show all their values
        for (key, v) in c.as_object().into_iter().flatten() {
            if let Some(s) = key.strip_prefix(&format!("{k}_")).filter(|s| !ROLES.contains(s) && !as_text(v).is_empty() && !v.is_object() && !v.is_array()) {
                fields.push(json!({ "name": s.replace('_', " "), "value": as_text(v), "type": 1 }));
            }
        }
    }
    for x in c["custom_fields"].as_array().into_iter().flatten() {
        fields.push(json!({ "name": text(x, "name"), "value": as_text(&x["value"]), "type": match text(x, "type") { "password" => 1, "checkbox" => 2, _ => 0 } }));
    }
    let totp = if k == "totp" { totp_from(&f("code"), raw("period"), raw("algorithm"), raw("digits")) } else { totp_from(&f("totp_code"), raw("totp_period"), raw("totp_algorithm"), raw("totp_digits")) };
    let is_login = matches!(k, "website_password" | "application_password" | "totp" | "bookmark") || !f("username").is_empty() || !f("password").is_empty();
    let kind = match k { "credit_card" => 3, "identity" => 4, _ if is_login => 1, _ => 2 };
    let mut v = json!({ "id": r.id, "type": kind, "name": if r.name.is_empty() { f("title") } else { r.name.clone() }, "notes": f("notes"), "folderId": r.folder, "favorite": false, "deleted": r.deleted, "fields": fields,
        "history": [], "attachments": [], "canEdit": editable(r) || r.deleted, "revisionDate": r.write_date });
    match kind {
        1 => v["login"] = json!({ "username": f("username"), "password": f("password"), "totp": totp, "uris": Some(f("url")).filter(|u| !u.is_empty()).into_iter().collect::<Vec<_>>(), "passkeys": [] }),
        3 => {
            let exp = f("valid_through");
            let (m, y) = exp.split_once('/').map(|(a, b)| (a.trim().trim_start_matches('0').to_string(), b.trim().to_string())).unwrap_or_default();
            v["card"] = json!({ "cardholderName": f("name"), "number": f("number"), "code": f("cvc"), "brand": "", "expMonth": m, "expYear": if y.len() == 2 { format!("20{y}") } else { y } });
        }
        4 => v["identity"] = json!({ "firstName": f("first_name"), "lastName": f("last_name"), "company": f("company"), "address1": f("address"), "postalCode": f("postal_code"), "city": f("city"), "state": f("state"), "country": f("country"), "phone": f("phone_number"), "email": f("email") }),
        _ => {}
    }
    v
}

fn url_filter(u: &str) -> String {
    let r = u.split_once("://").map_or(u, |x| x.1);
    r.split(['/', '?', '#']).next().unwrap_or("").rsplit('@').next().unwrap_or("").into()
}

/// Editor values into the stored content; what is not shown here (auto-submit, attachments, …) survives.
fn build(kind: &str, p: &Value, old: &Value) -> Value {
    let mut o: Map<String, Value> = old.as_object().cloned().unwrap_or_default();
    let k = |s: &str| format!("{kind}_{s}");
    o.insert(k("title"), p["name"].clone());
    o.insert(k("notes"), json!(text(p, "notes")));
    if kind != "note" {
        if old[k("password").as_str()].is_string() && old[k("password").as_str()] != login(p, "password") {
            o.insert("password_modification_datetime".into(), json!(omnivault_bitwarden::Vault::now()));
        }
        o.insert(k("username"), json!(login(p, "username")));
        o.insert(k("password"), json!(login(p, "password")));
        if kind == "website_password" {
            let u = uris(p).into_iter().next().unwrap_or_default();
            o.insert(k("url_filter"), json!(url_filter(&u)));
            o.insert(k("url"), json!(u));
            o.entry(k("auto_submit")).or_insert(json!(false));
        }
        let t = totp_to(login(p, "totp"));
        for (s, v) in [("totp_code", json!(t.0)), ("totp_period", json!(t.1)), ("totp_algorithm", json!(t.2)), ("totp_digits", json!(t.3))] {
            if t.0.is_empty() { o.remove(&k(s)); } else { o.insert(k(s), v); }
        }
    }
    let f: Vec<Value> = p["fields"].as_array().into_iter().flatten().filter(|f| !text(f, "name").is_empty() || !text(f, "value").is_empty()).map(|f| match f["type"].as_u64() {
        Some(1) => json!({ "name": f["name"], "value": f["value"], "type": "password" }),
        Some(2) => json!({ "name": f["name"], "value": f["value"] == "true", "type": "checkbox" }),
        _ => json!({ "name": f["name"], "value": f["value"], "type": "text" }),
    }).collect();
    if f.is_empty() { o.remove("custom_fields"); } else { o.insert("custom_fields".into(), json!(f)); }
    Value::Object(o)
}

impl Provider for Psono {
    fn caps(&self) -> Caps {
        Caps { types: &[1, 2], favorites: false, multi_uri: false, attachments: false, passkeys: false, history: false, ..Caps::ALL }
    }

    fn sync(&mut self) -> Result<()> {
        let r = self.call("GET", "datastore/", None)?;
        let stores: Vec<&Value> = r["datastores"].as_array().into_iter().flatten().filter(|d| d["type"] == "password").collect();
        self.datastore = stores.iter().find(|d| d["is_default"] == true).or(stores.first()).map(|d| text(d, "id").to_string());
        let mut w = Walk::default();
        if let Some(d) = &self.datastore {
            let c = format!("ds:{d}");
            let k = self.read_container(&c, None)?;
            self.walk(&k.tree, &c, &[], &[], true, 0, &mut w)?;
        }
        let secrets = parallel(&w.recs, |r| self.secret(r));
        let mut recs = Vec::new();
        for (mut r, s) in w.recs.into_iter().zip(secrets) {
            if let Some((c, d)) = s? {
                r.content = c;
                r.write_date = d;
                recs.push(r);
            }
        }
        w.folders.sort_by_key(|f| f.1.to_lowercase());
        self.recs = recs;
        self.folders = w.folders;
        self.shares = w.shares;
        self.index();
        Ok(())
    }

    fn items(&self) -> &[Summary] {
        &self.items
    }

    fn folders(&self) -> &[(String, String)] {
        &self.folders
    }

    fn view(&self, id: &str) -> Result<Value> {
        Ok(view(self.rec(id)?))
    }

    fn create(&mut self, p: &Value) -> Result<String> {
        let kind = if p["type"] == 2 { "note" } else { "website_password" };
        let folder = p["folderId"].as_str().map(String::from);
        let (c, path) = self.target(folder.as_deref())?;
        let key = random_key()?;
        let content = build(kind, p, &Value::Null);
        let (d, n) = seal(&key, &content.to_string())?;
        let id = uuid()?;
        let (ck, cid) = c.split_once(':').ok_or("no such folder")?;
        let mut b = json!({ "data": d, "data_nonce": n, "link_id": id, "callback_url": "", "callback_user": "", "callback_pass": "" });
        b[if ck == "ds" { "parent_datastore_id" } else { "parent_share_id" }] = json!(cid);
        let r = self.call("PUT", "secret/", Some(b))?;
        let mut node = json!({ "id": id, "name": p["name"], "type": kind, "secret_id": r["secret_id"], "secret_key": key.as_str() });
        if kind != "note" {
            node["urlfilter"] = content["website_password_url_filter"].clone();
        }
        let put = self.change(&c, |t| {
            let f = folder_at(t, &path)?;
            if !f["items"].is_array() {
                f["items"] = json!([]);
            }
            f["items"].as_array_mut().unwrap().push(node.clone());
            Ok(())
        });
        if let Err(e) = put {
            let _ = self.call("DELETE", "secret/link/", Some(json!({ "link_id": id }))); // no orphan
            return Err(e);
        }
        let mut rec = Rec { id: id.clone(), name: text(p, "name").into(), kind: kind.into(), secret_id: text(&r, "secret_id").into(), secret_key: key, container: c, path, in_tree: true, writable: true, folder, deleted: false, content, write_date: Value::Null };
        if let Some((_, d)) = self.secret(&rec)? {
            rec.write_date = d;
        }
        self.recs.push(rec);
        self.index();
        Ok(id)
    }

    fn update(&mut self, id: &str, p: &Value) -> Result<String> {
        let mut r = self.rec(id)?.clone();
        if !editable(&r) {
            return Err("This entry can only be read here".into());
        }
        let folder = p["folderId"].as_str().map(String::from);
        let (c, path) = if folder == r.folder || !r.in_tree { (r.container.clone(), r.path.clone()) } else { self.target(folder.as_deref())? };
        if c != r.container {
            return Err("Entries can only be moved within the same shared folder here; move it in Psono".into());
        }
        // the secret first, with the write-date check, then name, address filter and folder in the tree
        let now = self.secret(&r)?.ok_or("no such item")?;
        if now.1 != r.write_date {
            return Err(CONFLICT.into());
        }
        let content = build(&r.kind, p, &now.0);
        let (d, n) = seal(&r.secret_key, &content.to_string())?;
        self.call("POST", "secret/", Some(json!({ "secret_id": r.secret_id, "data": d, "data_nonce": n, "old_write_date": now.1 })))?;
        self.change(&c, |t| {
            let set = |node: &mut Value| {
                node["name"] = p["name"].clone();
                if r.kind == "website_password" {
                    node["urlfilter"] = content["website_password_url_filter"].clone();
                }
            };
            if !r.in_tree {
                set(t);
                return Ok(());
            }
            let from = folder_at(t, &r.path)?;
            let l = from["items"].as_array_mut().ok_or("no such item")?;
            let i = l.iter().position(|x| x["id"] == r.id.as_str()).ok_or("no such item")?;
            set(&mut l[i]);
            if path != r.path {
                let node = l.remove(i);
                let to = folder_at(t, &path)?;
                if !to["items"].is_array() {
                    to["items"] = json!([]);
                }
                to["items"].as_array_mut().unwrap().push(node);
            }
            Ok(())
        })?;
        r.name = text(p, "name").into();
        r.content = content;
        r.path = path;
        if r.in_tree {
            r.folder = folder;
        }
        if let Some((_, d)) = self.secret(&r)? {
            r.write_date = d;
        }
        if let Some(x) = self.recs.iter_mut().find(|x| x.id == id) {
            *x = r;
        }
        self.index();
        Ok(id.into())
    }

    fn delete(&mut self, id: &str) -> Result<()> {
        self.flag(id, true)
    }

    fn restore(&mut self, id: &str) -> Result<()> {
        self.flag(id, false)
    }

    /// The node goes, and with its link the secret (when nothing else points to it).
    fn purge(&mut self, id: &str) -> Result<()> {
        let r = self.rec(id)?.clone();
        if !r.in_tree {
            return Err("Entries shared on their own are deleted in Psono".into());
        }
        self.change(&r.container, |t| {
            if let Some(l) = folder_at(t, &r.path)?["items"].as_array_mut() {
                l.retain(|x| x["id"] != id);
            }
            Ok(())
        })?;
        match self.call("DELETE", "secret/link/", Some(json!({ "link_id": id }))) {
            Err(e) if e.status != 403 => return Err(e.into()),
            _ => {}
        }
        self.recs.retain(|r| r.id != id);
        self.index();
        Ok(())
    }

    /// A folder at the top level; a `/` is part of its name, as in Psono.
    fn create_folder(&mut self, name: &str) -> Result<String> {
        let (c, _) = self.target(None)?;
        let id = uuid()?;
        self.change(&c, |t| {
            if !t["folders"].is_array() {
                t["folders"] = json!([]);
            }
            t["folders"].as_array_mut().unwrap().push(json!({ "id": id, "name": name }));
            Ok(())
        })?;
        let r = folder_ref(&c, &[id]);
        self.folders.push((r.clone(), name.into()));
        self.folders.sort_by_key(|f| f.1.to_lowercase());
        Ok(r)
    }

    fn learned(&self) -> Value {
        json!({ "server": self.base, "verifyKey": self.verify_key })
    }

    fn resume(&self) -> Value {
        json!({ "server": self.base, "username": self.username, "verifyKey": self.verify_key, "session": { "token": self.s.token.as_str(), "secret": self.s.secret.as_str(), "device": self.s.device, "userSecret": self.s.user_secret.as_str() } })
    }
}

impl Psono {
    /// Psono's trash is a flag on the entry.
    fn flag(&mut self, id: &str, deleted: bool) -> Result<()> {
        let r = self.rec(id)?.clone();
        if !r.in_tree {
            return Err("Entries shared on their own are deleted in Psono".into());
        }
        self.change(&r.container, |t| {
            let n = folder_at(t, &r.path)?["items"].as_array_mut().and_then(|l| l.iter_mut().find(|x| x["id"] == id)).ok_or("no such item")?;
            if deleted { n["deleted"] = json!(true); } else if let Some(o) = n.as_object_mut() { o.remove("deleted"); }
            Ok(())
        })?;
        if let Some(x) = self.recs.iter_mut().find(|x| x.id == id) {
            x.deleted = deleted;
        }
        self.index();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_forms() {
        assert_eq!(totp_from("jbsw y3dp", &json!(30), &json!("SHA-1"), &json!(6)), "JBSWY3DP");
        let u = totp_from("JBSWY3DP", &json!(60), &json!("SHA256"), &json!(8));
        assert_eq!(totp_to(&u), ("JBSWY3DP".into(), 60, "SHA256".into(), 8));
        assert_eq!(url_filter("https://a.b:8/x?y"), "a.b:8");
    }

    /// Vectors made with the server's own functions (from the extension's tests), OV_EXTENSION=/path/to/OmniVault.
    #[test]
    fn vectors() {
        let Ok(ext) = std::env::var("OV_EXTENSION") else { return };
        let v: Value = serde_json::from_str(&std::fs::read_to_string(format!("{ext}/test/fixtures/psono-vectors.json")).unwrap()).unwrap();
        let x = &v["secretbox"];
        assert_eq!(&*open(text(x, "key"), text(x, "text"), text(x, "nonce")).unwrap(), text(x, "plaintext"));
        let x = &v["box"];
        assert_eq!(&*box_open(x, "text", text(x, "sender_public"), &SecretKey::from(key32(text(x, "recipient_private")).unwrap())).unwrap_or_else(|_| {
            // the vector names its nonce "nonce", not "text_nonce"
            let y = json!({ "text": x["text"], "text_nonce": x["nonce"] });
            box_open(&y, "text", text(x, "sender_public"), &SecretKey::from(key32(text(x, "recipient_private")).unwrap())).unwrap()
        }), text(x, "plaintext"));
        let x = &v["authkey"];
        assert_eq!(&*scrypt_hex(text(x, "password"), &text(x, "username").to_lowercase(), &Value::Null, &x["params"]).unwrap(), text(x, "authkey"));
        let x = &v["encrypt_secret"];
        let k = hex(&Sha256::digest(scrypt_hex(text(x, "password"), text(x, "user_sauce"), &Value::Null, &x["params"]).unwrap().as_bytes()));
        assert_eq!(&*open(&k, text(x, "text"), text(x, "nonce")).unwrap(), text(x, "plaintext"));
    }
}
