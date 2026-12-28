//! Passbolt (v4 and v5 with encrypted metadata) over its REST API: JWT sign-in with an OpenPGP challenge that also proves
//! the server's identity. Secrets are separate OpenPGP messages and are decrypted when an item is opened.

use crate::{hcvault::parallel, trust::{self, Reader}, login, summarize, text, uris, Caps, Provider, Result, Summary};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use pgp::composed::{ArmorOptions, Deserializable, Message, MessageBuilder, SignedPublicKey, SignedSecretKey, VerificationResult};
use pgp::crypto::{hash::HashAlgorithm, sym::SymmetricKeyAlgorithm};
use pgp::types::{KeyDetails, Password, VerifyingKey};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const CONFLICT: &str = "The entry was changed in Passbolt in the meantime. Synchronize and repeat the change.";

fn pe<E: std::fmt::Display>(e: E) -> String {
    format!("OpenPGP: {e}")
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn uuid() -> Result<String> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|e| e.to_string())?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]))
}

fn reader(user: &Value, k: &SignedPublicKey) -> Reader {
    let (name, mail) = who(user);
    let name = if mail.is_empty() || mail == name { name } else { format!("{name} ({mail})") };
    Reader { id: text(user, "id").into(), name, fingerprint: fingerprint(&k.primary_key) }
}

fn fingerprint(k: &impl KeyDetails) -> String {
    k.fingerprint().to_string().to_uppercase()
}

fn public(armored: &str) -> Result<SignedPublicKey> {
    let k = SignedPublicKey::from_string(armored).map_err(pe)?.0;
    k.verify_bindings().map_err(pe)?;
    Ok(k)
}

/// Reads a private key and removes its passphrase in memory.
fn private(armored: &str, passphrase: &str) -> Result<SignedSecretKey> {
    let mut k = SignedSecretKey::from_string(armored).map_err(|e| format!("The private key is unreadable: {e}"))?.0;
    k.verify_bindings().map_err(pe)?;
    let pw: Password = passphrase.into();
    if k.primary_key.secret_params().is_encrypted() {
        k.primary_key.remove_password(&pw).map_err(|_| "Wrong passphrase")?;
    }
    for s in &mut k.secret_subkeys {
        if s.key.secret_params().is_encrypted() {
            s.key.remove_password(&pw).map_err(|_| "Wrong passphrase")?;
        }
    }
    Ok(k)
}

/// Decrypts a message; the flag tells whether one of `signers` signed it.
fn decrypt(armored: &str, key: &SignedSecretKey, signers: &[SignedPublicKey]) -> Result<(Zeroizing<String>, bool)> {
    let mut m = Message::from_string(armored).map_err(pe)?.0.decrypt(&Password::empty(), key).map_err(pe)?;
    if m.is_compressed() {
        m = m.decompress().map_err(pe)?;
    }
    let t = Zeroizing::new(m.as_data_string().map_err(pe)?);
    let mut keys: Vec<&dyn VerifyingKey> = Vec::new();
    for s in signers {
        keys.push(&s.primary_key);
        keys.extend(s.public_subkeys.iter().map(|k| &k.key as &dyn VerifyingKey));
    }
    let ok = !keys.is_empty() && m.verify_nested(&keys).map_or(false, |r| r.iter().any(|x| matches!(x, VerificationResult::Valid(_))));
    Ok((t, ok))
}

/// Encrypts to a key and signs.
fn encrypt(plain: &str, to: &SignedPublicKey, signer: &SignedSecretKey) -> Result<String> {
    let mut rng = rand::rng();
    let mut b = MessageBuilder::from_bytes("", plain.as_bytes().to_vec()).seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
    // the newest usable encryption subkey, otherwise a primary key that can encrypt
    let sub = to.public_subkeys.iter().filter(|k| k.key.algorithm().can_encrypt() && k.signatures.iter().any(|s| s.key_flags().encrypt_comms() || s.key_flags().encrypt_storage())).max_by_key(|k| k.key.created_at());
    match sub {
        Some(k) => b.encrypt_to_key(&mut rng, &k.key).map_err(pe)?,
        None => b.encrypt_to_key(&mut rng, &to.primary_key).map_err(pe)?,
    };
    b.sign(&signer.primary_key, Password::empty(), HashAlgorithm::Sha512);
    b.to_armored_string(&mut rng, ArmorOptions::default()).map_err(pe)
}

struct Tokens {
    access: Zeroizing<String>,
    expires: u64,
    refresh: Option<Zeroizing<String>>,
    /// Proof of the second factor; the server moves it to the next token when that comes from the refresh endpoint.
    mfa: Option<Zeroizing<String>>,
}

struct Fail {
    status: u16,
    message: String,
    body: Value,
}

impl From<Fail> for String {
    fn from(f: Fail) -> String {
        f.message
    }
}

impl From<String> for Fail {
    fn from(message: String) -> Fail {
        Fail { status: 0, message, body: Value::Null }
    }
}

struct Res {
    id: String,
    slug: String,
    folder: Option<String>,
    /// v5: the decrypted metadata.
    meta: Value,
    plain: Value,
    v5: bool,
    key_type: Value,
    key_id: Value,
    secret: String,
    modified: Value,
    favorite: Option<String>,
    right: u64,
}

pub struct Passbolt {
    base: String,
    user: String,
    armored: String,
    passphrase: Zeroizing<String>,
    key: SignedSecretKey,
    /// Pinned at the first sign-in.
    server_fingerprint: String,
    agent: ureq::Agent,
    tokens: Mutex<Tokens>,
    types: BTreeMap<String, String>,
    /// New entries get encrypted metadata (the server's setting).
    v5: bool,
    res: Vec<Res>,
    items: Vec<Summary>,
    folders: Vec<(String, String)>,
    /// `(folder, folder above, own)`
    tree: Vec<(String, Option<String>, bool)>,
}

fn first_message(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Object(o) => o.values().map(first_message).find(|s| !s.is_empty()).unwrap_or_default(),
        _ => String::new(),
    }
}

fn cookie(r: &ureq::Response, name: &str) -> Option<Zeroizing<String>> {
    r.all("set-cookie").iter().filter_map(|c| c.split(';').next()?.trim().strip_prefix(name)?.strip_prefix('=')).last().filter(|v| !v.is_empty() && *v != "deleted").map(|v| Zeroizing::new(v.to_string()))
}

type Raw = std::result::Result<(Value, Option<Zeroizing<String>>, Option<Zeroizing<String>>), Fail>;

/// One request → body, `refresh_token` cookie, `passbolt_mfa` cookie.
fn raw(agent: &ureq::Agent, base: &str, method: &str, path: &str, body: Option<&Value>, token: Option<&str>, mfa: Option<&str>) -> Raw {
    let mut req = agent.request(method, &format!("{base}{path}{}api-version=v2", if path.contains('?') { "&" } else { "?" })).set("Accept", "application/json");
    if let Some(t) = token {
        req = req.set("Authorization", &format!("Bearer {t}"));
    }
    if let Some(m) = mfa {
        req = req.set("Cookie", &format!("passbolt_mfa={m}"));
    }
    let r = match body { Some(b) => req.send_json(b), None => req.call() };
    let (status, r) = match r {
        Ok(r) => (r.status(), r),
        Err(ureq::Error::Status(c, r)) => (c, r),
        Err(ureq::Error::Transport(t)) => return Err(format!("server not reachable: {t}").into()),
    };
    let (rt, mfa) = (cookie(&r, "refresh_token"), cookie(&r, "passbolt_mfa"));
    let v: Value = r.into_string().ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(Value::Null);
    if (200..300).contains(&status) && v.is_object() {
        return Ok((v["body"].clone(), rt, mfa));
    }
    let detail = first_message(&v["body"]);
    let message = match status {
        200..=299 => "This is not a Passbolt server".into(),
        401 => "The session has expired; lock and unlock the account".into(),
        429 => "Too many requests; wait a minute".into(),
        403 if !v["body"]["mfa_providers"].is_null() => "The second factor is needed again; lock and unlock the account".into(),
        _ => format!("Passbolt: {}{}", v["header"]["message"].as_str().map(String::from).unwrap_or(format!("HTTP {status}")), if detail.is_empty() { String::new() } else { format!(" ({detail})") }),
    };
    Err(Fail { status, message, body: v["body"].clone() })
}

fn expiry(jwt: &str) -> u64 {
    jwt.split('.').nth(1).and_then(|p| URL_SAFE_NO_PAD.decode(p.trim_end_matches('=')).ok()).and_then(|b| serde_json::from_slice::<Value>(&b).ok()).and_then(|v| v["exp"].as_u64()).unwrap_or(now() + 300)
}

/// Sign-in with a challenge only the holder of the user's key can make and only the server's key can answer.
fn challenge(agent: &ureq::Agent, base: &str, user: &str, key: &SignedSecretKey, pinned: &str) -> Result<(Value, String)> {
    let v = raw(agent, base, "GET", "/auth/verify.json", None, None, None)?.0;
    let server = public(text(&v, "keydata"))?;
    let fp = fingerprint(&server.primary_key);
    if !pinned.is_empty() && !pinned.eq_ignore_ascii_case(&fp) {
        return Err(format!("The key of the server has changed (now {fp}). Not signed in."));
    }
    let token = uuid()?;
    let c = encrypt(&json!({ "version": "1.0.0", "domain": base, "verify_token": token, "verify_token_expiry": now() + 120 }).to_string(), &server, key)?;
    let r = raw(agent, base, "POST", "/auth/jwt/login.json", Some(&json!({ "user_id": user, "challenge": c })), None, None).map_err(|f| if matches!(f.status, 400 | 404) { format!("Sign-in refused: check the user ID and the private key ({})", f.message) } else { f.message })?.0;
    let a: Value = serde_json::from_str(&decrypt(text(&r, "challenge"), key, &[])?.0).map_err(|_| "Invalid answer of the server")?;
    if a["verify_token"] != token.as_str() {
        return Err("Invalid answer of the server (verify_token)".into());
    }
    Ok((a, fp))
}

impl Passbolt {
    /// `c`: `server`, `username` (user ID), `privateKey` (armored text) or `keyfile`, `password` (its passphrase), `code`
    /// (second factor), `fingerprint` (pinned server key).
    pub fn open(c: &Value) -> Result<Passbolt> {
        let base = text(c, "server").trim().trim_end_matches('/').to_string();
        if !(base.starts_with("https://") || base.starts_with("http://")) {
            return Err("Enter the full server address (https://…)".into());
        }
        let user = text(c, "username").trim().to_string();
        if user.len() != 36 {
            return Err("Enter your user ID (the long ID in the address of your profile page in Passbolt)".into());
        }
        let armored = if text(c, "privateKey").contains("BEGIN PGP") { text(c, "privateKey").to_string() } else {
            let f = text(c, "keyfile").trim();
            if f.is_empty() {
                return Err("Choose your private key (the recovery kit)".into());
            }
            std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?
        };
        let key = private(&armored, text(c, "password"))?;
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(40)).redirects(0).build();
        let (a, fp) = challenge(&agent, &base, &user, &key, text(c, "fingerprint").trim())?;
        let access = Zeroizing::new(text(&a, "access_token").to_string());
        let providers: Vec<&str> = [&a["providers"], &a["mfa_providers"]].iter().find_map(|x| x.as_array()).into_iter().flatten().filter_map(Value::as_str).collect();
        let mut mfa = c["mfa"].as_str().map(|m| Zeroizing::new(m.to_string()));
        if !providers.is_empty() {
            let code: String = text(c, "code").chars().filter(|x| !x.is_whitespace()).collect();
            if code.is_empty() {
                return Err("This account has a second factor. Enter its code as well.".into());
            }
            let kind = if code.len() > 20 { "yubikey" } else { "totp" };
            if !providers.contains(&kind) {
                return Err(format!("Second factors of this account: {}. Supported are codes of an authenticator app and YubiKeys.", providers.join(", ")));
            }
            let b = if kind == "yubikey" { json!({ "hotp": code }) } else { json!({ "totp": code }) };
            mfa = raw(&agent, &base, "POST", &format!("/mfa/verify/{kind}.json"), Some(&b), Some(&access), None).map_err(|f| if f.status == 400 { "Wrong code".to_string() } else { f.message })?.2;
        }
        let tokens = Tokens { expires: expiry(&access), access, refresh: a["refresh_token"].as_str().map(|r| Zeroizing::new(r.to_string())), mfa };
        let mut p = Passbolt {
            base, user, armored, passphrase: Zeroizing::new(text(c, "password").into()), key, server_fingerprint: fp, agent, tokens: Mutex::new(tokens),
            types: BTreeMap::new(), v5: false, res: vec![], items: vec![], folders: vec![], tree: vec![],
        };
        p.sync()?;
        Ok(p)
    }

    /// The next access token. With a second factor the refresh endpoint keeps its proof; otherwise, and if that fails,
    /// the challenge is simply repeated.
    fn renew(&self, t: &mut Tokens) -> std::result::Result<(), Fail> {
        if t.mfa.is_some() {
            if let Some(rt) = t.refresh.take() {
                // a refresh token works once: it is gone from here on, whatever happens to the request
                if let Ok((b, next, mfa)) = raw(&self.agent, &self.base, "POST", "/auth/jwt/refresh.json", Some(&json!({ "user_id": self.user, "refresh_token": rt.as_str() })), None, t.mfa.as_ref().map(|m| m.as_str())) {
                    if let Some(a) = b["access_token"].as_str() {
                        t.access = Zeroizing::new(a.into());
                        t.expires = expiry(a);
                        t.refresh = next.or_else(|| b["refresh_token"].as_str().map(|r| Zeroizing::new(r.into())));
                        t.mfa = mfa.or(t.mfa.take());
                        return Ok(());
                    }
                }
            }
        }
        let (a, _) = challenge(&self.agent, &self.base, &self.user, &self.key, &self.server_fingerprint)?;
        if [&a["providers"], &a["mfa_providers"]].iter().any(|x| x.as_array().map_or(false, |l| !l.is_empty())) {
            return Err("The second factor is needed again; lock and unlock the account".to_string().into());
        }
        t.access = Zeroizing::new(text(&a, "access_token").into());
        t.expires = expiry(&t.access);
        t.refresh = a["refresh_token"].as_str().map(|r| Zeroizing::new(r.into()));
        Ok(())
    }

    /// Requests of one account run one after the other: an old token must not be used while a new one is fetched.
    fn call(&self, method: &str, path: &str, body: Option<Value>) -> std::result::Result<Value, Fail> {
        let mut t = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        if now() + 20 > t.expires {
            self.renew(&mut t)?;
        }
        let once = |t: &Tokens| raw(&self.agent, &self.base, method, path, body.as_ref(), Some(&t.access), t.mfa.as_ref().map(|m| m.as_str()));
        match once(&t) {
            Err(f) if f.status == 401 => {
                self.renew(&mut t)?;
                once(&t).map(|r| r.0)
            }
            r => r.map(|r| r.0),
        }
    }

    fn get(&self, path: &str) -> std::result::Result<Value, Fail> {
        self.call("GET", path, None)
    }

    /// Endpoints older servers do not have.
    fn optional(&self, path: &str) -> Result<Value> {
        match self.get(path) {
            Err(f) if matches!(f.status, 400 | 404) => Ok(Value::Null),
            r => r.map_err(|f| f.message),
        }
    }

    fn me(&self) -> SignedPublicKey {
        self.key.to_public_key()
    }

    /// Shared metadata keys: the private part is encrypted for the user and must be signed by someone the server
    /// names as its author.
    fn metadata_keys(&self) -> Result<HashMap<String, SignedSecretKey>> {
        let mut out = HashMap::new();
        for mk in self.optional("/metadata/keys.json?contain[metadata_private_keys]=1")?.as_array().into_iter().flatten() {
            let Some(mine) = mk["metadata_private_keys"].as_array().into_iter().flatten().find(|p| p["user_id"] == self.user.as_str()) else { continue };
            let mut signers = vec![self.me()];
            for id in [&mine["modified_by"], &mine["created_by"]].iter().filter_map(|x| x.as_str()) {
                if let Ok(k) = self.optional(&format!("/users/{id}.json")).and_then(|u| public(text(&u["gpgkey"], "armored_key"))) {
                    signers.push(k);
                }
            }
            let Ok((t, true)) = decrypt(text(mine, "data"), &self.key, &signers) else { continue };
            let j: Value = serde_json::from_str(&t).unwrap_or(Value::Null);
            if j["object_type"] != "PASSBOLT_METADATA_PRIVATE_KEY" {
                continue;
            }
            if let Ok(k) = private(text(&j, "armored_key"), text(&j, "passphrase")) {
                if text(mk, "fingerprint").eq_ignore_ascii_case(&fingerprint(&k.primary_key)) {
                    out.insert(text(mk, "id").to_string(), k);
                }
            }
        }
        Ok(out)
    }

    fn metadata(&self, e: &Value, keys: &HashMap<String, SignedSecretKey>, kind: &str) -> Result<Value> {
        let k = if e["metadata_key_type"] == "shared_key" { keys.get(text(e, "metadata_key_id")).ok_or("metadata key not available")? } else { &self.key };
        let j: Value = serde_json::from_str(&decrypt(text(e, "metadata"), k, &[])?.0).map_err(|_| "unreadable metadata")?;
        if j["object_type"] == kind { Ok(j) } else { Err("unexpected metadata".into()) }
    }

    fn find(&self, id: &str) -> Result<&Res> {
        self.res.iter().find(|r| r.id == id).ok_or_else(|| "no such item".into())
    }

    /// The decrypted secret; plain-text passwords of the oldest type come as `{password}`.
    fn secret(&self, r: &Res) -> Result<Value> {
        let t = decrypt(&r.secret, &self.key, &[])?.0;
        if r.slug.ends_with("password-string") {
            return Ok(json!({ "password": t.as_str() }));
        }
        Ok(serde_json::from_str(&t).ok().filter(Value::is_object).unwrap_or_else(|| json!({ "password": t.as_str() })))
    }

    /// The public metadata key new entries are encrypted with, or the one with this id.
    fn shared_key(&self, id: Option<&str>) -> Result<Option<(String, SignedPublicKey)>> {
        let l = self.optional("/metadata/keys.json")?;
        let k = l.as_array().into_iter().flatten().find(|k| match id { Some(i) => k["id"] == i, None => k["expired"].is_null() && k["armored_key"].is_string() });
        k.map(|k| Ok((text(k, "id").to_string(), public(text(k, "armored_key"))?))).transpose()
    }

    fn write(&mut self, old: Option<&str>, p: &Value) -> Result<String> {
        let note = p["type"] == 2;
        let (mut recipients, mut body, mut prev, mut old_secret) = (vec![(self.user.clone(), self.me())], json!({}), None, json!({}));
        if let Some(id) = old {
            let r = self.find(id)?;
            if r.right < 7 {
                return Err("No permission to change this entry".into());
            }
            let current = self.get(&format!("/resources/{id}.json"))?;
            if current["modified"] != r.modified {
                return Err(CONFLICT.into());
            }
            // everyone who can read the entry gets the new secret
            let mut readers = Vec::new();
            for u in self.get(&format!("/users.json?filter[has-access]={id}&contain[gpgkey]=1"))?.as_array().into_iter().flatten() {
                if u["id"] != self.user.as_str() {
                    if let Some(k) = u["gpgkey"]["armored_key"].as_str() {
                        let k = public(k)?;
                        readers.push(reader(u, &k));
                        recipients.push((text(u, "id").into(), k));
                    }
                }
            }
            trust::readers(&self.scope(), &readers, false)?;
            old_secret = self.secret(r)?;
            prev = Some(r);
        }
        let v5 = match prev { Some(r) => r.v5, None => self.v5 };
        let totp = login(p, "totp").trim();
        let fields: Vec<&Value> = p["fields"].as_array().into_iter().flatten().filter(|f| !text(f, "name").is_empty()).collect();
        if !fields.is_empty() && (!v5 || note) {
            return Err("This Passbolt server stores custom fields only for logins with encrypted metadata (v5)".into());
        }
        if note && !v5 {
            return Err("Notes without a password need Passbolt's encrypted metadata (v5)".into());
        }
        let slug = match (note, v5, totp.is_empty()) {
            (true, ..) => "v5-note",
            (_, true, true) => "v5-default",
            (_, true, false) => "v5-default-with-totp",
            (_, _, true) if prev.map_or(false, |r| r.slug == "password-string") && text(p, "notes").is_empty() => "password-string",
            (_, _, true) => "password-and-description",
            _ => "password-description-totp",
        };
        let type_id = self.types.iter().find(|(_, s)| *s == slug).map(|(i, _)| i.clone()).ok_or_else(|| format!("This server does not offer the type {slug}"))?;
        // custom fields: names in the metadata, values in the secret, joined by an id
        let old_fields = prev.map(|r| r.meta["custom_fields"].clone()).unwrap_or(Value::Null);
        let mut cf = Vec::new();
        for f in &fields {
            let id = old_fields.as_array().into_iter().flatten().find(|o| o["metadata_key"] == f["name"]).and_then(|o| o["id"].as_str()).map(String::from).map_or_else(uuid, Ok)?;
            cf.push((id, match f["type"].as_u64() { Some(1) => "password", Some(2) => "boolean", _ => "text" }, *f));
        }
        let plain = Zeroizing::new(if slug == "password-string" { login(p, "password").to_string() } else {
            let mut s = if v5 { old_secret } else { json!({}) };
            s["description"] = json!(text(p, "notes"));
            if v5 {
                s["object_type"] = json!("PASSBOLT_SECRET_DATA");
            }
            if !note {
                s["password"] = json!(login(p, "password"));
            }
            let o = s.as_object_mut().ok_or("unreadable secret")?;
            o.remove("totp");
            o.remove("custom_fields");
            if !totp.is_empty() {
                o.insert("totp".into(), totp_to(totp));
            }
            if !cf.is_empty() {
                o.insert("custom_fields".into(), cf.iter().map(|(id, t, f)| json!({ "id": id, "type": t, "secret_value": if *t == "boolean" { json!(f["value"] == "true") } else { f["value"].clone() } })).collect());
            }
            s.to_string()
        });
        let mut secrets = Vec::new();
        for (u, k) in &recipients {
            let data = encrypt(&plain, k, &self.key)?;
            secrets.push(if old.is_some() { json!({ "user_id": u, "data": data }) } else { json!({ "data": data }) });
        }
        body["resource_type_id"] = json!(type_id);
        body["secrets"] = json!(secrets);
        let user = Some(login(p, "username")).filter(|u| !u.is_empty() && !note);
        if v5 {
            let mut m = prev.map(|r| r.meta.clone()).unwrap_or(json!({ "icon": {}, "custom_fields": [], "description": null }));
            m["object_type"] = json!("PASSBOLT_RESOURCE_METADATA");
            m["resource_type_id"] = json!(type_id);
            m["name"] = p["name"].clone();
            m["username"] = json!(user);
            m["uris"] = json!(if note { vec![] } else { uris(p) });
            m["custom_fields"] = cf.iter().map(|(id, t, f)| json!({ "id": id, "type": t, "metadata_key": f["name"] })).collect();
            // an existing entry keeps its kind of key; new ones use the shared key if the server has one
            let shared = match prev {
                Some(r) if r.key_type == "shared_key" => Some(self.shared_key(r.key_id.as_str())?.ok_or("metadata key not found")?),
                Some(_) => None,
                None => self.shared_key(None)?,
            };
            let me = self.me();
            body["metadata"] = json!(encrypt(&m.to_string(), shared.as_ref().map_or(&me, |s| &s.1), &self.key)?);
            body["metadata_key_type"] = json!(if shared.is_some() { "shared_key" } else { "user_key" });
            body["metadata_key_id"] = json!(shared.map(|s| s.0));
        } else {
            body["name"] = p["name"].clone();
            body["username"] = json!(user);
            body["uri"] = json!(uris(p).first());
            body["description"] = prev.map_or(Value::Null, |r| r.plain["description"].clone());
        }
        let folder = p["folderId"].as_str().map(String::from);
        let want_fav = p["favorite"] == true;
        let (id, was_fav, was_folder) = match prev {
            Some(r) => (r.id.clone(), r.favorite.clone(), r.folder.clone()),
            None => (String::new(), None, folder.clone()),
        };
        let id = if old.is_some() {
            self.call("PUT", &format!("/resources/{id}.json"), Some(body))?;
            if folder != was_folder {
                self.call("PUT", &format!("/move/resource/{id}.json"), Some(json!({ "folder_parent_id": folder })))?;
            }
            id
        } else {
            body["folder_parent_id"] = json!(folder);
            text(&self.call("POST", "/resources.json", Some(body))?, "id").to_string()
        };
        match (&was_fav, want_fav) {
            (None, true) => { self.call("POST", &format!("/favorites/resource/{id}.json"), Some(json!({})))?; }
            (Some(f), false) => { self.call("DELETE", &format!("/favorites/{f}.json"), None)?; }
            _ => {}
        }
        self.sync()?;
        Ok(id)
    }

    /// An entry whose metadata only the user can read moves to the shared key before others get access.
    fn share_metadata(&self, path: &str, current: &Value, meta: &str) -> Result<()> {
        let (id, key) = self.shared_key(None)?.ok_or("Sharing needs a shared metadata key on the server")?;
        let mut body = json!({ "metadata": encrypt(meta, &key, &self.key)?, "metadata_key_id": id, "metadata_key_type": "shared_key" });
        if current["resource_type_id"].is_string() {
            body["resource_type_id"] = current["resource_type_id"].clone();
        }
        self.call("PUT", path, Some(body))?;
        Ok(())
    }

    fn scope(&self) -> String {
        format!("{}\n{}", self.base, self.user)
    }

    /// Who would become a reader through these permissions, with their keys. The dry run resolves groups to users.
    fn new_readers(&self, r: &Res, permissions: &[Value]) -> Result<Vec<(String, SignedPublicKey)>> {
        let dry = self.call("POST", &format!("/share/simulate/resource/{}.json", r.id), Some(json!({ "permissions": permissions })))?;
        let (mut out, mut readers) = (Vec::new(), Vec::new());
        for u in dry["changes"]["added"].as_array().into_iter().flatten().filter_map(|a| a["User"]["id"].as_str()) {
            let who = self.get(&format!("/users/{u}.json"))?;
            let k = public(text(&who["gpgkey"], "armored_key"))?;
            readers.push(Reader { id: u.into(), ..reader(&who, &k) });
            out.push((u.to_string(), k));
        }
        trust::readers(&self.scope(), &readers, true)?;
        Ok(out)
    }

    fn share_resource(&self, r: &Res, permissions: &[Value]) -> Result<()> {
        let added = self.new_readers(r, permissions)?;
        if r.v5 && r.key_type == "user_key" {
            self.share_metadata(&format!("/resources/{}.json", r.id), &r.meta, &r.meta.to_string())?;
        }
        let mut secrets = Vec::new();
        if !added.is_empty() {
            let plain = decrypt(&r.secret, &self.key, &[])?.0;
            for (u, key) in &added {
                secrets.push(json!({ "user_id": u, "data": encrypt(&plain, key, &self.key)? }));
            }
        }
        self.call("PUT", &format!("/share/resource/{}.json", r.id), Some(json!({ "permissions": permissions, "secrets": secrets })))?;
        Ok(())
    }

    fn share_folder_only(&self, f: &Value, permissions: &[Value]) -> Result<()> {
        let id = text(f, "id");
        if f["metadata"].is_string() && f["metadata_key_type"] == "user_key" && permissions.iter().any(|p| p["delete"] != true) {
            let meta = decrypt(text(f, "metadata"), &self.key, &[])?.0;
            self.share_metadata(&format!("/folders/{id}.json"), &Value::Null, &meta)?;
        }
        self.call("PUT", &format!("/share/folder/{id}.json"), Some(json!({ "permissions": permissions })))?;
        Ok(())
    }

    fn folder_permissions(&self, id: &str) -> Result<Value> {
        Ok(self.get(&format!("/folders/{id}.json?contain[permissions]=1&contain[permissions.user.profile]=1&contain[permissions.group]=1"))?)
    }

    fn index(&mut self) {
        self.items = self.res.iter().map(|r| {
            let mut s = summarize(&self.shape(r));
            s.has_password = s.kind == 1 && !matches!(r.slug.as_str(), "totp" | "v5-totp-standalone");
            s.has_totp = r.slug.contains("totp");
            s
        }).collect();
    }

    /// The part of an entry that is readable without its secret.
    fn shape(&self, r: &Res) -> Value {
        let note = r.slug.contains("note");
        let m = if r.v5 { &r.meta } else { &r.plain };
        let addr = if r.v5 { m["uris"].clone() } else { json!([m["uri"]]) };
        let addr: Vec<&str> = addr.as_array().into_iter().flatten().filter_map(Value::as_str).filter(|u| !u.is_empty()).collect();
        let mut v = json!({ "id": r.id, "type": if note { 2 } else { 1 }, "name": text(m, "name"), "notes": "", "folderId": r.folder, "favorite": r.favorite.is_some(), "deleted": false, "fields": [], "history": [], "attachments": [],
            "canEdit": r.right >= 7, "revisionDate": r.modified });
        if !note {
            v["login"] = json!({ "username": text(m, "username"), "password": "", "totp": "", "uris": addr, "passkeys": [] });
        }
        v
    }
}

/// Name and user name of a user or group.
fn who(v: &Value) -> (String, String) {
    let user = text(v, "username");
    let name = format!("{} {}", text(&v["profile"], "first_name"), text(&v["profile"], "last_name"));
    match name.trim() {
        _ if user.is_empty() => (text(v, "name").into(), String::new()),
        "" => (user.into(), user.into()),
        n => (n.into(), user.into()),
    }
}

fn totp_uri(t: &Value) -> String {
    if text(t, "secret_key").is_empty() {
        return String::new();
    }
    let n = |k: &str, d: u64| t[k].as_u64().unwrap_or(d);
    format!("otpauth://totp/passbolt?secret={}&digits={}&period={}&algorithm={}", text(t, "secret_key"), n("digits", 6), n("period", 30), t["algorithm"].as_str().unwrap_or("SHA1"))
}

fn totp_to(s: &str) -> Value {
    let clean = |s: &str| s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_uppercase();
    let q: HashMap<&str, &str> = if s.starts_with("otpauth://") { s.split_once('?').map_or("", |x| x.1).split('&').filter_map(|p| p.split_once('=')).collect() } else { HashMap::from([("secret", s)]) };
    let n = |k: &str, d: u64| q.get(k).and_then(|v| v.parse().ok()).unwrap_or(d);
    json!({ "secret_key": clean(q.get("secret").unwrap_or(&"")), "digits": n("digits", 6), "period": n("period", 30), "algorithm": q.get("algorithm").map_or("SHA1".into(), |a| clean(a)) })
}

impl Provider for Passbolt {
    fn caps(&self) -> Caps {
        let v5 = self.v5;
        Caps { types: if v5 { &[1, 2] } else { &[1] }, fields: v5, multi_uri: v5, trash: false, attachments: false, passkeys: false, history: false, share: true, ..Caps::ALL }
    }

    fn sync(&mut self) -> Result<()> {
        self.types = self.get("/resource-types.json")?.as_array().into_iter().flatten().map(|t| (text(t, "id").to_string(), text(t, "slug").to_string())).collect();
        let has = |s: &str| self.types.values().any(|x| x == s);
        self.v5 = has("v5-default") && (!has("password-and-description") || self.optional("/metadata/types/settings.json")?["default_resource_types"] == "v5");
        let resources = self.get("/resources.json?contain[secret]=1&contain[favorite]=1&contain[permission]=1")?;
        let folders = self.optional("/folders.json?contain[permission]=1")?;
        let encrypted = resources.as_array().into_iter().chain(folders.as_array()).flatten().any(|r| r["metadata"].is_string());
        let keys = if encrypted { self.metadata_keys()? } else { HashMap::new() };
        let list: Vec<Value> = folders.as_array().cloned().unwrap_or_default();
        let names: HashMap<String, (String, Option<String>)> = parallel(&list, |f| {
            let name = if f["metadata"].is_string() { self.metadata(f, &keys, "PASSBOLT_FOLDER_METADATA").map(|m| text(&m, "name").to_string()).unwrap_or_else(|_| "…".into()) } else { text(f, "name").to_string() };
            (text(f, "id").to_string(), (name, f["folder_parent_id"].as_str().map(String::from)))
        }).into_iter().collect();
        let mut paths: Vec<(String, String)> = names.keys().map(|id| {
            let (mut parts, mut at) = (Vec::new(), Some(id.clone()));
            while let Some((n, up)) = at.as_ref().and_then(|a| names.get(a)).filter(|_| parts.len() < 32) {
                parts.push(n.as_str());
                at = up.clone();
            }
            parts.reverse();
            (id.clone(), parts.join("/"))
        }).collect();
        paths.sort_by_key(|p| p.1.to_lowercase());
        let list: Vec<Value> = resources.as_array().cloned().unwrap_or_default();
        self.res = parallel(&list, |r| {
            let v5 = r["metadata"].is_string();
            let meta = if v5 { self.metadata(r, &keys, "PASSBOLT_RESOURCE_METADATA").ok()? } else { Value::Null };
            Some(Res {
                id: text(r, "id").into(), slug: self.types.get(text(r, "resource_type_id")).cloned().unwrap_or("password-string".into()), folder: r["folder_parent_id"].as_str().map(String::from), meta,
                plain: json!({ "name": r["name"], "username": r["username"], "uri": r["uri"], "description": r["description"] }), v5, key_type: r["metadata_key_type"].clone(), key_id: r["metadata_key_id"].clone(),
                secret: text(&r["secrets"][0], "data").into(), modified: r["modified"].clone(), favorite: r["favorite"]["id"].as_str().map(String::from), right: r["permission"]["type"].as_u64().unwrap_or(15),
            })
        }).into_iter().flatten().collect();
        self.folders = paths;
        self.tree = folders.as_array().into_iter().flatten().map(|f| (text(f, "id").into(), f["folder_parent_id"].as_str().map(String::from), f["permission"]["type"].as_u64().map_or(true, |t| t >= 15))).collect();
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
        let r = self.find(id)?;
        let mut v = self.shape(r);
        let s = self.secret(r)?;
        if v["login"].is_object() {
            v["login"]["password"] = json!(text(&s, "password"));
            v["login"]["totp"] = json!(totp_uri(&s["totp"]));
        }
        // the public description of old entries is shown when there is no secret note
        v["notes"] = json!(Some(text(&s, "description")).filter(|d| !d.is_empty()).unwrap_or(text(if r.v5 { &r.meta } else { &r.plain }, "description")));
        v["fields"] = s["custom_fields"].as_array().into_iter().flatten().map(|f| {
            let name = r.meta["custom_fields"].as_array().into_iter().flatten().find(|m| m["id"] == f["id"]).map(|m| text(m, "metadata_key")).unwrap_or("Field");
            let value = match &f["secret_value"] { Value::String(s) => s.clone(), Value::Null => String::new(), x => x.to_string() };
            json!({ "name": name, "value": value, "type": match text(f, "type") { "password" => 1, "boolean" => 2, _ => 0 } })
        }).collect();
        Ok(v)
    }

    fn create(&mut self, p: &Value) -> Result<String> {
        self.write(None, p)
    }

    fn update(&mut self, id: &str, p: &Value) -> Result<String> {
        self.write(Some(id), p)
    }

    fn delete(&mut self, id: &str) -> Result<()> {
        if self.find(id)?.right < 15 {
            return Err("Only owners can delete this entry".into());
        }
        self.call("DELETE", &format!("/resources/{id}.json"), None)?;
        self.sync()
    }

    fn create_folder(&mut self, name: &str) -> Result<String> {
        let plain = json!({ "name": name, "folder_parent_id": null });
        let settings = self.optional("/metadata/types/settings.json")?;
        let r = if settings["default_folder_type"] == "v5" {
            let shared = self.shared_key(None)?;
            let me = self.me();
            let m = json!({ "object_type": "PASSBOLT_FOLDER_METADATA", "name": name, "color": null, "description": null, "icon": null });
            let b = json!({ "folder_parent_id": null, "metadata": encrypt(&m.to_string(), shared.as_ref().map_or(&me, |s| &s.1), &self.key)?, "metadata_key_type": if shared.is_some() { "shared_key" } else { "user_key" }, "metadata_key_id": shared.map(|s| s.0) });
            match self.call("POST", "/folders.json", Some(b)) {
                // servers with their action log on refuse encrypted folders; a plain one is used where that is allowed
                Err(f) if f.status == 400 && !f.body["name"].is_null() && settings["allow_creation_of_v4_folders"] != false => self.call("POST", "/folders.json", Some(plain))?,
                r => r?,
            }
        } else {
            self.call("POST", "/folders.json", Some(plain))?
        };
        self.sync()?;
        Ok(text(&r, "id").into())
    }

    fn permissions(&self, id: &str, folder: bool) -> Result<Value> {
        let l = if folder { self.folder_permissions(id)?["permissions"].clone() } else { self.get(&format!("/permissions/resource/{id}.json?contain[user.profile]=1&contain[group]=1"))? };
        Ok(l.as_array().into_iter().flatten().map(|p| {
            let (name, detail) = who(if p["aro"] == "User" { &p["user"] } else { &p["group"] });
            json!({ "id": p["id"], "kind": p["aro"], "target": p["aro_foreign_key"], "name": name, "detail": detail, "right": p["type"], "me": p["aro_foreign_key"] == self.user.as_str() })
        }).collect())
    }

    fn share_targets(&self, query: &str) -> Result<Value> {
        let q: String = query.bytes().map(|b| if b.is_ascii_alphanumeric() { (b as char).to_string() } else { format!("%{b:02X}") }).collect();
        Ok(self.get(&format!("/share/search-aros.json?filter[search]={q}"))?.as_array().into_iter().flatten().map(|a| {
            let (name, detail) = who(a);
            json!({ "kind": if a["username"].is_string() { "User" } else { "Group" }, "target": a["id"], "name": name, "detail": detail })
        }).collect())
    }

    fn share(&mut self, id: &str, folder: bool, changes: &Value) -> Result<Vec<String>> {
        // what each user or group shall have in the end; `None` = no access
        let now = self.permissions(id, folder)?;
        let mut wanted: Vec<(String, String, Option<u64>)> = Vec::new();
        for c in changes.as_array().into_iter().flatten() {
            let right = if c["delete"] == true { None } else { Some(c["right"].as_u64().filter(|r| matches!(r, 1 | 7 | 15)).ok_or("unknown right")?) };
            let of = if c["id"].is_string() { now.as_array().into_iter().flatten().find(|p| p["id"] == c["id"]).ok_or("The permissions were changed in the meantime. Please open them again.")? } else { c };
            wanted.push((text(of, "kind").into(), text(of, "target").into(), right));
        }
        let diff = |have: &Value| -> Vec<Value> {
            wanted.iter().filter_map(|(kind, target, right)| {
                let p = have.as_array().into_iter().flatten().find(|p| p["aro"] == kind.as_str() && p["aro_foreign_key"] == target.as_str());
                match (p, right) {
                    (Some(p), None) => Some(json!({ "id": p["id"], "delete": true })),
                    (Some(p), Some(r)) if p["type"] != *r => Some(json!({ "id": p["id"], "type": r })),
                    (None, Some(r)) => Some(json!({ "aro": kind, "aro_foreign_key": target, "type": r })),
                    _ => None,
                }
            }).collect()
        };
        let resource = |r: &Res| -> Result<()> {
            let c = diff(&self.get(&format!("/permissions/resource/{}.json", r.id))?);
            if c.is_empty() { Ok(()) } else { self.share_resource(r, &c) }
        };
        let one_folder = |id: &str| -> Result<()> {
            let f = self.folder_permissions(id)?;
            let c = diff(&f["permissions"]);
            if c.is_empty() { Ok(()) } else { self.share_folder_only(&f, &c) }
        };
        let mut failed = Vec::new();
        if !folder {
            resource(self.find(id)?)?;
        } else {
            // the server changes only the folder itself; everything inside that the user owns follows here
            let mut inside = vec![id.to_string()];
            let mut at = 0;
            while at < inside.len() {
                let more: Vec<String> = self.tree.iter().filter(|f| f.1.as_deref() == Some(&inside[at]) && !inside.contains(&f.0)).map(|f| f.0.clone()).collect();
                inside.extend(more);
                at += 1;
            }
            // before anything changes: the keys of everyone who becomes a reader, taken from the first entry that shows them
            for r in self.res.iter().filter(|r| r.right == 15 && r.folder.as_ref().map_or(false, |f| inside.contains(f))) {
                let mut c = diff(&self.get(&format!("/permissions/resource/{}.json", r.id))?);
                c.retain(|p| p["aro"].is_string());
                if !c.is_empty() {
                    self.new_readers(r, &c)?;
                    break;
                }
            }
            one_folder(id)?;
            for f in self.tree.iter().filter(|f| f.0 != id && inside.contains(&f.0)) {
                if !f.2 || one_folder(&f.0).is_err() {
                    failed.push(self.folders.iter().find(|x| x.0 == f.0).map_or(String::new(), |x| x.1.clone()));
                }
            }
            for r in self.res.iter().filter(|r| r.folder.as_ref().map_or(false, |f| inside.contains(f))) {
                if r.right < 15 || resource(r).is_err() {
                    failed.push(text(if r.v5 { &r.meta } else { &r.plain }, "name").into());
                }
            }
        }
        self.sync()?;
        Ok(failed)
    }

    fn learned(&self) -> Value {
        json!({ "fingerprint": self.server_fingerprint })
    }

    fn resume(&self) -> Value {
        let t = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        json!({ "server": self.base, "username": self.user, "privateKey": self.armored, "password": self.passphrase.as_str(), "fingerprint": self.server_fingerprint, "mfa": t.mfa.as_ref().map(|m| m.as_str()) })
    }
}

/// Opens an OpenPGP message encrypted with a passphrase (exports of Proton Pass).
pub(crate) fn decrypt_with_passphrase(data: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    let wrong = |_| "Wrong password for this file".to_string();
    let m = if data.trim_ascii_start().starts_with(b"-----BEGIN PGP") { Message::from_armor(std::io::Cursor::new(data.trim_ascii_start())).map_err(pe)?.0 } else { Message::from_bytes(data).map_err(pe)? };
    let mut m = m.decrypt_with_password(&passphrase.into()).map_err(wrong)?;
    if m.is_compressed() {
        m = m.decompress().map_err(pe)?;
    }
    m.as_data_vec().map_err(|_| "Wrong password for this file".into())
}
