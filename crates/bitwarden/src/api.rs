//! HTTP layer for the Bitwarden client API (identity and api endpoints).

use crate::crypto::{self, KdfConfig, SymKey};
use crate::signin::SsoCode;
use crate::{Error, TwoFactor};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::Value;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub(crate) const CLIENT_ID: &str = "desktop";
const CLIENT_VERSION: &str = "2026.10.0";

#[cfg(target_os = "windows")]
const DEVICE_TYPE: &str = "6";
#[cfg(target_os = "macos")]
const DEVICE_TYPE: &str = "7";
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
const DEVICE_TYPE: &str = "8";

pub struct Endpoints {
    pub api: String,
    pub identity: String,
    /// The web vault, where links to Sends point.
    pub vault: String,
}

impl Endpoints {
    /// `bitwarden.com`, `bitwarden.eu` or the address of a self-hosted server.
    pub fn for_server(server: &str) -> Endpoints {
        let s = server.trim().trim_end_matches('/');
        match s {
            "" | "bitwarden.com" | "https://vault.bitwarden.com" => Endpoints { api: "https://api.bitwarden.com".into(), identity: "https://identity.bitwarden.com".into(), vault: "https://vault.bitwarden.com".into() },
            "bitwarden.eu" | "https://vault.bitwarden.eu" => Endpoints { api: "https://api.bitwarden.eu".into(), identity: "https://identity.bitwarden.eu".into(), vault: "https://vault.bitwarden.eu".into() },
            _ => {
                let base = if s.starts_with("http://") || s.starts_with("https://") { s.to_string() } else { format!("https://{s}") };
                Endpoints { api: format!("{base}/api"), identity: format!("{base}/identity"), vault: base }
            }
        }
    }
}

/// The server mixes PascalCase and camelCase: lower-case the first letter of every key.
pub fn normalize_keys(v: Value) -> Value {
    match v {
        Value::Array(a) => Value::Array(a.into_iter().map(normalize_keys).collect()),
        Value::Object(o) => Value::Object(
            o.into_iter()
                .map(|(k, v)| {
                    let mut c = k.chars();
                    let k = match c.next() { Some(f) => f.to_lowercase().collect::<String>() + c.as_str(), None => k };
                    (k, normalize_keys(v))
                })
                .collect(),
        ),
        other => other,
    }
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).build()
}

fn read(res: Result<ureq::Response, ureq::Error>) -> Result<(u16, Value), Error> {
    match res {
        Ok(r) => {
            let status = r.status();
            let text = r.into_string().map_err(|e| Error::Network(e.to_string()))?;
            Ok((status, if text.is_empty() { Value::Null } else { normalize_keys(serde_json::from_str(&text).unwrap_or(Value::Null)) }))
        }
        Err(ureq::Error::Status(code, r)) => {
            let text = r.into_string().unwrap_or_default();
            Ok((code, normalize_keys(serde_json::from_str(&text).unwrap_or(Value::Null))))
        }
        Err(ureq::Error::Transport(t)) => Err(Error::Network(t.to_string())),
    }
}

fn server_error(status: u16, body: &Value) -> Error {
    let nested = body.pointer("/errorModel/message").and_then(Value::as_str).filter(|m| !m.is_empty()).map(String::from);
    let message = nested.or_else(|| ["errorDescription", "error_description", "message", "error"]
        .iter()
        .find_map(|k| body.get(*k).and_then(Value::as_str).filter(|m| !m.is_empty()))
        .map(String::from))
        .unwrap_or_else(|| body.to_string().chars().take(300).collect());
    if status == 429 {
        return Error::Server { status, message: "rate limited, wait a minute".into() };
    }
    Error::Server { status, message }
}

fn random_device_id() -> String {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).expect("system randomness");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

/// `n` random bytes as base64url text.
pub(crate) fn random_text(n: usize) -> String {
    let mut b = Zeroizing::new(vec![0u8; n]);
    getrandom::getrandom(&mut b).expect("system randomness");
    URL_SAFE_NO_PAD.encode(&*b)
}

/// PKCE (RFC 7636), method S256.
pub(crate) fn code_challenge(verifier: &str) -> String {
    use sha2::Digest;
    URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(verifier))
}

/// E-mail and master password with the account's key derivation done, for the steps of one sign-in.
pub struct Credentials {
    email: String,
    kdf: KdfConfig,
    master_key: Zeroizing<[u8; 32]>,
    hash: Zeroizing<String>,
}

/// Answer of the server after the organization's sign-in.
pub struct SsoTokens(Value);

pub struct Client {
    pub endpoints: Endpoints,
    pub device_id: String,
    /// Key derivation this account had at the last sign-in; `prelogin` refuses weaker settings.
    pub known_kdf: Option<KdfConfig>,
    agent: ureq::Agent,
}

/// Access token and what is needed to get the next one.
struct Tokens {
    access: Zeroizing<String>,
    refresh: Option<Zeroizing<String>>,
    /// Personal API key `(client_id, client_secret)`: the grant is repeated instead of a refresh.
    api_key: Option<(String, Zeroizing<String>)>,
    expires: Instant,
}

impl Tokens {
    fn from_reply(b: &Value, old_refresh: Option<Zeroizing<String>>, api_key: Option<(String, Zeroizing<String>)>) -> Result<Tokens, Error> {
        let access = b.get("access_token").and_then(Value::as_str).ok_or_else(|| Error::Crypto("no access token".into()))?;
        Ok(Tokens {
            access: Zeroizing::new(access.to_string()),
            refresh: b.get("refresh_token").and_then(Value::as_str).map(|r| Zeroizing::new(r.to_string())).or(old_refresh),
            api_key,
            expires: Instant::now() + Duration::from_secs(b.get("expires_in").and_then(Value::as_u64).unwrap_or(3600)),
        })
    }
}

impl Session {
    /// Everything needed to go on after a PIN unlock. Contains secrets: only for sealing in memory.
    pub fn export(&self) -> Value {
        let t = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        serde_json::json!({ "access": t.access.as_str(), "refresh": t.refresh.as_ref().map(|r| r.as_str()), "apiKey": t.api_key.as_ref().map(|k| [k.0.as_str(), k.1.as_str()]) })
    }

    /// Counterpart of `export`; the token's age is not trusted, the first request renews it.
    pub fn import(v: &Value, user_key: SymKey, email: &str, kdf: KdfConfig, protected_key: &str) -> Session {
        let z = |x: &Value| x.as_str().map(|s| Zeroizing::new(s.to_string()));
        let tokens = Tokens {
            access: z(&v["access"]).unwrap_or_default(),
            refresh: z(&v["refresh"]),
            api_key: v["apiKey"][0].as_str().map(String::from).zip(z(&v["apiKey"][1])),
            expires: Instant::now(),
        };
        Session { tokens: Mutex::new(tokens), user_key, email: email.into(), kdf, protected_key: protected_key.into() }
    }
}

/// Second step of a sign-in: a second factor or the code for a device the server has not seen before.
#[derive(Clone, Copy)]
pub enum Extra<'a> {
    /// `(provider, token)`: 0 = authenticator app, 1 = e-mail code, 3 = YubiKey OTP, 2 and 6 = Duo, 7 =
    /// security key (tokens of the last three: see `signin`).
    TwoFactor(u8, &'a str),
    /// Code from the "new device" e-mail.
    NewDevice(&'a str),
}

enum Body<'a> {
    None,
    Json(&'a Value),
    Bytes(&'a [u8]),
}

/// Everything a logged-in client needs; secrets are zeroized on drop.
pub struct Session {
    tokens: Mutex<Tokens>,
    pub user_key: SymKey,
    pub email: String,
    pub kdf: KdfConfig,
    /// The user key as the server stores it (encrypted under the master key); kept for the offline cache.
    pub protected_key: String,
}

impl Client {
    pub fn new(server: &str) -> Client {
        Client { endpoints: Endpoints::for_server(server), device_id: random_device_id(), known_kdf: None, agent: agent() }
    }

    fn headers(&self, req: ureq::Request) -> ureq::Request {
        req.set("Bitwarden-Client-Name", CLIENT_ID).set("Bitwarden-Client-Version", CLIENT_VERSION).set("Device-Type", DEVICE_TYPE)
    }

    /// The account's key derivation settings; settings outside the limits of `KdfConfig::check` are an error.
    pub fn prelogin(&self, email: &str) -> Result<KdfConfig, Error> {
        let body = serde_json::json!({ "email": email });
        let mut res = read(self.headers(self.agent.post(&format!("{}/accounts/prelogin", self.endpoints.identity))).send_json(body.clone()))?;
        if res.0 == 404 {
            res = read(self.headers(self.agent.post(&format!("{}/accounts/prelogin", self.endpoints.api))).send_json(body))?;
        }
        if !(200..300).contains(&res.0) {
            return Err(server_error(res.0, &res.1));
        }
        let b = &res.1;
        let n = |k: &str| b.get(k).and_then(Value::as_u64).map(|x| u32::try_from(x).unwrap_or(u32::MAX));
        let kdf = match b.get("kdf").and_then(Value::as_u64) {
            Some(0) | None => KdfConfig::Pbkdf2 { iterations: n("kdfIterations").unwrap_or(600_000) },
            Some(1) => KdfConfig::Argon2id {
                iterations: n("kdfIterations").unwrap_or(3),
                memory_mib: n("kdfMemory").unwrap_or(64),
                parallelism: n("kdfParallelism").unwrap_or(4),
            },
            Some(k) => return Err(Error::Unsupported(format!("KDF type {k}"))),
        };
        kdf.check()?;
        match &self.known_kdf {
            Some(before) if kdf.is_weaker_than(before) => Err(Error::LoweredKdf { before: before.clone(), now: kdf }),
            _ => Ok(kdf),
        }
    }

    /// Master-password login. Accounts with a second factor return `Error::TwoFactor`; call `login_with` then.
    pub fn login(&self, email: &str, password: &str) -> Result<Session, Error> {
        self.login_with(email, password, None)
    }

    pub fn credentials(&self, email: &str, password: &str) -> Result<Credentials, Error> {
        let kdf = self.prelogin(email)?;
        let master_key = crypto::derive_master_key(password, email, &kdf)?;
        let hash = Zeroizing::new(crypto::master_password_hash(&master_key, password));
        Ok(Credentials { email: email.into(), kdf, master_key, hash })
    }

    /// Asks the server to e-mail a login code (second-factor provider 1).
    pub fn request_email_code(&self, email: &str, password: &str) -> Result<(), Error> {
        self.email_code(&self.credentials(email, password)?)
    }

    pub fn email_code(&self, c: &Credentials) -> Result<(), Error> {
        let body = serde_json::json!({ "email": c.email, "masterPasswordHash": c.hash.as_str(), "deviceIdentifier": self.device_id });
        let (status, resp) = read(self.headers(self.agent.post(&format!("{}/two-factor/send-email-login", self.endpoints.api))).send_json(body))?;
        if (200..300).contains(&status) { Ok(()) } else { Err(server_error(status, &resp)) }
    }

    /// Login with an optional second factor `(provider, token)`.
    pub fn login_with(&self, email: &str, password: &str, second: Option<(u8, &str)>) -> Result<Session, Error> {
        self.login_extra(email, password, second.map(|(p, t)| Extra::TwoFactor(p, t)))
    }

    /// Login with a second factor or a new-device code.
    pub fn login_extra(&self, email: &str, password: &str, extra: Option<Extra>) -> Result<Session, Error> {
        self.sign_in(&self.credentials(email, password)?, extra)
    }

    pub fn sign_in(&self, c: &Credentials, extra: Option<Extra>) -> Result<Session, Error> {
        let form = vec![("grant_type", "password".into()), ("username", c.email.clone()), ("password", c.hash.to_string())];
        let body = self.user_grant(form, Some(&c.email), extra)?;
        self.session(body, &c.email, c.kdf.clone(), &c.master_key, None)
    }

    /// Exchanges the code of the organization's sign-in for tokens; `sso_session` then needs the master password.
    pub fn sso_grant(&self, sso: &SsoCode, extra: Option<Extra>) -> Result<SsoTokens, Error> {
        let form = vec![("grant_type", "authorization_code".into()), ("code", sso.code.to_string()), ("code_verifier", sso.verifier.to_string()), ("redirect_uri", sso.redirect.clone())];
        self.user_grant(form, None, extra).map(SsoTokens)
    }

    /// The master password decrypts as always. After a wrong one the tokens can be used again.
    pub fn sso_session(&self, tokens: &SsoTokens, c: &Credentials) -> Result<Session, Error> {
        // the server names the address the master password belongs to
        if let Some(other) = tokens.0.pointer("/userDecryptionOptions/masterPasswordUnlock/salt").and_then(Value::as_str).filter(|s| !s.trim().eq_ignore_ascii_case(c.email.trim())) {
            return Err(Error::SignIn(format!("The organization signed in another account: {other}")));
        }
        self.session(tokens.0.clone(), &c.email, c.kdf.clone(), &c.master_key, None)
    }

    /// Bitwarden checks the organization's identifier first and hands out a short-lived token for the sign-in page.
    pub(crate) fn sso_prevalidate(&self, identifier: &str) -> Result<Option<String>, Error> {
        let (status, body) = read(self.headers(self.agent.get(&format!("{}/sso/prevalidate", self.endpoints.identity))).query("domainHint", identifier).call())?;
        match status {
            200..=299 => Ok(body.get("token").and_then(Value::as_str).map(String::from)),
            404 => Ok(None),
            _ => Err(server_error(status, &body)),
        }
    }

    /// Asks for tokens in the name of the user; `form` says how the user proved who they are.
    fn user_grant(&self, mut form: Vec<(&str, String)>, email: Option<&str>, extra: Option<Extra>) -> Result<Value, Error> {
        form.extend([
            ("scope", "api offline_access".into()),
            ("client_id", CLIENT_ID.into()),
            ("deviceType", DEVICE_TYPE.into()),
            ("deviceIdentifier", self.device_id.clone()),
            ("deviceName", "OmniVault Desktop".into()),
        ]);
        match extra {
            Some(Extra::TwoFactor(p, token)) => form.extend([("twoFactorToken", token.to_string()), ("twoFactorProvider", p.to_string()), ("twoFactorRemember", "0".into())]),
            Some(Extra::NewDevice(code)) => form.push(("newDeviceOtp", code.to_string())),
            None => {}
        }
        let (status, body) = self.token_request(&form, email)?;
        if (200..300).contains(&status) {
            return Ok(body);
        }
        let offered = body.get("twoFactorProviders2").or_else(|| body.get("twoFactorProviders")).filter(|p| !p.is_null());
        if let Some(p) = offered {
            if matches!(extra, Some(Extra::TwoFactor(..))) {
                return Err(Error::Server { status, message: "second factor rejected".into() });
            }
            let providers = match p {
                Value::Array(a) => a.iter().map(|x| x.to_string().trim_matches('"').to_string()).collect(),
                Value::Object(o) => o.keys().cloned().collect(),
                _ => vec![],
            };
            return Err(Error::TwoFactor(TwoFactor { providers, data: if p.is_object() { p.clone() } else { Value::Null } }));
        }
        let err = server_error(status, &body);
        if let Error::Server { message, .. } = &err {
            let m = message.to_lowercase();
            if m.contains("new device") || (m.contains("device") && m.contains("verif")) {
                return if extra.is_some() { Err(Error::Server { status, message: "verification code rejected".into() }) } else { Err(Error::NewDevice) };
            }
        }
        Err(err)
    }

    /// Sign-in with the personal API key (web vault → Security → Keys). Works for accounts whose second factor this
    /// app cannot handle; the master password is still needed to decrypt.
    pub fn login_api_key(&self, email: &str, password: &str, client_id: &str, client_secret: &str) -> Result<Session, Error> {
        let kdf = self.prelogin(email)?;
        let master_key = crypto::derive_master_key(password, email, &kdf)?;
        let key = (client_id.trim().to_string(), Zeroizing::new(client_secret.trim().to_string()));
        let (status, body) = self.api_key_grant(&key)?;
        if !(200..300).contains(&status) {
            return Err(match server_error(status, &body) {
                Error::Server { status, message } if message.contains("invalid_client") => Error::Server { status, message: format!("client_id or client_secret is wrong ({message})") },
                other => other,
            });
        }
        self.session(body, email, kdf, &master_key, Some(key))
    }

    fn api_key_grant(&self, key: &(String, Zeroizing<String>)) -> Result<(u16, Value), Error> {
        self.token_request(&[
            ("grant_type", "client_credentials".into()),
            ("scope", "api".into()),
            ("client_id", key.0.clone()),
            ("client_secret", key.1.to_string()),
            ("deviceType", DEVICE_TYPE.into()),
            ("deviceIdentifier", self.device_id.clone()),
            ("deviceName", "OmniVault Desktop".into()),
        ], None)
    }

    fn token_request(&self, form: &[(&str, String)], email: Option<&str>) -> Result<(u16, Value), Error> {
        let mut req = self.headers(self.agent.post(&format!("{}/connect/token", self.endpoints.identity)));
        if let Some(e) = email {
            req = req.set("Auth-Email", &URL_SAFE_NO_PAD.encode(e));
        }
        let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        read(req.send_form(&form))
    }

    fn session(&self, body: Value, email: &str, kdf: KdfConfig, master_key: &[u8; 32], api_key: Option<(String, Zeroizing<String>)>) -> Result<Session, Error> {
        let options = &body["userDecryptionOptions"];
        if options["hasMasterPassword"] == false {
            return Err(Error::SignIn(if options["keyConnectorOption"].is_object() {
                "This account unlocks with Key Connector instead of a master password, which OmniVault does not support"
            } else if options["trustedDeviceOption"].is_object() {
                "This account unlocks through trusted devices instead of a master password, which OmniVault does not support"
            } else {
                "This account has no master password; OmniVault cannot decrypt the vault without one"
            }.into()));
        }
        let protected = body
            .get("key")
            .and_then(Value::as_str)
            .or_else(|| body.pointer("/userDecryptionOptions/masterPasswordUnlock/masterKeyEncryptedUserKey").and_then(Value::as_str))
            .ok_or_else(|| Error::Unsupported("login response without a master-password key (SSO or trusted device account)".into()))?;
        let user_key = crypto::decrypt_user_key(protected, master_key)?;
        Ok(Session { tokens: Mutex::new(Tokens::from_reply(&body, None, api_key)?), user_key, email: email.to_string(), kdf, protected_key: protected.to_string() })
    }

    /// Gets the next access token (refresh token or API key).
    fn renew(&self, t: &mut Tokens) -> Result<(), Error> {
        let expired = || Error::Server { status: 401, message: "session expired, lock and unlock the account again".into() };
        let (status, body) = match (&t.api_key, &t.refresh) {
            (Some(k), _) => self.api_key_grant(k)?,
            (None, Some(r)) => self.token_request(&[("grant_type", "refresh_token".into()), ("client_id", CLIENT_ID.into()), ("refresh_token", r.to_string())], None)?,
            _ => return Err(expired()),
        };
        if !(200..300).contains(&status) {
            return Err(expired());
        }
        *t = Tokens::from_reply(&body, t.refresh.take(), t.api_key.take())?;
        Ok(())
    }

    /// Sends an authorized request; an expired or refused token is renewed once.
    fn send(&self, s: &Session, req: ureq::Request, body: Body) -> Result<Value, Error> {
        let req = self.headers(req);
        let mut t = s.tokens.lock().unwrap_or_else(|e| e.into_inner());
        if Instant::now() + Duration::from_secs(60) > t.expires {
            self.renew(&mut t)?;
        }
        for attempt in 0..2 {
            let r = req.clone().set("Authorization", &format!("Bearer {}", t.access.as_str()));
            let (status, reply) = read(match &body {
                Body::None => r.call(),
                Body::Json(b) => r.send_json(*b),
                Body::Bytes(b) => r.send_bytes(b),
            })?;
            match status {
                200..=299 => return Ok(reply),
                401 if attempt == 0 => self.renew(&mut t)?,
                _ => return Err(server_error(status, &reply)),
            }
        }
        unreachable!()
    }

    /// For tests that talk to the API directly.
    #[doc(hidden)]
    pub fn token_for_tests(&self, s: &Session) -> String {
        s.tokens.lock().unwrap().access.to_string()
    }

    /// For tests: makes the next request renew the token first.
    #[doc(hidden)]
    pub fn expire_token(&self, s: &Session) {
        let mut t = s.tokens.lock().unwrap();
        t.expires = Instant::now();
        t.access = Zeroizing::new("expired".into());
    }

    pub fn sync(&self, s: &Session) -> Result<Value, Error> {
        self.send(s, self.agent.get(&format!("{}/sync?excludeDomains=true", self.endpoints.api)), Body::None)
    }

    fn write(&self, s: &Session, method: &str, path: &str, body: Option<Value>) -> Result<Value, Error> {
        let req = self.agent.request(method, &format!("{}{}", self.endpoints.api, path));
        self.send(s, req, body.as_ref().map_or(Body::None, Body::Json))
    }

    /// One cipher as the server has it now.
    pub fn get_cipher(&self, s: &Session, id: &str) -> Result<Value, Error> {
        self.write(s, "GET", &format!("/ciphers/{id}"), None)
    }

    /// Moves a personal cipher into an organization (see `Vault::build_share`).
    pub fn share_cipher(&self, s: &Session, id: &str, cipher: Value, collections: &[String]) -> Result<Value, Error> {
        self.write(s, "PUT", &format!("/ciphers/{id}/share"), Some(serde_json::json!({ "cipher": cipher, "collectionIds": collections })))
    }

    /// Replaces the collections of an organization cipher. Collections the user may only read must be left out.
    pub fn set_collections(&self, s: &Session, id: &str, collections: &[String]) -> Result<(), Error> {
        let body = serde_json::json!({ "collectionIds": collections });
        match self.write(s, "PUT", &format!("/ciphers/{id}/collections_v2"), Some(body.clone())) {
            Err(Error::Server { status: 404 | 405, .. }) => self.write(s, "PUT", &format!("/ciphers/{id}/collections"), Some(body)).map(|_| ()),
            r => r.map(|_| ()),
        }
    }

    pub fn delete_attachment(&self, s: &Session, cipher_id: &str, attachment_id: &str) -> Result<(), Error> {
        self.write(s, "DELETE", &format!("/ciphers/{cipher_id}/attachment/{attachment_id}"), None).map(|_| ())
    }

    // ----- Send -----

    pub fn list_sends(&self, s: &Session) -> Result<Vec<Value>, Error> {
        Ok(self.write(s, "GET", "/sends", None)?.get("data").and_then(Value::as_array).cloned().unwrap_or_default())
    }

    pub fn get_send(&self, s: &Session, id: &str) -> Result<Value, Error> {
        self.write(s, "GET", &format!("/sends/{id}"), None)
    }

    /// Creates a text Send or changes an existing one (see `send::request`).
    pub fn save_send(&self, s: &Session, id: Option<&str>, body: Value) -> Result<Value, Error> {
        match id {
            Some(id) => self.write(s, "PUT", &format!("/sends/{id}"), Some(body)),
            None => self.write(s, "POST", "/sends", Some(body)),
        }
    }

    /// Creates a file Send and uploads the encrypted file; nothing is left behind when the upload fails.
    pub fn create_file_send(&self, s: &Session, body: Value, encrypted: &[u8]) -> Result<Value, Error> {
        let name = body.pointer("/file/fileName").and_then(Value::as_str).unwrap_or("file").to_string();
        let meta = self.write(s, "POST", "/sends/file/v2", Some(body))?;
        let raw = meta.get("sendResponse").cloned().unwrap_or(Value::Null);
        let (Some(id), Some(fid)) = (raw["id"].as_str(), raw.pointer("/file/id").and_then(Value::as_str)) else {
            return Err(Error::Crypto("the server did not reserve space for the file".into()));
        };
        let up = self.upload(s, &meta, &format!("/sends/{id}/file/{fid}"), &name, encrypted);
        if let Err(e) = up {
            let _ = self.delete_send(s, id);
            return Err(e);
        }
        Ok(raw)
    }

    pub fn delete_send(&self, s: &Session, id: &str) -> Result<(), Error> {
        self.write(s, "DELETE", &format!("/sends/{id}"), None).map(|_| ())
    }

    pub fn remove_send_password(&self, s: &Session, id: &str) -> Result<Value, Error> {
        self.write(s, "PUT", &format!("/sends/{id}/remove-password"), None)
    }

    // ----- emergency access as trusted contact (view only) -----

    pub fn emergency_grants(&self, s: &Session) -> Result<Vec<Value>, Error> {
        Ok(self.write(s, "GET", "/emergency-access/granted", None)?.get("data").and_then(Value::as_array).cloned().unwrap_or_default())
    }

    pub fn emergency_initiate(&self, s: &Session, id: &str) -> Result<(), Error> {
        self.write(s, "POST", &format!("/emergency-access/{id}/initiate"), None).map(|_| ())
    }

    /// As the person who granted the access: allow it now instead of after the waiting time.
    pub fn emergency_approve(&self, s: &Session, id: &str) -> Result<(), Error> {
        self.write(s, "POST", &format!("/emergency-access/{id}/approve"), None).map(|_| ())
    }

    pub fn emergency_view(&self, s: &Session, id: &str) -> Result<Value, Error> {
        self.write(s, "POST", &format!("/emergency-access/{id}/view"), None)
    }

    /// Puts an encrypted file where the server asked for it: `fileUploadType` 0 = the server itself (multipart),
    /// 1 = a signed Azure Blob address (bitwarden.com and .eu).
    fn upload(&self, s: &Session, meta: &Value, path: &str, enc_name: &str, data: &[u8]) -> Result<(), Error> {
        match meta.get("fileUploadType").and_then(Value::as_u64).unwrap_or(0) {
            0 => {
                let boundary = format!("----OmniVault{}", random_device_id());
                let mut body = Vec::with_capacity(data.len() + 512);
                body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"data\"; filename=\"{enc_name}\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
                body.extend_from_slice(data);
                body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
                let req = self.agent.post(&format!("{}{path}", self.endpoints.api)).timeout(Duration::from_secs(600)).set("Content-Type", &format!("multipart/form-data; boundary={boundary}"));
                self.send(s, req, Body::Bytes(&body)).map(|_| ())
            }
            1 => {
                let url = meta.get("url").and_then(Value::as_str).filter(|u| u.starts_with("https://")).ok_or_else(|| Error::Crypto("no upload address".into()))?;
                let version = url.split(['?', '&']).find_map(|p| p.strip_prefix("sv=")).unwrap_or("2020-04-08").to_string();
                let r = self.agent.put(url).timeout(Duration::from_secs(600)).set("x-ms-version", &version).set("x-ms-blob-type", "BlockBlob").send_bytes(data);
                let (status, reply) = read(r)?;
                if (200..300).contains(&status) { Ok(()) } else { Err(server_error(status, &reply)) }
            }
            t => Err(Error::Unsupported(format!("upload type {t}"))),
        }
    }

    /// Creates a cipher (see `Vault::build_new`); returns the server's copy.
    pub fn create_cipher(&self, s: &Session, cipher: Value) -> Result<Value, Error> {
        self.write(s, "POST", "/ciphers", Some(cipher))
    }

    /// Replaces a cipher (see `Vault::build_update`).
    pub fn update_cipher(&self, s: &Session, id: &str, cipher: Value) -> Result<Value, Error> {
        self.write(s, "PUT", &format!("/ciphers/{id}"), Some(cipher))
    }

    /// Moves a cipher to the trash (recoverable from the official apps).
    pub fn trash_cipher(&self, s: &Session, id: &str) -> Result<(), Error> {
        self.write(s, "PUT", &format!("/ciphers/{id}/delete"), None).map(|_| ())
    }

    /// Brings a cipher back from the trash.
    pub fn restore_cipher(&self, s: &Session, id: &str) -> Result<(), Error> {
        self.write(s, "PUT", &format!("/ciphers/{id}/restore"), None).map(|_| ())
    }

    /// Deletes a cipher for good.
    pub fn delete_cipher(&self, s: &Session, id: &str) -> Result<(), Error> {
        self.write(s, "DELETE", &format!("/ciphers/{id}"), None).map(|_| ())
    }

    pub fn create_folder(&self, s: &Session, encrypted_name: &str) -> Result<String, Error> {
        let r = self.write(s, "POST", "/folders", Some(serde_json::json!({ "name": encrypted_name })))?;
        r.get("id").and_then(Value::as_str).map(String::from).ok_or_else(|| Error::Crypto("no folder id".into()))
    }

    pub fn rename_folder(&self, s: &Session, id: &str, encrypted_name: &str) -> Result<(), Error> {
        self.write(s, "PUT", &format!("/folders/{id}"), Some(serde_json::json!({ "name": encrypted_name }))).map(|_| ())
    }

    /// Deletes a folder; its items stay in the vault without a folder.
    pub fn delete_folder(&self, s: &Session, id: &str) -> Result<(), Error> {
        self.write(s, "DELETE", &format!("/folders/{id}"), None).map(|_| ())
    }

    /// Downloads an attachment as stored (encrypted). At most 100 MB.
    pub fn download_attachment(&self, s: &Session, cipher_id: &str, attachment_id: &str) -> Result<Vec<u8>, Error> {
        use std::io::Read;
        let info = self.write(s, "GET", &format!("/ciphers/{cipher_id}/attachment/{attachment_id}"), None)?;
        let url = info.get("url").and_then(Value::as_str).ok_or_else(|| Error::Crypto("no download address".into()))?;
        let resp = self.agent.get(url).call().map_err(|e| Error::Network(e.to_string()))?;
        let mut out = Vec::new();
        resp.into_reader().take(100 * 1024 * 1024).read_to_end(&mut out).map_err(|e| Error::Network(e.to_string()))?;
        Ok(out)
    }

    /// Uploads an encrypted attachment (see `Vault::encrypt_attachment`).
    pub fn upload_attachment(&self, s: &Session, cipher_id: &str, enc_name: &str, enc_key: &str, data: &[u8]) -> Result<(), Error> {
        let meta = serde_json::json!({ "key": enc_key, "fileName": enc_name, "fileSize": data.len(), "adminRequest": false });
        let r = self.write(s, "POST", &format!("/ciphers/{cipher_id}/attachment/v2"), Some(meta))?;
        let aid = r.get("attachmentId").and_then(Value::as_str).ok_or_else(|| Error::Crypto("no attachment id".into()))?;
        let up = self.upload(s, &r, &format!("/ciphers/{cipher_id}/attachment/{aid}"), enc_name, data);
        if up.is_err() {
            let _ = self.delete_attachment(s, cipher_id, aid); // no empty entry stays behind
        }
        up
    }
}
