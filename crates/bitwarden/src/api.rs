//! HTTP layer for the Bitwarden client API (identity and api endpoints).

use crate::crypto::{self, KdfConfig, SymKey};
use crate::Error;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::Value;
use std::time::Duration;
use zeroize::Zeroizing;

const CLIENT_ID: &str = "desktop";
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
}

impl Endpoints {
    /// `bitwarden.com`, `bitwarden.eu` or the address of a self-hosted server.
    pub fn for_server(server: &str) -> Endpoints {
        let s = server.trim().trim_end_matches('/');
        match s {
            "" | "bitwarden.com" | "https://vault.bitwarden.com" => Endpoints { api: "https://api.bitwarden.com".into(), identity: "https://identity.bitwarden.com".into() },
            "bitwarden.eu" | "https://vault.bitwarden.eu" => Endpoints { api: "https://api.bitwarden.eu".into(), identity: "https://identity.bitwarden.eu".into() },
            _ => {
                let base = if s.starts_with("http://") || s.starts_with("https://") { s.to_string() } else { format!("https://{s}") };
                Endpoints { api: format!("{base}/api"), identity: format!("{base}/identity") }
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
    let message = ["errorDescription", "error_description", "message", "error"]
        .iter()
        .find_map(|k| body.get(*k).and_then(Value::as_str))
        .map(String::from)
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

pub struct Client {
    pub endpoints: Endpoints,
    pub device_id: String,
    agent: ureq::Agent,
}

/// Everything a logged-in client needs; secrets are zeroized on drop.
pub struct Session {
    pub access_token: Zeroizing<String>,
    pub user_key: SymKey,
    pub email: String,
    pub kdf: KdfConfig,
    /// The user key as the server stores it (encrypted under the master key); kept for the offline cache.
    pub protected_key: String,
}

impl Client {
    pub fn new(server: &str) -> Client {
        Client { endpoints: Endpoints::for_server(server), device_id: random_device_id(), agent: agent() }
    }

    fn headers(&self, req: ureq::Request) -> ureq::Request {
        req.set("Bitwarden-Client-Name", CLIENT_ID).set("Bitwarden-Client-Version", CLIENT_VERSION).set("Device-Type", DEVICE_TYPE)
    }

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
        let n = |k: &str| b.get(k).and_then(Value::as_u64).map(|x| x as u32);
        match b.get("kdf").and_then(Value::as_u64) {
            Some(0) | None => Ok(KdfConfig::Pbkdf2 { iterations: n("kdfIterations").unwrap_or(600_000) }),
            Some(1) => Ok(KdfConfig::Argon2id {
                iterations: n("kdfIterations").unwrap_or(3),
                memory_mib: n("kdfMemory").unwrap_or(64),
                parallelism: n("kdfParallelism").unwrap_or(4),
            }),
            Some(k) => Err(Error::Unsupported(format!("KDF type {k}"))),
        }
    }

    /// Master-password login. Accounts with a second factor return `Error::TwoFactor`; call `login_with` then.
    pub fn login(&self, email: &str, password: &str) -> Result<Session, Error> {
        self.login_with(email, password, None)
    }

    /// Asks the server to e-mail a login code (second-factor provider 1).
    pub fn request_email_code(&self, email: &str, password: &str) -> Result<(), Error> {
        let kdf = self.prelogin(email)?;
        let master_key = crypto::derive_master_key(password, email, &kdf)?;
        let hash = crypto::master_password_hash(&master_key, password);
        let body = serde_json::json!({ "email": email, "masterPasswordHash": hash });
        let (status, resp) = read(self.headers(self.agent.post(&format!("{}/two-factor/send-email-login", self.endpoints.api))).send_json(body))?;
        if (200..300).contains(&status) { Ok(()) } else { Err(server_error(status, &resp)) }
    }

    /// Login with an optional second factor `(provider, token)`: provider 0 = authenticator app, 1 = e-mail code.
    pub fn login_with(&self, email: &str, password: &str, second: Option<(u8, &str)>) -> Result<Session, Error> {
        let kdf = self.prelogin(email)?;
        let master_key = crypto::derive_master_key(password, email, &kdf)?;
        let hash = crypto::master_password_hash(&master_key, password);
        let provider = second.map(|(p, _)| p.to_string());
        let mut form = vec![
            ("grant_type", "password"),
            ("username", email),
            ("password", hash.as_str()),
            ("scope", "api offline_access"),
            ("client_id", CLIENT_ID),
            ("deviceType", DEVICE_TYPE),
            ("deviceIdentifier", self.device_id.as_str()),
            ("deviceName", "OmniVault Desktop"),
        ];
        if let (Some((_, token)), Some(p)) = (second, provider.as_deref()) {
            form.push(("twoFactorToken", token));
            form.push(("twoFactorProvider", p));
            form.push(("twoFactorRemember", "0"));
        }
        let req = self.headers(self.agent.post(&format!("{}/connect/token", self.endpoints.identity))).set("Auth-Email", &URL_SAFE_NO_PAD.encode(email));
        let (status, body) = read(req.send_form(&form))?;
        if second.is_some() && !(200..300).contains(&status) && (body.get("twoFactorProviders").is_some() || body.get("twoFactorProviders2").is_some()) {
            return Err(Error::Server { status, message: "second factor rejected".into() });
        }
        if !(200..300).contains(&status) {
            if let Some(p) = body.get("twoFactorProviders2").or_else(|| body.get("twoFactorProviders")) {
                let ids = match p {
                    Value::Array(a) => a.iter().map(|x| x.to_string().trim_matches('"').to_string()).collect(),
                    Value::Object(o) => o.keys().cloned().collect(),
                    _ => vec![],
                };
                return Err(Error::TwoFactor(ids));
            }
            return Err(server_error(status, &body));
        }
        let access = body.get("access_token").and_then(Value::as_str).ok_or_else(|| Error::Crypto("no access token".into()))?;
        let protected = body
            .get("key")
            .and_then(Value::as_str)
            .or_else(|| body.pointer("/userDecryptionOptions/masterPasswordUnlock/masterKeyEncryptedUserKey").and_then(Value::as_str))
            .ok_or_else(|| Error::Unsupported("login response without a master-password key (SSO or trusted device account)".into()))?;
        let user_key = crypto::decrypt_user_key(protected, &master_key)?;
        Ok(Session { access_token: Zeroizing::new(access.to_string()), user_key, email: email.to_string(), kdf, protected_key: protected.to_string() })
    }

    pub fn sync(&self, s: &Session) -> Result<Value, Error> {
        let req = self.headers(self.agent.get(&format!("{}/sync?excludeDomains=true", self.endpoints.api))).set("Authorization", &format!("Bearer {}", s.access_token.as_str()));
        let (status, body) = read(req.call())?;
        if !(200..300).contains(&status) {
            return Err(server_error(status, &body));
        }
        Ok(body)
    }

    fn write(&self, s: &Session, method: &str, path: &str, body: Option<Value>) -> Result<Value, Error> {
        let url = format!("{}{}", self.endpoints.api, path);
        let req = self.headers(self.agent.request(method, &url)).set("Authorization", &format!("Bearer {}", s.access_token.as_str()));
        let (status, resp) = read(match body { Some(b) => req.send_json(b), None => req.call() })?;
        if (200..300).contains(&status) { Ok(resp) } else { Err(server_error(status, &resp)) }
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
        let url = match r.get("url").and_then(Value::as_str) {
            Some(u) if u.starts_with("http") => u.to_string(),
            Some(u) => format!("{}{}", self.endpoints.api, u),
            None => format!("{}/ciphers/{cipher_id}/attachment/{aid}", self.endpoints.api),
        };
        let boundary = "----OmniVaultBoundary7d1f3a";
        let mut body = Vec::new();
        body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"data\"; filename=\"{enc_name}\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
        body.extend_from_slice(data);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let ct = format!("multipart/form-data; boundary={boundary}");
        let req = self.headers(self.agent.post(&url)).set("Authorization", &format!("Bearer {}", s.access_token.as_str())).set("Content-Type", &ct);
        let (status, resp) = read(req.send_bytes(&body))?;
        if (200..300).contains(&status) { Ok(()) } else { Err(server_error(status, &resp)) }
    }
}
