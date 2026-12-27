//! Sign-in steps outside the app's own form: Duo's page, a security key (WebAuthn) and the organization's sign-in
//! (SSO). The protocol was read from the public sources of the servers; the flows mirror the browser extension.

use crate::api::{code_challenge, random_text, Client};
use crate::Error;
use base64::{engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}, Engine};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};
use url::Url;
use zeroize::Zeroizing;

fn server(message: &str) -> Error {
    Error::SignIn(message.into())
}

fn query(u: &Url, key: &str) -> Option<String> {
    u.query_pairs().find(|(k, _)| k == key).map(|(_, v)| v.into_owned())
}

fn is_loopback(u: &Url) -> bool {
    matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

// ----- Duo -----

/// Duo's page for one sign-in. The server fixes where Duo sends the browser afterwards: a page of its web vault. The
/// app only waits for that address and reads the answer from it.
#[derive(Clone, Debug)]
pub struct Duo {
    pub url: Url,
    back: Url,
    state: Option<String>,
}

impl Duo {
    /// `data` is the server's entry for Duo in `TwoFactorProviders2`.
    pub fn new(client: &Client, data: &Value) -> Result<Duo, Error> {
        let url = data["authUrl"].as_str().and_then(|u| Url::parse(u).ok()).filter(|u| u.scheme() == "https" || (u.scheme() == "http" && is_loopback(u)))
            .ok_or_else(|| server("The server sent no address for Duo. Is Duo set up correctly for this account?"))?;
        // the signed request names the return address and the state
        let claims: Value = query(&url, "request").and_then(|jwt| URL_SAFE_NO_PAD.decode(jwt.split('.').nth(1)?.trim_end_matches('=')).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
        const PAGE: &str = "/duo-redirect-connector.html";
        let named = claims["redirect_uri"].as_str().and_then(|u| Url::parse(u).ok()).filter(|u| u.path().ends_with(PAGE));
        let back = match named {
            Some(u) => u,
            None => Url::parse(&format!("{}{PAGE}", client.endpoints.vault)).map_err(|_| server("invalid server address"))?,
        };
        Ok(Duo { url, back, state: claims["state"].as_str().map(String::from) })
    }

    /// The token for the server once the window reaches the return address, `None` for every other address.
    pub fn answer(&self, at: &Url) -> Option<Result<Zeroizing<String>, Error>> {
        if at.origin() != self.back.origin() || at.path() != self.back.path() {
            return None;
        }
        if let Some(e) = query(at, "error") {
            return Some(Err(Error::SignIn(query(at, "error_description").unwrap_or(e))));
        }
        let state = query(at, "state").unwrap_or_default();
        Some(match query(at, "code").or_else(|| query(at, "duo_code")) {
            Some(code) if self.state.as_ref().map_or(true, |s| *s == state) => Ok(Zeroizing::new(format!("{code}|{state}"))),
            _ => Err(server("The answer does not belong to this sign-in. Please try again.")),
        })
    }
}

// ----- security key -----

/// What the server wants signed, reduced to what an authenticator needs.
#[derive(Clone, Debug)]
pub struct KeyRequest {
    pub rp_id: String,
    pub allowed: Vec<Vec<u8>>,
    /// `required`, `preferred` or `discouraged`.
    pub verification: String,
    pub timeout: Duration,
    /// For keys registered with the older U2F.
    pub app_id: Option<String>,
    /// The server accepts signatures made for the origin of its web vault only.
    pub origin: String,
    /// clientDataJSON; the authenticator signs its SHA-256.
    pub client_data: Vec<u8>,
}

pub struct KeyAnswer {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Option<Vec<u8>>,
    pub app_id_used: bool,
}

impl KeyRequest {
    /// `data` is the server's entry for WebAuthn in `TwoFactorProviders2`.
    pub fn new(client: &Client, data: &Value) -> Result<KeyRequest, Error> {
        let missing = || server("The server sent no request for the security key.");
        let vault = Url::parse(&client.endpoints.vault).map_err(|_| server("invalid server address"))?;
        let host = vault.host_str().unwrap_or_default().to_string();
        let challenge = data["challenge"].as_str().ok_or_else(missing)?;
        let rp_id = data["rpId"].as_str().filter(|r| !r.is_empty()).unwrap_or(&host).to_string();
        // a browser would refuse this too: no server may ask for a signature that is valid elsewhere
        if host != rp_id && !(host.ends_with(&format!(".{rp_id}")) && rp_id.contains('.')) {
            return Err(Error::SignIn(format!("The server asks for a security key of {rp_id}, but this account uses {host}")));
        }
        if vault.scheme() != "https" && !is_loopback(&vault) {
            return Err(server("Security keys need a server address with https"));
        }
        let b64 = |s: &str| URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).or_else(|_| STANDARD.decode(s)).ok();
        let allowed: Vec<Vec<u8>> = data["allowCredentials"].as_array().ok_or_else(missing)?.iter().filter_map(|c| b64(c["id"].as_str()?)).collect();
        if allowed.is_empty() {
            return Err(missing());
        }
        let origin = vault.origin().ascii_serialization();
        let challenge = URL_SAFE_NO_PAD.encode(b64(challenge).ok_or_else(missing)?);
        let client_data = omnivault_passkey::client_data_json(&omnivault_passkey::ClientData { kind: "webauthn.get", challenge: &challenge, origin: &origin, cross_origin: false, top_origin: None });
        let app_id = data.pointer("/extensions/appid").and_then(Value::as_str).and_then(|a| Url::parse(a).ok()).filter(|a| a.origin() == vault.origin() && a.scheme() == "https").map(String::from);
        Ok(KeyRequest {
            rp_id, allowed, app_id, origin, client_data,
            verification: data["userVerification"].as_str().filter(|v| matches!(*v, "required" | "preferred")).unwrap_or("discouraged").into(),
            timeout: Duration::from_millis(data["timeout"].as_u64().unwrap_or(60_000).clamp(15_000, 300_000)),
        })
    }

    /// The token for the server.
    pub fn token(&self, a: &KeyAnswer) -> String {
        let e = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
        let mut response = json!({ "authenticatorData": e(&a.authenticator_data), "clientDataJson": e(&self.client_data), "signature": e(&a.signature) });
        if let Some(u) = &a.user_handle {
            response["userHandle"] = json!(e(u));
        }
        let extensions = if self.app_id.is_some() { json!({ "appid": a.app_id_used }) } else { json!({}) };
        json!({ "id": e(&a.credential_id), "rawId": e(&a.credential_id), "type": "public-key", "extensions": extensions, "response": response }).to_string()
    }
}

// ----- SSO -----

/// Ports the servers accept as return address of desktop apps.
const PORTS: std::ops::RangeInclusive<u16> = 8065..=8070;

/// The organization's sign-in in the user's browser (OAuth code flow with PKCE); the answer arrives at a local port.
pub struct Sso {
    /// To be opened in the browser.
    pub url: String,
    listeners: Vec<TcpListener>,
    state: String,
    verifier: Zeroizing<String>,
    redirect: String,
}

/// The confirmed sign-in, exchanged for tokens by `Client::login_sso`. While a second factor is outstanding the
/// servers accept the same code again.
#[derive(Clone)]
pub struct SsoCode {
    pub(crate) code: Zeroizing<String>,
    pub(crate) verifier: Zeroizing<String>,
    pub(crate) redirect: String,
}

impl Sso {
    pub fn start(client: &Client, identifier: &str) -> Result<Sso, Error> {
        let token = client.sso_prevalidate(identifier)?;
        let (port, listeners) = PORTS.into_iter().find_map(|p| {
            // browsers try both addresses for "localhost"; both must be ours
            let v4 = TcpListener::bind(("127.0.0.1", p)).ok()?;
            let v6 = match TcpListener::bind(("::1", p)) {
                Ok(l) => Some(l),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => return None,
                Err(_) => None, // no IPv6
            };
            Some((p, std::iter::once(v4).chain(v6).collect::<Vec<_>>()))
        }).ok_or_else(|| server("The local ports for the answer of the browser (8065 to 8070) are in use"))?;
        for l in &listeners {
            l.set_nonblocking(true).map_err(|e| Error::SignIn(e.to_string()))?;
        }
        let (state, verifier, redirect) = (random_text(24), Zeroizing::new(random_text(32)), format!("http://localhost:{port}"));
        let mut url = Url::parse(&format!("{}/connect/authorize", client.endpoints.identity)).map_err(|_| server("invalid server address"))?;
        url.query_pairs_mut().extend_pairs([
            ("client_id", crate::api::CLIENT_ID), ("redirect_uri", &redirect), ("response_type", "code"), ("scope", "api offline_access"), ("state", &state),
            ("code_challenge", &code_challenge(&verifier)), ("code_challenge_method", "S256"), ("response_mode", "query"), ("domain_hint", identifier),
        ]);
        if let Some(t) = token {
            url.query_pairs_mut().append_pair("ssoToken", &t);
        }
        Ok(Sso { url: url.into(), listeners, state, verifier, redirect })
    }

    /// Waits for the browser. `text` is shown there afterwards; `cancelled` is asked several times a second.
    pub fn wait(self, text: &str, limit: Duration, cancelled: impl Fn() -> bool) -> Result<SsoCode, Error> {
        let end = Instant::now() + limit;
        while Instant::now() < end {
            if cancelled() {
                return Err(Error::Cancelled);
            }
            let Some(mut stream) = self.listeners.iter().find_map(|l| l.accept().ok()).map(|x| x.0) else {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            };
            let Some(at) = request_url(&mut stream, &self.redirect) else {
                reply(&mut stream, "404 Not Found", "");
                continue;
            };
            // other programs on this computer can reach the port as well: only the answer with our state counts
            if at.path() != "/" || query(&at, "state").as_deref() != Some(&self.state) {
                reply(&mut stream, "404 Not Found", "");
                continue;
            }
            let error = query(&at, "error").map(|e| query(&at, "error_description").unwrap_or(e));
            reply(&mut stream, "200 OK", error.as_deref().unwrap_or(text));
            return match (error, query(&at, "code")) {
                (None, Some(code)) => Ok(SsoCode { code: Zeroizing::new(code), verifier: self.verifier.clone(), redirect: self.redirect.clone() }),
                (Some(e), _) => Err(Error::SignIn(e)),
                _ => Err(server("The answer does not belong to this sign-in. Please try again.")),
            };
        }
        Err(server("No answer from the browser. Please try again."))
    }
}

/// Address of a GET request, read up to the end of its headers.
fn request_url(stream: &mut TcpStream, base: &str) -> Option<Url> {
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    let (mut head, mut buf, end) = (Vec::new(), [0u8; 2048], Instant::now() + Duration::from_secs(5));
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut buf).ok().filter(|n| *n > 0)?;
        head.extend_from_slice(&buf[..n]);
        if head.len() > 32 * 1024 || Instant::now() > end {
            return None;
        }
    }
    let line = String::from_utf8_lossy(&head).lines().next()?.to_string();
    let target = line.strip_prefix("GET ")?.split(' ').next()?.to_string();
    if target.starts_with('/') { Url::parse(&format!("{base}{target}")).ok() } else { None }
}

fn reply(stream: &mut TcpStream, status: &str, text: &str) {
    let text = text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let page = format!("<!doctype html><meta charset=\"utf-8\"><title>OmniVault</title><body style=\"font:18px system-ui,sans-serif;margin:20vh auto;max-width:30em;padding:0 1em;text-align:center\"><h1>OmniVault</h1><p>{text}</p>");
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\nConnection: close\r\n\r\n{page}", page.len());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> Client {
        Client::new("https://vault.example.org")
    }

    fn duo(claims: Value) -> Duo {
        let request = format!("x.{}.y", URL_SAFE_NO_PAD.encode(claims.to_string()));
        Duo::new(&client(), &json!({ "authUrl": format!("https://api-1.duosecurity.com/oauth/v1/authorize?request={request}") })).unwrap()
    }

    fn at(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn duo_answer_only_from_the_return_page_with_its_state() {
        let d = duo(json!({ "state": "S1", "redirect_uri": "https://vault.example.org/duo-redirect-connector.html?client=desktop" }));
        assert!(d.answer(&d.url).is_none());
        assert!(d.answer(&at("https://vault.example.org/other.html?code=c&state=S1")).is_none());
        assert!(d.answer(&at("https://evil.example/duo-redirect-connector.html?code=c&state=S1")).is_none());
        let back = "https://vault.example.org/duo-redirect-connector.html?client=desktop";
        assert_eq!(d.answer(&at(&format!("{back}&code=c&state=S1"))).unwrap().unwrap().as_str(), "c|S1");
        assert_eq!(d.answer(&at(&format!("{back}&duo_code=c&state=S1"))).unwrap().unwrap().as_str(), "c|S1");
        assert!(d.answer(&at(&format!("{back}&code=c&state=S2"))).unwrap().is_err());
        assert!(d.answer(&at(&format!("{back}&error=denied"))).unwrap().is_err());
        assert!(Duo::new(&client(), &json!({ "authUrl": "http://duo.example/x" })).is_err());
        assert!(Duo::new(&client(), &Value::Null).is_err());
    }

    #[test]
    fn key_request_is_bound_to_the_server() {
        let ok = json!({ "challenge": "AAEC", "rpId": "example.org", "allowCredentials": [{ "id": "AQID" }], "extensions": { "appid": "https://vault.example.org/app-id.json" } });
        let r = KeyRequest::new(&client(), &ok).unwrap();
        assert_eq!(String::from_utf8(r.client_data.clone()).unwrap(), r#"{"type":"webauthn.get","challenge":"AAEC","origin":"https://vault.example.org","crossOrigin":false}"#);
        assert_eq!((r.allowed, r.app_id.as_deref()), (vec![vec![1, 2, 3]], Some("https://vault.example.org/app-id.json")));
        for rp in ["other.org", "org", "ample.org", "a.vault.example.org"] {
            let mut bad = ok.clone();
            bad["rpId"] = json!(rp);
            assert!(KeyRequest::new(&client(), &bad).is_err(), "{rp}");
        }
        let mut foreign = ok.clone();
        foreign["extensions"]["appid"] = json!("https://elsewhere.example/app-id.json");
        assert!(KeyRequest::new(&client(), &foreign).unwrap().app_id.is_none());
        assert!(KeyRequest::new(&Client::new("http://vault.example.org"), &ok).is_err());
    }
}
