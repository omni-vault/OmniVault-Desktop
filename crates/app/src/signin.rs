//! The steps of a Bitwarden sign-in that need another place than the form: Duo's page in a window of its own, a security
//! key, and the organization's sign-in in the user's browser.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};

use omnivault_bitwarden::{self as bw, signin};
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};

/// Longest wait for Duo or the browser.
const LIMIT: Duration = Duration::from_secs(300);
const WINDOW: &str = "signin";

/// What is left of an organization's sign-in that still needs the second factor or the right master password.
enum Kept {
    Code(signin::SsoCode),
    Tokens(bw::api::SsoTokens),
}

#[derive(Default)]
pub struct SignIn {
    stop: AtomicBool,
    /// With the account it belongs to and the time.
    kept: Mutex<Option<(String, Instant, Kept)>>,
}

impl SignIn {
    /// Drops what a half-finished sign-in kept, and stops waiting for it.
    pub fn forget(&self) {
        self.stop.store(true, Ordering::Relaxed);
        *self.kept.lock().unwrap() = None;
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    fn keep(&self, account: &str, k: Kept) {
        *self.kept.lock().unwrap() = Some((account.into(), Instant::now(), k));
    }
}

/// Stops waiting for Duo, the security key or the browser.
#[tauri::command]
pub fn unlock_cancel(state: tauri::State<'_, SignIn>) {
    state.stop.store(true, Ordering::Relaxed);
}

pub struct Steps<'a> {
    pub app: &'a AppHandle,
    pub client: &'a bw::Client,
    pub account: &'a str,
    /// Identifier of the organization for its sign-in, otherwise the master password signs in.
    pub organization: Option<&'a str>,
    pub browser_text: &'a str,
}

impl Steps<'_> {
    /// Blocks until the user is done; call from a worker thread. `provider` without `extra` names the second factor
    /// that is asked for here.
    pub fn run(&self, c: &bw::api::Credentials, provider: Option<u8>, extra: Option<bw::Extra>) -> Result<bw::Session, bw::Error> {
        let state = self.app.state::<SignIn>();
        state.stop.store(false, Ordering::Relaxed);
        let Some(organization) = self.organization else {
            return self.with_factor(provider, extra, |x| self.client.sign_in(c, x));
        };
        let kept = state.kept.lock().unwrap().take().filter(|(a, at, _)| a == self.account && at.elapsed() < LIMIT).map(|k| k.2);
        let tokens = match kept {
            Some(Kept::Tokens(t)) => t,
            kept => {
                let code = match kept {
                    Some(Kept::Code(code)) if provider.is_some() => code,
                    _ => {
                        let sso = signin::Sso::start(self.client, organization)?;
                        crate::misc::open_url(sso.url.clone()).map_err(bw::Error::SignIn)?;
                        let code = sso.wait(self.browser_text, LIMIT, || state.stopped())?;
                        crate::show_main(self.app);
                        code
                    }
                };
                match self.with_factor(provider, extra, |x| self.client.sso_grant(&code, x)) {
                    Ok(t) => t,
                    Err(e) => {
                        state.keep(self.account, Kept::Code(code)); // stays valid while a second factor is outstanding
                        return Err(e);
                    }
                }
            }
        };
        let r = self.client.sso_session(&tokens, c);
        if matches!(r, Err(bw::Error::BadPassword)) {
            state.keep(self.account, Kept::Tokens(tokens));
        }
        r
    }

    fn with_factor<T>(&self, provider: Option<u8>, extra: Option<bw::Extra>, grant: impl Fn(Option<bw::Extra>) -> Result<T, bw::Error>) -> Result<T, bw::Error> {
        let Some(p) = provider.filter(|p| matches!(p, 2 | 6 | 7)) else { return grant(extra) };
        // the server's request for Duo or the key comes with its refusal
        let request = match grant(None) {
            Err(bw::Error::TwoFactor(f)) => f.data[p.to_string()].clone(),
            other => return other,
        };
        let token = if p == 7 {
            let request = signin::KeyRequest::new(self.client, &request)?;
            let state = self.app.state::<SignIn>();
            request.token(&crate::security_key::sign(self.app, &request, &|| state.stopped())?).into()
        } else {
            self.duo(signin::Duo::new(self.client, &request)?)?
        };
        grant(Some(bw::Extra::TwoFactor(p, &token)))
    }

    /// Duo's page in a window without access to the app and without stored cookies.
    fn duo(&self, duo: signin::Duo) -> Result<zeroize::Zeroizing<String>, bw::Error> {
        let failed = |e: tauri::Error| bw::Error::SignIn(e.to_string());
        if let Some(old) = self.app.get_webview_window(WINDOW) {
            old.destroy().map_err(failed)?;
        }
        let (tx, rx) = mpsc::channel();
        let page = duo.url.clone();
        let window = WebviewWindowBuilder::new(self.app, WINDOW, WebviewUrl::External(page.clone()))
            .title("OmniVault – Duo")
            .inner_size(480.0, 700.0)
            .center()
            .incognito(true)
            .on_navigation(move |at| match duo.answer(at) {
                Some(answer) => {
                    let _ = tx.send(answer);
                    false // the page of the web vault is not needed
                }
                // http only where the server itself named it (local test servers)
                None => at.scheme() == "https" || at.scheme() == "about" || at.origin() == page.origin(),
            })
            .build()
            .map_err(failed)?;
        let (state, end) = (self.app.state::<SignIn>(), Instant::now() + LIMIT);
        let answer = loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(a) => break a,
                Err(_) if state.stopped() || self.app.get_webview_window(WINDOW).is_none() => break Err(bw::Error::Cancelled),
                Err(_) if Instant::now() > end => break Err(bw::Error::SignIn("No answer from Duo. Please try again.".into())),
                Err(_) => {}
            }
        };
        let _ = window.destroy();
        answer
    }
}
