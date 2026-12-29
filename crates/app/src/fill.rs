//! Logins for a connected browser: the extension names the page, the user picks and confirms the item in a window of
//! OmniVault. The extension may be under somebody else's control, so it learns nothing before that: not whether there is
//! an item, and not why it got none.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::browsers::Id;
use crate::site::{Fit, Page};
use crate::state::{saved_accounts_list, unlocked, SharedVault, Target, Unlocked, Vault};

/// How long a question stays on the screen.
const LIMIT: Duration = Duration::from_secs(120);
/// How long the user has to unlock OmniVault or to sign in to an account for it. After that the question gets its own time.
const SIGN_IN: Duration = Duration::from_secs(600);
/// The first moment in which a confirmation counts: nobody can read the window faster, but somebody may be typing.
const SETTLE: Duration = Duration::from_millis(500);
/// After so many refusals in a row a browser has to wait.
const REFUSALS: u32 = 2;
/// So many questions within a `PAUSE` without a confirmation have the same effect.
const FLOOD: usize = 8;
const PAUSE: Duration = Duration::from_secs(60);
const SHOWN: usize = 50;

pub struct Login {
    pub username: Zeroizing<String>,
    pub password: Zeroizing<String>,
}

/// What the core does for a question.
pub enum Step {
    /// The window for the confirmation.
    Confirm,
    /// The main window, because OmniVault is locked.
    Unlock,
    /// Closes the confirmation.
    Close,
}

struct Question {
    no: u64,
    browser: Id,
    name: String,
    page: Page,
    /// The frame with the login form when it belongs to another origin than the page.
    frame: Option<Page>,
    since: Instant,
    shown: Option<Instant>,
    asked_to_unlock: bool,
    /// While the user signs in to a locked account in the main window: the accounts that were open before.
    signing_in: Option<Vec<String>>,
    answer: Option<Option<Login>>,
}

#[derive(Default)]
struct Manners {
    refusals: u32,
    questions: Vec<Instant>,
    blocked: Option<Instant>,
}

#[derive(Default)]
struct State {
    last: u64,
    question: Option<Question>,
    manners: HashMap<Id, Manners>,
    /// Confirmed since unlocking: (browser, item, origin) → hash of what the browser got.
    granted: HashMap<(Id, String, String), [u8; 32]>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn with<T>(f: impl FnOnce(&mut State) -> T) -> T {
    let mut g: MutexGuard<'_, Option<State>> = STATE.lock().unwrap_or_else(|p| p.into_inner());
    f(g.get_or_insert_with(State::default))
}

impl Question {
    /// The address that gets the login.
    fn target(&self) -> &Page {
        self.frame.as_ref().unwrap_or(&self.page)
    }

    /// A form of another site inside the page never counts as fitting: the user sees only the page around it.
    fn is_foreign_frame(&self) -> bool {
        self.frame.as_ref().is_some_and(|f| !f.same_site(&self.page))
    }

    /// Whether the window offers to store the address of the page in the item. After that there is no warning any more,
    /// so never for a form of another site, and for an item of another address only over https.
    fn can_bind(&self, s: &omnivault_providers::Summary) -> bool {
        !self.is_foreign_frame() && match self.fit(s) {
            Fit::Fits => false,
            Fit::Unknown => true,
            Fit::Other => self.target().url.scheme() == "https",
        }
    }

    fn fit(&self, s: &omnivault_providers::Summary) -> Fit {
        match self.target().fit(s) {
            Fit::Fits if self.is_foreign_frame() => Fit::Other,
            f => f,
        }
    }
}

fn hash(l: &Login) -> [u8; 32] {
    Sha256::new().chain_update((l.username.len() as u64).to_le_bytes()).chain_update(l.username.as_bytes()).chain_update(l.password.as_bytes()).finalize().into()
}

fn login(u: &Unlocked, id: &str) -> Result<Login, String> {
    let get = |path: &str| match u.secret(id, path) {
        Err(e) if e == "not set" => Ok(Zeroizing::new(String::new())),
        r => r,
    };
    Ok(Login { username: get("login.username")?, password: get("login.password")? })
}

/// The logins this browser may get at all.
fn candidates<'a>(open: &'a [Unlocked], accounts: &'a [String]) -> impl Iterator<Item = (&'a Unlocked, &'a omnivault_providers::Summary)> {
    open.iter().filter(|u| accounts.contains(&u.key)).flat_map(|u| u.summaries().filter(|s| s.kind == 1 && !s.deleted).map(move |s| (u, s)))
}

/// A new question. `Ok(Some)`: answered at once, because the user already confirmed this login for this address since
/// unlocking. `Ok(None)`: the user has to decide, see `look`. `Err`: refused without asking.
pub fn start(vault: &SharedVault, browser: Id, name: &str, req: &Value, accounts: &[String]) -> Result<(u64, Option<Login>), ()> {
    let page = req["url"].as_str().and_then(Page::parse).ok_or(())?;
    let frame = match &req["frame"] {
        Value::Null => None,
        f => Some(f.as_str().and_then(Page::parse).ok_or(())?).filter(|f| f.origin() != page.origin()),
    };
    let now = Instant::now();
    let no = with(|s| {
        if s.question.is_some() {
            return Err(());
        }
        let m = s.manners.entry(browser).or_default();
        if m.blocked.is_some_and(|t| t > now) {
            return Err(());
        }
        m.questions.retain(|t| now.duration_since(*t) < PAUSE);
        if m.questions.len() >= FLOOD {
            m.blocked = Some(now + PAUSE);
            return Err(());
        }
        s.last += 1;
        s.question = Some(Question { no: s.last, browser, name: name.into(), page, frame, since: now, shown: None, asked_to_unlock: false, signing_in: None, answer: None });
        Ok(s.last)
    })?;
    if req["choose"] != true {
        if let Vault::Open(open) = &*vault.lock().unwrap() {
            if let Some(l) = known(open, accounts) {
                with(|s| s.question = None);
                return Ok((no, Some(l)));
            }
        }
    }
    with(|s| s.manners.entry(browser).or_default().questions.push(now));
    Ok((no, None))
}

/// The login the browser already has, if it is the only one for the address and has not changed.
fn known(open: &[Unlocked], accounts: &[String]) -> Option<Login> {
    let (key, u, id) = with(|s| {
        let q = s.question.as_ref()?;
        let mut fitting = candidates(open, accounts).filter(|(_, s)| q.fit(s) == Fit::Fits);
        let (u, s) = fitting.next().filter(|(_, s)| !s.reprompt)?;
        let id = u.public_id(s);
        fitting.next().is_none().then(|| ((q.browser, id.clone(), q.target().origin()), u, id))
    })?;
    let had = with(|s| s.granted.get(&key).copied())?;
    login(u, &id).ok().filter(|l| hash(l) == had)
}

/// Looks after the question `no`: opens the right window and returns the answer once there is one.
pub fn look(vault: &SharedVault, no: u64, act: &dyn Fn(Step)) -> Option<Option<Login>> {
    let open: Option<Vec<String>> = match &*vault.lock().unwrap() {
        Vault::Open(l) => Some(l.iter().map(|u| u.key.clone()).collect()),
        _ => None,
    };
    let locked = open.is_none();
    let (step, answer) = with(|s| {
        let Some(q) = s.question.as_mut().filter(|q| q.no == no) else { return (None, Some(None)) };
        if q.signing_in.as_ref().is_some_and(|before| open.iter().flatten().any(|k| !before.contains(k))) {
            (q.signing_in, q.since) = (None, Instant::now());
        }
        let limit = if q.asked_to_unlock || q.signing_in.is_some() { SIGN_IN } else { LIMIT };
        if q.answer.is_some() || q.since.elapsed() > limit {
            let answer = q.answer.take().flatten();
            s.question = None;
            return (Some(Step::Close), Some(answer));
        }
        let step = if locked && !q.asked_to_unlock {
            q.asked_to_unlock = true;
            q.signing_in = None;
            q.since = Instant::now();
            q.shown = None;
            Some(Step::Unlock)
        } else if !locked && q.shown.is_none() && q.signing_in.is_none() {
            q.since = Instant::now();
            q.shown = Some(q.since);
            q.asked_to_unlock = false;
            Some(Step::Confirm)
        } else {
            None
        };
        (step, None)
    });
    if let Some(step) = step {
        act(step);
    }
    answer
}

/// The window makes room for signing in to an account of this browser that is still locked.
pub fn sign_in(vault: &SharedVault, no: u64, key: &str, allowed: impl Fn(&Id) -> Vec<String>) -> Result<(), String> {
    let gone = || "This request is no longer open".to_string();
    let browser = browser(no).ok_or_else(gone)?;
    if !allowed(&browser).iter().any(|k| k == key) {
        return Err("no such account".into());
    }
    let before = match &*vault.lock().unwrap() {
        Vault::Open(l) => l.iter().map(|u| u.key.clone()).filter(|k| k != key).collect(),
        _ => Vec::new(),
    };
    with(|s| {
        let q = s.question.as_mut().filter(|q| q.no == no && q.answer.is_none()).ok_or_else(gone)?;
        (q.signing_in, q.shown, q.since) = (Some(before), None, Instant::now());
        Ok(())
    })
}

/// The user gave up signing in: the question comes back.
pub fn back() {
    with(|s| {
        if let Some(q) = s.question.as_mut().filter(|q| q.signing_in.is_some()) {
            (q.signing_in, q.since) = (None, Instant::now());
        }
    });
}

/// The extension gave up, for example because its tab is gone.
pub fn cancel(no: u64, act: &dyn Fn(Step)) {
    if with(|s| s.question.take_if(|q| q.no == no).is_some()) {
        act(Step::Close);
    }
}

/// Locking ends every permission that was given until then. A question stays and asks for unlocking again.
pub fn forget() {
    with(|s| s.granted.clear());
}

pub fn forget_browser(id: &Id) {
    with(|s| {
        s.granted.retain(|k, _| &k.0 != id);
        s.manners.remove(id);
        if let Some(q) = s.question.as_mut().filter(|q| &q.browser == id) {
            q.answer = Some(None);
        }
    });
}

/// Addresses that got a login since unlocking, for the settings.
pub fn granted(id: &Id) -> Vec<String> {
    let mut l: Vec<String> = with(|s| s.granted.keys().filter(|k| &k.0 == id).map(|k| k.2.clone()).collect());
    l.sort();
    l.dedup();
    l
}

// ----- the window -----

fn place(p: &Page) -> Value {
    let (host, domain) = (p.host(), p.domain());
    // what people read as letters of their own alphabet can be another name; the technical form shows it
    json!({ "sub": host.strip_suffix(domain).unwrap_or(""), "domain": domain, "port": p.url.port(), "secure": p.url.scheme() == "https", "punycode": host.split('.').any(|l| l.starts_with("xn--")) })
}

/// What the window shows. Without `query` only items that fit the address or have none.
pub fn view(vault: &SharedVault, query: &str, allowed: impl Fn(&Id) -> Vec<String>) -> Option<Value> {
    let g = vault.lock().unwrap();
    let Vault::Open(open) = &*g else { return None };
    let browser = with(|s| s.question.as_ref().filter(|q| q.answer.is_none()).map(|q| q.browser))?;
    let accounts = allowed(&browser);
    let closed: Vec<Value> = saved_accounts_list().iter()
        .filter(|a| a["key"].as_str().is_some_and(|k| accounts.iter().any(|x| x == k) && !open.iter().any(|u| u.key == k)))
        .map(|a| json!({ "key": a["key"], "name": a["email"] })).collect();
    with(|s| {
        let q = s.question.as_ref()?;
        let words = query.trim().to_lowercase();
        let hit = |t: &str| t.to_lowercase().contains(&words);
        let mut items: Vec<(Fit, &Unlocked, &omnivault_providers::Summary)> = candidates(open, &accounts)
            .map(|(u, s)| (q.fit(s), u, s))
            .filter(|(fit, _, s)| if words.is_empty() { *fit == Fit::Fits } else { hit(&s.title) || hit(&s.subtitle) || s.uris.iter().any(|x| hit(x)) })
            .collect();
        items.sort_by_cached_key(|(fit, _, s)| (*fit, s.title.to_lowercase(), s.subtitle.to_lowercase()));
        let total = items.len();
        let list: Vec<Value> = items.iter().take(SHOWN).map(|(fit, u, s)| json!({
            "id": u.public_id(s), "title": s.title, "user": s.subtitle, "account": u.label, "reprompt": s.reprompt,
            "fit": match fit { Fit::Fits => "fits", Fit::Unknown => "unknown", Fit::Other => "other" },
            "uris": s.uris.iter().take(3).collect::<Vec<_>>(), "http": q.target().downgrades(s), "bind": u.caps().write && q.can_bind(s),
        })).collect();
        Some(json!({
            "no": q.no, "browser": q.name, "page": place(&q.page), "frame": q.frame.as_ref().map(place), "foreign": q.is_foreign_frame(),
            "items": list, "total": total, "accounts": open.iter().filter(|u| accounts.contains(&u.key)).count(), "several": accounts.len() > 1, "closed": closed,
        }))
    })
}

/// The user's choice. Returns the origin the item may be bound to, see `can_bind`.
pub fn choose(vault: &SharedVault, no: u64, id: &str, allowed: impl Fn(&Id) -> Vec<String>) -> Result<Option<String>, String> {
    let gone = || "This request is no longer open".to_string();
    let browser = with(|s| {
        let q = s.question.as_ref().filter(|q| q.no == no && q.answer.is_none()).ok_or_else(gone)?;
        if q.shown.map_or(true, |t| t.elapsed() < SETTLE) {
            return Err("Please look at the address first".to_string());
        }
        Ok(q.browser)
    })?;
    let accounts = allowed(&browser);
    let mut g = vault.lock().unwrap();
    let u = unlocked(&mut g, &Target::Item(id.into()))?;
    let s = u.summary(id).filter(|s| s.kind == 1 && !s.deleted && accounts.contains(&u.key)).ok_or("no such item")?.clone();
    u.check_reprompt(id)?;
    let l = login(u, id)?;
    with(|st| {
        let q = st.question.as_mut().filter(|q| q.no == no && q.answer.is_none()).ok_or_else(gone)?;
        let fit = q.fit(&s);
        if fit == Fit::Fits && !s.reprompt {
            st.granted.insert((browser, id.into(), q.target().origin()), hash(&l));
        }
        let bind = q.can_bind(&s).then(|| q.target().origin());
        q.answer = Some(Some(l));
        st.manners.remove(&browser);
        Ok(bind)
    })
}

pub fn refuse(no: u64) {
    with(|s| {
        let Some(q) = s.question.as_mut().filter(|q| q.no == no && q.answer.is_none()) else { return };
        q.answer = Some(None);
        let m = s.manners.entry(q.browser).or_default();
        m.refusals += 1;
        if m.refusals >= REFUSALS {
            *m = Manners { blocked: Some(Instant::now() + PAUSE), ..Default::default() };
        }
    });
}

/// Closing the window refuses.
pub fn refuse_current() {
    if let Some(no) = with(|s| s.question.as_ref().map(|q| q.no)) {
        refuse(no);
    }
}

/// The browser behind the question, for "Disconnect browser".
pub fn browser(no: u64) -> Option<Id> {
    with(|s| s.question.as_ref().filter(|q| q.no == no).map(|q| q.browser))
}

#[cfg(test)]
mod tests;
