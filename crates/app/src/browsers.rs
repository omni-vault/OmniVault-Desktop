//! Connected browsers: pairing with the extension, the stored pairings and what a paired extension may ask.
//!
//! The key of a pairing is stored only encrypted with the keys of the accounts that were open while pairing
//! (`browsers.json`). So after a start nobody can read it before one of these accounts is unlocked, not even another
//! program of the same user. It then stays in memory, also while OmniVault is locked, so that the extension can still
//! tell the real app from another program. Accounts without a key of their own cannot protect it; a browser that was
//! connected with only such accounts open is forgotten when OmniVault ends.

use std::collections::{HashMap, HashSet};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use omnivault_bitwarden::crypto::{self, SymKey};
use omnivault_link::{accept, Channel, Pairing, Window};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::fill::{self, Step};
use crate::protected;
use crate::state::{e, read_json, write_json, Backend, SharedVault, Unlocked, Vault};

const FILE: &str = "browsers.json";

pub type Id = [u8; 16];
type Key = Zeroizing<[u8; 32]>;

/// A pairing whose code is on the screen.
struct Waiting {
    name: String,
    code: String,
    until: Instant,
    answer: Option<bool>,
}

#[derive(Default)]
struct Browsers {
    window: Window,
    waiting: Option<Waiting>,
    /// Keys that were readable since the start.
    keys: HashMap<Id, Key>,
    /// Entries that no open account could protect.
    only_now: Vec<Value>,
    live: HashSet<Id>,
    /// Pairings that were used twice at the same time, which can mean that somebody copied the key.
    twice: HashSet<Id>,
}

static BROWSERS: Mutex<Option<Browsers>> = Mutex::new(None);
static ANSWERED: Condvar = Condvar::new();

fn with<T>(f: impl FnOnce(&mut Browsers) -> T) -> T {
    f(lock().get_or_insert_with(Browsers::default))
}

fn lock() -> MutexGuard<'static, Option<Browsers>> {
    BROWSERS.lock().unwrap_or_else(|p| p.into_inner())
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn decode<const N: usize>(v: &Value) -> Option<[u8; N]> {
    B64.decode(v.as_str()?).ok()?.try_into().ok()
}

// ----- stored pairings -----

fn stored() -> Vec<Value> {
    read_json(FILE)["browsers"].as_array().cloned().unwrap_or_default()
}

/// Changes the stored list; one change at a time, so that none gets lost.
fn change(f: impl FnOnce(&mut Vec<Value>)) {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|p| p.into_inner());
    let mut list = stored();
    let before = list.clone();
    f(&mut list);
    if list != before {
        write_json(FILE, &json!({ "v": 1, "browsers": list }));
    }
}

/// The key that protects one pairing for one account. The id is part of it, so entries cannot be swapped.
fn wrapping_key(u: &Unlocked, id: &Id) -> Option<SymKey> {
    let Backend::Bw(b) = &u.backend else { return None };
    let own = crypto::hmac_sha256(&b.vault.user_key().to_bytes(), &[&b"OmniVault browser pairing v1\0"[..], id].concat());
    Some(crypto::stretch_master_key(&own))
}

/// Reads the keys of all pairings that the open accounts can decrypt. Called when a browser connects and before
/// locking.
pub fn learn(open: &[Unlocked]) {
    for b in stored() {
        let Some(id) = decode::<16>(&b["id"]) else { continue };
        if with(|s| s.keys.contains_key(&id)) {
            continue;
        }
        let key = open.iter().find_map(|u| {
            let plain = crypto::decrypt_sym(b["keys"][&u.key].as_str()?, &wrapping_key(u, &id)?).ok()?;
            Some(Zeroizing::new(<[u8; 32]>::try_from(&plain[..]).ok()?))
        });
        if let Some(key) = key {
            with(|s| s.keys.insert(id, key));
        }
    }
}

/// Keeps a new pairing. Returns whether it is still known after a restart.
fn remember(open: &[Unlocked], id: Id, key: &[u8; 32], name: &str) -> Result<bool, String> {
    let mut keys = serde_json::Map::new();
    for u in open {
        if let Some(k) = wrapping_key(u, &id) {
            keys.insert(u.key.clone(), json!(crypto::encrypt_sym(key, &k).map_err(e)?));
        }
    }
    let lasting = !keys.is_empty();
    let entry = json!({ "id": B64.encode(id), "name": name, "created": now(), "used": now(), "keys": keys });
    if lasting {
        change(|l| l.push(entry));
        if !stored().iter().any(|b| b["id"] == json!(B64.encode(id))) {
            return Err("The settings could not be saved".into());
        }
    } else {
        with(|s| s.only_now.push(entry));
    }
    with(|s| s.keys.insert(id, Zeroizing::new(*key)));
    Ok(lasting)
}

fn used(id: &Id) {
    let id = json!(B64.encode(id));
    change(|l| l.iter_mut().filter(|b| b["id"] == id).for_each(|b| b["used"] = json!(now())));
    with(|s| s.only_now.iter_mut().filter(|b| b["id"] == id).for_each(|b| b["used"] = json!(now())));
}

/// The accounts whose logins this browser may ask for. None until the user chooses some.
pub fn accounts(id: &Id) -> Vec<String> {
    let text = json!(B64.encode(id));
    let of = |l: &[Value]| l.iter().find(|b| b["id"] == text).map(|b| b["accounts"].as_array().into_iter().flatten().filter_map(|a| a.as_str().map(String::from)).collect());
    with(|s| of(&s.only_now)).unwrap_or_else(|| released(&text))
}

/// The accounts chosen for a stored pairing. They are kept with the protected settings.
fn released(id: &Value) -> Vec<String> {
    protected::get("browsers")[id.as_str().unwrap_or("")].as_array().into_iter().flatten().filter_map(|a| a.as_str().map(String::from)).collect()
}

/// Names of the stored browsers by id.
pub fn names() -> HashMap<String, String> {
    stored().iter().filter_map(|b| Some((b["id"].as_str()?.into(), b["name"].as_str()?.into()))).collect()
}

/// Where earlier versions kept the accounts chosen for a browser: next to its key.
pub fn earlier_accounts() -> serde_json::Map<String, Value> {
    stored().iter().filter(|b| b["accounts"].as_array().is_some_and(|l| !l.is_empty())).filter_map(|b| Some((b["id"].as_str()?.into(), b["accounts"].clone()))).collect()
}

pub fn forget_earlier_accounts() {
    change(|l| l.iter_mut().for_each(|b| { b.as_object_mut().map(|o| o.remove("accounts")); }));
}

pub fn set_accounts(id: &str, accounts: &[String]) -> Result<(), String> {
    let set = |b: &mut Value| {
        if b["id"] == id {
            b["accounts"] = json!(accounts);
        }
    };
    with(|s| s.only_now.iter_mut().for_each(set));
    if names().contains_key(id) { protected::put(&["browsers", id], json!(accounts)) } else { Ok(()) }
}

fn name_of(id: &Id) -> String {
    let text = json!(B64.encode(id));
    let of = |l: &[Value]| l.iter().find(|b| b["id"] == text).and_then(|b| b["name"].as_str().map(String::from));
    with(|s| of(&s.only_now)).or_else(|| of(&stored())).unwrap_or_default()
}

fn is_paired(id: &Id) -> bool {
    let id = json!(B64.encode(id));
    with(|s| s.only_now.iter().any(|b| b["id"] == id)) || stored().iter().any(|b| b["id"] == id)
}

/// The same without reading the file, for checks that are repeated.
fn is_known(id: &Id) -> bool {
    with(|s| s.keys.contains_key(id))
}

/// Forgets a pairing. An open connection answers nothing from then on.
pub fn remove(id: &str) {
    change(|l| l.retain(|b| b["id"] != id));
    if protected::get("browsers")[id].is_array() {
        let _ = protected::put(&["browsers", id], Value::Null);
    }
    with(|s| {
        s.only_now.retain(|b| b["id"] != id);
        if let Some(id) = decode::<16>(&json!(id)) {
            s.keys.remove(&id);
            s.twice.remove(&id);
        }
    });
    if let Some(id) = decode::<16>(&json!(id)) {
        fill::forget_browser(&id);
    }
}

// ----- the window -----

/// Accepts pairings for two minutes.
pub fn open_window() {
    with(|s| s.window.open(Instant::now()));
}

/// Ends the pairing, also when OmniVault locks.
pub fn close_window() {
    with(|s| {
        s.window.close();
        if let Some(w) = &mut s.waiting {
            w.answer = Some(false);
        }
    });
    ANSWERED.notify_all();
}

/// The user's answer to the code on the screen. `code` is the one the user saw, in case it changed at that moment.
pub fn answer(code: &str, same: bool) -> Result<(), String> {
    with(|s| match &mut s.waiting {
        Some(w) if w.code == code && w.answer.is_none() => {
            w.answer = Some(same);
            if same {
                s.window.close();
            }
            Ok(())
        }
        _ => Err("This code is no longer valid".to_string()),
    })?;
    ANSWERED.notify_all();
    Ok(())
}

/// What the window shows: never keys.
pub fn status() -> Value {
    let mut list = stored();
    with(|s| {
        for b in &mut list {
            b["lasting"] = json!(true);
            b["accounts"] = json!(released(&b["id"]));
        }
        list.extend(s.only_now.iter().cloned());
        for b in &mut list {
            let id = decode::<16>(&b["id"]);
            b["connected"] = json!(id.map_or(false, |i| s.live.contains(&i)));
            b["twice"] = json!(id.map_or(false, |i| s.twice.contains(&i)));
            b["filled"] = json!(id.map_or(Vec::new(), |i| fill::granted(&i)));
            b.as_object_mut().map(|o| o.remove("keys"));
        }
        let waiting = s.waiting.as_ref().filter(|w| w.answer.is_none()).map(|w| json!({ "name": w.name, "code": w.code }));
        json!({ "open": s.window.is_open(Instant::now()), "waiting": waiting, "browsers": list })
    })
}

// ----- connections -----

/// Shown to the user, so only harmless characters: the name comes from a program that is not trusted yet.
fn display_name(v: &Value) -> String {
    let name: String = v.as_str().unwrap_or("").chars().filter(|c| c.is_ascii_alphanumeric() || " .-()".contains(*c)).take(40).collect();
    let name = name.trim();
    if name.is_empty() { "Browser".into() } else { name.into() }
}

/// Marks a pairing as connected until it is dropped.
struct Live(Id);

impl Drop for Live {
    fn drop(&mut self) {
        with(|s| s.live.remove(&self.0));
    }
}

/// The same answer whether nothing fits, the user refused or the time is up.
fn login_json(l: Option<fill::Login>) -> Zeroizing<Vec<u8>> {
    let v = match l {
        Some(l) => json!({ "ok": true, "username": &*l.username, "password": &*l.password }),
        None => fail("no"),
    };
    Zeroizing::new(v.to_string().into_bytes())
}

/// What a paired extension may know.
fn state(vault: &SharedVault) -> Value {
    json!({ "ok": true, "version": env!("CARGO_PKG_VERSION"), "locked": is_locked(vault) })
}

fn fail(code: &str) -> Value {
    json!({ "ok": false, "error": code })
}

/// What a connection has reached so far. Every connection starts without any rights.
#[derive(Default)]
pub struct Connection {
    pairing: Option<(Pairing, String)>,
    link: Option<(Live, Channel)>,
    /// A pairing to take back if the extension does not receive its key.
    unsent: Option<String>,
    waits: Option<Waits>,
}

/// A question that is answered later, so that OmniVault can report by itself that it was unlocked or locked.
enum Waits {
    /// `open` with `wait`: this start of OmniVault cannot read the key yet. The answer proves the app like any other.
    ForKey(Value),
    /// The encrypted `wait`: the extension already knows whether OmniVault is locked.
    ForChange { locked: bool },
    /// `fill`: the user has to confirm the question with this number.
    ForLogin(u64),
}

/// What a connection can make the app do.
pub struct Actions<'a> {
    pub lock: &'a dyn Fn(),
    pub fill: &'a dyn Fn(Step),
}

/// How often a waiting connection looks for a change.
pub const LOOK: Duration = Duration::from_millis(200);

fn is_locked(vault: &SharedVault) -> bool {
    !matches!(*vault.lock().unwrap(), Vault::Open(_))
}

impl Connection {
    /// Answers `pair`, `open`, `msg` and `close`; `None` for every other operation. If the
    /// connection `is_waiting` afterwards, the answer comes from `look`.
    pub fn answer(&mut self, vault: &SharedVault, req: &Value, act: &Actions) -> Option<Value> {
        let data = || B64.decode(req["d"].as_str().unwrap_or("")).unwrap_or_default();
        Some(match req["op"].as_str()? {
            "pair" => self.pair(vault, req, &data()).unwrap_or_else(|code| {
                self.pairing = None;
                fail(code)
            }),
            "open" => self.open(vault, req, &data()).unwrap_or_else(|code| {
                if code == "locked" && req["wait"] == true {
                    if req["front"] == true {
                        (act.fill)(Step::Unlock);
                    }
                    self.waits = Some(Waits::ForKey(req.clone()));
                }
                fail(code)
            }),
            "msg" => {
                let answer = self.message(vault, &data(), act);
                self.reply(answer)
            }
            // so that the extension can connect again at once without looking like a second user of the key
            "close" => {
                self.link = None;
                json!({ "ok": true })
            }
            _ => return None,
        })
    }

    fn reply(&mut self, encrypted: Option<Vec<u8>>) -> Value {
        match encrypted {
            Some(d) => json!({ "ok": true, "d": B64.encode(d) }),
            None => {
                self.link = None;
                fail("closed")
            }
        }
    }

    pub fn is_waiting(&self) -> bool {
        self.waits.is_some()
    }

    /// The late answer, once there is something to report. Call it every `LOOK` while the connection waits.
    pub fn look(&mut self, vault: &SharedVault, act: &Actions) -> Option<Value> {
        match self.waits.as_ref()? {
            Waits::ForLogin(no) => {
                let login = fill::look(vault, *no, act.fill)?;
                self.waits = None;
                let answer = self.link.as_mut().filter(|(l, _)| is_known(&l.0)).and_then(|(_, c)| c.seal(&login_json(login)).ok());
                Some(self.reply(answer))
            }
            Waits::ForKey(req) => {
                if is_locked(vault) {
                    return None;
                }
                let req = req.clone();
                self.waits = None;
                Some(self.open(vault, &req, &B64.decode(req["d"].as_str().unwrap_or("")).unwrap_or_default()).unwrap_or_else(fail))
            }
            Waits::ForChange { locked } => (is_locked(vault) != *locked || !self.link.as_ref().is_some_and(|(l, _)| is_known(&l.0))).then(|| self.stop_waiting(vault, act)),
        }
    }

    /// The answer to a waiting question without waiting any longer: when the time is up or the next request is there.
    pub fn stop_waiting(&mut self, vault: &SharedVault, act: &Actions) -> Value {
        match self.waits.take() {
            Some(Waits::ForLogin(no)) => {
                fill::cancel(no, act.fill);
                let answer = self.link.as_mut().and_then(|(_, c)| c.seal(&login_json(None)).ok());
                self.reply(answer)
            }
            Some(Waits::ForChange { .. }) => {
                let answer = self.link.as_mut().filter(|(l, _)| is_paired(&l.0)).and_then(|(_, c)| c.seal(state(vault).to_string().as_bytes()).ok());
                self.reply(answer)
            }
            _ => fail("locked"),
        }
    }

    /// Call after the answer was written or could not be written.
    pub fn sent(&mut self, ok: bool) {
        if let Some(id) = self.unsent.take().filter(|_| !ok) {
            remove(&id);
        }
    }

    fn pair(&mut self, vault: &SharedVault, req: &Value, data: &[u8]) -> Result<Value, &'static str> {
        let is_open = || matches!(&*vault.lock().unwrap(), Vault::Open(l) if !l.is_empty());
        let reply = |d: Vec<u8>| json!({ "ok": true, "d": B64.encode(d) });
        match req["step"].as_str() {
            Some("start") => {
                if !is_open() {
                    return Err("not-open");
                }
                with(|s| if s.waiting.is_some() { Err("busy") } else { s.window.attempt(Instant::now()).map_err(|_| "not-open") })?;
                let (p, out) = Pairing::start(data).map_err(|_| "refused")?;
                self.pairing = Some((p, display_name(&req["name"])));
                Ok(reply(out))
            }
            Some("commit") => {
                let (p, _) = self.pairing.as_mut().ok_or("refused")?;
                Ok(reply(p.commit(data).map_err(|_| "refused")?))
            }
            Some("reveal") => {
                let (mut p, name) = self.pairing.take().ok_or("refused")?;
                let code = p.reveal(data).map_err(|_| "refused")?;
                ask(&name, &code)?;
                let g = vault.lock().unwrap();
                let Vault::Open(open) = &*g else { return Err("not-open") };
                let (paired, out) = p.confirm().map_err(|_| "refused")?;
                remember(open, paired.id, &paired.key, &name).map_err(|_| "not-saved")?;
                self.unsent = Some(B64.encode(paired.id));
                Ok(reply(out))
            }
            _ => Err("refused"),
        }
    }

    fn open(&mut self, vault: &SharedVault, req: &Value, data: &[u8]) -> Result<Value, &'static str> {
        self.link = None;
        let id = decode::<16>(&req["id"]).filter(is_paired).ok_or("not-paired")?;
        if let Vault::Open(open) = &*vault.lock().unwrap() {
            learn(open);
        }
        let key = with(|s| s.keys.get(&id).cloned()).ok_or("locked")?;
        let (out, channel) = accept(&id, &key, data).map_err(|_| "refused")?;
        let first = with(|s| {
            let first = s.live.insert(id);
            if !first {
                s.twice.insert(id);
            }
            first
        });
        if !first {
            return Err("in-use");
        }
        self.link = Some((Live(id), channel));
        used(&id);
        Ok(json!({ "ok": true, "d": B64.encode(out) }))
    }

    /// One encrypted question. `None` ends the connection.
    fn message(&mut self, vault: &SharedVault, data: &[u8], act: &Actions) -> Option<Vec<u8>> {
        let (live, channel) = self.link.as_mut()?;
        if !is_paired(&live.0) {
            return None;
        }
        let req: Value = serde_json::from_slice(&channel.open(data).ok()?).ok()?;
        let answer = match req["op"].as_str() {
            Some("status") => state(vault),
            Some("wait") => {
                self.waits = Some(Waits::ForChange { locked: req["locked"] == true });
                return Some(Vec::new()); // nothing is sent now
            }
            Some("lock") => {
                (act.lock)();
                json!({ "ok": true })
            }
            Some("fill") => match fill::start(vault, live.0, &name_of(&live.0), &req, &accounts(&live.0)) {
                Ok((no, None)) => {
                    self.waits = Some(Waits::ForLogin(no));
                    return Some(Vec::new());
                }
                r => return channel.seal(&login_json(r.ok().and_then(|(_, l)| l))).ok(),
            },
            _ => fail("unknown-op"),
        };
        channel.seal(answer.to_string().as_bytes()).ok()
    }
}

/// Puts the code on the screen and waits for the user.
fn ask(name: &str, code: &str) -> Result<(), &'static str> {
    const WAIT: Duration = Duration::from_secs(120);
    let until = Instant::now() + WAIT;
    with(|s| {
        if s.waiting.is_some() {
            return Err("busy");
        }
        s.waiting = Some(Waiting { name: name.into(), code: code.into(), until, answer: None });
        Ok(())
    })?;
    let mut g = lock();
    loop {
        let s = g.get_or_insert_with(Browsers::default);
        let (answer, left) = s.waiting.as_ref().map_or((Some(false), Duration::ZERO), |w| (w.answer, w.until.saturating_duration_since(Instant::now())));
        if answer.is_some() || left.is_zero() {
            s.waiting = None;
            return if answer == Some(true) { Ok(()) } else { Err("declined") };
        }
        g = ANSWERED.wait_timeout(g, left).unwrap_or_else(|p| p.into_inner()).0;
    }
}

#[cfg(test)]
mod tests;
