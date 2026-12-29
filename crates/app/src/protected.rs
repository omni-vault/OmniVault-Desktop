//! Security settings, confirmations and server addresses, encrypted and signed in `private.json`.
//!
//! A random root key signs the file. It is stored only encrypted with the keys of the Bitwarden accounts, so it is known
//! once one of them was unlocked, and then stays in memory. The contents are encrypted with a key made from it, which
//! alone cannot sign; that one also lies in the keychain of the system, so that the settings apply from the start.
//! Without a Bitwarden account the keychain holds the root key itself; without a keychain either, the file is not
//! encrypted and the settings say so.
//!
//! While the contents cannot be read, the strict settings apply and nothing counts as confirmed. If the file is missing
//! although there are accounts, or if it is not the one OmniVault wrote, the user is asked once after unlocking.

use std::sync::{Mutex, MutexGuard, OnceLock};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use omnivault_bitwarden::crypto::{self, SymKey};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::keychain;
use crate::state::{e, read_json, saved_accounts_list, write_json, Backend, Settings, SharedVault, Unlocked, Vault};

const FILE: &str = "private.json";
/// Files of earlier versions whose contents moved here, by section.
const MOVED: [(&str, &str); 3] = [("trust", "trust.json"), ("autotype", "autotype.json"), ("mirrors", "mirrors.json")];
/// The parts of the settings that are kept here. `offlineDays` is also in `settings.json`, because old copies are
/// deleted without unlocking.
pub const SETTINGS: [&str; 9] = ["autolockSecs", "clipboardSecs", "noCopy", "lockWithScreen", "hideFromCapture", "maxSessionHours", "breachCheck", "syncMins", "offlineDays"];

/// Why something cannot be changed while the file is not writable.
pub const WAITING: &str = "Unlock the Bitwarden account that protects your settings first, and answer the question about them if there is one";

type Root = Zeroizing<[u8; 32]>;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Phase {
    /// No accounts and no settings yet.
    New,
    /// Read, verified and writable.
    Open,
    /// Read with the key from the keychain; the signature is checked when a Bitwarden account is unlocked.
    ReadOnly,
    /// Not readable yet.
    Closed,
    /// Nothing on this computer can hold a key.
    Plain,
    /// The user has to say whether the settings in `offer` are right.
    Asking,
}

struct State {
    phase: Phase,
    /// What is in effect. While the file cannot be read, only what the user confirmed since the start.
    data: Value,
    root: Option<Root>,
    /// The root key encrypted for Bitwarden accounts.
    keys: Map<String, Value>,
    offer: Value,
    reason: &'static str,
    /// Changes that wait until the file can be written.
    pending: Vec<(Vec<String>, Value)>,
    /// Bitwarden accounts that were already there at the start.
    known: Vec<String>,
    /// Content of the keychain; `Err`: there is none.
    kept: Result<Option<Vec<u8>>, ()>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);
/// Called when the settings became readable or changed on their own.
pub static ON_CHANGE: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

/// An unlocked account, with the key that protects the root key for it (Bitwarden only).
pub struct Holder(String, Option<SymKey>);

impl Holder {
    pub fn of(u: &Unlocked) -> Holder {
        Holder(u.key.clone(), match &u.backend {
            Backend::Bw(b) => Some(wrapping_key(b.vault.user_key(), &u.key)),
            _ => None,
        })
    }

    pub fn bitwarden(account: &str, user_key: &SymKey) -> Holder {
        Holder(account.into(), Some(wrapping_key(user_key, account)))
    }
}

fn wrapping_key(user_key: &SymKey, account: &str) -> SymKey {
    crypto::stretch_master_key(&crypto::hmac_sha256(&user_key.to_bytes(), &[&b"OmniVault settings v1\0"[..], account.as_bytes()].concat()))
}

fn reading_key(root: &Root) -> Root {
    crypto::hmac_sha256(&root[..], b"OmniVault settings contents v1")
}

fn signature(root: &Root, data: &str) -> String {
    B64.encode(&crypto::hmac_sha256(&root[..], &[&b"OmniVault settings signature v1\0"[..], data.as_bytes()].concat())[..])
}

fn new_root() -> Result<Root, String> {
    let mut k = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut k[..]).map_err(e)?;
    Ok(k)
}

fn decrypt(data: &str, key: &Root) -> Option<Value> {
    let plain = crypto::decrypt_sym(data, &crypto::stretch_master_key(key)).ok()?;
    serde_json::from_slice(&plain).ok().filter(Value::is_object)
}

fn verified(file: &Value, root: &Root) -> Option<Value> {
    let data = file["data"].as_str()?;
    (file["sig"] == json!(signature(root, data))).then(|| decrypt(data, &reading_key(root)))?
}

/// In the keychain: `r` and the key that only reads, or `f` and the root key.
fn from_keychain(kept: &Result<Option<Vec<u8>>, ()>, tag: u8) -> Option<Root> {
    match kept {
        Ok(Some(c)) if c.first() == Some(&tag) => <[u8; 32]>::try_from(&c[1..]).ok().map(Zeroizing::new),
        _ => None,
    }
}

/// What earlier versions kept in the open.
fn earlier() -> Option<Value> {
    let old = read_json("settings.json");
    let mut found = SETTINGS.iter().any(|k| *k != "offlineDays" && !old[*k].is_null());
    let mut v = json!({ "settings": SETTINGS.iter().filter(|k| !old[**k].is_null()).map(|k| (k.to_string(), old[*k].clone())).collect::<Map<_, _>>() });
    for (section, file) in MOVED {
        let c = read_json(file);
        if !c.is_null() {
            v[section] = c;
            found = true;
        }
    }
    let browsers = crate::browsers::earlier_accounts();
    found |= !browsers.is_empty();
    v["browsers"] = json!(browsers);
    found.then_some(v)
}

fn forget_earlier() {
    let mut old = read_json("settings.json");
    if let Some(o) = old.as_object_mut() {
        let n = o.len();
        o.retain(|k, _| k == "offlineDays" || !SETTINGS.contains(&k.as_str()));
        if o.len() != n {
            write_json("settings.json", &old);
        }
    }
    if let Some(d) = crate::config_dir() {
        for (_, file) in MOVED {
            let _ = std::fs::remove_file(d.join(file));
        }
    }
    crate::browsers::forget_earlier_accounts();
}

fn write_at(data: &mut Value, path: &[String], value: Value) {
    let mut at = data;
    for k in path {
        if !at.is_object() {
            *at = json!({});
        }
        at = &mut at[k.as_str()];
    }
    *at = value;
}

/// The settings that apply while the real ones are unknown. `v` are values nobody vouches for: they count only where
/// they are stricter.
fn strict(v: &Value) -> Value {
    let limit = |k: &str, most: u64| v[k].as_u64().filter(|n| *n > 0).map_or(most, |n| n.min(most));
    json!({ "autolockSecs": limit("autolockSecs", 300), "clipboardSecs": limit("clipboardSecs", 30), "noCopy": true, "lockWithScreen": true, "hideFromCapture": true,
        "maxSessionHours": v["maxSessionHours"].as_u64().unwrap_or(0), "breachCheck": false, "syncMins": 10, "offlineDays": v["offlineDays"].as_u64().unwrap_or(0) })
}

impl State {
    fn load() -> State {
        let file = read_json(FILE);
        let accounts = saved_accounts_list();
        let known: Vec<String> = accounts.iter().filter(|a| a["kind"].as_str().map_or(true, |k| k == "bitwarden")).filter_map(|a| a["key"].as_str().map(String::from)).collect();
        let kept = keychain::get().map_err(|x| eprintln!("[ov] {x}"));
        let mut s = State { phase: Phase::New, data: json!({}), root: None, keys: file["keys"].as_object().cloned().unwrap_or_default(), offer: Value::Null, reason: "", pending: Vec::new(), known, kept };
        if let Some(data) = file["data"].as_str() {
            s.phase = Phase::Closed;
            if let Some(d) = from_keychain(&s.kept, b'r').and_then(|k| decrypt(data, &k)) {
                (s.phase, s.data) = (Phase::ReadOnly, d);
            } else if let (true, Some(root)) = (s.keys.is_empty(), from_keychain(&s.kept, b'f')) {
                if let Some(d) = verified(&file, &root) {
                    (s.phase, s.data, s.root) = (Phase::Open, d, Some(root));
                }
            }
        } else if file["plain"].is_object() {
            s.phase = Phase::Plain;
            s.data = file["plain"].clone();
            // unprotected only where nothing can protect it
            if !s.known.is_empty() || s.kept.is_ok() {
                s.ask("new", file["plain"].clone());
            }
        } else {
            let old = earlier();
            if old.is_some() || !accounts.is_empty() {
                s.ask("new", old.unwrap_or(json!({})));
            }
        }
        s
    }

    fn readable(&self) -> bool {
        !matches!(self.phase, Phase::Closed | Phase::Asking)
    }

    fn writable(&self) -> bool {
        matches!(self.phase, Phase::New | Phase::Open | Phase::Plain)
    }

    fn ask(&mut self, reason: &'static str, offer: Value) {
        (self.phase, self.reason, self.offer) = (Phase::Asking, reason, offer);
        (self.data, self.root) = (json!({}), None);
        self.keys.clear();
        for (path, v) in self.pending.clone() {
            write_at(&mut self.data, &path, v);
        }
    }

    /// The file can be written from now on: adds what the user confirmed meanwhile.
    fn begin(&mut self, data: Value, root: Root) {
        (self.phase, self.data, self.root, self.offer) = (Phase::Open, data, Some(root), Value::Null);
        for (path, v) in std::mem::take(&mut self.pending) {
            write_at(&mut self.data, &path, v);
        }
    }

    fn keep(&mut self, tag: u8, key: &Root) -> bool {
        let want = [&[tag][..], &key[..]].concat();
        match &self.kept {
            Err(()) => return false,
            Ok(Some(c)) if *c == want => return true,
            _ => {}
        }
        self.kept = keychain::set(&want).map(|_| Some(want)).map_err(|x| eprintln!("[ov] {x}"));
        self.kept.is_ok()
    }

    fn add(&mut self, account: &str, key: &SymKey) -> Result<(), String> {
        if self.keys.is_empty() {
            // the root key was in the keychain until now, so it gets replaced
            self.root = Some(new_root()?);
        }
        let root = self.root.as_ref().ok_or("no key")?;
        self.keys.insert(account.into(), json!(crypto::encrypt_sym(&root[..], key).map_err(e)?));
        Ok(())
    }

    fn commit(&mut self) -> Result<(), String> {
        let root = match &self.root {
            Some(r) => r.clone(),
            None => new_root()?,
        };
        let protected = if self.keys.is_empty() { self.keep(b'f', &root) } else { self.keep(b'r', &reading_key(&root)); true };
        let file = if protected {
            let data = crypto::encrypt_sym(self.data.to_string().as_bytes(), &crypto::stretch_master_key(&reading_key(&root))).map_err(e)?;
            json!({ "v": 1, "keys": self.keys, "sig": signature(&root, &data), "data": data })
        } else {
            json!({ "v": 1, "plain": self.data })
        };
        (self.phase, self.root) = if protected { (Phase::Open, Some(root)) } else { (Phase::Plain, None) };
        write_json(FILE, &file);
        if read_json(FILE) == file { Ok(()) } else { Err("The settings could not be saved".into()) }
    }

    /// Accounts were unlocked. Returns whether anything changed.
    fn opened(&mut self, open: &[Holder]) -> Result<bool, String> {
        let holders: Vec<(&String, &SymKey)> = open.iter().filter_map(|h| Some((&h.0, h.1.as_ref()?))).collect();
        match self.phase {
            Phase::Asking => return Ok(false),
            Phase::ReadOnly | Phase::Closed => {
                let file = read_json(FILE);
                let mut wrong = false;
                let root = holders.iter().find_map(|(account, key)| {
                    let own = self.keys.get(*account)?.as_str().unwrap_or("");
                    let root = crypto::decrypt_sym(own, key).ok().and_then(|k| <[u8; 32]>::try_from(&k[..]).ok()).map(Zeroizing::new);
                    let found = root.and_then(|r| Some((verified(&file, &r)?, r)));
                    wrong |= found.is_none();
                    found
                });
                if let Some((data, root)) = root {
                    self.begin(data, root);
                } else if wrong || !self.keys.keys().any(|k| self.known.contains(k)) {
                    // no account that is still here can open it, or it is not the file OmniVault wrote
                    let offer = if self.phase == Phase::ReadOnly { self.data.clone() } else { Value::Null };
                    let reason = if wrong { "changed" } else if offer.is_null() { "lost" } else { "new" };
                    self.ask(reason, offer);
                    return Ok(true);
                } else {
                    return Ok(false);
                }
            }
            // an account that was there at the start would have protected the file
            Phase::Open if self.keys.is_empty() && holders.iter().any(|(a, _)| self.known.contains(a)) => {
                self.ask("new", self.data.clone());
                return Ok(true);
            }
            _ => {}
        }
        let first = self.phase != Phase::Open;
        let mut changed = first || self.keys.is_empty();
        for (account, key) in holders {
            if !self.keys.contains_key(account) {
                self.add(account, key)?;
                changed = true;
            }
        }
        changed |= self.root.as_ref().is_some_and(|r| !self.keys.is_empty() && self.kept.is_ok() && from_keychain(&self.kept, b'r').as_deref() != Some(&*reading_key(r)));
        // also written when an answer from before was added
        changed |= read_json(FILE)["data"].is_null() && self.phase != Phase::Plain;
        if changed || self.root.as_ref().is_some_and(|r| verified(&read_json(FILE), r).as_ref() != Some(&self.data)) {
            self.commit()?;
        }
        Ok(true)
    }

    fn settings(&self, plain: &Value) -> Value {
        if self.readable() {
            let mut v = self.data["settings"].clone();
            if v["offlineDays"].is_null() {
                v["offlineDays"] = plain["offlineDays"].clone();
            }
            return v;
        }
        let mut v = strict(if self.offer.is_null() { plain } else { &self.offer["settings"] });
        for (k, x) in self.data["settings"].as_object().into_iter().flatten() {
            v[k] = x.clone();
        }
        v
    }
}

fn lock() -> MutexGuard<'static, Option<State>> {
    let mut g = STATE.lock().unwrap_or_else(|p| p.into_inner());
    g.get_or_insert_with(State::load);
    g
}

fn with<T>(f: impl FnOnce(&mut State) -> T) -> T {
    f(lock().as_mut().unwrap())
}

fn changed() {
    if let Some(f) = ON_CHANGE.get() {
        f();
    }
}

/// A section, as far as it is known; `Null` if there is nothing.
pub fn get(section: &str) -> Value {
    with(|s| s.data[section].clone())
}

/// Changes one value. If the file cannot be written yet, the change applies now and is written after unlocking.
pub fn put(path: &[&str], value: Value) -> Result<(), String> {
    let path: Vec<String> = path.iter().map(|p| p.to_string()).collect();
    with(|s| {
        write_at(&mut s.data, &path, value.clone());
        if s.writable() {
            return s.commit();
        }
        s.pending.push((path, value));
        Ok(())
    })
}

/// Whether the stored confirmations are known. If not, something unknown may only be not readable yet.
pub fn readable() -> bool {
    with(|s| s.readable())
}

pub fn writable() -> bool {
    with(|s| s.writable())
}

/// The protected part of the settings.
pub fn settings(plain: &Value) -> Value {
    with(|s| s.settings(plain))
}

/// Called with the open accounts after each unlocking. Slow, because of the keychain: never under the vault lock.
pub fn opened(open: &[Holder]) {
    let r = with(|s| s.opened(open));
    match r {
        Ok(true) => {
            if with(|s| s.phase == Phase::Open) {
                forget_earlier();
            }
            changed();
        }
        Ok(false) => {}
        Err(x) => eprintln!("[ov] protected settings: {x}"),
    }
}

fn holders(vault: &SharedVault) -> Vec<Holder> {
    match &*vault.lock().unwrap() {
        Vault::Open(l) => l.iter().map(Holder::of).collect(),
        _ => Vec::new(),
    }
}

/// An account was removed from OmniVault: its key no longer opens the file.
pub fn removed(account: &str) {
    with(|s| {
        s.known.retain(|k| k != account);
        s.data["addresses"].as_object_mut().map(|o| o.remove(account));
        if s.writable() && s.phase != Phase::New && (s.keys.remove(account).is_some() || s.phase == Phase::Open) {
            if let Err(x) = s.commit() {
                eprintln!("[ov] protected settings: {x}");
            }
        }
    });
    changed();
}

// ----- addresses -----

fn same_address(a: &str, b: &str) -> bool {
    let n = |s: &str| s.trim().trim_end_matches('/').to_lowercase();
    n(a) == n(b)
}

/// Whether the address of a saved account is the one the user confirmed. Bitwarden's own servers need no question.
pub fn address_known(account: &str, server: &str) -> bool {
    ["https://vault.bitwarden.com", "https://vault.bitwarden.eu", "https://bitwarden.com", "https://bitwarden.eu"].iter().any(|o| same_address(o, server))
        || get("addresses")[account].as_str().is_some_and(|a| same_address(a, server))
}

/// Stops with a question if the address of a saved account is not confirmed.
pub fn check_address(account: &str, server: &str, label: &str) -> Result<(), String> {
    if address_known(account, server) {
        return Ok(());
    }
    Err(crate::trust::question(json!({ "kind": "address", "account": account, "label": label, "server": server.trim() })))
}

pub fn remember_address(account: &str, server: &str) {
    if get("addresses")[account].as_str() != Some(server.trim()) {
        if let Err(x) = put(&["addresses", account], json!(server.trim())) {
            eprintln!("[ov] protected settings: {x}");
        }
    }
}

// ----- the window -----

/// `protection` for the settings, and the question that waits for an answer.
#[tauri::command(async)]
pub fn protection() -> Value {
    let accounts = saved_accounts_list();
    let label = |k: &str| accounts.iter().find(|a| a["key"] == k).and_then(|a| a["email"].as_str()).unwrap_or("?").to_string();
    let names = crate::browsers::names();
    with(|s| {
        let state = match s.phase {
            Phase::New | Phase::Open => "open",
            Phase::ReadOnly | Phase::Closed => "waiting",
            Phase::Plain => "plain",
            Phase::Asking => "asking",
        };
        let mut v = json!({ "state": state });
        if s.phase == Phase::Asking {
            let o = &s.offer;
            v["reason"] = json!(s.reason);
            if !o.is_null() {
                v["settings"] = Settings::of(&json!({}), &o["settings"]).json();
                v["http"] = json!(o["trust"]["http"].as_object().into_iter().flatten().filter(|(_, v)| **v == json!(true)).map(|(k, _)| k).collect::<Vec<_>>());
                v["autotype"] = json!(o["autotype"].as_object().into_iter().flatten().flat_map(|(_, x)| x["programs"].as_array().into_iter().flatten().filter_map(Value::as_str)).collect::<std::collections::BTreeSet<_>>());
                v["mirrors"] = json!(o["mirrors"].as_array().into_iter().flatten().map(|r| [label(r["source"].as_str().unwrap_or("")), label(r["target"].as_str().unwrap_or(""))]).collect::<Vec<_>>());
                v["browsers"] = json!(o["browsers"].as_object().into_iter().flatten().filter(|(_, l)| l.as_array().is_some_and(|l| !l.is_empty()))
                    .map(|(id, l)| json!([names.get(id).map_or("?", |n| n), l.as_array().into_iter().flatten().filter_map(Value::as_str).map(label).collect::<Vec<_>>()])).collect::<Vec<_>>());
            }
        }
        v
    })
}

fn answer(open: &[Holder], yes: bool) -> Result<(), String> {
    with(|s| {
        if s.phase != Phase::Asking {
            return Err("This question is no longer open".to_string());
        }
        let data = if yes && s.offer.is_object() { s.offer.clone() } else { json!({ "settings": strict(&s.offer["settings"]) }) };
        s.begin(data, new_root()?);
        s.known.clear(); // asked once, not again for each account
        for h in open {
            if let Some(k) = &h.1 {
                s.add(&h.0, k)?;
            }
        }
        s.commit()
    })?;
    forget_earlier();
    changed();
    Ok(())
}

/// The user's answer: `yes` takes over the settings that were shown, otherwise the strict ones apply.
#[tauri::command(async)]
pub fn protection_answer(yes: bool, vault: crate::items::Shared<'_>) -> Result<(), String> {
    let open = holders(vault.inner());
    if open.is_empty() {
        return Err("locked".into());
    }
    answer(&open, yes)
}

#[cfg(test)]
pub fn start_new() {
    if let Some(d) = crate::config_dir() {
        for f in [FILE, "accounts.json", "settings.json"].into_iter().chain(MOVED.map(|m| m.1)) {
            let _ = std::fs::remove_file(d.join(f));
        }
    }
    *keychain::used::CONTENT.lock().unwrap() = Some(None);
    restart();
}

#[cfg(test)]
pub fn restart() {
    *STATE.lock().unwrap_or_else(|p| p.into_inner()) = None;
}

#[cfg(test)]
mod tests;
