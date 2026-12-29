//! What OmniVault remembers to notice changes: servers used without encryption, the key derivation of Bitwarden accounts,
//! the programs it starts and the keys of people entries are shared with. Something new or changed stops the action with
//! a question; the window shows it, `approve` remembers the answer for exactly that value, and the action is repeated.
//! Nothing here keeps the app from starting: only the action that needs the answer waits.

use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::sync::Mutex;
use std::time::SystemTime;

use omnivault_bitwarden::{self as bw, crypto::KdfConfig};
use omnivault_providers::trust::{Reader, Trust};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::protected;
use crate::state::e;

const SECTION: &str = "trust";
/// Marks an error the window answers with a question, followed by its data as JSON.
const QUESTION: &str = "confirm:";

pub fn question(q: Value) -> String {
    format!("{QUESTION}{q}")
}

pub fn is_question(err: &str) -> bool {
    err.starts_with(QUESTION)
}

fn load() -> Value {
    protected::get(SECTION)
}

fn remember(kind: &str, key: &str, value: Value) {
    if let Err(x) = protected::put(&[SECTION, kind, key], value) {
        eprintln!("[ov] {x}");
    }
}

// ----- servers -----

/// Scheme, host and port of an address without encryption that is not on this computer.
fn plain_origin(server: &str) -> Option<String> {
    let s = server.trim();
    let rest = s.get(..7).filter(|p| p.eq_ignore_ascii_case("http://")).map(|_| &s[7..])?;
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?.to_lowercase();
    let name = if host.starts_with('[') { host.split(']').next()?.trim_start_matches('[').to_string() } else { host.split(':').next()?.to_string() };
    let local = name == "localhost" || name.ends_with(".localhost") || name.parse::<std::net::IpAddr>().map_or(false, |ip| ip.is_loopback());
    (!local).then(|| format!("http://{host}"))
}

/// Refuses an http server until the user allowed it.
pub fn check_server(server: &str) -> Result<(), String> {
    match plain_origin(server) {
        Some(origin) if load()["http"][&origin] != true => Err(question(json!({ "kind": "http", "server": origin }))),
        _ => Ok(()),
    }
}

// ----- key derivation -----

fn kdf_json(k: &KdfConfig) -> Value {
    match k {
        KdfConfig::Pbkdf2 { iterations } => json!([0, iterations]),
        KdfConfig::Argon2id { iterations, memory_mib, parallelism } => json!([1, iterations, memory_mib, parallelism]),
    }
}

fn kdf_from(v: &Value) -> Option<KdfConfig> {
    let n = |i: usize| v[i].as_u64().and_then(|x| u32::try_from(x).ok());
    match n(0)? {
        0 => Some(KdfConfig::Pbkdf2 { iterations: n(1)? }),
        1 => Some(KdfConfig::Argon2id { iterations: n(1)?, memory_mib: n(2)?, parallelism: n(3)? }),
        _ => None,
    }
}

pub fn known_kdf(account: &str) -> Option<KdfConfig> {
    kdf_from(&load()["kdf"][account])
}

pub fn remember_kdf(account: &str, k: &KdfConfig) {
    if known_kdf(account).as_ref() != Some(k) {
        remember("kdf", account, kdf_json(k));
    }
}

/// The message of a Bitwarden error; lowered key derivation becomes a question.
pub fn bw_error(account: &str, err: bw::Error) -> String {
    match err {
        bw::Error::LoweredKdf { before, now } => question(json!({ "kind": "kdf", "account": account, "before": before.to_string(), "now": now.to_string(), "value": kdf_json(&now) })),
        other => e(other),
    }
}

// ----- programs and keys of other people -----

pub struct Store {
    /// Checksums by path, with size and time of the file they belong to: programs are large and started often.
    seen: Mutex<HashMap<String, (u64, Option<SystemTime>, String)>>,
}

impl Store {
    pub fn new() -> Store {
        Store { seen: Mutex::new(HashMap::new()) }
    }

    fn checksum(&self, path: &Path) -> Result<String, String> {
        let failed = |err: std::io::Error| format!("{}: {err}", path.display());
        let key = path.display().to_string();
        let m = std::fs::metadata(path).map_err(failed)?;
        let state = (m.len(), m.modified().ok());
        if let Some((len, time, sum)) = self.seen.lock().unwrap().get(&key) {
            if (*len, *time) == state && time.is_some() {
                return Ok(sum.clone());
            }
        }
        let mut f = std::fs::File::open(path).map_err(failed)?;
        let (mut h, mut buf) = (Sha256::new(), vec![0u8; 1 << 16]);
        loop {
            match f.read(&mut buf).map_err(failed)? {
                0 => break,
                n => h.update(&buf[..n]),
            }
        }
        let sum: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        self.seen.lock().unwrap().insert(key, (state.0, state.1, sum.clone()));
        Ok(sum)
    }
}

impl Trust for Store {
    fn program(&self, name: &str, path: &Path) -> Result<(), String> {
        let (known, at) = (load()["programs"][name].clone(), path.display().to_string());
        let sum = self.checksum(path)?;
        let value = json!({ "path": at, "sha256": sum });
        if known.is_null() && !protected::readable() {
            return Err(question(json!({ "kind": "program", "name": name, "unknown": true, "value": value })));
        }
        if known.is_null() {
            remember("programs", name, value);
            return Ok(());
        }
        if known == value {
            return Ok(());
        }
        Err(question(json!({ "kind": "program", "name": name, "moved": known["path"] != value["path"], "before": known["path"], "value": value })))
    }

    fn readers(&self, scope: &str, readers: &[Reader], new: bool) -> Result<(), String> {
        let mut known = match &load()["readers"][scope] {
            Value::Object(o) => o.clone(),
            _ => Default::default(),
        };
        let (mut asked, mut changed, mut learned) = (Vec::new(), false, false);
        let new = new || !protected::readable(); // a changed key could not be noticed
        for r in readers {
            match known.get(&r.id).and_then(Value::as_str) {
                Some(f) if f == r.fingerprint => {}
                // people who can read the entry already are remembered as they are
                None if !new => {
                    known.insert(r.id.clone(), json!(r.fingerprint));
                    learned = true;
                }
                old => {
                    changed |= old.is_some();
                    asked.push(json!({ "id": r.id, "name": r.name, "fingerprint": r.fingerprint, "changed": old.is_some() }));
                }
            }
        }
        if !asked.is_empty() {
            return Err(question(json!({ "kind": "readers", "scope": scope, "changed": changed, "readers": asked })));
        }
        if learned {
            remember("readers", scope, Value::Object(known));
        }
        Ok(())
    }
}

/// The user agreed to a question; `question` is its data as it was asked.
#[tauri::command(async)]
pub fn approve(question: Value) -> Result<(), String> {
    let t = |k: &str| question[k].as_str().filter(|s| !s.is_empty()).ok_or("invalid question");
    match question["kind"].as_str() {
        Some("http") => remember("http", t("server")?, json!(true)),
        Some("address") => protected::put(&["addresses", t("account")?], json!(t("server")?))?,
        Some("kdf") => {
            let k = kdf_from(&question["value"]).ok_or("invalid question")?;
            remember("kdf", t("account")?, kdf_json(&k));
        }
        Some("program") => remember("programs", t("name")?, question["value"].clone()),
        Some("readers") => {
            let scope = t("scope")?;
            let mut known = load()["readers"][scope].clone();
            if !known.is_object() {
                known = json!({});
            }
            for r in question["readers"].as_array().into_iter().flatten() {
                known[r["id"].as_str().ok_or("invalid question")?] = r["fingerprint"].clone();
            }
            remember("readers", scope, known);
        }
        _ => return Err("invalid question".into()),
    }
    Ok(())
}

/// Servers used without encryption, for the settings.
#[tauri::command(async)]
pub fn plain_servers() -> Vec<String> {
    load()["http"].as_object().into_iter().flatten().filter(|(_, v)| **v == json!(true)).map(|(k, _)| k.clone()).collect()
}

#[tauri::command(async)]
pub fn plain_server_forget(server: String) {
    remember("http", &server, Value::Null);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(r: Result<(), String>) -> Value {
        serde_json::from_str(r.unwrap_err().strip_prefix(QUESTION).expect("a question")).unwrap()
    }

    #[test]
    fn http_servers_need_permission_except_on_this_computer() {
        let _g = crate::items::tests::config();
        for ok in ["https://vault.example.org", "vault.example.org", "", "http://localhost:8811", "http://127.0.0.1", "http://[::1]:80/x", "bitwarden.eu"] {
            assert!(check_server(ok).is_ok(), "{ok}");
        }
        for bad in ["http://vault.example.org", " HTTP://Vault.example.org/path", "http://192.168.1.5:8080", "http://localhost.example.org", "http://127.0.0.1@evil.example", "http://127.0.0.1.example.org"] {
            assert!(check_server(bad).is_err(), "{bad}");
        }
        let q = asked(check_server("http://Vault.example.org/path"));
        assert_eq!(q["server"], "http://vault.example.org");
        approve(q).unwrap();
        assert!(check_server("http://vault.example.org").is_ok());
        assert!(check_server("http://vault.example.org:81").is_err(), "another port is another server");
        plain_server_forget("http://vault.example.org".into());
        assert!(check_server("http://vault.example.org").is_err());
    }

    #[test]
    fn a_changed_program_waits_for_an_answer() {
        let _g = crate::items::tests::config();
        let dir = std::env::temp_dir().join(format!("ov-trust-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("other")).unwrap();
        let (a, b) = (dir.join("tool"), dir.join("other/tool"));
        std::fs::write(&a, "one").unwrap();
        std::fs::write(&b, "one").unwrap();
        let s = Store::new();
        s.program("tool", &a).unwrap(); // first use
        s.program("tool", &a).unwrap();
        std::fs::write(&a, "another").unwrap();
        let q = asked(s.program("tool", &a));
        assert_eq!(q["moved"], false);
        s.program("different", &b).unwrap(); // other programs go on
        approve(q).unwrap();
        s.program("tool", &a).unwrap();
        assert_eq!(asked(s.program("tool", &b))["moved"], true);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn keys_of_readers_are_remembered_and_must_not_change() {
        let _g = crate::items::tests::config();
        let r = |f: &str| [Reader { id: "u1".into(), name: "Ada".into(), fingerprint: f.into() }];
        let s = Store::new();
        let q = asked(s.readers("acc", &r("AA"), true));
        assert_eq!((&q["changed"], &q["readers"][0]["fingerprint"]), (&json!(false), &json!("AA")));
        approve(q).unwrap();
        s.readers("acc", &r("AA"), true).unwrap();
        s.readers("other", &r("BB"), false).unwrap(); // reads it already: remembered
        assert_eq!(asked(s.readers("other", &r("CC"), false))["changed"], true);
        assert_eq!(asked(s.readers("acc", &r("BB"), false))["changed"], true);
    }

    #[test]
    fn a_lowered_key_derivation_becomes_a_question() {
        let _g = crate::items::tests::config();
        let (high, low) = (KdfConfig::Pbkdf2 { iterations: 600_000 }, KdfConfig::Pbkdf2 { iterations: 5_000 });
        remember_kdf("acc", &high);
        assert_eq!(known_kdf("acc"), Some(high.clone()));
        let argon = KdfConfig::Argon2id { iterations: 3, memory_mib: 64, parallelism: 4 };
        assert!(low.is_weaker_than(&high) && !high.is_weaker_than(&low) && high.is_weaker_than(&argon) && !argon.is_weaker_than(&high));
        let q = asked(Err(bw_error("acc", bw::Error::LoweredKdf { before: high, now: low.clone() })));
        assert_eq!(q["now"], "PBKDF2, 5000");
        approve(q).unwrap();
        assert_eq!(known_kdf("acc"), Some(low));
    }
}
