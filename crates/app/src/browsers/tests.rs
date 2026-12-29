use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use super::*;
use crate::hello::tests::bitwarden;
use crate::items::tests::{config, kdbx};
use crate::state::lock_all;

/// The extension's side.
struct Extension {
    id: Id,
    key: [u8; 32],
}

const NOTHING: Actions = Actions { lock: &|| {}, fill: &|_| {} };

type Noise = snow::TransportState;

fn begin(pattern: &str, prologue: &[u8], psk: Option<&[u8; 32]>) -> (snow::HandshakeState, String) {
    let mut b = snow::Builder::new(pattern.parse().unwrap()).prologue(prologue).unwrap();
    if let Some(k) = psk {
        b = b.psk(0, k).unwrap();
    }
    let mut hs = b.build_initiator().unwrap();
    let mut out = vec![0; 64];
    let n = hs.write_message(&[], &mut out).unwrap();
    (hs, B64.encode(&out[..n]))
}

fn seal(t: &mut Noise, plain: &[u8]) -> String {
    let mut out = vec![0; plain.len() + 17];
    let n = t.write_message(&[&[0], plain].concat(), &mut out).unwrap();
    B64.encode(&out[..n])
}

fn unseal(t: &mut Noise, v: &Value) -> Vec<u8> {
    let d = B64.decode(v["d"].as_str().unwrap_or_else(|| panic!("{v}"))).unwrap();
    let mut out = vec![0; d.len()];
    let n = t.read_message(&d, &mut out).unwrap();
    out[1..n].to_vec()
}

fn ask_app(c: &mut Connection, v: &SharedVault, req: Value) -> Value {
    c.answer(v, &req, &Actions { lock: &|| lock_all(&mut v.lock().unwrap(), false), fill: &|_| {} }).unwrap()
}

/// Pairs like the extension does; `same` is what the user answers in the app.
fn pair(v: &SharedVault, same: bool) -> Result<Extension, String> {
    let mut c = Connection::default();
    let (mut hs, first) = begin("Noise_NN_25519_AESGCM_SHA256", b"OmniVault pair v1", None);
    let r = ask_app(&mut c, v, json!({ "op": "pair", "step": "start", "name": "Zen <b>", "d": first }));
    if r["ok"] != true {
        return Err(r["error"].as_str().unwrap().into());
    }
    hs.read_message(&B64.decode(r["d"].as_str().unwrap()).unwrap(), &mut [0; 64]).unwrap();
    let h = hs.get_handshake_hash().to_vec();
    let mut t = hs.into_transport_mode().unwrap();
    let own = [3u8; 32];
    let commit = Sha256::digest([&b"OmniVault pair commit v1"[..], &h, &own].concat());
    let r = ask_app(&mut c, v, json!({ "op": "pair", "step": "commit", "d": seal(&mut t, &commit) }));
    let theirs = unseal(&mut t, &r);
    let d = Sha256::digest([&b"OmniVault pair code v1"[..], &h, &theirs, &own].concat());
    let code = format!("{:06}", u64::from_be_bytes(d[..8].try_into().unwrap()) % 1_000_000);
    let user = std::thread::spawn(move || loop {
        let s = status();
        if s["waiting"].is_object() {
            assert_eq!(s["waiting"], json!({ "name": "Zen b", "code": code }));
            assert!(answer("1", true).is_err());
            return answer(&code, same).unwrap();
        }
        std::thread::sleep(Duration::from_millis(5));
    });
    let r = ask_app(&mut c, v, json!({ "op": "pair", "step": "reveal", "d": seal(&mut t, &own) }));
    user.join().unwrap();
    c.sent(true);
    if r["ok"] != true {
        return Err(r["error"].as_str().unwrap().into());
    }
    let keys = unseal(&mut t, &r);
    Ok(Extension { id: keys[..16].try_into().unwrap(), key: keys[16..].try_into().unwrap() })
}

impl Extension {
    fn connect(&self, v: &SharedVault) -> Result<(Connection, Noise), String> {
        let mut c = Connection::default();
        let (mut hs, first) = begin("Noise_NNpsk0_25519_AESGCM_SHA256", &[&b"OmniVault link v1"[..], &self.id].concat(), Some(&self.key));
        let r = ask_app(&mut c, v, json!({ "op": "open", "id": B64.encode(self.id), "d": first }));
        if r["ok"] != true {
            return Err(r["error"].as_str().unwrap().into());
        }
        hs.read_message(&B64.decode(r["d"].as_str().unwrap()).unwrap(), &mut [0; 64]).unwrap();
        Ok((c, hs.into_transport_mode().unwrap()))
    }
}

fn say(c: &mut Connection, t: &mut Noise, v: &SharedVault, op: &str) -> Value {
    let d = seal(t, json!({ "op": op }).to_string().as_bytes());
    let r = ask_app(c, v, json!({ "op": "msg", "d": d }));
    if r["ok"] == true { serde_json::from_slice(&unseal(t, &r)).unwrap() } else { r }
}

fn shared(l: Vec<Unlocked>) -> SharedVault {
    Arc::new(Mutex::new(Vault::Open(l)))
}

/// What starting the app again does.
fn restart() {
    *lock() = None;
}

fn fresh() {
    restart();
    change(|l| l.clear());
}

#[test]
fn pairs_connects_and_locks() {
    let _g = config();
    fresh();
    let v = shared(vec![bitwarden()]);
    assert_eq!(pair(&v, true).err().unwrap(), "not-open");
    open_window();
    let x = pair(&v, true).unwrap();
    assert!(!status()["open"].as_bool().unwrap(), "one pairing per opening");
    assert!(status()["browsers"][0]["keys"].is_null());

    let (mut c, mut t) = x.connect(&v).unwrap();
    assert_eq!(say(&mut c, &mut t, &v, "status"), json!({ "ok": true, "version": env!("CARGO_PKG_VERSION"), "locked": false }));
    assert_eq!(say(&mut c, &mut t, &v, "list")["error"], "unknown-op");
    assert_eq!(x.connect(&v).err().unwrap(), "in-use");
    assert_eq!(status()["browsers"][0]["twice"], true);
    assert_eq!(say(&mut c, &mut t, &v, "lock")["ok"], true);
    assert_eq!(say(&mut c, &mut t, &v, "status")["locked"], true);
    assert_eq!(ask_app(&mut c, &v, json!({ "op": "close" }))["ok"], true);
    assert_eq!(status()["browsers"][0]["connected"], false);
    assert!(x.connect(&v).is_ok(), "the key stays in memory while locked");
}

#[test]
fn every_browser_hears_about_unlocking() {
    let _g = config();
    fresh();
    let v = shared(vec![bitwarden()]);
    let two: Vec<_> = (0..2)
        .map(|_| {
            open_window();
            pair(&v, true).unwrap()
        })
        .collect();
    let mut open: Vec<_> = two.iter().map(|x| x.connect(&v).unwrap()).collect();
    let swap = |to: Vault| std::mem::replace(&mut *v.lock().unwrap(), to);
    let ask = |t: &mut Noise, c: &mut Connection, locked: bool| {
        let d = seal(t, json!({ "op": "wait", "locked": locked }).to_string().as_bytes());
        ask_app(c, &v, json!({ "op": "msg", "d": d }));
        assert!(c.is_waiting());
    };
    let answer = |t: &mut Noise, r: Value| serde_json::from_slice::<Value>(&unseal(t, &r)).unwrap()["locked"].clone();
    for (c, t) in &mut open {
        ask(t, c, false);
        assert!(c.look(&v, &NOTHING).is_none(), "nothing changed");
    }
    let accounts = swap(Vault::Locked(None));
    for (c, t) in &mut open {
        assert_eq!(answer(t, c.look(&v, &NOTHING).unwrap()), true);
        assert!(!c.is_waiting());
        ask(t, c, true);
        assert!(c.look(&v, &NOTHING).is_none());
    }
    swap(accounts);
    for (c, t) in &mut open {
        assert_eq!(answer(t, c.look(&v, &NOTHING).unwrap()), false);
        // the next request ends the waiting, and the order of the answers stays
        ask(t, c, false);
        assert_eq!(answer(t, c.stop_waiting(&v, &NOTHING)), false);
        assert_eq!(say(c, t, &v, "status")["locked"], false);
    }
    // a removed browser is told nothing
    let (c, t) = &mut open[0];
    ask(t, c, false);
    remove(&B64.encode(two[0].id));
    assert_eq!(c.look(&v, &NOTHING).unwrap()["error"], "closed");
}

#[test]
fn after_a_start_the_app_reports_once_it_can_prove_itself() {
    let _g = config();
    fresh();
    let v = shared(vec![bitwarden()]);
    open_window();
    let x = pair(&v, true).unwrap();
    restart();
    let accounts = std::mem::replace(&mut *v.lock().unwrap(), Vault::Locked(None));
    let mut c = Connection::default();
    let (mut hs, first) = begin("Noise_NNpsk0_25519_AESGCM_SHA256", &[&b"OmniVault link v1"[..], &x.id].concat(), Some(&x.key));
    ask_app(&mut c, &v, json!({ "op": "open", "id": B64.encode(x.id), "d": first, "wait": true }));
    assert!(c.is_waiting() && c.look(&v, &NOTHING).is_none());
    *v.lock().unwrap() = accounts;
    let r = c.look(&v, &NOTHING).unwrap();
    hs.read_message(&B64.decode(r["d"].as_str().unwrap()).unwrap(), &mut [0; 64]).unwrap();
    let mut t = hs.into_transport_mode().unwrap();
    assert_eq!(say(&mut c, &mut t, &v, "status")["locked"], false);
    // a browser that is not paired does not get to wait
    let mut c = Connection::default();
    assert_eq!(ask_app(&mut c, &v, json!({ "op": "open", "id": B64.encode([9; 16]), "d": "", "wait": true }))["error"], "not-paired");
    assert!(!c.is_waiting());
}

#[test]
fn fills_only_released_accounts_after_a_yes() {
    let _g = config();
    fresh();
    let mut account = kdbx("browsers-fill");
    let key = account.key.clone();
    account.save(None, &json!({ "type": 1, "name": "Shop", "notes": "", "login": { "username": "ada", "password": "one", "totp": "", "uris": ["https://shop.example"] }, "fields": [] })).unwrap();
    let v = shared(vec![account]);
    open_window();
    let x = pair(&v, true).unwrap();
    let (mut c, mut t) = x.connect(&v).unwrap();
    let view = || fill::view(&v, "", accounts).unwrap();
    let ask = |c: &mut Connection, t: &mut Noise| {
        let d = seal(t, json!({ "op": "fill", "url": "https://shop.example/login" }).to_string().as_bytes());
        ask_app(c, &v, json!({ "op": "msg", "d": d }));
        assert!(c.is_waiting() && c.look(&v, &NOTHING).is_none());
        view()
    };
    let shown = ask(&mut c, &mut t);
    assert_eq!((&shown["browser"], &shown["accounts"], &shown["total"]), (&json!("Zen b"), &json!(0), &json!(0)), "nothing is released by itself");
    set_accounts(&B64.encode(x.id), &[key]);
    let id = view()["items"][0]["id"].as_str().unwrap().to_string();
    std::thread::sleep(Duration::from_millis(550));
    fill::choose(&v, shown["no"].as_u64().unwrap(), &id, accounts).unwrap();
    let r = c.look(&v, &NOTHING).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&unseal(&mut t, &r)).unwrap(), json!({ "ok": true, "username": "ada", "password": "one" }));
    assert_eq!(status()["browsers"][0]["filled"], json!(["https://shop.example"]));
    // a removed browser gets nothing, whatever was confirmed before
    remove(&B64.encode(x.id));
    assert_eq!(say(&mut c, &mut t, &v, "status")["error"], "closed");
}

#[test]
fn the_key_needs_the_account_after_a_restart() {
    let _g = config();
    fresh();
    let account = bitwarden();
    let v = shared(vec![account, kdbx("browsers")]);
    open_window();
    let x = pair(&v, true).unwrap();
    let text = read_json(FILE).to_string();
    assert!(!text.contains(&B64.encode(x.key)));
    restart();
    assert_eq!(x.connect(&Arc::new(Mutex::new(Vault::Locked(None)))).err().unwrap(), "locked");
    assert_eq!(x.connect(&shared(vec![bitwarden()])).err().unwrap(), "locked", "another account of the same name");
    assert!(x.connect(&v).is_ok());
    // locking right after unlocking keeps the key too
    restart();
    lock_all(&mut v.lock().unwrap(), false);
    assert!(x.connect(&v).is_ok());
}

#[test]
fn without_an_account_key_the_browser_is_known_only_until_the_end() {
    let _g = config();
    fresh();
    let v = shared(vec![kdbx("browsers-only")]);
    open_window();
    let x = pair(&v, true).unwrap();
    assert!(status()["browsers"][0]["lasting"].is_null());
    assert!(x.connect(&v).is_ok());
    restart();
    assert_eq!(x.connect(&v).err().unwrap(), "not-paired");
}

#[test]
fn nothing_is_kept_without_the_users_yes() {
    let _g = config();
    fresh();
    let v = shared(vec![bitwarden()]);
    open_window();
    for _ in 0..3 {
        assert_eq!(pair(&v, false).err().unwrap(), "declined");
    }
    assert_eq!(pair(&v, true).err().unwrap(), "not-open", "three attempts per opening");
    assert_eq!(status()["browsers"], json!([]));
    open_window();
    lock_all(&mut v.lock().unwrap(), false);
    assert_eq!(status()["open"], false, "locking ends the pairing");
    open_window();
    assert_eq!(pair(&v, true).err().unwrap(), "not-open", "not while locked");
}

#[test]
fn removing_works_at_once() {
    let _g = config();
    fresh();
    let v = shared(vec![bitwarden()]);
    open_window();
    let x = pair(&v, true).unwrap();
    let (mut c, mut t) = x.connect(&v).unwrap();
    remove(&B64.encode(x.id));
    assert_eq!(say(&mut c, &mut t, &v, "lock")["error"], "closed");
    assert!(matches!(*v.lock().unwrap(), Vault::Open(_)));
    assert_eq!(x.connect(&v).err().unwrap(), "not-paired");
}

#[test]
fn a_wrong_key_gets_nothing() {
    let _g = config();
    fresh();
    let v = shared(vec![bitwarden()]);
    open_window();
    let mut x = pair(&v, true).unwrap();
    let mut c = Connection::default();
    assert_eq!(ask_app(&mut c, &v, json!({ "op": "msg", "d": "AAAA" }))["error"], "closed");
    x.key[0] ^= 1;
    assert_eq!(x.connect(&v).err().unwrap(), "refused");
    assert_eq!(status()["browsers"][0]["connected"], false);
    // a pairing whose key did not reach the extension is taken back
    let id = status()["browsers"][0]["id"].as_str().unwrap().to_string();
    Connection { unsent: Some(id), ..Default::default() }.sent(false);
    assert_eq!(status()["browsers"], json!([]));
}
