use std::sync::{Arc, Mutex};

use super::*;
use crate::items::tests::{config, kdbx};
use crate::state::lock_all;

const ME: Id = [1; 16];

/// An account with logins: (title, address, password).
fn account(name: &str, logins: &[(&str, &str, &str)]) -> Unlocked {
    let mut u = kdbx(name);
    for (title, uri, password) in logins {
        let uris: Vec<&str> = Some(*uri).filter(|u| !u.is_empty()).into_iter().collect();
        u.save(None, &json!({ "type": 1, "name": title, "notes": "", "login": { "username": "ada", "password": password, "totp": "", "uris": uris }, "fields": [] })).unwrap();
    }
    u
}

struct Setup {
    vault: SharedVault,
    accounts: Vec<String>,
    steps: Mutex<Vec<&'static str>>,
}

fn setup(l: Vec<Unlocked>) -> Setup {
    *STATE.lock().unwrap_or_else(|p| p.into_inner()) = None;
    let accounts = l.iter().map(|u| u.key.clone()).collect();
    Setup { vault: Arc::new(Mutex::new(Vault::Open(l))), accounts, steps: Mutex::default() }
}

impl Setup {
    fn ask(&self, req: Value) -> Result<(u64, Option<Login>), ()> {
        start(&self.vault, ME, "Zen", &req, &self.accounts)
    }

    fn look(&self, no: u64) -> Option<Option<Login>> {
        look(&self.vault, no, &|s| self.steps.lock().unwrap().push(match s { Step::Confirm => "confirm", Step::Unlock => "unlock", Step::Close => "close" }))
    }

    fn view(&self, query: &str) -> Value {
        view(&self.vault, query, |_| self.accounts.clone()).unwrap_or_default()
    }

    /// Opens the window and lets the first moment pass.
    fn open(&self, url: &str) -> u64 {
        let (no, l) = self.ask(json!({ "url": url })).unwrap();
        assert!(l.is_none() && self.look(no).is_none());
        settle();
        no
    }

    fn id(&self, title: &str) -> String {
        self.view(title)["items"][0]["id"].as_str().unwrap().to_string()
    }

    fn choose(&self, no: u64, id: &str) -> Result<Option<String>, String> {
        choose(&self.vault, no, id, |_| self.accounts.clone())
    }
}

fn settle() {
    with(|s| {
        let q = s.question.as_mut().unwrap();
        q.shown = q.shown.and_then(|t| t.checked_sub(SETTLE));
    });
}

fn password(a: Option<Option<Login>>) -> String {
    a.unwrap().unwrap().password.to_string()
}

#[test]
fn asks_once_per_address_until_locked() {
    let _g = config();
    let s = setup(vec![account("fill-once", &[("Shop", "https://shop.example", "one"), ("Bank", "https://bank.example", "two")])]);
    let (no, _) = s.ask(json!({ "url": "https://www.shop.example/login" })).unwrap();
    assert!(s.look(no).is_none());
    let v = s.view("");
    assert_eq!((v["page"]["sub"].as_str(), v["page"]["domain"].as_str(), v["total"].as_u64()), (Some("www."), Some("shop.example"), Some(1)));
    let id = s.id("Shop");
    assert!(s.choose(no, &id).is_err(), "not in the first moment");
    assert!(s.ask(json!({ "url": "https://bank.example" })).is_err(), "one question at a time");
    settle();
    assert_eq!(s.choose(no, &id).unwrap(), None);
    assert!(s.choose(no, &id).is_err(), "decided");
    assert_eq!(password(s.look(no)), "one");
    assert_eq!(*s.steps.lock().unwrap(), ["confirm", "close"]);
    assert_eq!(granted(&ME), ["https://www.shop.example"]);
    // the same address again, another origin, and the wish to choose
    assert_eq!(&*s.ask(json!({ "url": "https://www.shop.example/other" })).unwrap().1.unwrap().password, "one");
    for req in [json!({ "url": "https://shop.example/" }), json!({ "url": "https://www.shop.example/", "choose": true })] {
        let (no, l) = s.ask(req).unwrap();
        assert!(l.is_none());
        cancel(no, &|_| {});
    }
    // a changed password and locking ask again
    let changed = json!({ "type": 1, "name": "Shop", "notes": "", "login": { "username": "ada", "password": "new", "totp": "", "uris": ["https://shop.example"] }, "fields": [] });
    unlocked(&mut s.vault.lock().unwrap(), &Target::Item(id.clone())).unwrap().save(Some(&id), &changed).unwrap();
    let no = s.open("https://www.shop.example/");
    s.choose(no, &id).unwrap();
    assert_eq!(password(s.look(no)), "new");
    lock_all(&mut s.vault.lock().unwrap(), false);
    assert!(granted(&ME).is_empty());
}

#[test]
fn other_and_missing_addresses_are_never_remembered() {
    let _g = config();
    let s = setup(vec![account("fill-other", &[("Shop", "https://shop.example", "one"), ("Bare", "", "three")])]);
    let no = s.open("https://shop.example.evil.example/");
    assert_eq!(s.view("")["total"], 0);
    assert_eq!(s.view("shop")["items"][0]["fit"], "other");
    assert_eq!(s.view("shop")["items"][0]["bind"], true);
    assert_eq!(s.choose(no, &s.id("Shop")).unwrap().as_deref(), Some("https://shop.example.evil.example"), "only if the user wants it");
    assert_eq!(password(s.look(no)), "one");
    let no = s.open("https://new.example/x");
    assert_eq!(s.view("bare")["items"][0]["fit"], "unknown");
    assert_eq!(s.choose(no, &s.id("Bare")).unwrap().as_deref(), Some("https://new.example"));
    s.look(no).unwrap().unwrap();
    assert!(granted(&ME).is_empty());
}

#[test]
fn offers_no_address_over_http_or_in_a_frame() {
    let _g = config();
    let s = setup(vec![account("fill-bind", &[("Shop", "https://shop.example", "one")])]);
    for req in [json!({ "url": "http://other.example/" }), json!({ "url": "http://shop.example/" }), json!({ "url": "https://news.example/", "frame": "https://other.example/" }), json!({ "url": "https://shop.example/" })] {
        let (no, _) = s.ask(req.clone()).unwrap();
        assert!(s.look(no).is_none());
        settle();
        assert_eq!(s.view("shop")["items"][0]["bind"], false, "{req}");
        assert_eq!(s.choose(no, &s.id("Shop")).unwrap(), None, "{req}");
        s.look(no).unwrap().unwrap();
        forget();
    }
}

#[test]
fn waits_for_signing_in_to_a_locked_account() {
    let _g = config();
    let mut s = setup(vec![account("fill-one", &[("One", "https://one.example", "one")]), account("fill-two", &[("Shop", "https://shop.example", "two")])]);
    let two = match &mut *s.vault.lock().unwrap() {
        Vault::Open(l) => l.pop().unwrap(),
        _ => panic!(),
    };
    let key = two.key.clone();
    crate::state::remember_account(json!({ "key": key, "kind": "kdbx", "server": "two", "email": "Second" }));
    crate::state::remember_account(json!({ "key": "other", "kind": "kdbx", "server": "x", "email": "Not for this browser" }));
    let no = s.open("https://shop.example/");
    assert_eq!(s.view("")["closed"], json!([{ "key": key, "name": "Second" }]));
    let allowed = |_: &Id| s.accounts.clone();
    assert!(sign_in(&s.vault, no, "other", allowed).is_err());
    // giving up brings the question back
    sign_in(&s.vault, no, &key, allowed).unwrap();
    assert!(s.look(no).is_none() && s.steps.lock().unwrap().len() == 1);
    back();
    assert!(s.look(no).is_none() && s.steps.lock().unwrap().len() == 2);
    // signing in may take longer than a question, and the question then has its own time
    sign_in(&s.vault, no, &key, allowed).unwrap();
    with(|s| s.question.as_mut().unwrap().since -= LIMIT + Duration::from_secs(1));
    assert!(s.look(no).is_none() && s.steps.lock().unwrap().len() == 2);
    crate::state::add_account(&s.vault, two);
    assert!(s.look(no).is_none());
    assert_eq!(*s.steps.lock().unwrap(), ["confirm", "confirm", "confirm"]);
    assert_eq!((s.view("")["closed"].clone(), s.view("")["total"].clone()), (json!([]), json!(1)));
    assert!(s.choose(no, &s.id("Shop")).is_err(), "not in the first moment");
    settle();
    s.choose(no, &s.id("Shop")).unwrap();
    assert_eq!(password(s.look(no)), "two");
    s.accounts.clear();
}

#[test]
fn a_frame_of_another_site_never_fits() {
    let _g = config();
    let s = setup(vec![account("fill-frame", &[("Shop", "https://shop.example", "one")])]);
    let fit = |page: &str, frame: &str| {
        let (no, _) = s.ask(json!({ "url": page, "frame": frame })).unwrap();
        let v = s.view("shop");
        cancel(no, &|_| {});
        (v["items"][0]["fit"].as_str().unwrap().to_string(), v["foreign"] == true)
    };
    assert_eq!(fit("https://news.example/", "https://shop.example/login"), ("other".into(), true));
    assert_eq!(fit("https://www.shop.example/", "https://login.shop.example/"), ("fits".into(), false));
    assert_eq!(fit("https://shop.example/", "https://ads.example/"), ("other".into(), true));
    assert!(s.ask(json!({ "url": "https://shop.example/", "frame": "about:srcdoc" })).is_err());
    assert!(s.ask(json!({ "url": "file:///etc/passwd" })).is_err());
}

#[test]
fn only_accounts_the_user_released() {
    let _g = config();
    let mut s = setup(vec![account("fill-a", &[("Shop", "https://shop.example", "one")]), account("fill-b", &[("Shop too", "https://shop.example", "two")])]);
    let no = s.open("https://shop.example/");
    assert_eq!(s.view("")["total"], 2);
    let id = s.id("too");
    s.accounts.pop();
    assert_eq!(s.view("")["total"], 1);
    assert!(s.choose(no, &id).is_err());
    s.accounts.clear();
    assert_eq!((s.view("shop")["total"].clone(), s.view("")["accounts"].clone()), (json!(0), json!(0)));
}

#[test]
fn refusing_twice_and_flooding_pause_the_browser() {
    let _g = config();
    let s = setup(vec![account("fill-no", &[("Shop", "https://shop.example", "one")])]);
    for _ in 0..REFUSALS {
        let no = s.open("https://shop.example/");
        refuse(no);
        assert!(s.look(no).unwrap().is_none());
    }
    assert!(s.ask(json!({ "url": "https://shop.example/" })).is_err());
    assert!(start(&s.vault, [2; 16], "Other", &json!({ "url": "https://shop.example/" }), &[]).is_ok(), "other browsers go on");
    let s = setup(vec![]);
    for _ in 0..FLOOD {
        let (no, _) = s.ask(json!({ "url": "https://shop.example/" })).unwrap();
        cancel(no, &|_| {});
    }
    assert!(s.ask(json!({ "url": "https://shop.example/" })).is_err());
}

#[test]
fn waits_for_unlocking_and_for_the_time() {
    let _g = config();
    let s = setup(vec![account("fill-locked", &[("Shop", "https://shop.example", "one")])]);
    let open = std::mem::replace(&mut *s.vault.lock().unwrap(), Vault::Locked(None));
    let (no, _) = s.ask(json!({ "url": "https://shop.example/" })).unwrap();
    assert!(s.look(no).is_none() && s.look(no).is_none());
    assert!(s.view("").is_null());
    *s.vault.lock().unwrap() = open;
    assert!(s.look(no).is_none());
    assert_eq!(*s.steps.lock().unwrap(), ["unlock", "confirm"]);
    with(|s| s.question.as_mut().unwrap().since -= LIMIT + Duration::from_secs(1));
    assert!(s.look(no).unwrap().is_none());
    // a browser that is disconnected meanwhile gets nothing
    let no = s.open("https://shop.example/");
    let id = s.id("Shop");
    forget_browser(&ME);
    assert!(s.choose(no, &id).is_err() && s.look(no).unwrap().is_none());
}
