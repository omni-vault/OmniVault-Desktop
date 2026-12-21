//! Integration tests against a real Vaultwarden. Start one and seed it first (see README):
//!   OV_VW_SEED=/path/to/seed.json cargo test -p omnivault-bitwarden
//! Without OV_VW_SEED the tests are skipped.

use omnivault_bitwarden::{crypto, Client, Error, Vault};
use serde_json::Value;

fn seed() -> Option<Value> {
    let p = std::env::var("OV_VW_SEED").ok()?;
    Some(serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap())
}

fn login(s: &Value, key: &str) -> (Client, omnivault_bitwarden::Session) {
    let c = Client::new(s["origin"].as_str().unwrap());
    let a = &s[key];
    let sess = c.login(a["email"].as_str().unwrap(), a["password"].as_str().unwrap()).expect("login");
    (c, sess)
}

#[test]
fn pbkdf2_account_with_folder_and_organization() {
    let Some(s) = seed() else { return };
    let (c, sess) = login(&s, "pbkdf2");
    let v = Vault::from_sync(&c.sync(&sess).unwrap(), &sess.user_key).unwrap();
    assert!(v.skipped.is_empty(), "skipped: {:?}", v.skipped);
    let all = v.list("");
    let gh = all.iter().find(|i| i.title == "GitHub").expect("GitHub");
    assert_eq!(gh.user, "alice");
    assert_eq!(gh.folder.as_deref(), Some("Arbeit"));
    assert_eq!(&**v.get(&gh.id).unwrap().password.as_ref().unwrap(), "gh-pass");
    // organization item, decrypted with the RSA-wrapped organization key
    let wiki = all.iter().find(|i| i.title == "Team-Wiki").expect("org item");
    assert!(wiki.organization);
    assert_eq!(&**v.get(&wiki.id).unwrap().password.as_ref().unwrap(), "wiki-pass");
    assert_eq!(v.list("bank").len(), 1);
}

#[test]
fn argon2id_account() {
    let Some(s) = seed() else { return };
    let (c, sess) = login(&s, "argon2id");
    let v = Vault::from_sync(&c.sync(&sess).unwrap(), &sess.user_key).unwrap();
    let b = v.list("bank");
    assert_eq!(b[0].user, "alice@bank");
    assert_eq!(&**v.get(&b[0].id).unwrap().password.as_ref().unwrap(), "bank-pass");
}

#[test]
fn wrong_password_is_rejected() {
    let Some(s) = seed() else { return };
    let c = Client::new(s["origin"].as_str().unwrap());
    let r = c.login(s["pbkdf2"]["email"].as_str().unwrap(), "not-the-password");
    assert!(matches!(r, Err(Error::Server { .. }) | Err(Error::BadPassword)), "{:?}", r.err());
}

#[test]
fn tampered_ciphertext_is_refused() {
    let Some(s) = seed() else { return };
    let (c, sess) = login(&s, "pbkdf2");
    let sync = c.sync(&sess).unwrap();
    let name = sync["ciphers"][0]["name"].as_str().unwrap().to_string();
    let mut parts: Vec<String> = name.split('|').map(String::from).collect();
    // flip a bit of the ciphertext: the MAC must fail before anything is decrypted
    let mut ct = base64_decode(&parts[1]);
    ct[0] ^= 1;
    parts[1] = base64_encode(&ct);
    let r = crypto::decrypt_string(&parts.join("|"), &sess.user_key);
    assert!(matches!(r, Err(Error::Crypto(ref m)) if m == "MAC check failed"));
}

fn base64_decode(s: &str) -> Vec<u8> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD.decode(s).unwrap()
}
fn base64_encode(b: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD.encode(b)
}

/// Known-answer checks that need no server.
#[test]
fn key_derivation_is_deterministic_and_stretching_differs() {
    let k = crypto::derive_master_key("pw", " A@Example.com ", &crypto::KdfConfig::Pbkdf2 { iterations: 1000 }).unwrap();
    let k2 = crypto::derive_master_key("pw", "a@example.com", &crypto::KdfConfig::Pbkdf2 { iterations: 1000 }).unwrap();
    assert_eq!(*k, *k2);
    let s = crypto::stretch_master_key(&k);
    assert_ne!(*s.enc, **s.mac.as_ref().unwrap());
    assert_ne!(crypto::master_password_hash(&k, "pw"), crypto::master_password_hash(&k, "pw2"));
}

#[test]
fn authenticator_second_factor() {
    use omnivault_bitwarden::totp;
    let Some(s) = seed() else { return };
    let c = Client::new(s["origin"].as_str().unwrap());
    let (email, pw) = (s["twofactor"]["email"].as_str().unwrap(), s["twofactor"]["password"].as_str().unwrap());
    let sess = c.login(email, pw).expect("login before 2FA");

    // turn on the authenticator second factor through the server API
    let kdf = c.prelogin(email).unwrap();
    let mk = crypto::derive_master_key(pw, email, &kdf).unwrap();
    let hash = crypto::master_password_hash(&mk, pw);
    let api = &c.endpoints.api;
    let auth = format!("Bearer {}", sess.access_token.as_str());
    let got: Value = ureq::post(&format!("{api}/two-factor/get-authenticator")).set("Authorization", &auth)
        .send_json(serde_json::json!({ "masterPasswordHash": hash })).unwrap().into_json().unwrap();
    let key = got["authenticator"]["key"].as_str().unwrap_or_else(|| panic!("response: {got}")).to_string();
    let uvt = got["userVerificationToken"].as_str().unwrap().to_string();
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let code = totp::current(&key, now()).unwrap().0;
    ureq::put(&format!("{api}/two-factor/authenticator")).set("Authorization", &auth)
        .send_json(serde_json::json!({ "masterPasswordHash": hash, "token": code, "key": key, "userVerificationToken": uvt })).expect("activate 2FA");

    // now the plain login must ask for a second factor
    match c.login(email, pw) {
        Err(Error::TwoFactor(p)) => assert!(p.iter().any(|x| x == "0"), "providers {p:?}"),
        other => panic!("expected TwoFactor, got {:?}", other.err()),
    }
    // wrong code is refused, right code works (a code is single-use per step, so use the next one if needed)
    assert!(c.login_with(email, pw, Some((0, "000000"))).is_err());
    let mut ok = c.login_with(email, pw, Some((0, &totp::current(&key, now()).unwrap().0)));
    if ok.is_err() {
        std::thread::sleep(std::time::Duration::from_secs(31));
        ok = c.login_with(email, pw, Some((0, &totp::current(&key, now()).unwrap().0)));
    }
    let sess = ok.expect("login with second factor");
    let v = Vault::from_sync(&c.sync(&sess).unwrap(), &sess.user_key).unwrap();
    assert!(!v.list("github").is_empty());
}

#[test]
fn offline_snapshot_round_trip() {
    use omnivault_bitwarden::cache::Snapshot;
    let Some(s) = seed() else { return };
    let (c, sess) = login(&s, "argon2id");
    let snap = Snapshot::new("127.0.0.1", &sess, c.sync(&sess).unwrap());
    // through text, as the app stores it
    let text = snap.to_json().to_string();
    let back = Snapshot::from_json(&serde_json::from_str(&text).unwrap()).unwrap();
    let v = back.unlock(s["argon2id"]["password"].as_str().unwrap()).unwrap();
    assert_eq!(v.list("bank").len(), 1);
    assert!(matches!(back.unlock("wrong"), Err(Error::BadPassword)));
}

#[test]
fn create_edit_and_trash_a_login() {
    use omnivault_bitwarden::Fields;
    let Some(s) = seed() else { return };
    let (c, sess) = login(&s, "pbkdf2");
    let reload = || Vault::from_sync(&c.sync(&sess).unwrap(), &sess.user_key).unwrap();
    let v = reload();
    let f = Fields { name: "Created by Rust".into(), username: "rustacean".into(), password: "pw-1".into(), uri: "https://rust.example".into(), totp: String::new(), notes: "n1".into() };
    let created = c.create_cipher(&sess, v.build_new(&f).unwrap()).unwrap();
    let id = created["id"].as_str().unwrap().to_string();

    let v = reload();
    let got = v.editable(&id).expect("created item readable");
    assert_eq!((got.name.as_str(), got.username.as_str(), got.password.as_str(), got.uri.as_str()), ("Created by Rust", "rustacean", "pw-1", "https://rust.example"));

    // edit an item the server already had (GitHub, in a folder, with a URI) and an organization item
    for (title, new_pw) in [("Created by Rust", "pw-2"), ("GitHub", "gh-new"), ("Team-Wiki", "wiki-new")] {
        let v = reload();
        let item = v.list(title).into_iter().find(|i| i.title == title).unwrap();
        let mut f = v.editable(&item.id).unwrap();
        f.password = new_pw.into();
        f.notes = "edited".into();
        c.update_cipher(&sess, &item.id, v.build_update(&item.id, &f).unwrap()).unwrap_or_else(|e| panic!("update {title}: {e}"));
        let v = reload();
        let after = v.get(&item.id).unwrap();
        assert_eq!(&**after.password.as_ref().unwrap(), new_pw, "{title}");
        assert_eq!(after.summary.folder, item.folder, "folder kept: {title}");
        assert_eq!(after.summary.uris, item.uris, "uris kept: {title}");
    }

    c.trash_cipher(&sess, &id).unwrap();
    assert!(reload().list("Created by Rust").is_empty());
}
