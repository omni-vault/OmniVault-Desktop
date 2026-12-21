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
    let v = Vault::from_sync(&c.sync(&sess).unwrap(), &sess).unwrap();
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
    let v = Vault::from_sync(&c.sync(&sess).unwrap(), &sess).unwrap();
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
