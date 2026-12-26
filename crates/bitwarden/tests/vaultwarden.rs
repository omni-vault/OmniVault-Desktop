//! Integration tests against a real Vaultwarden. Start one and seed it first (see README):
//!   OV_VW_SEED=/path/to/seed.json cargo test -p omnivault-bitwarden
//! Without OV_VW_SEED the tests are skipped.

use omnivault_bitwarden::{crypto, Client, Error, Vault};
use serde_json::Value;

/// Tests that change the shared account take this lock so that tests reading it do not see half-finished edits.
static ACCOUNT: std::sync::Mutex<()> = std::sync::Mutex::new(());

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
    let _g = ACCOUNT.lock().unwrap_or_else(|e| e.into_inner());
    let (c, sess) = login(&s, "pbkdf2");
    let v = Vault::from_sync(&c.sync(&sess).unwrap(), &sess.user_key).unwrap();
    assert!(v.skipped.is_empty(), "skipped: {:?}", v.skipped);
    let all = v.list("", false);
    let gh = all.iter().find(|i| i.title == "GitHub").expect("GitHub");
    assert_eq!(gh.subtitle, "alice");
    assert_eq!(v.folders().iter().find(|f| Some(&f.0) == gh.folder_id.as_ref()).map(|f| f.1.as_str()), Some("Arbeit"));
    assert_eq!(&*v.secret(&gh.id, "login.password").unwrap(), "gh-pass");
    // organization item, decrypted with the RSA-wrapped organization key
    let wiki = all.iter().find(|i| i.title == "Team-Wiki").expect("org item");
    assert!(wiki.organization);
    assert_eq!(&*v.secret(&wiki.id, "login.password").unwrap(), "wiki-pass");
    assert_eq!(v.list("bank", false).len(), 1);
}

#[test]
fn argon2id_account() {
    let Some(s) = seed() else { return };
    let (c, sess) = login(&s, "argon2id");
    let v = Vault::from_sync(&c.sync(&sess).unwrap(), &sess.user_key).unwrap();
    let b = v.list("bank", false);
    assert_eq!(b[0].subtitle, "alice@bank");
    assert_eq!(&*v.secret(&b[0].id, "login.password").unwrap(), "bank-pass");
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
    assert!(!v.list("github", false).is_empty());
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
    assert_eq!(v.list("bank", false).len(), 1);
    assert!(matches!(back.unlock("wrong"), Err(Error::BadPassword)));
}

#[test]
fn every_item_type_round_trips() {
    use serde_json::json;
    let Some(s) = seed() else { return };
    let _g = ACCOUNT.lock().unwrap_or_else(|e| e.into_inner());
    let (c, sess) = login(&s, "pbkdf2");
    let reload = || Vault::from_sync(&c.sync(&sess).unwrap(), &sess.user_key).unwrap();
    let items = [
        json!({ "type": 1, "name": "T login", "notes": "n", "login": { "username": "u", "password": "pw-1", "totp": "JBSWY3DPEHPK3PXP", "uris": ["https://a.example", "https://b.example"] },
                "fields": [{ "name": "pin", "value": "1234", "type": 1 }, { "name": "agree", "value": "true", "type": 2 }] }),
        json!({ "type": 2, "name": "T note", "notes": "secret text" }),
        json!({ "type": 3, "name": "T card", "card": { "cardholderName": "A B", "brand": "Visa", "number": "4111111111111111", "expMonth": "12", "expYear": "2031", "code": "123" } }),
        json!({ "type": 4, "name": "T identity", "identity": { "firstName": "Ada", "lastName": "Lovelace", "email": "ada@example.org", "address1": "1 Main St", "country": "GB" } }),
    ];
    let mut ids = Vec::new();
    for it in &items {
        let v = reload();
        let r = c.create_cipher(&sess, v.build_new(it).unwrap()).unwrap_or_else(|e| panic!("create {}: {e}", it["name"]));
        ids.push(r["id"].as_str().unwrap().to_string());
    }
    let v = reload();
    for (it, id) in items.iter().zip(&ids) {
        let got = v.view(id).unwrap();
        assert_eq!(got["type"], it["type"]);
        assert_eq!(got["name"], it["name"]);
        assert_eq!(got["notes"].as_str().unwrap_or(""), it["notes"].as_str().unwrap_or(""));
        for sec in ["login", "card", "identity"] {
            for (k, val) in it.get(sec).and_then(|x| x.as_object()).into_iter().flatten() {
                assert_eq!(&got[sec][k], val, "{} {sec}.{k}", it["name"]);
            }
        }
    }
    // list subtitles and secrets by path
    let card = v.list("T card", false).remove(0);
    assert_eq!(card.subtitle, "Visa *1111");
    assert_eq!(&*v.secret(&card.id, "card.number").unwrap(), "4111111111111111");
    assert_eq!(v.list("T identity", false)[0].subtitle, "Ada Lovelace");
    assert_eq!(&*v.secret(&ids[0], "field.0").unwrap(), "1234");
    assert_eq!(v.view(&ids[0]).unwrap()["fields"][1]["type"], 2);

    // edit: favorite, folder, password change goes to history, custom field removed, uri list changed
    let folder = v.folders()[0].0.clone();
    let mut plain = v.view(&ids[0]).unwrap();
    plain["favorite"] = json!(true);
    plain["folderId"] = json!(folder);
    plain["login"]["password"] = json!("pw-2");
    plain["login"]["uris"] = json!(["https://b.example"]);
    plain["fields"] = json!([plain["fields"][0].clone()]);
    c.update_cipher(&sess, &ids[0], v.build_update(&ids[0], &plain).unwrap()).unwrap();
    let v = reload();
    let after = v.view(&ids[0]).unwrap();
    assert_eq!((after["favorite"].clone(), after["folderId"].clone()), (json!(true), json!(folder)));
    assert_eq!(after["login"]["password"], "pw-2");
    assert_eq!(after["login"]["uris"], json!(["https://b.example"]));
    assert_eq!(after["fields"].as_array().unwrap().len(), 1);
    assert_eq!(after["history"][0]["password"], "pw-1");
    assert_eq!(v.list("", false)[0].id, ids[0], "favorites sort first");

    // an existing item with a folder, URI and an organization item keep their data when edited
    for (title, new_pw, old_pw) in [("GitHub", "gh-new", "gh-pass"), ("Team-Wiki", "wiki-new", "wiki-pass")] {
        let item = v.list(title, false).into_iter().find(|i| i.title == title).unwrap();
        let mut p = v.view(&item.id).unwrap();
        p["login"]["password"] = json!(new_pw);
        c.update_cipher(&sess, &item.id, v.build_update(&item.id, &p).unwrap()).unwrap_or_else(|e| panic!("update {title}: {e}"));
        let v2 = reload();
        let a = v2.summary(&item.id).unwrap();
        assert_eq!((a.folder_id.clone(), a.uris.clone()), (item.folder_id.clone(), item.uris.clone()), "{title}");
        assert_eq!(&*v2.secret(&item.id, "login.password").unwrap(), new_pw);
        // put the seeded value back for the other tests
        let mut p = v2.view(&item.id).unwrap();
        p["login"]["password"] = json!(old_pw);
        c.update_cipher(&sess, &item.id, v2.build_update(&item.id, &p).unwrap()).unwrap();
    }

    // trash, restore, delete for good
    c.trash_cipher(&sess, &ids[1]).unwrap();
    let v = reload();
    assert!(v.list("T note", false).is_empty());
    assert_eq!(v.list("T note", true).len(), 1);
    c.restore_cipher(&sess, &ids[1]).unwrap();
    assert_eq!(reload().list("T note", false).len(), 1);
    for id in &ids {
        c.trash_cipher(&sess, id).unwrap();
        c.delete_cipher(&sess, id).unwrap();
    }
    assert!(reload().view(&ids[0]).is_err());
}

#[test]
fn folders_and_attachments() {
    use serde_json::json;
    let Some(s) = seed() else { return };
    let _g = ACCOUNT.lock().unwrap_or_else(|e| e.into_inner());
    let (c, sess) = login(&s, "pbkdf2");
    let reload = || Vault::from_sync(&c.sync(&sess).unwrap(), &sess.user_key).unwrap();
    let v = reload();
    let fid = c.create_folder(&sess, &v.encrypt_folder_name("Rust folder").unwrap()).unwrap();
    let v = reload();
    assert!(v.folders().iter().any(|f| f.1 == "Rust folder"));
    c.rename_folder(&sess, &fid, &v.encrypt_folder_name("Renamed").unwrap()).unwrap();
    assert!(reload().folders().iter().any(|f| f.1 == "Renamed"));

    let id = c.create_cipher(&sess, v.build_new(&json!({ "type": 1, "name": "With file", "login": { "username": "x" } })).unwrap()).unwrap()["id"].as_str().unwrap().to_string();
    let data: Vec<u8> = (0..70_000u32).map(|i| (i * 31 % 251) as u8).collect();
    let v = reload();
    let (n, k, bytes) = v.encrypt_attachment(&id, "report.bin", &data).unwrap();
    c.upload_attachment(&sess, &id, &n, &k, &bytes).expect("upload");
    let v = reload();
    let view = v.view(&id).unwrap();
    assert_eq!(view["attachments"][0]["fileName"], "report.bin");
    let aid = view["attachments"][0]["id"].as_str().unwrap();
    let down = c.download_attachment(&sess, &id, aid).expect("download");
    assert_eq!(&*v.decrypt_attachment(&id, aid, &down).unwrap(), &data[..]);
    let mut bad = down.clone();
    bad[60] ^= 1;
    assert!(v.decrypt_attachment(&id, aid, &bad).is_err());

    c.delete_cipher(&sess, &id).unwrap();
    c.delete_folder(&sess, &fid).unwrap();
    assert!(!reload().folders().iter().any(|f| f.1 == "Renamed"));
}

#[test]
fn report_finds_weak_and_reused() {
    use serde_json::json;
    let Some(s) = seed() else { return };
    let (c, sess) = login(&s, "argon2id");
    let reload = || Vault::from_sync(&c.sync(&sess).unwrap(), &sess.user_key).unwrap();
    let mut ids = Vec::new();
    for (n, pw) in [("R1", "Tr0ub4dor&3-horse-Q9"), ("R2", "Tr0ub4dor&3-horse-Q9"), ("R3", "abc123")] {
        let v = reload();
        let r = c.create_cipher(&sess, v.build_new(&json!({ "type": 1, "name": n, "login": { "username": "u", "password": pw, "uris": ["http://plain.example"] } })).unwrap()).unwrap();
        ids.push(r["id"].as_str().unwrap().to_string());
    }
    let rep = reload().report().unwrap();
    let has = |k: &str, id: &str| rep[k].as_array().unwrap().iter().any(|x| x == id || x.as_array().map_or(false, |g| g.iter().any(|y| y == id)));
    assert!(has("reused", &ids[0]) && has("reused", &ids[1]) && !has("reused", &ids[2]));
    assert!(has("weak", &ids[2]) && !has("weak", &ids[0]));
    assert!(has("unsecured", &ids[0]));
    for id in &ids {
        c.trash_cipher(&sess, id).unwrap();
        c.delete_cipher(&sess, id).unwrap();
    }
}

#[test]
fn single_item_changes_without_full_sync() {
    use omnivault_bitwarden::cache::Snapshot;
    use serde_json::json;
    let Some(s) = seed() else { return };
    let _g = ACCOUNT.lock().unwrap_or_else(|e| e.into_inner());
    let (c, sess) = login(&s, "argon2id");
    let mut v = Vault::from_sync(&c.sync(&sess).unwrap(), &sess.user_key).unwrap();
    // create: the server's reply is enough to show the item
    let reply = c.create_cipher(&sess, v.build_new(&json!({ "type": 1, "name": "Incremental", "login": { "username": "inc-user", "password": "inc-pw-1" } })).unwrap()).unwrap();
    let id = reply["id"].as_str().unwrap().to_string();
    v.upsert_cipher(&reply).unwrap();
    assert_eq!(&*v.secret(&id, "login.password").unwrap(), "inc-pw-1");
    // edit
    let mut view = v.view(&id).unwrap();
    view["login"]["password"] = json!("inc-pw-2");
    let reply = c.update_cipher(&sess, &id, v.build_update(&id, &view).unwrap()).unwrap();
    v.upsert_cipher(&reply).unwrap();
    assert_eq!(&*v.secret(&id, "login.password").unwrap(), "inc-pw-2");
    assert_eq!(v.view(&id).unwrap()["history"].as_array().unwrap().len(), 1);
    // trash, restore
    c.trash_cipher(&sess, &id).unwrap();
    v.set_deleted(&id, Some(&Vault::now())).unwrap();
    assert!(v.list("Incremental", false).is_empty() && v.list("Incremental", true).len() == 1);
    c.restore_cipher(&sess, &id).unwrap();
    v.set_deleted(&id, None).unwrap();
    assert_eq!(v.list("Incremental", false).len(), 1);
    // the in-memory vault matches a fresh sync, and the snapshot built from it unlocks offline
    let fresh = Vault::from_sync(&c.sync(&sess).unwrap(), &sess.user_key).unwrap();
    assert_eq!(v.list("", false).len(), fresh.list("", false).len());
    assert_eq!(v.list("", true).len(), fresh.list("", true).len());
    let snap = Snapshot::new("127.0.0.1", &sess, v.to_sync());
    let back = Snapshot::from_json(&serde_json::from_str(&snap.to_json().to_string()).unwrap()).unwrap();
    let off = back.unlock(s["argon2id"]["password"].as_str().unwrap()).unwrap();
    assert_eq!(&*off.secret(&id, "login.password").unwrap(), "inc-pw-2");
    // delete for good
    c.trash_cipher(&sess, &id).unwrap();
    c.delete_cipher(&sess, &id).unwrap();
    v.remove_cipher(&id);
    assert!(v.list("Incremental", false).is_empty() && v.list("Incremental", true).is_empty());
}
