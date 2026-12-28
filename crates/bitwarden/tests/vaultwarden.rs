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
    let auth = format!("Bearer {}", c.token_for_tests(&sess));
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
        Err(Error::TwoFactor(p)) => assert!(p.providers.iter().any(|x| x == "0"), "providers {p:?}"),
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

fn date(days: u64) -> String {
    // the server only compares the day, so whole days from the epoch are precise enough here
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 86400 + days;
    let z = d as i64 + 719468;
    let (era, doe) = (z / 146097, z % 146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{m:02}-{:02}T00:00:00.000Z", yoe + era * 400 + (m <= 2) as i64, doy - (153 * mp + 2) / 5 + 1)
}

#[test]
fn expired_token_is_renewed() {
    let Some(s) = seed() else { return };
    let (c, sess) = login(&s, "argon2id");
    c.expire_token(&sess);
    c.sync(&sess).expect("sync after renewal");
}

#[test]
fn api_key_sign_in() {
    let Some(s) = seed() else { return };
    let (c, sess) = login(&s, "argon2id");
    let (email, pw) = (s["argon2id"]["email"].as_str().unwrap(), s["argon2id"]["password"].as_str().unwrap());
    let mk = crypto::derive_master_key(pw, email, &c.prelogin(email).unwrap()).unwrap();
    let auth = format!("Bearer {}", c.token_for_tests(&sess));
    let k: Value = ureq::post(&format!("{}/accounts/api-key", c.endpoints.api)).set("Authorization", &auth)
        .send_json(serde_json::json!({ "masterPasswordHash": crypto::master_password_hash(&mk, pw) })).unwrap().into_json().unwrap();
    let uid = c.sync(&sess).unwrap()["profile"]["id"].as_str().unwrap().to_string();
    let c2 = Client::new(s["origin"].as_str().unwrap());
    let key = k["apiKey"].as_str().unwrap();
    let sess2 = c2.login_api_key(email, pw, &format!("user.{uid}"), key).expect("api key login");
    c2.expire_token(&sess2); // no refresh token here: the grant is repeated
    let v = Vault::from_sync(&c2.sync(&sess2).unwrap(), &sess2.user_key).unwrap();
    assert_eq!(v.list("bank", false).len(), 1);
    assert!(c2.login_api_key(email, pw, &format!("user.{uid}"), "wrong").is_err());
}

#[test]
fn sends_text_and_file() {
    use omnivault_bitwarden::send;
    let Some(s) = seed() else { return };
    let (c, sess) = login(&s, "argon2id");
    // recipient side of current servers: a `send_access` grant for the link's access id, then the content
    let grant = |link: &str, hash: Option<String>| -> Result<String, u16> {
        let id = link.split('/').rev().nth(1).unwrap();
        let hash = hash.unwrap_or_default();
        let mut form = vec![("grant_type", "send_access"), ("client_id", "send"), ("scope", "api.send.access"), ("send_id", id)];
        if !hash.is_empty() {
            form.push(("password_hash_b64", &hash));
        }
        match ureq::post(&format!("{}/connect/token", c.endpoints.identity)).send_form(&form) {
            Ok(r) => Ok(format!("Bearer {}", r.into_json::<Value>().unwrap()["access_token"].as_str().unwrap())),
            Err(ureq::Error::Status(code, _)) => Err(code),
            Err(e) => panic!("{e}"),
        }
    };
    let access = |link: &str, hash: Option<String>| -> Result<Value, u16> {
        let auth = grant(link, hash)?;
        Ok(ureq::post(&format!("{}/sends/access", c.endpoints.api)).set("Authorization", &auth).send_json(serde_json::json!({})).unwrap().into_json().unwrap())
    };
    let key_of = |link: &str| { use base64::Engine; base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(link.rsplit('/').next().unwrap()).unwrap() };

    // text with password
    let key = send::new_key().unwrap();
    let data = serde_json::json!({ "name": "Wi-Fi", "text": "guest-pass", "notes": "n", "deletionDate": date(5), "password": "open-sesame", "maxAccessCount": 3 });
    let raw = c.save_send(&sess, None, send::request(&data, &sess.user_key, &*key, None, None).unwrap()).unwrap();
    let v = send::view(&raw, &sess.user_key, &c.endpoints).unwrap();
    assert_eq!((v["name"].as_str(), v["text"].as_str(), v["hasPassword"].as_bool()), (Some("Wi-Fi"), Some("guest-pass"), Some(true)));
    let link = v["link"].as_str().unwrap();
    assert_eq!(key_of(link), key.to_vec());
    assert!(access(link, None).is_err(), "password must be asked for");
    let got = access(link, Some(send::password_hash("open-sesame", &*key))).unwrap();
    assert_eq!(&*crypto::decrypt_string(got["text"]["text"].as_str().unwrap(), &send::content_key(&*key)).unwrap(), "guest-pass");
    // editing keeps link and password, removing the password opens it
    let id = raw["id"].as_str().unwrap();
    let mut edited = data.clone();
    edited["text"] = "new-pass".into();
    edited["password"] = "".into();
    let old = c.get_send(&sess, id).unwrap();
    let raw2 = c.save_send(&sess, Some(id), send::request(&edited, &sess.user_key, &send::owner_key(&old, &sess.user_key).unwrap(), Some(&old), None).unwrap()).unwrap();
    let v2 = send::view(&raw2, &sess.user_key, &c.endpoints).unwrap();
    assert_eq!((v2["link"].as_str(), v2["hasPassword"].as_bool()), (Some(link), Some(true)));
    c.remove_send_password(&sess, id).unwrap();
    let got = access(link, None).unwrap();
    assert_eq!(&*crypto::decrypt_string(got["text"]["text"].as_str().unwrap(), &send::content_key(&*key)).unwrap(), "new-pass");

    // file
    let key = send::new_key().unwrap();
    let enc = send::encrypt_file(b"file contents", &*key).unwrap();
    let body = send::request(&serde_json::json!({ "name": "File", "deletionDate": date(2) }), &sess.user_key, &*key, None, Some(("a.txt", enc.len()))).unwrap();
    let raw = c.create_file_send(&sess, body, &enc).unwrap();
    let v = send::view(&raw, &sess.user_key, &c.endpoints).unwrap();
    assert_eq!(v["fileName"], "a.txt");
    let acc = access(v["link"].as_str().unwrap(), None).unwrap();
    let dl: Value = ureq::post(&format!("{}/sends/access/file/{}", c.endpoints.api, acc["file"]["id"].as_str().unwrap())).set("Authorization", &grant(v["link"].as_str().unwrap(), None).unwrap()).send_json(serde_json::json!({})).unwrap().into_json().unwrap();
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut ureq::get(dl["url"].as_str().unwrap()).call().unwrap().into_reader(), &mut bytes).unwrap();
    assert_eq!(&*crypto::decrypt_bytes(&bytes, &send::content_key(&*key)).unwrap(), b"file contents");

    let n = c.list_sends(&sess).unwrap().len();
    assert!(n >= 2);
    c.delete_send(&sess, id).unwrap();
    c.delete_send(&sess, raw["id"].as_str().unwrap()).unwrap();
    assert_eq!(c.list_sends(&sess).unwrap().len(), n - 2);
}

#[test]
fn stale_changes_are_refused() {
    let Some(s) = seed() else { return };
    let _g = ACCOUNT.lock().unwrap_or_else(|e| e.into_inner());
    let (c, sess) = login(&s, "pbkdf2");
    let mut v = Vault::from_sync(&c.sync(&sess).unwrap(), &sess.user_key).unwrap();
    let new = c.create_cipher(&sess, v.build_new(&serde_json::json!({ "type": 2, "name": "Conflict", "notes": "1" })).unwrap()).unwrap();
    v.upsert_cipher(&new).unwrap();
    let id = new["id"].as_str().unwrap();
    let mut plain = v.view(id).unwrap();
    plain["notes"] = "2".into();
    std::thread::sleep(std::time::Duration::from_millis(2500)); // the server tolerates a second
    c.update_cipher(&sess, id, v.build_update(id, &plain).unwrap()).unwrap();
    plain["notes"] = "3".into();
    // `v` still holds the first revision: the second write must not overwrite the first
    let r = c.update_cipher(&sess, id, v.build_update(id, &plain).unwrap());
    assert!(matches!(r, Err(Error::Server { .. })), "{:?}", r);
    c.delete_cipher(&sess, id).unwrap();
}

#[test]
fn share_with_organization_and_collections() {
    let Some(s) = seed() else { return };
    let _g = ACCOUNT.lock().unwrap_or_else(|e| e.into_inner());
    let (c, sess) = login(&s, "pbkdf2");
    let mut v = Vault::from_sync(&c.sync(&sess).unwrap(), &sess.user_key).unwrap();
    let orgs = v.organizations();
    let org = orgs[0]["id"].as_str().expect("organization");
    let col = orgs[0]["collections"][0]["id"].as_str().expect("collection").to_string();
    let plain = serde_json::json!({ "type": 1, "name": "To share", "login": { "username": "u", "password": "p", "uris": ["https://share.example"], "fido2": [
        { "credentialId": "11111111-1111-4111-8111-111111111111", "keyType": "public-key", "keyAlgorithm": "ECDSA", "keyCurve": "P-256", "keyValue": "secret-key", "rpId": "share.example", "userHandle": "AA", "userName": "u", "counter": "0", "rpName": "Share", "userDisplayName": "U", "discoverable": "true" }] } });
    let new = c.create_cipher(&sess, v.build_new(&plain).unwrap()).unwrap();
    v.upsert_cipher(&new).unwrap();
    let id = new["id"].as_str().unwrap().to_string();
    let (n, k, enc) = v.encrypt_attachment(&id, "f.txt", b"attached").unwrap();
    c.upload_attachment(&sess, &id, &n, &k, &enc).unwrap();
    v.upsert_cipher(&c.get_cipher(&sess, &id).unwrap()).unwrap();
    let shared = c.share_cipher(&sess, &id, v.build_share(&id, org).unwrap(), &[col.clone()]).unwrap();
    assert_eq!(shared["organizationId"].as_str(), Some(org));
    // a fresh sync sees everything under the organization key
    let mut v = Vault::from_sync(&c.sync(&sess).unwrap(), &sess.user_key).unwrap();
    let full = v.full(&id).unwrap();
    assert_eq!((full["login"]["password"].as_str(), full["login"]["fido2"][0]["keyValue"].as_str(), full["collectionIds"][0].as_str()), (Some("p"), Some("secret-key"), Some(col.as_str())));
    let aid = full["attachments"][0]["id"].as_str().unwrap().to_string();
    let data = c.download_attachment(&sess, &id, &aid).unwrap();
    assert_eq!(&*v.decrypt_attachment(&id, &aid, &data).unwrap(), b"attached");
    c.delete_attachment(&sess, &id, &aid).unwrap();
    v.upsert_cipher(&c.get_cipher(&sess, &id).unwrap()).unwrap();
    assert!(v.view(&id).unwrap()["attachments"].as_array().unwrap().is_empty());
    c.set_collections(&sess, &id, &[col]).unwrap();
    // remove the passkey
    v.upsert_cipher(&c.get_cipher(&sess, &id).unwrap()).unwrap();
    let mut p = v.view(&id).unwrap();
    assert_eq!(p["login"]["passkeys"][0]["rpId"], "share.example");
    p["login"]["removePasskeys"] = serde_json::json!([p["login"]["passkeys"][0]["credentialId"]]);
    v.upsert_cipher(&c.update_cipher(&sess, &id, v.build_update(&id, &p).unwrap()).unwrap()).unwrap();
    assert!(v.view(&id).unwrap()["login"]["passkeys"].as_array().unwrap().is_empty());
    c.delete_cipher(&sess, &id).unwrap();
}

#[test]
fn emergency_access_shows_the_vault() {
    let Some(s) = seed() else { return };
    let _g = ACCOUNT.lock().unwrap_or_else(|e| e.into_inner());
    let ((gc, gs), (c, sess)) = (login(&s, "argon2id"), login(&s, "contact"));
    let mine = Vault::from_sync(&c.sync(&sess).unwrap(), &sess.user_key).unwrap();
    let l = c.emergency_grants(&sess).unwrap();
    let Some(g) = l.iter().find(|g| g["email"] == s["argon2id"]["email"]) else { return }; // seeded before this test existed
    let id = g["id"].as_str().unwrap();
    if g["status"] != 4 {
        assert!(c.emergency_view(&sess, id).is_err());
        c.emergency_initiate(&sess, id).unwrap();
        gc.emergency_approve(&gs, id).unwrap();
    }
    let v = mine.from_emergency(&c.emergency_view(&sess, id).unwrap()).unwrap();
    let gh = v.list("", false).into_iter().find(|i| i.title == "GitHub").expect("an item of the other account").id.clone();
    assert_eq!(v.view(&gh).unwrap()["login"]["password"], "gh-pass");
}
