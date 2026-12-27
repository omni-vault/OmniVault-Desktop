//! Against a real Psono server: OV_PSONO_SEED=seed.json (`{base, ada, mfa, password, gaSecret}`), skipped without it.
use omnivault_providers::{connect, login, text, Provider};
use serde_json::{json, Value};

#[test]
fn psono() {
    let Ok(p) = std::env::var("OV_PSONO_SEED") else { return };
    let s: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let conf = |user: &str, pw: &str, code: &str| json!({ "server": s["base"], "username": s[user], "password": pw, "code": code });
    let pw = text(&s, "password");
    assert_eq!(connect("psono", &conf("ada", "wrong", "")).err().unwrap(), "Wrong user name or password");
    assert!(connect("psono", &json!({ "server": s["base"], "username": s["ada"], "password": pw, "verifyKey": "00" })).err().unwrap().contains("has changed"));
    let mut a = connect("psono", &conf("ada", pw, "")).unwrap();
    let id = |a: &Box<dyn Provider>, t: &str| a.items().iter().find(|i| i.title == t).unwrap_or_else(|| panic!("{t}")).id.clone();
    assert_eq!(a.folders().iter().map(|f| f.1.as_str()).collect::<Vec<_>>(), vec!["Extern", "Team", "Web"]);
    assert_eq!(a.items().iter().filter(|i| i.deleted).count(), 1);
    let gh = id(&a, "GitHub");
    let mut v = a.view(&gh).unwrap();
    assert_eq!((login(&v, "password"), login(&v, "totp"), text(&v["fields"][0], "value"), text(&v, "notes")), ("gh-geheim", "JBSWY3DPEHPK3PXP", "r-123", "Notiz zu GitHub"));
    // read-only share
    let l = id(&a, "Lieferant");
    let ro = a.view(&l).unwrap();
    assert_eq!(ro["canEdit"], false);
    assert!(a.update(&l, &ro).is_err());
    // change, conflict, move within the datastore
    let old = v.clone();
    v["login"]["password"] = json!("neu");
    v["folderId"] = Value::Null;
    let mut b = connect("psono", &conf("ada", pw, "")).unwrap();
    a.update(&gh, &v).unwrap();
    assert!(b.update(&gh, &old).unwrap_err().contains("changed on the server"));
    b.sync().unwrap();
    let w = b.view(&gh).unwrap();
    assert_eq!((login(&w, "password"), w["folderId"].is_null()), ("neu", true));
    // an entry in the shared folder that may be written
    let db = id(&a, "Datenbank");
    let mut d = a.view(&db).unwrap();
    d["login"]["username"] = json!("admin");
    a.update(&db, &d).unwrap();
    d["folderId"] = Value::Null;
    assert!(a.update(&db, &d).unwrap_err().contains("same shared folder"));
    // create in a new folder, trash, restore, purge
    let f = a.create_folder("Neu").unwrap();
    let n = a.create(&json!({ "type": 1, "name": "Laden", "folderId": f, "notes": "", "login": { "username": "u", "password": "p", "totp": "", "uris": ["https://laden.example/x"] }, "fields": [{ "name": "ja", "value": "true", "type": 2 }] })).unwrap();
    a.delete(&n).unwrap();
    b.sync().unwrap();
    assert!(b.items().iter().any(|i| i.id == n && i.deleted));
    b.restore(&n).unwrap();
    a.sync().unwrap();
    assert_eq!(a.view(&n).unwrap()["fields"][0]["value"], "true");
    a.delete(&n).unwrap();
    a.purge(&n).unwrap();
    b.sync().unwrap();
    assert!(!b.items().iter().any(|i| i.id == n));
    // the session goes on after a PIN unlock
    let r = connect("psono", &a.resume()).unwrap();
    assert_eq!(r.items().len(), a.items().len());
    // second factor
    assert!(connect("psono", &conf("mfa", pw, "")).err().unwrap().contains("second factor"));
    assert_eq!(connect("psono", &conf("mfa", pw, "000000")).err().unwrap(), "Wrong code");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let code = omnivault_bitwarden::totp::current(text(&s, "gaSecret"), now).unwrap().0;
    let mut m = connect("psono", &conf("mfa", pw, &code)).unwrap();
    m.create(&json!({ "type": 2, "name": "N", "notes": "x", "fields": [] })).unwrap();
}
