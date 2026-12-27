//! Against a real Passbolt server: OV_PASSBOLT_SEED=seed.json (`{base, v5, ada, bob}` with userId, privateKey,
//! passphrase each); run once before and once after encrypted metadata is turned on. Skipped without it.
use omnivault_providers::{connect, login, text, uris};
use serde_json::{json, Value};

#[test]
fn passbolt() {
    let Ok(p) = std::env::var("OV_PASSBOLT_SEED") else { return };
    let s: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let v5 = s["v5"] == true;
    let conf = |who: &str| json!({ "server": s["base"], "username": s[who]["userId"], "privateKey": s[who]["privateKey"], "password": s[who]["passphrase"] });
    let mut wrong = conf("ada");
    wrong["password"] = json!("wrong");
    assert_eq!(connect("passbolt", &wrong).err().unwrap(), "Wrong passphrase");
    let mut wrong = conf("ada");
    wrong["fingerprint"] = json!("00");
    assert!(connect("passbolt", &wrong).err().unwrap().contains("has changed"));
    // Bob has an elliptic-curve key, Ada an RSA key
    connect("passbolt", &conf("bob")).unwrap();
    let mut a = connect("passbolt", &conf("ada")).unwrap();
    let f = a.create_folder("Team").unwrap();
    assert!(a.folders().iter().any(|x| x.0 == f && x.1 == "Team"));
    let fields = if v5 { json!([{ "name": "PIN", "value": "12", "type": 1 }, { "name": "yes", "value": "true", "type": 2 }]) } else { json!([]) };
    let addr = if v5 { json!(["https://a.example", "https://b.example"]) } else { json!(["https://a.example"]) };
    let item = json!({ "type": 1, "name": "Real login", "notes": "secret note", "favorite": true, "folderId": f, "login": { "username": "ada", "password": "pw-1", "totp": "JBSWY3DPEHPK3PXP", "uris": addr }, "fields": fields });
    let id = a.create(&item).unwrap();
    let sum = a.items().iter().find(|i| i.id == id).unwrap().clone();
    assert_eq!((sum.subtitle.as_str(), sum.favorite, sum.has_totp, sum.folder_id.as_deref()), ("ada", true, true, Some(f.as_str())));
    let mut v = a.view(&id).unwrap();
    assert_eq!((login(&v, "password"), text(&v, "notes"), uris(&v).len()), ("pw-1", "secret note", if v5 { 2 } else { 1 }));
    assert!(login(&v, "totp").contains("secret=JBSWY3DPEHPK3PXP"));
    assert_eq!(v["fields"], fields);
    let mut b = connect("passbolt", &a.resume()).unwrap();
    let stale = b.view(&id).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1100)); // the server's times have whole seconds
    v["login"]["password"] = json!("pw-2");
    v["login"]["totp"] = json!("");
    v["folderId"] = Value::Null;
    v["favorite"] = json!(false);
    v["name"] = json!("Renamed");
    a.update(&id, &v).unwrap();
    assert!(b.update(&id, &stale).unwrap_err().contains("in the meantime"));
    b.sync().unwrap();
    let w = b.view(&id).unwrap();
    assert_eq!((login(&w, "password"), login(&w, "totp"), text(&w, "name"), w["folderId"].is_null(), w["favorite"].as_bool()), ("pw-2", "", "Renamed", true, Some(false)));
    assert_eq!(w["fields"], fields);
    let note = b.create(&json!({ "type": 2, "name": "N", "notes": "only text", "fields": [] }));
    if v5 {
        let n = note.unwrap();
        assert_eq!((b.view(&n).unwrap()["type"].as_u64(), text(&b.view(&n).unwrap(), "notes")), (Some(2), "only text"));
        b.delete(&n).unwrap();
    } else {
        assert!(note.is_err());
        assert_eq!(b.caps().types, &[1]);
    }
    b.delete(&id).unwrap();
    a.sync().unwrap();
    assert!(!a.items().iter().any(|i| i.id == id));
}
