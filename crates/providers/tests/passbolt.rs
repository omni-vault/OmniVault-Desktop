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
    // sharing an entry, then a folder with an entry inside
    let uid = |who: &str| s[who]["userId"].as_str().unwrap().to_string();
    let t = b.share_targets("bob").unwrap();
    assert_eq!((t[0]["target"].as_str(), t[0]["kind"].as_str()), (Some(uid("bob").as_str()), Some("User")));
    b.share(&id, false, &json!([{ "kind": "User", "target": uid("bob"), "right": 1 }])).unwrap();
    let mut bob = connect("passbolt", &conf("bob")).unwrap();
    assert_eq!(login(&bob.view(&id).unwrap(), "password"), "pw-2");
    assert!(bob.update(&id, &w).unwrap_err().contains("No permission"));
    std::thread::sleep(std::time::Duration::from_millis(1100));
    b.sync().unwrap();
    let mut x = b.view(&id).unwrap();
    x["login"]["password"] = json!("pw-3");
    b.update(&id, &x).unwrap(); // the new secret goes to both
    bob.sync().unwrap();
    assert_eq!(login(&bob.view(&id).unwrap(), "password"), "pw-3");
    let p = b.permissions(&id, false).unwrap();
    let his = p.as_array().unwrap().iter().find(|p| p["target"] == uid("bob").as_str()).unwrap();
    assert_eq!((p.as_array().unwrap().len(), his["right"].as_u64()), (2, Some(1)));
    b.share(&id, false, &json!([{ "id": his["id"], "delete": true }])).unwrap();
    bob.sync().unwrap();
    assert!(bob.view(&id).is_err());
    let f2 = b.create_folder("Shared").unwrap();
    let inner = b.create(&json!({ "type": 1, "name": "Inner", "notes": "", "folderId": f2, "login": { "username": "i", "password": "in", "uris": [] }, "fields": [] })).unwrap();
    assert!(b.share(&f2, true, &json!([{ "kind": "User", "target": uid("bob"), "right": 7 }])).unwrap().is_empty());
    bob.sync().unwrap();
    assert!(bob.folders().iter().any(|x| x.0 == f2 && x.1 == "Shared"));
    let mut y = bob.view(&inner).unwrap();
    y["login"]["password"] = json!("by bob");
    bob.update(&inner, &y).unwrap();
    b.sync().unwrap();
    assert_eq!(login(&b.view(&inner).unwrap(), "password"), "by bob");
    b.delete(&inner).unwrap();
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
