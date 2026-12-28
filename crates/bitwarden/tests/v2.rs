//! A whole account in encryption v2, built by an independent generator (`testvectors/bitwarden-v2.json`, made by
//! `test/fixtures/make-bitwarden-v2.py` of the browser extension).

use omnivault_bitwarden::{api::normalize_keys, cache::Snapshot, crypto::SymKey, Error, Vault};
use serde_json::{json, Value};

fn fixture() -> Value {
    serde_json::from_str(include_str!("../../../testvectors/bitwarden-v2.json")).unwrap()
}

fn snapshot(f: &Value, sync: Value) -> Snapshot {
    Snapshot::from_json(&json!({ "version": 1, "server": "https://vault.example.org", "email": f["email"], "kdf": { "kdf": 0, "iterations": f["kdf"]["kdfIterations"] },
        "key": f["token"]["Key"], "sync": normalize_keys(sync) })).unwrap()
}

fn open(f: &Value) -> Vault {
    snapshot(f, f["sync"].clone()).unlock(f["password"].as_str().unwrap()).unwrap()
}

#[test]
fn every_item_is_read() {
    let f = fixture();
    let v = open(&f);
    assert!(v.skipped.is_empty(), "{:?}", v.skipped);
    assert_eq!(v.summaries().count(), 4);
    let folders: Vec<&str> = v.folders().iter().map(|x| x.1.as_str()).collect();
    assert_eq!(folders, [f["expected"]["folder"].as_str().unwrap()]);
    for (id, want) in f["expected"]["items"].as_object().unwrap() {
        let got = v.full(id).unwrap();
        assert_eq!(got["name"], want["name"]);
        assert_eq!(got["canEdit"], false);
        for k in ["username", "password", "totp", "uris"] {
            if let Some(w) = want.get(k) {
                assert_eq!(&got["login"][k], w, "{id}: {k}");
            }
        }
        for k in ["username", "password", "totp"] {
            if let Some(w) = want.get(k) {
                assert_eq!(v.secret(id, &format!("login.{k}")).unwrap().as_str(), w.as_str().unwrap());
            }
        }
        if let Some(w) = want.get("notes") {
            assert_eq!(&got["notes"], w);
        }
        for (n, w) in want["fields"].as_array().into_iter().flatten().enumerate() {
            assert_eq!((&got["fields"][n]["name"], &got["fields"][n]["value"]), (&w[0], &w[1]));
            assert_eq!(v.secret(id, &format!("field.{n}")).unwrap().as_str(), w[1].as_str().unwrap());
        }
        for (n, w) in want["passwordHistory"].as_array().into_iter().flatten().enumerate() {
            assert_eq!(&got["history"][n]["password"], w);
        }
        if let Some(w) = want.get("passkeyRpId") {
            let p = &got["login"]["fido2"][0];
            assert_eq!((&p["rpId"], &p["keyValue"], &p["counter"], &p["discoverable"]), (w, &json!("TUlHSEFnRUFNQk1H"), &json!("0"), &json!("true")));
        }
    }
    let blob = v.summary("v2-blob").unwrap();
    assert!(blob.favorite && blob.has_password && blob.has_totp && blob.subtitle == "blob@example.org");
    assert_eq!(v.report().unwrap()["weak"].as_array().unwrap().len(), 3);
    assert_eq!(v.organizations()[0]["name"], "Team");
}

#[test]
fn nothing_is_written() {
    let v = open(&fixture());
    assert!(v.is_read_only());
    let refused = |e: Option<Error>| assert!(matches!(e, Some(Error::Unsupported(_))), "{e:?}");
    refused(v.build_new(&json!({ "type": 1, "name": "x" })).err());
    for id in ["v2-legacy", "v2-blob", "v2-direkt", "v2-org"] {
        refused(v.build_update(id, &v.view(id).unwrap()).err());
        refused(v.encrypt_attachment(id, "a.txt", b"x").err());
    }
    refused(v.encrypt_folder_name("x").err());
    refused(v.build_share("v2-legacy", "org-v2").err());
}

#[test]
fn the_key_survives_a_pin_lock() {
    let f = fixture();
    let v = open(&f);
    let key = SymKey::from_bytes(&v.user_key().to_bytes()).unwrap();
    let (again, _) = snapshot(&f, v.to_sync()).resume(key, &json!({})).unwrap();
    assert_eq!(again.secret("v2-blob", "login.password").unwrap().as_str(), "pw-blob");
}

#[test]
fn a_changed_envelope_is_refused_and_does_not_hide_the_rest() {
    let mut f = fixture();
    let data = f["sync"]["ciphers"][1]["data"].as_str().unwrap().to_string();
    let mut blob: Value = serde_json::from_str(&data).unwrap();
    let e = blob["envelope"].as_str().unwrap().to_string();
    let mid = e.len() / 2;
    let flip = if e.as_bytes()[mid] == b'A' { "B" } else { "A" };
    blob["envelope"] = json!(format!("{}{flip}{}", &e[..mid], &e[mid + 1..]));
    f["sync"]["ciphers"][1]["data"] = json!(blob.to_string());
    let v = open(&f);
    assert_eq!(v.summaries().count(), 3);
    assert_eq!(v.skipped[0].0, "v2-blob");
    assert!(matches!(snapshot(&f, f["sync"].clone()).unlock("wrong"), Err(Error::BadPassword)));
}
