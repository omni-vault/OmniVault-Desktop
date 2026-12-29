//! 1Password, LastPass and Dashlane against the simulated programs of the browser extension's tests:
//! OV_EXTENSION=/path/to/OmniVault cargo test -p omnivault-providers --test programs. Skipped without it.
#![cfg(unix)]
use omnivault_providers::{connect, login, text};
use serde_json::{json, Value};

/// A wrapper script that runs one of the fakes with its own state file.
fn fake(name: &str, var: &str) -> Option<String> {
    let ext = std::env::var("OV_EXTENSION").ok()?;
    let dir = std::env::temp_dir().join(format!("ov-fake-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    let text = dir.join("text");
    std::fs::write(&text, format!("#!/bin/sh\n{var}_STATE={0}/state.json {var}_LOG={0}/log.txt exec python3 {ext}/test/fixtures/{name}.py \"$@\"\n", dir.display())).unwrap();
    // Copied by another process: a program that this one has open for writing cannot start ("Text file busy"), and the
    // tests beside this one pass open files on to the programs they start.
    assert!(std::process::Command::new("sh").args(["-c", "cp \"$0\" \"$1\" && chmod 755 \"$1\""]).args([&text, &p]).status().unwrap().success());
    Some(p.display().to_string())
}

fn log(program: &str) -> String {
    std::fs::read_to_string(std::path::Path::new(program).with_file_name("log.txt")).unwrap()
}

#[test]
fn onepassword() {
    let Some(p) = fake("fake-op", "FAKE_OP") else { return };
    let mut a = connect("onepassword", &json!({ "program": p })).unwrap();
    let id = |a: &Box<dyn omnivault_providers::Provider>, t: &str| a.items().iter().find(|i| i.title == t).map(|i| i.id.clone());
    let gh = id(&a, "GitHub").unwrap();
    let mut v = a.view(&gh).unwrap();
    assert_eq!((login(&v, "username"), login(&v, "password")), ("ada", "op-secret"));
    assert!(login(&v, "totp").starts_with("otpauth://"));
    assert_eq!(a.attachment(&gh, "f1lekey").unwrap(), ("recovery codes.txt".into(), b"code-1\ncode-2\nend\n"[..18].to_vec()));
    let old = v.clone();
    v["login"]["password"] = json!("neues-geheimnis");
    v["fields"] = json!([{ "name": "PIN", "value": "9876", "type": 1 }]);
    a.update(&gh, &v).unwrap();
    let v = a.view(&gh).unwrap();
    assert_eq!((login(&v, "password"), text(&v["fields"][0], "value")), ("neues-geheimnis", "9876"));
    assert!(a.update(&gh, &old).unwrap_err().contains("changed elsewhere"));
    // move to another vault
    let mut m = v.clone();
    let other = a.folders().iter().find(|f| Some(f.0.as_str()) != v["folderId"].as_str()).unwrap().0.clone();
    m["folderId"] = json!(other);
    let nid = a.update(&gh, &m).unwrap();
    assert_eq!(a.view(&nid).unwrap()["folderId"], other.as_str());
    // card and identity from the templates
    let c = a.create(&json!({ "type": 3, "name": "Karte", "card": { "cardholderName": "Ada", "number": "4111111111111111", "code": "123", "expMonth": "7", "expYear": "2031" }, "fields": [] })).unwrap();
    let c = a.view(&c).unwrap();
    assert_eq!((text(&c["card"], "number"), text(&c["card"], "expMonth"), text(&c["card"], "expYear")), ("4111111111111111", "7", "2031"));
    let i = a.create(&json!({ "type": 4, "name": "Ich", "notes": "n", "identity": { "firstName": "Ada", "email": "a@x", "address1": "Weg 1", "city": "Ort" }, "fields": [] })).unwrap();
    let i = a.view(&i).unwrap();
    assert_eq!((text(&i["identity"], "firstName"), text(&i, "notes")), ("Ada", "n\nWeg 1, Ort"));
    a.delete(&nid).unwrap();
    assert!(id(&a, "GitHub").is_none());
    let l = log(&p);
    assert!(!l.contains("neues-geheimnis") && !l.contains("4111") && !l.contains("9876"), "secrets on the command line");
}

#[test]
fn lastpass() {
    let Some(p) = fake("fake-lpass", "FAKE_LPASS") else { return };
    let mut a = connect("lastpass", &json!({ "program": p })).unwrap();
    assert_eq!(a.folders(), [("Arbeit".to_string(), "Arbeit".to_string())]);
    let mut v = a.view("1001").unwrap();
    assert_eq!((login(&v, "password"), v["attachments"].as_array().unwrap().len()), ("lp-secret", 2));
    assert_eq!(a.attachment("1001", "att-1001-77").unwrap().1, b"code-1\ncode-2\n");
    v["login"]["password"] = json!("anders");
    a.update("1001", &v).unwrap();
    assert_eq!(login(&a.view("1001").unwrap(), "password"), "anders");
    v["name"] = json!("other");
    assert!(a.update("1001", &v).is_err());
    let id = a.create(&json!({ "type": 1, "name": "Neu", "folderId": "Arbeit", "notes": "x", "login": { "username": "u", "password": "geheim-neu", "uris": ["https://n"] } })).unwrap();
    assert_eq!(login(&a.view(&id).unwrap(), "password"), "geheim-neu");
    a.delete(&id).unwrap();
    assert_eq!(a.items().len(), 2);
    assert!(!log(&p).contains("geheim-neu") && !log(&p).contains("anders"));
}

#[test]
fn dashlane() {
    let Some(p) = fake("fake-dcli", "FAKE_DCLI") else { return };
    let mut a = connect("dashlane", &json!({ "program": p })).unwrap();
    assert_eq!(a.items().len(), 11);
    let by = |t: &str| a.items().iter().find(|i| i.title == t).unwrap_or_else(|| panic!("{t}")).id.clone();
    assert_eq!(login(&a.view(&by("GitHub")).unwrap(), "password"), "dl-secret");
    assert!(text(&a.view(&by("WLAN zuhause")).unwrap(), "notes").contains("wlan-geheim"));
    let pass: Value = a.view(&by("Passport · Ada King")).unwrap();
    assert_eq!(text(&pass["identity"], "passportNumber"), "C01X00T47");
    assert!(!a.caps().write && a.create(&json!({})).is_err());
    a.sync().unwrap();
}
