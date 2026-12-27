//! Against a real OpenBao dev server: OV_BAO_SEED=seed.json (`{base, run, user, password, token}`), skipped without it.
use omnivault_providers::{connect, login, text};
use serde_json::{json, Value};

#[test]
fn openbao() {
    let Ok(p) = std::env::var("OV_BAO_SEED") else { return };
    let s: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let conf = |auth: &str, pw: &Value| json!({ "url": s["base"], "auth": auth, "username": s["user"], "password": pw, "mount": "secret", "prefix": s["run"] });
    assert!(connect("vault", &conf("token", &json!("wrong"))).err().unwrap().contains("invalid"));
    assert_eq!(connect("vault", &conf("userpass", &json!("wrong"))).err().unwrap(), "Wrong user name or password");
    let mut v = connect("vault", &conf("token", &s["token"])).unwrap();
    assert_eq!(v.items().iter().map(|i| i.id.as_str()).collect::<Vec<_>>(), vec!["notiz", "server/db/prod", "web/github", "web/shop"]);
    assert_eq!(v.items()[0].kind, 2);
    let shop = v.view("web/shop").unwrap();
    assert_eq!((login(&shop, "username"), text(&shop["fields"][0], "value")), ("kunde", "8080"));
    // key names and the number survive an edit
    let mut e = shop.clone();
    e["login"]["password"] = json!("neu");
    v.update("web/shop", &e).unwrap();
    let mut other = connect("vault", &conf("userpass", &s["password"])).unwrap();
    assert_eq!(login(&other.view("web/shop").unwrap(), "password"), "neu");
    // check-and-set: the older state is not written over the newer one
    e["notes"] = json!("from other");
    other.update("web/shop", &e).unwrap();
    e["notes"] = json!("stale");
    assert!(v.update("web/shop", &e).unwrap_err().contains("changed on the server"));
    v.sync().unwrap();
    // move, trash, restore, purge
    e["name"] = json!("laden");
    e["folderId"] = json!("neu/tief");
    let id = v.update("web/shop", &e).unwrap();
    assert_eq!(id, "neu/tief/laden");
    assert!(v.items().iter().any(|i| i.id == "web/shop" && i.deleted));
    assert!(v.folders().iter().any(|f| f.1 == "neu/tief"));
    v.restore("web/shop").unwrap();
    assert!(v.items().iter().any(|i| i.id == "web/shop" && !i.deleted));
    assert!(v.create(&e).unwrap_err().contains("already"));
    v.delete(&id).unwrap();
    v.purge(&id).unwrap();
    v.sync().unwrap();
    assert!(!v.items().iter().any(|i| i.id == id));
    let mut again = connect("vault", &v.resume()).unwrap();
    again.sync().unwrap();
}
