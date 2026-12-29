//! Values a server could have changed: without a checksum where one is expected, or swapped between fields.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use omnivault_bitwarden::{crypto::*, Vault};
use serde_json::json;
use sha2::{Digest, Sha256};

#[test]
fn values_without_a_checksum_are_refused() {
    let key = random_key().unwrap();
    let good = encrypt_sym(b"secret", &key).unwrap();
    assert_eq!(&**decrypt_sym(&good, &key).unwrap(), b"secret");
    // the same value as type 0, which has no checksum
    let bare = good.replacen("2.", "0.", 1).rsplit_once('|').unwrap().0.to_string();
    assert!(decrypt_sym(&bare, &key).is_err());
}

#[test]
fn an_address_that_does_not_match_its_checksum_is_left_out() {
    let key = random_key().unwrap();
    let enc = |t: &str| encrypt_sym(t.as_bytes(), &key).unwrap();
    let sum = |t: &str| enc(&B64.encode(Sha256::digest(t.as_bytes())));
    let uris = json!([
        { "uri": enc("https://good.example"), "uriChecksum": sum("https://good.example") },
        { "uri": enc("https://swapped.example"), "uriChecksum": sum("https://good.example") },
        { "uri": enc("https://old.example") }, // older entries have no checksum
    ]);
    let sync = json!({ "profile": {}, "folders": [], "ciphers": [{ "id": "1", "type": 1, "name": enc("Entry"), "login": { "uris": uris } }] });
    let v = Vault::from_sync(&sync, &key).unwrap();
    let shown = v.view("1").unwrap()["login"]["uris"].to_string();
    assert!(shown.contains("good.example") && shown.contains("old.example") && !shown.contains("swapped"), "{shown}");
}
