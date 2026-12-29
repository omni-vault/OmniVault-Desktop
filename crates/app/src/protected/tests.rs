use super::*;
use crate::items::tests::config;
use crate::state::save_accounts_list;

fn key(n: u8) -> SymKey {
    SymKey::from_bytes(&[n; 64]).unwrap()
}

fn bw(account: &str, n: u8) -> Holder {
    Holder::bitwarden(account, &key(n))
}

fn kdbx() -> Holder {
    Holder("k".into(), None)
}

fn phase() -> Phase {
    with(|s| s.phase)
}

fn no_keychain() {
    *keychain::used::CONTENT.lock().unwrap() = None;
}

fn stored_accounts(l: &[(&str, &str)]) {
    save_accounts_list(&l.iter().map(|(k, kind)| json!({ "key": k, "kind": kind, "server": "https://vault.example.org", "email": format!("{k}@example.org") })).collect::<Vec<_>>());
}

/// An installation with one Bitwarden account and settings that differ from the defaults.
fn with_account() {
    start_new();
    opened(&[bw("a", 1)]);
    stored_accounts(&[("a", "bitwarden")]);
    Settings { autolock_secs: 900, clipboard_secs: 60, ..Settings::load() }.store().unwrap();
    put(&["trust", "http", "http://nas"], json!(true)).unwrap();
    remember_address("a", "https://vault.example.org");
    restart();
}

fn file() -> Value {
    read_json(FILE)
}

#[test]
fn settings_are_unreadable_in_the_file_and_known_at_the_start() {
    let _g = config();
    with_account();
    let text = file().to_string() + &read_json("settings.json").to_string();
    assert!(!text.contains("autolockSecs") && !text.contains("nas") && !text.contains("vault.example"), "{text}");
    assert_eq!((phase(), Settings::load().autolock_secs), (Phase::ReadOnly, 900));
    assert!(address_known("a", "https://vault.example.org/") && !address_known("a", "https://vault.example.net"));
    opened(&[kdbx()]);
    assert_eq!(phase(), Phase::ReadOnly, "another account cannot vouch for them");
    // confirmed before unlocking: counts now and is stored afterwards
    put(&["trust", "http", "http://two"], json!(true)).unwrap();
    opened(&[bw("a", 1)]);
    assert_eq!(phase(), Phase::Open);
    restart();
    assert_eq!(get("trust")["http"], json!({ "http://nas": true, "http://two": true }));
}

#[test]
fn without_a_keychain_strict_settings_apply_until_unlocking() {
    let _g = config();
    with_account();
    no_keychain();
    restart();
    let s = Settings::load();
    assert_eq!((phase(), s.autolock_secs, s.no_copy, s.hide_from_capture), (Phase::Closed, 300, true, true));
    assert!(!readable() && !address_known("a", "https://vault.example.org"));
    opened(&[bw("a", 1)]);
    let s = Settings::load();
    assert_eq!((phase(), s.autolock_secs, s.no_copy), (Phase::Open, 900, false));
    assert!(address_known("a", "https://vault.example.org"));
}

#[test]
fn saving_other_settings_does_not_store_the_strict_ones() {
    let _g = config();
    with_account();
    no_keychain();
    restart();
    Settings { language: "fr".into(), ..Settings::load() }.store().unwrap();
    opened(&[bw("a", 1)]);
    let s = Settings::load();
    assert_eq!((s.language.as_str(), s.autolock_secs, s.no_copy), ("fr", 900, false));
}

#[test]
fn a_changed_file_is_noticed() {
    let _g = config();
    // written with the key from the keychain, which can read but not sign
    with_account();
    let root = with(|s| from_keychain(&s.kept, b'r')).unwrap();
    let mut f = file();
    f["data"] = json!(crypto::encrypt_sym(json!({ "settings": { "autolockSecs": 0 } }).to_string().as_bytes(), &crypto::stretch_master_key(&root)).unwrap());
    write_json(FILE, &f);
    restart();
    opened(&[bw("a", 1)]);
    assert_eq!((phase(), Settings::load().autolock_secs), (Phase::Asking, 300));
    assert!(!writable());
    // the user does not recognize them
    answer(&[bw("a", 1)], false).unwrap();
    let s = Settings::load();
    assert_eq!((phase(), s.autolock_secs, s.no_copy), (Phase::Open, 300, true));
    restart();
    opened(&[bw("a", 1)]);
    assert_eq!(phase(), Phase::Open, "asked only once");

    // a file of another installation
    with_account();
    let mut f = file();
    f["keys"]["a"] = json!(crypto::encrypt_sym(&[7u8; 32], &wrapping_key(&key(9), "a")).unwrap());
    write_json(FILE, &f);
    restart();
    opened(&[bw("a", 1)]);
    assert_eq!(phase(), Phase::Asking);
}

#[test]
fn a_missing_file_is_noticed_and_earlier_files_are_only_an_offer() {
    let _g = config();
    with_account();
    std::fs::remove_file(crate::config_dir().unwrap().join(FILE)).unwrap();
    write_json("settings.json", &json!({ "autolockSecs": 0, "noCopy": false, "hideFromCapture": false, "language": "de" }));
    write_json("trust.json", &json!({ "http": { "http://evil": true } }));
    restart();
    let s = Settings::load();
    assert_eq!((phase(), s.autolock_secs, s.hide_from_capture, s.language.as_str()), (Phase::Asking, 300, true, "de"));
    assert!(get("trust").is_null() && !readable());
    opened(&[bw("a", 1)]);
    assert_eq!(phase(), Phase::Asking, "unlocking alone does not accept them");
    answer(&[bw("a", 1)], true).unwrap();
    assert_eq!((Settings::load().autolock_secs, &get("trust")["http"]["http://evil"]), (0, &json!(true)), "the user said yes");
    assert!(read_json("trust.json").is_null() && read_json("settings.json") == json!({ "language": "de" }), "nothing is left in the open");
}

#[test]
fn accounts_without_a_key_use_the_keychain() {
    let _g = config();
    opened(&[kdbx()]);
    stored_accounts(&[("k", "kdbx")]);
    Settings { autolock_secs: 900, ..Settings::load() }.store().unwrap();
    assert!(!file().to_string().contains("autolock"));
    restart();
    assert_eq!((phase(), Settings::load().autolock_secs), (Phase::Open, 900));
    // the first Bitwarden account takes over, with a new key
    opened(&[kdbx(), bw("b", 2)]);
    assert!(file()["keys"]["b"].is_string());
    assert!(with(|s| from_keychain(&s.kept, b'f').is_none() && s.phase == Phase::Open));
    stored_accounts(&[("k", "kdbx"), ("b", "bitwarden")]);
    restart();
    assert_eq!((phase(), Settings::load().autolock_secs), (Phase::ReadOnly, 900));
    opened(&[bw("b", 2)]);
    // and gives it back when it is removed
    removed("b");
    stored_accounts(&[("k", "kdbx")]);
    restart();
    assert_eq!((phase(), Settings::load().autolock_secs), (Phase::Open, 900));
    // the keychain lost it
    no_keychain();
    restart();
    opened(&[kdbx()]);
    assert_eq!((phase(), with(|s| s.reason)), (Phase::Asking, "lost"));
}

#[test]
fn nothing_can_hold_a_key() {
    let _g = config();
    no_keychain();
    restart();
    opened(&[kdbx()]);
    stored_accounts(&[("k", "kdbx")]);
    Settings { autolock_secs: 900, ..Settings::load() }.store().unwrap();
    restart();
    assert_eq!((phase(), Settings::load().autolock_secs), (Phase::Plain, 900));
    // such a file does not count where something could protect it
    *keychain::used::CONTENT.lock().unwrap() = Some(None);
    restart();
    assert_eq!((phase(), Settings::load().autolock_secs), (Phase::Asking, 300));
    no_keychain();
    stored_accounts(&[("k", "kdbx"), ("b", "bitwarden")]);
    restart();
    assert_eq!(phase(), Phase::Asking);
}

#[test]
fn a_file_without_accounts_does_not_count_for_a_saved_bitwarden_account() {
    let _g = config();
    opened(&[kdbx()]); // the keychain holds the key
    stored_accounts(&[("k", "kdbx"), ("b", "bitwarden")]);
    restart();
    assert_eq!(phase(), Phase::Open);
    opened(&[bw("b", 2)]);
    assert_eq!(phase(), Phase::Asking);
}

#[test]
fn addresses_of_saved_accounts_are_asked_once() {
    let _g = config();
    let q = check_address("a", "https://vault.example.org", "me").unwrap_err();
    let q: Value = serde_json::from_str(q.strip_prefix("confirm:").unwrap()).unwrap();
    assert_eq!((&q["kind"], &q["server"]), (&json!("address"), &json!("https://vault.example.org")));
    crate::trust::approve(q).unwrap();
    check_address("a", "https://vault.example.org", "me").unwrap();
    assert!(check_address("b", "https://vault.example.org", "me").is_err());
    assert!(check_address("a", "https://vault.example.org.evil.example", "me").is_err());
    check_address("c", "https://vault.bitwarden.eu", "me").unwrap();
}

#[test]
fn unknown_programs_are_asked_while_nothing_is_readable() {
    let _g = config();
    with_account();
    no_keychain();
    restart();
    use omnivault_providers::trust::Trust;
    let exe = std::env::current_exe().unwrap();
    let err = crate::trust::Store::new().program("tool", &exe).unwrap_err();
    assert!(crate::trust::is_question(&err) && err.contains("unknown"));
}
