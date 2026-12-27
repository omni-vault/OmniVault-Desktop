//! Writes a KeePass database with made-up entries, for trying the window:
//!   cargo run -p omnivault-providers --example fixture -- /tmp/demo.kdbx 40
use omnivault_providers::{kdbx::Kdbx, Provider};
use serde_json::json;

fn main() {
    let mut a = std::env::args().skip(1);
    let path = a.next().expect("path");
    let n: usize = a.next().and_then(|n| n.parse().ok()).unwrap_or(20);
    let _ = std::fs::remove_file(&path);
    let mut k = Kdbx::create(&path, "fixture").unwrap();
    let folders = [k.create_folder("Work").unwrap(), k.create_folder("Private/Shopping").unwrap()];
    let items: Vec<_> = (0..n).map(|i| match i % 7 {
        6 => json!({ "type": 2, "name": format!("Note {i}"), "notes": "Remember the milk", "fields": [] }),
        _ => json!({ "type": 1, "name": format!("Site {i:03}"), "notes": "", "favorite": i % 9 == 0, "folderId": if i % 3 == 0 { None } else { Some(&folders[i % 2]) },
            "login": { "username": format!("user{}@example.org", i % 5), "password": if i % 5 == 0 { "letmein".to_string() } else { format!("X7f!k-{i}-pLq9vRt#w2") }, "totp": if i % 4 == 0 { "JBSWY3DPEHPK3PXP" } else { "" }, "uris": [format!("https://site{}.example", i % 30)] },
            "fields": if i % 4 == 0 { json!([{ "name": "PIN", "value": "1234", "type": 1 }]) } else { json!([]) } }),
    }).collect();
    println!("{} items", k.create_many(&items).iter().filter(|r| r.is_ok()).count());
}
