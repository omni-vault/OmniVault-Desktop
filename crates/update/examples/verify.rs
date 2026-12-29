//! Checks a release before it is published: `cargo run -p omnivault-update --example verify -- <folder>`. The folder holds
//! `update.json`, `update.json.minisig` and the packages.

use std::path::PathBuf;

fn main() -> Result<(), String> {
    let dir = PathBuf::from(std::env::args().nth(1).ok_or("usage: verify <folder>")?);
    let read = |name: &str| std::fs::read(dir.join(name)).map_err(|e| format!("{name}: {e}"));
    let keys = omnivault_update::keys(include_str!("../../app/update-keys.txt"));
    let manifest = read("update.json")?;
    let signature = String::from_utf8(read("update.json.minisig")?).map_err(|e| e.to_string())?;
    let list: serde_json::Value = serde_json::from_slice(&manifest).map_err(|e| e.to_string())?;
    for (target, _) in list["packages"].as_object().ok_or("no packages")? {
        let r = omnivault_update::read_manifest(&manifest, &signature, &keys, target)?;
        if r.version.to_string() != env!("CARGO_PKG_VERSION") {
            return Err(format!("update.json is for {}, the source is {}", r.version, env!("CARGO_PKG_VERSION")));
        }
        r.check_file(&dir)?;
        println!("{target}: {} is signed and complete", r.version);
    }
    Ok(())
}
