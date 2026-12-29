//! Commands that work on whole accounts: reports, breach check, duplicates, import and export, Sends and emergency access.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use omnivault_bitwarden::{self as bw, send};
use omnivault_providers::{self as providers, hibp, io, tools, Summary};
use serde_json::{json, Value};
use tauri::Emitter;
use zeroize::Zeroizing;

use crate::items::{downloads_dir, safe_name, unique_path, with, work, Act, Set, Shared};
use crate::state::*;
use crate::write_private;

fn accounts<'a>(v: &'a Vault, only: Option<&str>) -> Result<Vec<&'a Unlocked>, String> {
    match v {
        Vault::Open(l) => Ok(l.iter().filter(|u| only.map_or(true, |k| u.key == k)).collect()),
        _ => Err("locked".into()),
    }
}

fn entry(u: &Unlocked, s: &Summary) -> Value {
    json!({ "id": u.public_id(s), "title": s.title, "subtitle": s.subtitle, "account": u.key })
}

// ----- reports -----

pub fn report_json(v: &Vault, only: Option<&str>) -> Result<Value, String> {
    let (mut weak, mut unsecured, mut without) = (Vec::new(), Vec::new(), Vec::new());
    let mut by_password: HashMap<String, Vec<Value>> = HashMap::new();
    let mut all: Vec<(&Unlocked, &Summary)> = Vec::new();
    for u in accounts(v, only)? {
        for s in u.summaries().filter(|s| s.kind == 1 && !s.deleted) {
            let web = s.uris.iter().any(|x| x.to_lowercase().starts_with("http"));
            if s.uris.iter().any(|x| x.to_lowercase().starts_with("http://")) {
                unsecured.push(entry(u, s));
            }
            if !s.has_totp && s.has_password && web {
                without.push(entry(u, s));
            }
            if let Some(p) = u.secret(&u.public_id(s), "login.password").ok().filter(|p| s.has_password && !p.is_empty()) {
                if bw::strength(&p) < 3 {
                    weak.push(entry(u, s));
                }
                by_password.entry(bw::crypto::sha1_hex(&p)).or_default().push(entry(u, s));
            }
            all.push((u, s));
        }
    }
    let mut reused: Vec<Vec<Value>> = by_password.into_values().filter(|g| g.len() > 1).collect();
    reused.sort_by_key(|g| std::cmp::Reverse(g.len()));
    let refs: Vec<(&str, &Summary)> = all.iter().map(|(u, s)| (u.key.as_str(), *s)).collect();
    let duplicates: Vec<Vec<Value>> = tools::duplicates(&refs).into_iter().map(|g| g.into_iter().map(|n| entry(all[n].0, all[n].1)).collect()).collect();
    Ok(json!({ "weak": weak, "reused": reused, "unsecured": unsecured, "withoutTotp": without, "duplicates": duplicates }))
}

/// Weak and reused passwords, duplicates, unsecured addresses, logins without an authenticator. Everything is compared
/// on this computer.
#[tauri::command(async)]
pub fn report(account: Option<String>, vault: Shared<'_>, activity: Act<'_>) -> Result<Value, String> {
    activity.touch();
    report_json(&vault.lock().unwrap(), account.as_deref())
}

/// Passwords known from data breaches (needs the user's consent, `breachCheck` in the settings). Progress is sent as
/// `ov:progress` events.
#[tauri::command]
pub async fn breach_check(app: tauri::AppHandle, account: Option<String>, vault: Shared<'_>, settings: Set<'_>, activity: Act<'_>) -> Result<Value, String> {
    activity.touch();
    if !settings.lock().unwrap().breach_check {
        return Err("The breach check is turned off".into());
    }
    let shared = vault.inner().clone();
    work(move || {
        let mut titles: HashMap<String, Value> = HashMap::new();
        let mut hashes = Vec::new();
        {
            let g = shared.lock().unwrap();
            for u in accounts(&g, account.as_deref())? {
                for s in u.summaries().filter(|s| s.kind == 1 && s.has_password && !s.deleted) {
                    let id = u.public_id(s);
                    if let Ok(p) = u.secret(&id, "login.password") {
                        hashes.push((id.clone(), bw::crypto::sha1_hex(&p)));
                        titles.insert(id, entry(u, s));
                    }
                }
            }
        }
        let base = std::env::var("OV_HIBP_URL").unwrap_or_else(|_| hibp::SERVICE.into());
        let mut found = hibp::check(&base, &hashes, |n, total| {
            let _ = app.emit("ov:progress", json!({ "done": n, "total": total }));
        })?;
        found.sort_by_key(|f| std::cmp::Reverse(f.1));
        Ok(json!({ "checked": hashes.len(), "found": found.into_iter().filter_map(|(id, n)| { let mut t = titles.remove(&id)?; t["count"] = json!(n); Some(t) }).collect::<Vec<_>>() }))
    })
    .await
}

// ----- export and import -----

/// How an account confirms an export: `password` (its own, checked here), `pin`, or `none` if it has neither.
fn export_method(u: &Unlocked) -> &'static str {
    match &u.backend {
        Backend::Bw(_) => "password",
        Backend::Other(p) => match p.resume()["password"].as_str() {
            Some(s) if !s.is_empty() => "password",
            _ if has_pin() => "pin",
            _ => "none",
        },
    }
}

/// What the window has to ask before an export: `[{account, label, method}]`.
#[tauri::command(async)]
pub fn export_checks(account: Option<String>, vault: Shared<'_>) -> Result<Value, String> {
    let g = vault.lock().unwrap();
    Ok(accounts(&g, account.as_deref())?.iter().map(|u| json!({ "account": u.key, "label": u.label, "method": export_method(u) })).collect())
}

const EXPORT_TRIES: u32 = 5;

/// Every exported account is confirmed with its own secret (`secrets`: account key → password or PIN).
fn confirm_export(shared: &SharedVault, only: Option<&str>, secrets: &Value) -> Result<(), String> {
    enum Check {
        Bw(bw::cache::Verifier),
        Secret(Zeroizing<String>),
        Pin,
        None,
    }
    // derive outside the lock: that takes a moment
    let checks: Vec<(String, String, Check)> = accounts(&shared.lock().unwrap(), only)?.iter().map(|u| {
        let check = match (&u.backend, export_method(u)) {
            (Backend::Bw(b), _) => Check::Bw(b.verifier.clone_data()),
            (Backend::Other(p), "password") => Check::Secret(Zeroizing::new(p.resume()["password"].as_str().unwrap_or_default().to_string())),
            (_, "pin") => Check::Pin,
            _ => Check::None,
        };
        (u.key.clone(), u.label.clone(), check)
    }).collect();
    for (key, label, check) in &checks {
        let given = secrets[key].as_str().unwrap_or("");
        let ok = match check {
            Check::Bw(v) => v.check(given),
            // comparing hashes: the time says nothing about the secret
            Check::Secret(s) => bw::crypto::hmac_sha256(b"export", s.as_bytes()) == bw::crypto::hmac_sha256(b"export", given.as_bytes()),
            Check::Pin => pin_matches(given),
            Check::None => true,
        };
        if !ok {
            return Err(if matches!(check, Check::Pin) { "Wrong PIN".into() } else { format!("Wrong password: {label}") });
        }
    }
    Ok(())
}

/// Writes one account or all, decrypted, to the Downloads folder. `format`: `json` (Bitwarden JSON), `protected` (the same,
/// encrypted with `file_password`) or `csv` (logins and notes). Every account in it is
/// confirmed first, see `export_checks`; `secrets` holds the answers by account key.
#[tauri::command]
pub async fn export_vault(app: tauri::AppHandle, secrets: Value, format: String, file_password: Option<String>, account: Option<String>, vault: Shared<'_>, activity: Act<'_>) -> Result<Value, String> {
    activity.touch();
    static TRIES: AtomicU32 = AtomicU32::new(0);
    let file_password = Zeroizing::new(file_password.unwrap_or_default());
    if format == "protected" && (file_password.chars().count() < 12 || bw::strength(&file_password) < 2) {
        return Err("The export password needs at least 12 characters and must not be easy to guess".into());
    }
    let shared = vault.inner().clone();
    work(move || {
        if let Err(err) = confirm_export(&shared, account.as_deref(), &secrets) {
            // an unattended window is no place to guess passwords
            if TRIES.fetch_add(1, Ordering::Relaxed) + 1 >= EXPORT_TRIES {
                TRIES.store(0, Ordering::Relaxed);
                lock_all(&mut shared.lock().unwrap(), true);
                crate::forget_views(&app);
                let _ = app.emit("ov:locked", "tries");
                return Err("Too many wrong attempts: everything was locked".into());
            }
            return Err(err);
        }
        TRIES.store(0, Ordering::Relaxed);
        let (mut items, mut folders, mut failed) = (Vec::new(), Vec::new(), 0);
        for u in accounts(&shared.lock().unwrap(), account.as_deref())? {
            folders.extend(u.folders());
            for s in u.summaries().filter(|s| !s.deleted) {
                match u.full(&u.public_id(s)) {
                    Ok(v) => items.push(v),
                    Err(_) => failed += 1,
                }
            }
        }
        let body = Zeroizing::new(match format.as_str() {
            "csv" => io::csv(&items, &folders),
            "protected" => io::protect(&io::bitwarden_json(&items, &folders), &file_password)?,
            _ => io::bitwarden_json(&items, &folders),
        });
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let path = unique_path(&downloads_dir(), &format!("omnivault_export_{stamp}.{}", if format == "csv" { "csv" } else { "json" }));
        write_private(&path, body.as_bytes()).map_err(e)?;
        Ok(json!({ "path": path.display().to_string(), "items": items.len(), "failed": failed }))
    })
    .await
}

/// Imports a file (base64) into an account; the format is recognized. Creates missing folders. Answers
/// `{status: "password", kind}` when the file has a password of its own, otherwise what was imported.
#[tauri::command]
pub async fn import_file(name: String, data: String, password: Option<String>, account: Option<String>, folder: Option<String>, vault: Shared<'_>, activity: Act<'_>) -> Result<Value, String> {
    activity.touch();
    let bytes = Zeroizing::new(B64.decode(data).map_err(|_| "unreadable file".to_string())?);
    let password = password.map(Zeroizing::new);
    let shared = vault.inner().clone();
    work(move || {
        let outcome = io::read(&bytes, &name, password.as_ref().map(|p| p.as_str()))?;
        let (kind, items, mut remarks) = match outcome {
            io::Outcome::NeedPassword(k) => return Ok(json!({ "status": "password", "kind": k })),
            io::Outcome::Items(k, i, r) => (k, i, r),
            io::Outcome::AccountRestricted(doc) => {
                let mut g = shared.lock().unwrap();
                let v = unlocked(&mut g, &Target::Account(account.clone()))?.bw().map_err(|_| "This export can only be opened by the Bitwarden account it came from".to_string())?.vault.open_export(&doc).map_err(e)?;
                let names: HashMap<&str, &str> = v.folders().iter().map(|f| (f.0.as_str(), f.1.as_str())).collect();
                let items = v.summaries().filter_map(|s| Some(io::Imported { folder: s.folder_id.as_deref().and_then(|f| names.get(f)).map(|f| f.to_string()), item: v.full(&s.id).ok()?, files: vec![] })).collect();
                let remarks = if v.skipped.is_empty() { vec![] } else { vec![format!("{} items could not be decrypted", v.skipped.len())] };
                ("Bitwarden", items, remarks)
            }
        };
        if items.is_empty() {
            return Err("Nothing to import in this file".into());
        }
        let mut g = shared.lock().unwrap();
        let u = unlocked(&mut g, &Target::Account(account))?;
        let r = import_items(u, items, folder.as_deref())?;
        if r.2 > 0 {
            remarks.push(format!("{} files could not be stored in this account", r.2));
        }
        if r.3 > 0 {
            remarks.push(format!("{} items had passkeys this account cannot store", r.3));
        }
        Ok(json!({ "status": "ok", "kind": kind, "imported": r.0, "failed": r.1, "remarks": remarks }))
    })
    .await
}

/// Returns imported, failed, files not stored, items that lost passkeys.
pub fn import_items(u: &mut Unlocked, items: Vec<io::Imported>, into: Option<&str>) -> Result<(usize, usize, usize, usize), String> {
    let caps = u.caps();
    if !caps.write {
        return Err("This account is read-only".into());
    }
    let mut ids: HashMap<String, String> = u.folders().into_iter().map(|f| (f.1, f.0)).collect();
    let (mut plain, mut files, mut lost_files, mut lost_passkeys) = (Vec::new(), Vec::new(), 0, 0);
    for i in items {
        let (mut v, lost) = providers::adapt(&i.item, &caps);
        lost_passkeys += lost.contains(&"passkeys") as usize;
        let mut fid = into.filter(|f| !f.is_empty()).map(String::from);
        if fid.is_none() {
            if let Some(name) = i.folder {
                if !ids.contains_key(&name) && caps.folders {
                    if let Ok(id) = u.save_folder(None, &name) {
                        ids.insert(name.clone(), id);
                    }
                }
                fid = ids.get(&name).cloned();
            }
        }
        v["folderId"] = json!(fid);
        plain.push(v);
        files.push(i.files);
    }
    let results = u.create_many(&plain);
    let mut done = 0;
    for (r, f) in results.iter().zip(files) {
        if let Ok(id) = r {
            done += 1;
            for (name, data) in f {
                if !caps.attachments || u.add_attachment(id, &safe_name(&name), &data).is_err() {
                    lost_files += 1;
                }
            }
        }
    }
    if done == 0 {
        if let Some(Err(x)) = results.into_iter().next() {
            return Err(x);
        }
    }
    Ok((done, plain.len() - done, lost_files, lost_passkeys))
}

// ----- Send (Bitwarden) -----

#[tauri::command]
pub async fn sends(account: Option<String>, vault: Shared<'_>, activity: Act<'_>) -> Result<Value, String> {
    activity.touch();
    with(vault, Target::Account(account), |u| {
        let on = u.online()?;
        let mut l: Vec<Value> = on.client.list_sends(&on.session).map_err(e)?.iter().filter_map(|r| send::view(r, &on.session.user_key, &on.client.endpoints).ok()).collect();
        l.sort_by(|a, b| b["revisionDate"].as_str().cmp(&a["revisionDate"].as_str()));
        Ok(json!(l))
    })
    .await
}

/// Creates or changes a Send. `file` is `{name, data}` (base64) for a new file Send. Returns it with its link.
#[tauri::command]
pub async fn send_save(id: Option<String>, data: Value, file: Option<Value>, account: Option<String>, vault: Shared<'_>, activity: Act<'_>) -> Result<Value, String> {
    activity.touch();
    with(vault, Target::Account(account), move |u| {
        let on = u.online()?;
        let (c, s) = (&on.client, &on.session);
        let raw = match (id.as_deref().filter(|i| !i.is_empty()), file) {
            (Some(id), _) => {
                let old = c.get_send(s, id).map_err(e)?;
                let key = send::owner_key(&old, &s.user_key).map_err(e)?;
                c.save_send(s, Some(id), send::request(&data, &s.user_key, &key, Some(&old), None).map_err(e)?).map_err(e)?
            }
            (None, Some(f)) => {
                let bytes = Zeroizing::new(B64.decode(f["data"].as_str().unwrap_or("")).map_err(|_| "unreadable file")?);
                let key = send::new_key().map_err(e)?;
                let enc = send::encrypt_file(&bytes, &*key).map_err(e)?;
                let name = safe_name(f["name"].as_str().unwrap_or("file"));
                c.create_file_send(s, send::request(&data, &s.user_key, &*key, None, Some((&name, enc.len()))).map_err(e)?, &enc).map_err(e)?
            }
            (None, None) => {
                let key = send::new_key().map_err(e)?;
                c.save_send(s, None, send::request(&data, &s.user_key, &*key, None, None).map_err(e)?).map_err(e)?
            }
        };
        send::view(&raw, &s.user_key, &c.endpoints).map_err(e)
    })
    .await
}

#[tauri::command]
pub async fn send_delete(id: String, account: Option<String>, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    with(vault, Target::Account(account), move |u| {
        let on = u.online()?;
        on.client.delete_send(&on.session, &id).map_err(e)
    })
    .await
}

#[tauri::command]
pub async fn send_remove_password(id: String, account: Option<String>, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    with(vault, Target::Account(account), move |u| {
        let on = u.online()?;
        on.client.remove_send_password(&on.session, &id).map(|_| ()).map_err(e)
    })
    .await
}

// ----- emergency access as trusted contact, view only (Bitwarden) -----

/// The vault of another person while it is open in the window. Memory only; dropped on locking and closing.
#[derive(Default)]
pub struct Emergency(pub Mutex<Option<bw::Vault>>);

#[tauri::command]
pub async fn emergency_list(account: Option<String>, vault: Shared<'_>) -> Result<Value, String> {
    with(vault, Target::Account(account), |u| {
        let on = u.online()?;
        let l = on.client.emergency_grants(&on.session).map_err(e)?;
        Ok(json!(l.iter().map(|g| json!({ "id": g["id"], "status": g["status"], "takeover": g["type"].as_u64() == Some(1), "waitDays": g["waitTimeDays"], "name": g["name"], "email": g["email"] })).collect::<Vec<_>>()))
    })
    .await
}

/// Asks for access. The other person is told and can refuse; otherwise it opens after the waiting time.
#[tauri::command]
pub async fn emergency_request(id: String, account: Option<String>, vault: Shared<'_>) -> Result<(), String> {
    with(vault, Target::Account(account), move |u| {
        let on = u.online()?;
        on.client.emergency_initiate(&on.session, &id).map_err(e)
    })
    .await
}

/// Opens the approved vault for reading and lists its items.
#[tauri::command]
pub async fn emergency_open(id: String, account: Option<String>, vault: Shared<'_>, open: tauri::State<'_, Emergency>) -> Result<Value, String> {
    let v = with(vault, Target::Account(account), move |u| {
        let on = u.online()?;
        let r = on.client.emergency_view(&on.session, &id).map_err(e)?;
        u.bw()?.vault.from_emergency(&r).map_err(e)
    })
    .await?;
    let list = json!(v.list("", false).iter().map(|s| json!({ "id": s.id, "title": s.title, "subtitle": s.subtitle, "type": s.kind })).collect::<Vec<_>>());
    *open.0.lock().unwrap() = Some(v);
    Ok(list)
}

#[tauri::command(async)]
pub fn emergency_item(id: String, open: tauri::State<'_, Emergency>) -> Result<Value, String> {
    open.0.lock().unwrap().as_ref().ok_or("closed")?.view(&id).map_err(e)
}

#[tauri::command(async)]
pub fn emergency_close(open: tauri::State<'_, Emergency>) {
    *open.0.lock().unwrap() = None;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::items::tests::{config, kdbx};
    use std::sync::Arc;

    #[test]
    fn an_export_confirms_every_account() {
        let _g = config();
        let (a, b) = (kdbx("exp1"), kdbx("exp2"));
        let (ka, kb) = (a.key.clone(), b.key.clone());
        let v: SharedVault = Arc::new(Mutex::new(Vault::Open(vec![a, b])));
        assert!(confirm_export(&v, None, &json!({})).is_err());
        assert!(confirm_export(&v, None, &json!({ &ka: "pw" })).unwrap_err().ends_with("exp2"), "the second one is missing");
        assert!(confirm_export(&v, None, &json!({ &ka: "pw", &kb: "PW" })).is_err());
        assert!(confirm_export(&v, None, &json!({ &ka: "pw", &kb: "pw" })).is_ok());
        assert!(confirm_export(&v, Some(&ka), &json!({ &ka: "pw" })).is_ok(), "only the exported account");
        *v.lock().unwrap() = Vault::Locked(None);
        assert_eq!(confirm_export(&v, None, &json!({})), Err("locked".into()));
    }
}
