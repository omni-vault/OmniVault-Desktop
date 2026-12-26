//! The vault as seen by the window: state, settings and all commands the UI may call.
//! Secrets stay in the core except where a command exists to show or edit them.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use tauri::State;
use zeroize::Zeroizing;

use crate::{config_dir, write_private};
use omnivault_bitwarden as bw;

// ----- state -----

pub struct Online {
    client: bw::Client,
    session: bw::Session,
    server: String,
}

pub struct Unlocked {
    vault: bw::Vault,
    /// `None` after an offline unlock: the vault is read-only then.
    online: Option<Online>,
    verifier: bw::cache::Verifier,
    /// Items that ask for the master password stay open until then (after a successful `verify_master`).
    reprompt_until: Option<Instant>,
}

pub struct DemoItem {
    title: String,
    user: String,
}

pub enum Vault {
    Locked,
    Demo(Vec<DemoItem>),
    Bitwarden(Box<Unlocked>),
}

pub type SharedVault = Arc<Mutex<Vault>>;

impl Vault {
    /// Deterministic demo data standing in for a decrypted vault (used by the measurements).
    pub fn demo(n: usize) -> Self {
        Vault::Demo((0..n).map(|i| DemoItem { title: format!("example-{i}.com"), user: format!("user{i}@example.org") }).collect())
    }
}

/// Time of the last user action; the vault locks itself after the configured idle time.
pub struct Activity(Mutex<Instant>);

impl Activity {
    pub fn new() -> Activity {
        Activity(Mutex::new(Instant::now()))
    }
    pub fn touch(&self) {
        *self.0.lock().unwrap() = Instant::now();
    }
    pub fn idle_secs(&self) -> u64 {
        self.0.lock().unwrap().elapsed().as_secs()
    }
}

#[derive(Clone)]
pub struct Settings {
    /// Seconds without use until the vault locks; 0 = never.
    pub autolock_secs: u64,
    /// Seconds until a copied secret leaves the clipboard; 0 = keep.
    pub clipboard_secs: u64,
    /// Global shortcut that opens the window with the search focused; empty = none.
    pub hotkey: String,
    /// Closing the window hides it to the tray (true) or quits the app (false).
    pub close_to_tray: bool,
    /// Show the window when the app starts (true) or start in the tray only (false).
    pub show_on_start: bool,
}

pub const DEFAULT_HOTKEY: &str = "CommandOrControl+Shift+Space";

impl Settings {
    pub fn load() -> Settings {
        let v: Value = config_dir().and_then(|d| std::fs::read_to_string(d.join("settings.json")).ok()).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Null);
        Settings { autolock_secs: v["autolockSecs"].as_u64().unwrap_or(300), clipboard_secs: v["clipboardSecs"].as_u64().unwrap_or(30), hotkey: v["hotkey"].as_str().unwrap_or(DEFAULT_HOTKEY).to_string(), close_to_tray: v["closeToTray"].as_bool().unwrap_or(true), show_on_start: v["showOnStart"].as_bool().unwrap_or(true) }
    }
    fn json(&self) -> Value {
        json!({ "autolockSecs": self.autolock_secs, "clipboardSecs": self.clipboard_secs, "hotkey": self.hotkey, "closeToTray": self.close_to_tray, "showOnStart": self.show_on_start })
    }
}

type Shared<'a> = State<'a, SharedVault>;
type Act<'a> = State<'a, Activity>;
type Set<'a> = State<'a, Mutex<Settings>>;

fn unlocked(v: &mut Vault) -> Result<&mut Unlocked, String> {
    match v {
        Vault::Bitwarden(u) => Ok(u),
        _ => Err("locked".into()),
    }
}

fn need_online(u: &Unlocked) -> Result<&Online, String> {
    u.online.as_ref().ok_or_else(|| "Offline: the vault is read-only.".to_string())
}

fn e<E: std::fmt::Display>(err: E) -> String {
    err.to_string()
}

/// Items that ask for the master password stay closed until `verify_master` succeeded.
fn check_reprompt(u: &Unlocked, id: &str) -> Result<(), String> {
    let needs = u.vault.summary(id).map_or(false, |s| s.reprompt);
    if needs && !u.reprompt_until.map_or(false, |t| t > Instant::now()) {
        return Err("reprompt".into());
    }
    Ok(())
}

/// Re-reads the vault from the server after a change and refreshes the offline snapshot.
fn refresh(u: &mut Unlocked) -> Result<(), String> {
    let on = u.online.as_ref().ok_or("not signed in")?;
    let synced = on.client.sync(&on.session).map_err(e)?;
    u.vault = bw::Vault::from_sync(&synced, &on.session.user_key).map_err(e)?;
    if let Some(dir) = config_dir() {
        let snap = bw::cache::Snapshot::new(&on.server, &on.session, synced);
        let _ = write_private(&dir.join("cache.json"), snap.to_json().to_string().as_bytes());
    }
    Ok(())
}

/// Writes the offline snapshot from the vault in memory, after a change that was applied to a single item.
fn persist(u: &Unlocked) {
    if let (Some(on), Some(dir)) = (u.online.as_ref(), config_dir()) {
        let snap = bw::cache::Snapshot::new(&on.server, &on.session, u.vault.to_sync());
        let _ = write_private(&dir.join("cache.json"), snap.to_json().to_string().as_bytes());
    }
}

// ----- listing -----

fn summary_json(s: &bw::Summary) -> Value {
    json!({
        "id": s.id, "type": s.kind, "title": s.title, "subtitle": s.subtitle, "folderId": s.folder_id, "favorite": s.favorite,
        "password": s.has_password, "totp": s.has_totp, "attachments": s.has_attachments, "reprompt": s.reprompt,
        "organization": s.organization, "uri": s.uris.first(),
    })
}

fn list_json(vault: &Vault, query: &str, view: &str, limit: usize) -> Option<Value> {
    match vault {
        Vault::Locked => None,
        Vault::Demo(items) => {
            let q = query.to_lowercase();
            let hits: Vec<Value> = items
                .iter()
                .enumerate()
                .filter(|(_, i)| q.is_empty() || i.title.to_lowercase().contains(&q) || i.user.to_lowercase().contains(&q))
                .map(|(n, i)| json!({ "id": format!("demo-{n}"), "type": 1, "title": i.title, "subtitle": i.user, "password": true, "totp": false }))
                .collect();
            Some(json!({ "locked": false, "total": hits.len(), "items": hits.iter().take(limit).collect::<Vec<_>>(), "counts": {}, "folders": [], "online": false }))
        }
        Vault::Bitwarden(u) => {
            let trash = view == "trash";
            let all = u.vault.list(query, trash);
            let live = u.vault.list("", false);
            let keep = |s: &&bw::Summary| match view {
                "favorites" => s.favorite,
                "nofolder" => s.folder_id.is_none(),
                v if v.starts_with("type:") => v[5..].parse::<u64>().map_or(false, |k| s.kind == k),
                v if v.starts_with("folder:") => s.folder_id.as_deref() == Some(&v[7..]),
                _ => true,
            };
            let rows: Vec<&bw::Summary> = all.iter().filter(keep).collect();
            let count_type = |k: u64| live.iter().filter(|s| s.kind == k).count();
            let folders: Vec<Value> = u.vault.folders().iter().map(|(id, name)| json!({ "id": id, "name": name, "count": live.iter().filter(|s| s.folder_id.as_deref() == Some(id)).count() })).collect();
            Some(json!({
                "locked": false, "total": rows.len(), "online": u.online.is_some(),
                "items": rows.iter().take(limit).map(|s| summary_json(s)).collect::<Vec<_>>(),
                "counts": {
                    "all": live.len(), "favorites": live.iter().filter(|s| s.favorite).count(), "trash": u.vault.list("", true).len(),
                    "nofolder": live.iter().filter(|s| s.folder_id.is_none()).count(),
                    "type1": count_type(1), "type2": count_type(2), "type3": count_type(3), "type4": count_type(4), "type5": count_type(5),
                },
                "folders": folders,
            }))
        }
    }
}

/// For the native-messaging relay: titles and user names only. `None` while locked.
pub fn ipc_list(vault: &Vault, query: &str, limit: usize) -> Option<Value> {
    let mut out = list_json(vault, query, "all", limit)?;
    // the relay gets the minimum: no flags, no folders
    out["items"] = Value::Array(out["items"].as_array().cloned().unwrap_or_default().into_iter().map(|i| json!({ "title": i["title"], "user": i["subtitle"] })).collect());
    for k in ["counts", "folders", "online"] {
        out.as_object_mut().map(|o| o.remove(k));
    }
    Some(out)
}

#[tauri::command]
pub fn list_items(query: String, view: Option<String>, vault: Shared<'_>, activity: Act<'_>) -> Value {
    activity.touch();
    list_json(&vault.lock().unwrap(), &query, view.as_deref().unwrap_or("all"), 500).unwrap_or(json!({ "locked": true, "total": 0, "items": [] }))
}

// ----- sign-in -----

#[tauri::command]
pub fn saved_login() -> Value {
    config_dir().and_then(|d| std::fs::read_to_string(d.join("login.json")).ok()).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(json!({}))
}

/// Signs in and decrypts the vault. The master password arrives from the UI, is wiped after use, and errors are short
/// messages without secrets. Runs on a worker thread because key derivation takes a while. A second factor is
/// requested with `{"status":"twofactor"}`; the UI then calls again with `provider` (0 app, 1 e-mail) and `token`.
#[tauri::command]
pub async fn unlock(server: String, email: String, password: String, provider: Option<u8>, token: Option<String>, vault: Shared<'_>, activity: Act<'_>) -> Result<Value, String> {
    let password = Zeroizing::new(password);
    let shared = vault.inner().clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let client = bw::Client::new(&server);
        let second = provider.zip(token.as_deref().filter(|t| !t.trim().is_empty())).map(|(p, t)| (p, t.trim()));
        let cache_path = config_dir().map(|d| d.join("cache.json"));
        let offline = |why: &str| -> Result<Value, String> {
            // no network: unlock from the last snapshot, the master password still decides
            let snap = cache_path
                .as_ref()
                .and_then(|p| std::fs::read_to_string(p).ok())
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .and_then(|v| bw::cache::Snapshot::from_json(&v).ok())
                .filter(|s| s.email.eq_ignore_ascii_case(email.trim()))
                .ok_or_else(|| why.to_string())?;
            let v = snap.unlock(&password).map_err(e)?;
            let skipped = v.skipped.len();
            *shared.lock().unwrap() = Vault::Bitwarden(Box::new(Unlocked { vault: v, online: None, verifier: snap.verifier(), reprompt_until: None }));
            Ok(json!({ "status": "ok", "skipped": skipped, "offline": true }))
        };
        let session = match client.login_with(email.trim(), &password, second) {
            Ok(s) => s,
            Err(bw::Error::TwoFactor(p)) => {
                // e-mail codes are sent by the server on request
                if p.iter().any(|x| x == "1") && !p.iter().any(|x| x == "0") && second.is_none() {
                    let _ = client.request_email_code(email.trim(), &password);
                }
                return Ok(json!({ "status": "twofactor", "providers": p }));
            }
            Err(bw::Error::Network(m)) => return offline(&format!("server not reachable: {m}")),
            Err(err) => return Err(e(err)),
        };
        let synced = match client.sync(&session) {
            Ok(s) => s,
            Err(bw::Error::Network(m)) => return offline(&format!("server not reachable: {m}")),
            Err(err) => return Err(e(err)),
        };
        let v = bw::Vault::from_sync(&synced, &session.user_key).map_err(e)?;
        if let Some(dir) = config_dir() {
            let snap = bw::cache::Snapshot::new(&server, &session, synced);
            let _ = write_private(&dir.join("cache.json"), snap.to_json().to_string().as_bytes());
            let _ = write_private(&dir.join("login.json"), json!({ "server": server, "email": email.trim() }).to_string().as_bytes());
        }
        let skipped = v.skipped.len();
        let verifier = bw::cache::Verifier::from_session(&session);
        *shared.lock().unwrap() = Vault::Bitwarden(Box::new(Unlocked { vault: v, online: Some(Online { client, session, server: server.clone() }), verifier, reprompt_until: None }));
        Ok::<Value, String>(json!({ "status": "ok", "skipped": skipped }))
    })
    .await
    .map_err(e)?;
    activity.touch();
    result
}

/// Asks the server to send the e-mail login code again.
#[tauri::command]
pub async fn resend_code(server: String, email: String, password: String) -> Result<(), String> {
    let password = Zeroizing::new(password);
    tauri::async_runtime::spawn_blocking(move || bw::Client::new(&server).request_email_code(email.trim(), &password).map_err(e)).await.map_err(e)?
}

/// Master password check for items that ask for it; opens them for 60 seconds.
#[tauri::command]
pub async fn verify_master(password: String, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    let password = Zeroizing::new(password);
    let shared = vault.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        // derive outside the lock: Argon2 takes a moment
        let verifier = match &*shared.lock().unwrap() {
            Vault::Bitwarden(u) => u.verifier.clone_data(),
            _ => return Err("locked".to_string()),
        };
        if !verifier.check(&password) {
            return Err("Wrong master password".to_string());
        }
        let mut g = shared.lock().unwrap();
        unlocked(&mut g)?.reprompt_until = Some(Instant::now() + Duration::from_secs(60));
        Ok(())
    })
    .await
    .map_err(e)?
}

#[tauri::command]
pub fn lock(vault: Shared<'_>) {
    *vault.lock().unwrap() = Vault::Locked;
}

// ----- reading -----

/// The whole item for the detail and edit views. Secrets leave the core here, when the user opens an item.
#[tauri::command]
pub fn get_item(id: String, vault: Shared<'_>, activity: Act<'_>) -> Result<Value, String> {
    activity.touch();
    let mut g = vault.lock().unwrap();
    let u = unlocked(&mut g)?;
    check_reprompt(u, &id)?;
    let mut out = u.vault.view(&id).map_err(e)?;
    out["editable"] = json!(u.online.is_some());
    Ok(out)
}

/// A TOTP code of the item and the seconds it stays valid.
#[tauri::command]
pub fn totp_code(id: String, vault: Shared<'_>) -> Result<Value, String> {
    let mut g = vault.lock().unwrap();
    let u = unlocked(&mut g)?;
    check_reprompt(u, &id)?;
    let key = u.vault.secret(&id, "login.totp").map_err(e)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(e)?.as_secs();
    let (code, remaining) = bw::totp::current(&key, now).ok_or("unreadable authenticator key")?;
    Ok(json!({ "code": code, "remaining": remaining }))
}

/// Puts one secret on the clipboard and clears it after the configured time if nothing else was copied meanwhile.
/// `path` is `totp`, `notes`, `<section>.<field>` or `field.<index>`. The value never goes to the UI.
#[tauri::command]
pub fn copy_field(id: String, path: String, vault: Shared<'_>, activity: Act<'_>, settings: Set<'_>) -> Result<(), String> {
    activity.touch();
    let value: Zeroizing<String> = {
        let mut g = vault.lock().unwrap();
        let u = unlocked(&mut g)?;
        check_reprompt(u, &id)?;
        if path == "totp" {
            let key = u.vault.secret(&id, "login.totp").map_err(|_| "no authenticator key")?;
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(e)?.as_secs();
            Zeroizing::new(bw::totp::current(&key, now).ok_or("unreadable authenticator key")?.0)
        } else {
            u.vault.secret(&id, &path).map_err(|_| "nothing to copy".to_string())?
        }
    };
    let secs = settings.lock().unwrap().clipboard_secs;
    // One clipboard object for the whole run: on X11 the contents disappear when the owner is dropped.
    static CLIPBOARD: OnceLock<Mutex<Option<arboard::Clipboard>>> = OnceLock::new();
    let slot = CLIPBOARD.get_or_init(|| Mutex::new(None));
    {
        let mut g = slot.lock().unwrap();
        if g.is_none() {
            *g = Some(arboard::Clipboard::new().map_err(e)?);
        }
        g.as_mut().unwrap().set_text(value.as_str()).map_err(e)?;
    }
    if secs > 0 {
        let copied = value.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(secs));
            let mut g = slot.lock().unwrap();
            if let Some(cb) = g.as_mut() {
                if cb.get_text().map(|t| t == *copied).unwrap_or(false) {
                    let _ = cb.clear();
                }
            }
        });
    }
    Ok(())
}

// ----- changing -----

/// Creates (`id` empty) or updates an item (same JSON shape as `get_item`), then reloads the vault.
#[tauri::command]
pub async fn save_item(id: Option<String>, item: Value, vault: Shared<'_>, activity: Act<'_>) -> Result<String, String> {
    activity.touch();
    let shared = vault.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        if item.get("name").and_then(Value::as_str).map_or(true, |n| n.trim().is_empty()) {
            return Err("A name is required".to_string());
        }
        let mut g = shared.lock().unwrap();
        let u = unlocked(&mut g)?;
        let on = need_online(u)?;
        let reply = match id.as_deref().filter(|s| !s.is_empty()) {
            Some(id) => {
                check_reprompt(u, id)?;
                on.client.update_cipher(&on.session, id, u.vault.build_update(id, &item).map_err(e)?).map_err(e)?
            }
            None => on.client.create_cipher(&on.session, u.vault.build_new(&item).map_err(e)?).map_err(e)?,
        };
        let new_id = reply.get("id").and_then(Value::as_str).unwrap_or("").to_string();
        // Only this item changed: take the server's copy instead of reloading everything. If that copy cannot be
        // read for any reason, fall back to a full reload.
        if new_id.is_empty() || u.vault.upsert_cipher(&reply).is_err() {
            refresh(u)?;
        } else {
            persist(u);
        }
        Ok(new_id)
    })
    .await
    .map_err(e)?
}

/// Moves an item to the trash.
#[tauri::command]
pub async fn delete_item(id: String, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    mutate_one(vault, move |u| {
        check_reprompt(u, &id)?;
        need_online(u)?.client.trash_cipher(&need_online(u)?.session, &id).map_err(e)?;
        u.vault.set_deleted(&id, Some(&bw::Vault::now())).map_err(e)
    })
    .await
}

#[tauri::command]
pub async fn restore_item(id: String, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    mutate_one(vault, move |u| {
        let on = need_online(u)?;
        on.client.restore_cipher(&on.session, &id).map_err(e)?;
        u.vault.set_deleted(&id, None).map_err(e)
    })
    .await
}

/// Deletes a trashed item for good.
#[tauri::command]
pub async fn purge_item(id: String, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    mutate_one(vault, move |u| {
        if !u.vault.summary(&id).map_or(false, |s| s.deleted) {
            return Err("Only items in the trash can be deleted for good".to_string());
        }
        let on = need_online(u)?;
        on.client.delete_cipher(&on.session, &id).map_err(e)?;
        u.vault.remove_cipher(&id);
        Ok(())
    })
    .await
}

/// Creates (`id` empty) or renames a folder.
#[tauri::command]
pub async fn folder_save(id: Option<String>, name: String, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    mutate(vault, move |u| {
        let name = name.trim();
        if name.is_empty() {
            return Err("A folder name is required".to_string());
        }
        let on = need_online(u)?;
        let enc = u.vault.encrypt_folder_name(name).map_err(e)?;
        match id.as_deref().filter(|s| !s.is_empty()) {
            Some(id) => on.client.rename_folder(&on.session, id, &enc).map_err(e),
            None => on.client.create_folder(&on.session, &enc).map(|_| ()).map_err(e),
        }
    })
    .await
}

/// Deletes a folder; its items stay in the vault without a folder.
#[tauri::command]
pub async fn folder_delete(id: String, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    mutate(vault, move |u| {
        let on = need_online(u)?;
        on.client.delete_folder(&on.session, &id).map_err(e)
    })
    .await
}

/// Runs a change that touches one item under the vault lock on a worker thread. The closure updates the vault
/// in memory itself; the offline snapshot is rewritten afterwards, without a full reload.
async fn mutate_one(vault: Shared<'_>, f: impl FnOnce(&mut Unlocked) -> Result<(), String> + Send + 'static) -> Result<(), String> {
    let shared = vault.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut g = shared.lock().unwrap();
        let u = unlocked(&mut g)?;
        f(u)?;
        persist(u);
        Ok(())
    })
    .await
    .map_err(e)?
}

/// Runs a change under the vault lock on a worker thread and reloads the vault afterwards.
async fn mutate(vault: Shared<'_>, f: impl FnOnce(&Unlocked) -> Result<(), String> + Send + 'static) -> Result<(), String> {
    let shared = vault.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut g = shared.lock().unwrap();
        let u = unlocked(&mut g)?;
        f(u)?;
        refresh(u)
    })
    .await
    .map_err(e)?
}

// ----- attachments -----

fn downloads_dir() -> PathBuf {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let d = home.join("Downloads");
    let _ = std::fs::create_dir_all(&d);
    d
}

fn safe_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("attachment");
    let cleaned: String = base.chars().map(|c| if c.is_control() || "<>:\"|?*".contains(c) { '_' } else { c }).collect();
    let cleaned = cleaned.trim().trim_matches('.').to_string();
    if cleaned.is_empty() { "attachment".into() } else { cleaned }
}

fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if !first.exists() {
        return first;
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, x)) => (s.to_string(), format!(".{x}")),
        None => (name.to_string(), String::new()),
    };
    (1..1000).map(|n| dir.join(format!("{stem} ({n}){ext}"))).find(|p| !p.exists()).unwrap_or(first)
}

/// Downloads, decrypts and saves an attachment to the Downloads folder; returns the path.
#[tauri::command]
pub async fn attachment_download(id: String, attachment: String, vault: Shared<'_>, activity: Act<'_>) -> Result<String, String> {
    activity.touch();
    let shared = vault.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (data, name) = {
            let mut g = shared.lock().unwrap();
            let u = unlocked(&mut g)?;
            check_reprompt(u, &id)?;
            let on = need_online(u)?;
            let enc = on.client.download_attachment(&on.session, &id, &attachment).map_err(e)?;
            let name = u.vault.view(&id).map_err(e)?["attachments"].as_array().and_then(|a| a.iter().find(|x| x["id"] == attachment.as_str()).and_then(|x| x["fileName"].as_str().map(String::from))).unwrap_or_else(|| "attachment".into());
            (u.vault.decrypt_attachment(&id, &attachment, &enc).map_err(e)?, name)
        };
        let path = unique_path(&downloads_dir(), &safe_name(&name));
        std::fs::write(&path, &*data).map_err(e)?;
        Ok(path.display().to_string())
    })
    .await
    .map_err(e)?
}

/// Encrypts a file (given base64 by the UI) and attaches it to an item.
#[tauri::command]
pub async fn attachment_add(id: String, name: String, data: String, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    let bytes = B64.decode(data).map_err(|_| "unreadable file".to_string())?;
    if bytes.len() > 100 * 1024 * 1024 {
        return Err("Files up to 100 MB are supported".into());
    }
    mutate(vault, move |u| {
        check_reprompt(u, &id)?;
        let on = need_online(u)?;
        let (n, k, enc) = u.vault.encrypt_attachment(&id, &safe_name(&name), &bytes).map_err(e)?;
        on.client.upload_attachment(&on.session, &id, &n, &k, &enc).map_err(e)
    })
    .await
}

// ----- reports -----

/// Weak and reused passwords, unsecured addresses, logins without an authenticator, with titles.
#[tauri::command]
pub fn report(vault: Shared<'_>, activity: Act<'_>) -> Result<Value, String> {
    activity.touch();
    let mut g = vault.lock().unwrap();
    let u = unlocked(&mut g)?;
    let r = u.vault.report().map_err(e)?;
    let titled = |id: &Value| json!({ "id": id, "title": id.as_str().and_then(|i| u.vault.summary(i)).map(|s| s.title.clone()).unwrap_or_default() });
    let list = |k: &str| r[k].as_array().cloned().unwrap_or_default().iter().map(titled).collect::<Vec<_>>();
    let reused: Vec<Value> = r["reused"].as_array().cloned().unwrap_or_default().iter().map(|g| json!(g.as_array().cloned().unwrap_or_default().iter().map(titled).collect::<Vec<_>>())).collect();
    Ok(json!({ "weak": list("weak"), "reused": reused, "unsecured": list("unsecured"), "withoutTotp": list("withoutTotp") }))
}

// ----- generators -----

fn rand_below(n: usize) -> Result<usize, String> {
    // rejection sampling on 32 bits: no modulo bias
    let limit = (u32::MAX as u64 + 1) / n as u64 * n as u64;
    loop {
        let mut b = [0u8; 4];
        getrandom::getrandom(&mut b).map_err(e)?;
        let x = u32::from_le_bytes(b) as u64;
        if x < limit {
            return Ok((x % n as u64) as usize);
        }
    }
}

fn pick(set: &[u8]) -> Result<char, String> {
    Ok(set[rand_below(set.len())?] as char)
}

/// Random password. Options: length, lower, upper, digits, symbols, ambiguous (allow 0O1lI), minDigits, minSymbols.
#[tauri::command]
pub fn generate_password(options: Option<Value>) -> Result<String, String> {
    let o = options.unwrap_or(json!({}));
    let flag = |k: &str, d: bool| o.get(k).and_then(Value::as_bool).unwrap_or(d);
    let num = |k: &str, d: u64| o.get(k).and_then(Value::as_u64).unwrap_or(d);
    let len = num("length", 20).clamp(5, 128) as usize;
    let ambiguous = flag("ambiguous", false);
    let strip = |s: &str| -> Vec<u8> { s.bytes().filter(|c| ambiguous || !b"0O1lIo".contains(c)).collect() };
    let mut classes: Vec<(Vec<u8>, usize)> = Vec::new();
    if flag("lower", true) {
        classes.push((strip("abcdefghijklmnopqrstuvwxyz"), 1));
    }
    if flag("upper", true) {
        classes.push((strip("ABCDEFGHIJKLMNOPQRSTUVWXYZ"), 1));
    }
    if flag("digits", true) {
        classes.push((strip("0123456789"), num("minDigits", 1) as usize));
    }
    if flag("symbols", true) {
        classes.push((b"!@#$%^&*-_=+?".to_vec(), num("minSymbols", 1) as usize));
    }
    if classes.is_empty() {
        return Err("Select at least one character type".into());
    }
    let required: usize = classes.iter().map(|c| c.1).sum();
    if required > len {
        return Err("The minimums are longer than the password".into());
    }
    let all: Vec<u8> = classes.iter().flat_map(|c| c.0.clone()).collect();
    let mut chars: Vec<char> = Vec::with_capacity(len);
    for (set, min) in &classes {
        for _ in 0..*min {
            chars.push(pick(set)?);
        }
    }
    while chars.len() < len {
        chars.push(pick(&all)?);
    }
    for i in (1..chars.len()).rev() {
        chars.swap(i, rand_below(i + 1)?); // Fisher-Yates
    }
    Ok(chars.into_iter().collect())
}

/// Random passphrase from the EFF short word list. Options: words (3–20), separator, capitalize, number.
#[tauri::command]
pub fn generate_passphrase(options: Option<Value>) -> Result<String, String> {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    let words = WORDS.get_or_init(|| include_str!("wordlist.txt").lines().filter(|l| !l.is_empty()).collect());
    let o = options.unwrap_or(json!({}));
    let n = o.get("words").and_then(Value::as_u64).unwrap_or(5).clamp(3, 20) as usize;
    let sep = o.get("separator").and_then(Value::as_str).unwrap_or("-").chars().take(3).collect::<String>();
    let cap = o.get("capitalize").and_then(Value::as_bool).unwrap_or(true);
    let number = o.get("number").and_then(Value::as_bool).unwrap_or(false);
    let mut out: Vec<String> = Vec::new();
    for _ in 0..n {
        let w = words[rand_below(words.len())?];
        out.push(if cap { w[..1].to_uppercase() + &w[1..] } else { w.to_string() });
    }
    if number {
        let i = rand_below(n)?;
        out[i].push_str(&rand_below(10)?.to_string());
    }
    Ok(out.join(&sep))
}

// ----- misc -----

/// Opens an http(s) address in the default browser.
#[tauri::command]
pub fn open_url(url: String) -> Result<(), String> {
    let lower = url.to_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) || url.chars().any(|c| c.is_control() || c == ' ') {
        return Err("Only http and https addresses can be opened".into());
    }
    let mut cmd;
    if cfg!(windows) {
        cmd = std::process::Command::new("rundll32");
        cmd.args(["url.dll,FileProtocolHandler", &url]);
    } else if cfg!(target_os = "macos") {
        cmd = std::process::Command::new("open");
        cmd.arg(&url);
    } else {
        cmd = std::process::Command::new("xdg-open");
        cmd.arg(&url);
    }
    cmd.spawn().map(|_| ()).map_err(|err| format!("could not open the browser: {err}"))
}

#[tauri::command]
pub fn settings_get(settings: Set<'_>) -> Value {
    settings.lock().unwrap().json()
}

#[tauri::command]
pub fn settings_set(app: tauri::AppHandle, value: Value, settings: Set<'_>) -> Result<Value, String> {
    let mut s = settings.lock().unwrap();
    if let Some(v) = value["autolockSecs"].as_u64() {
        s.autolock_secs = v.min(24 * 3600);
    }
    if let Some(v) = value["clipboardSecs"].as_u64() {
        s.clipboard_secs = v.min(3600);
    }
    if let Some(b) = value["closeToTray"].as_bool() {
        s.close_to_tray = b;
    }
    if let Some(b) = value["showOnStart"].as_bool() {
        s.show_on_start = b;
    }
    if let Some(h) = value["hotkey"].as_str() {
        let h = h.trim().to_string();
        if h != s.hotkey {
            crate::register_hotkey(&app, &h).map_err(|err| format!("shortcut not accepted: {err}"))?;
            s.hotkey = h;
        }
    }
    if let Some(dir) = config_dir() {
        write_private(&dir.join("settings.json"), s.json().to_string().as_bytes()).map_err(e)?;
    }
    Ok(s.json())
}

/// Types the login of an item into the window that had the focus before: the window hides, then user name,
/// Tab and password (or one of them) are typed as key events. `mode`: `both` (default, ends with Enter if `enter`), `user`, `pass`.
#[tauri::command]
pub async fn autotype(app: tauri::AppHandle, id: String, mode: Option<String>, enter: Option<bool>, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    let mode = mode.unwrap_or_else(|| "both".into());
    let (user, pass): (Zeroizing<String>, Zeroizing<String>) = {
        let mut g = vault.lock().unwrap();
        let u = unlocked(&mut g)?;
        check_reprompt(u, &id)?;
        let get = |p: &str| u.vault.secret(&id, p).unwrap_or_else(|_| Zeroizing::new(String::new()));
        (get("login.username"), get("login.password"))
    };
    if (mode != "pass" && user.is_empty() && pass.is_empty()) || (mode == "pass" && pass.is_empty()) {
        return Err("Nothing to type".into());
    }
    crate::hide_main(&app);
    let enter = enter.unwrap_or(true);
    tauri::async_runtime::spawn_blocking(move || {
        // give the OS time to hand the focus back to the previous window
        std::thread::sleep(Duration::from_millis(450));
        use enigo::{Direction, Enigo, Key, Keyboard, Settings as ES};
        let mut k = Enigo::new(&ES::default()).map_err(|err| format!("keyboard not available: {err}"))?;
        let ee = |err: enigo::InputError| format!("typing failed: {err}");
        match mode.as_str() {
            "user" => k.text(&user).map_err(ee)?,
            "pass" => k.text(&pass).map_err(ee)?,
            _ => {
                if !user.is_empty() {
                    k.text(&user).map_err(ee)?;
                    k.key(Key::Tab, Direction::Click).map_err(ee)?;
                }
                k.text(&pass).map_err(ee)?;
            }
        }
        if enter && mode == "both" {
            k.key(Key::Return, Direction::Click).map_err(ee)?;
        }
        Ok::<(), String>(())
    })
    .await
    .map_err(e)?
}

// ----- export and import (Bitwarden formats) -----

fn bw_uris(login: &Value) -> Vec<Value> {
    login["uris"].as_array().cloned().unwrap_or_default().iter().filter_map(Value::as_str).map(|u| json!({ "match": null, "uri": u })).collect()
}

fn csv_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// Writes the whole vault, decrypted, to the Downloads folder (`json` = Bitwarden JSON, `csv` = Bitwarden CSV for logins and notes).
/// Needs the master password again. Returns the path; the file is readable for the current user only where the OS allows it.
#[tauri::command]
pub async fn export_vault(password: String, format: String, vault: Shared<'_>, activity: Act<'_>) -> Result<String, String> {
    activity.touch();
    let password = Zeroizing::new(password);
    let shared = vault.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let verifier = match &*shared.lock().unwrap() {
            Vault::Bitwarden(u) => u.verifier.clone_data(),
            _ => return Err("locked".to_string()),
        };
        if !verifier.check(&password) {
            return Err("Wrong master password".to_string());
        }
        let mut g = shared.lock().unwrap();
        let u = unlocked(&mut g)?;
        let ids: Vec<String> = u.vault.list("", false).iter().map(|s| s.id.clone()).collect();
        let folders = u.vault.folders().to_vec();
        let mut items = Vec::new();
        for id in &ids {
            let v = match u.vault.view(id) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let kind = v["type"].as_u64().unwrap_or(1);
            let mut o = json!({
                "id": id, "organizationId": null, "folderId": v["folderId"], "type": kind, "reprompt": if v["reprompt"].as_bool().unwrap_or(false) { 1 } else { 0 },
                "name": v["name"], "notes": v["notes"], "favorite": v["favorite"], "collectionIds": null,
                "fields": v["fields"].as_array().cloned().unwrap_or_default().iter().map(|f| json!({ "name": f["name"], "value": f["value"], "type": f["type"], "linkedId": null })).collect::<Vec<_>>(),
            });
            match kind {
                1 => o["login"] = json!({ "uris": bw_uris(&v["login"]), "username": v["login"]["username"], "password": v["login"]["password"], "totp": v["login"]["totp"] }),
                2 => o["secureNote"] = json!({ "type": 0 }),
                3 => o["card"] = v["card"].clone(),
                4 => o["identity"] = v["identity"].clone(),
                5 => o["sshKey"] = v["sshKey"].clone(),
                _ => {}
            }
            items.push(o);
        }
        let (name, body) = if format == "csv" {
            let fname = |id: &Value| folders.iter().find(|f| Some(f.0.as_str()) == id.as_str()).map(|f| f.1.clone()).unwrap_or_default();
            let mut out = String::from("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n");
            for o in items.iter().filter(|o| matches!(o["type"].as_u64(), Some(1) | Some(2))) {
                let l = &o["login"];
                let uris: Vec<&str> = l["uris"].as_array().map(|a| a.iter().filter_map(|u| u["uri"].as_str()).collect()).unwrap_or_default();
                let fields: Vec<String> = o["fields"].as_array().unwrap().iter().map(|f| format!("{}: {}", f["name"].as_str().unwrap_or(""), f["value"].as_str().unwrap_or(""))).collect();
                let s = |v: &Value| v.as_str().unwrap_or("").to_string();
                let row = [
                    fname(&o["folderId"]), if o["favorite"].as_bool().unwrap_or(false) { "1".into() } else { String::new() },
                    if o["type"] == 1 { "login".into() } else { "note".into() }, s(&o["name"]), s(&o["notes"]), fields.join("\n"),
                    o["reprompt"].to_string(), uris.join("\n"), s(&l["username"]), s(&l["password"]), s(&l["totp"]),
                ];
                out.push_str(&row.iter().map(|c| csv_quote(c)).collect::<Vec<_>>().join(","));
                out.push('\n');
            }
            ("csv", out)
        } else {
            let fl: Vec<Value> = folders.iter().map(|f| json!({ "id": f.0, "name": f.1 })).collect();
            ("json", serde_json::to_string_pretty(&json!({ "encrypted": false, "folders": fl, "items": items })).map_err(e)?)
        };
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let path = unique_path(&downloads_dir(), &format!("omnivault_export_{stamp}.{name}"));
        write_private(&path, body.as_bytes()).map_err(e)?;
        Ok(path.display().to_string())
    })
    .await
    .map_err(e)?
}

/// Minimal RFC 4180 reader: quoted fields, doubled quotes, line breaks inside quotes.
fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let (mut rows, mut row, mut cur, mut quoted) = (Vec::new(), Vec::new(), String::new(), false);
    let mut it = text.trim_start_matches('\u{feff}').chars().peekable();
    while let Some(c) = it.next() {
        match (c, quoted) {
            ('"', true) if it.peek() == Some(&'"') => { cur.push('"'); it.next(); }
            ('"', true) => quoted = false,
            ('"', false) if cur.is_empty() => quoted = true,
            (',', false) => row.push(std::mem::take(&mut cur)),
            ('\r', false) => {}
            ('\n', false) => { row.push(std::mem::take(&mut cur)); rows.push(std::mem::take(&mut row)); }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() || !row.is_empty() {
        row.push(cur);
        rows.push(row);
    }
    rows
}

/// Items of a Bitwarden JSON or CSV export in the shape `build_new` takes; folders by name.
fn parse_import(text: &str) -> Result<Vec<(Option<String>, Value)>, String> {
    let t = text.trim_start_matches('\u{feff}').trim_start();
    let mut out = Vec::new();
    if t.starts_with('{') {
        let v: Value = serde_json::from_str(t).map_err(|_| "not a valid JSON file".to_string())?;
        if v["encrypted"].as_bool() == Some(true) {
            return Err("Encrypted exports are not supported; export without encryption".into());
        }
        let folders: std::collections::HashMap<String, String> = v["folders"].as_array().cloned().unwrap_or_default().iter().filter_map(|f| Some((f["id"].as_str()?.to_string(), f["name"].as_str()?.to_string()))).collect();
        for it in v["items"].as_array().ok_or("no items in this file")? {
            let kind = it["type"].as_u64().unwrap_or(0);
            if !(1..=5).contains(&kind) {
                continue;
            }
            let mut p = json!({ "type": kind, "name": it["name"], "notes": it["notes"].as_str().unwrap_or(""), "favorite": it["favorite"].as_bool().unwrap_or(false), "fields": [] });
            p["fields"] = Value::Array(it["fields"].as_array().cloned().unwrap_or_default().iter().filter(|f| matches!(f["type"].as_u64(), Some(0) | Some(1) | Some(2))).map(|f| json!({ "name": f["name"].as_str().unwrap_or(""), "value": f["value"].as_str().unwrap_or(""), "type": f["type"] })).collect());
            match kind {
                1 => {
                    let l = &it["login"];
                    let uris: Vec<&str> = l["uris"].as_array().map(|a| a.iter().filter_map(|u| u["uri"].as_str()).collect()).unwrap_or_default();
                    p["login"] = json!({ "username": l["username"].as_str().unwrap_or(""), "password": l["password"].as_str().unwrap_or(""), "totp": l["totp"].as_str().unwrap_or(""), "uris": uris });
                }
                3 => p["card"] = it["card"].clone(),
                4 => p["identity"] = it["identity"].clone(),
                5 => p["sshKey"] = it["sshKey"].clone(),
                _ => {}
            }
            out.push((it["folderId"].as_str().and_then(|f| folders.get(f).cloned()), p));
        }
    } else {
        let rows = parse_csv(t);
        let head = rows.first().ok_or("empty file")?;
        let col = |n: &str| head.iter().position(|h| h == n);
        let (cn, ct) = (col("name").ok_or("unknown file format (no name column)")?, col("type"));
        for r in rows.iter().skip(1) {
            let g = |c: Option<usize>| c.and_then(|i| r.get(i)).cloned().unwrap_or_default();
            let kind = if g(ct) == "note" { 2 } else { 1 };
            let name = r.get(cn).cloned().unwrap_or_default();
            if name.is_empty() && kind == 1 && g(col("login_uri")).is_empty() {
                continue;
            }
            let mut fields = Vec::new();
            for line in g(col("fields")).lines() {
                if let Some((k, v)) = line.split_once(": ") {
                    fields.push(json!({ "name": k, "value": v, "type": 0 }));
                }
            }
            let mut p = json!({ "type": kind, "name": name, "notes": g(col("notes")), "favorite": g(col("favorite")) == "1", "fields": fields });
            if kind == 1 {
                let uris: Vec<String> = g(col("login_uri")).lines().filter(|l| !l.is_empty()).map(String::from).collect();
                p["login"] = json!({ "username": g(col("login_username")), "password": g(col("login_password")), "totp": g(col("login_totp")), "uris": uris });
            }
            let f = g(col("folder"));
            out.push((if f.is_empty() { None } else { Some(f) }, p));
        }
    }
    Ok(out)
}

/// Imports a Bitwarden JSON or CSV export (given as text by the UI): creates missing folders by name, then the items.
/// Returns how many items were created and how many failed.
#[tauri::command]
pub async fn import_data(text: String, vault: Shared<'_>, activity: Act<'_>) -> Result<Value, String> {
    activity.touch();
    let text = Zeroizing::new(text);
    let shared = vault.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let items = parse_import(&text)?;
        if items.is_empty() {
            return Err("Nothing to import in this file".into());
        }
        let mut g = shared.lock().unwrap();
        let u = unlocked(&mut g)?;
        let on = need_online(u)?;
        let mut folder_ids: std::collections::HashMap<String, String> = u.vault.folders().iter().map(|f| (f.1.clone(), f.0.clone())).collect();
        let (mut done, mut failed) = (0u32, 0u32);
        for (folder, mut plain) in items {
            if let Some(name) = folder {
                if !folder_ids.contains_key(&name) {
                    if let Ok(id) = u.vault.encrypt_folder_name(&name).map_err(e).and_then(|enc| on.client.create_folder(&on.session, &enc).map_err(e)) {
                        folder_ids.insert(name.clone(), id);
                    }
                }
                plain["folderId"] = folder_ids.get(&name).map_or(Value::Null, |i| json!(i));
            }
            match u.vault.build_new(&plain).map_err(e).and_then(|c| on.client.create_cipher(&on.session, c).map_err(e)) {
                Ok(_) => done += 1,
                Err(_) => failed += 1,
            }
        }
        refresh(u)?;
        Ok(json!({ "imported": done, "failed": failed }))
    })
    .await
    .map_err(e)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_handles_quotes_and_newlines() {
        let r = parse_csv("a,b\n\"x, \"\"y\"\"\",\"l1\nl2\"\n");
        assert_eq!(r[1], vec!["x, \"y\"".to_string(), "l1\nl2".to_string()]);
    }

    #[test]
    fn imports_bitwarden_json_and_csv() {
        let j = r#"{"encrypted":false,"folders":[{"id":"f1","name":"Work"}],"items":[{"type":1,"name":"GH","folderId":"f1","favorite":true,"login":{"username":"a","password":"b","uris":[{"uri":"https://gh"}]}},{"type":2,"name":"N","notes":"hi","secureNote":{"type":0}}]}"#;
        let r = parse_import(j).unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].0.as_deref(), Some("Work"));
        assert_eq!(r[0].1["login"]["uris"][0], "https://gh");
        let c = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork,1,login,GH,,k: v,0,https://gh,a,b,\n,,note,N,hi,,0,,,,\n";
        let r = parse_import(c).unwrap();
        assert_eq!((r[0].1["login"]["password"].as_str(), r[0].1["fields"][0]["name"].as_str(), r[1].1["type"].as_u64()), (Some("b"), Some("k"), Some(2)));
        assert!(parse_import("{\"encrypted\":true}").is_err());
    }
}
