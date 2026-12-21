#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
//! OmniVault desktop prototype: tray-resident core with a preloaded, hidden window.
//!
//! What this prototype demonstrates:
//!   * the core stays in the tray and keeps the WebView loaded, so showing the window is cheap;
//!   * a local socket (same-user only) that a native-messaging relay can talk to;
//!   * the list view receives titles and user names only, never secrets.
//!
//! The vault is locked at start. `unlock` signs in to a Bitwarden/Vaultwarden server with the master password and
//! decrypts the vault in the core; with `OV_DEMO=<n>` a demo vault is shown instead (used by the measurements).
//!
//! What it deliberately does not do yet: second factor, passkeys, an encrypted cache, Windows/macOS IPC.

use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::Instant;

use omnivault_ipc::{create_private_dir, peer_is_current_user, read_frame, restrict_socket, socket_path, write_frame, UnixListener, UnixStream};
use serde_json::{json, Value};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use zeroize::Zeroizing;

use omnivault_bitwarden as bw;

static START: OnceLock<Instant> = OnceLock::new();

/// Seconds until a copied secret is removed from the clipboard (if still unchanged).
const CLEAR_SECS: u64 = 30;

fn micros() -> u64 {
    START.get().map(|s| s.elapsed().as_micros() as u64).unwrap_or(0)
}

macro_rules! log {
    ($($arg:tt)*) => {
        eprintln!("[ov] +{:>8.1}ms {}", micros() as f64 / 1000.0, format!($($arg)*))
    };
}

/// Per-user config directory (`$XDG_CONFIG_HOME/omnivault` or `~/.config/omnivault`), created with mode 0700.
fn config_dir() -> Option<std::path::PathBuf> {
    let base = std::env::var_os("OMNIVAULT_CONFIG_DIR").map(std::path::PathBuf::from).or_else(|| {
        if cfg!(windows) {
            std::env::var_os("APPDATA").map(|p| std::path::PathBuf::from(p).join("OmniVault"))
        } else {
            std::env::var_os("XDG_CONFIG_HOME")
                .map(|p| std::path::PathBuf::from(p).join("omnivault"))
                .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config/omnivault")))
        }
    })?;
    create_private_dir(&base).ok()?;
    Some(base)
}

/// Writes a file atomically; on Unix with mode 0600 (on Windows the profile folder's ACL keeps other users out).
fn write_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(tmp, path)
}

struct Item {
    title: String,
    user: String,
    #[allow(dead_code)] // held only to show that secrets never leave the core
    secret: Zeroizing<String>,
}

enum Vault {
    Locked,
    Demo(Vec<Item>),
    /// `online` is missing when the vault was unlocked from the offline snapshot: read-only then.
    Bitwarden(bw::Vault, Option<Online>),
}

struct Online {
    client: bw::Client,
    session: bw::Session,
    server: String,
}

type SharedVault = Arc<Mutex<Vault>>;

/// Time of the last user action; the vault locks itself after `OV_AUTOLOCK_SECS` (default 300) without one.
struct Activity(Mutex<Instant>);

impl Activity {
    fn touch(&self) {
        *self.0.lock().unwrap() = Instant::now();
    }
}

impl Vault {
    /// Deterministic demo data standing in for a decrypted, cached vault.
    fn demo(n: usize) -> Self {
        Vault::Demo(
            (0..n)
                .map(|i| Item {
                    title: format!("example-{i}.com"),
                    user: format!("user{i}@example.org"),
                    secret: Zeroizing::new(format!("demo-secret-{i}")),
                })
                .collect(),
        )
    }
}

/// List view: titles and user names only. A locked vault answers `locked`, never an empty list.
fn search(vault: &Vault, query: &str, limit: usize) -> Value {
    let q = query.to_lowercase();
    let rows: Vec<(String, String, String, bool, bool)> = match vault {
        Vault::Locked => return json!({ "locked": true, "total": 0, "items": [] }),
        Vault::Demo(items) => items
            .iter()
            .filter(|i| q.is_empty() || i.title.to_lowercase().contains(&q) || i.user.to_lowercase().contains(&q))
            .enumerate().map(|(n, i)| (format!("demo-{n}"), i.title.clone(), i.user.clone(), true, false))
            .collect(),
        Vault::Bitwarden(v, _) => v.list(query).into_iter().map(|s| (s.id, s.title, s.user, s.has_password, s.has_totp)).collect(),
    };
    json!({
        "locked": false,
        "total": rows.len(),
        "items": rows.iter().take(limit).map(|(id, t, u, p, o)| json!({ "id": id, "title": t, "user": u, "password": p, "totp": o })).collect::<Vec<_>>(),
    })
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let t0 = micros();
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
        log!("show() returned after {}us", micros() - t0);
        let _ = app.emit("ov:shown", t0);
    }
}

fn hide_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.hide();
    }
}

// ----- commands called by the UI -----

#[tauri::command]
fn list_items(query: String, vault: State<'_, SharedVault>, activity: State<'_, Activity>) -> Value {
    activity.touch();
    search(&vault.lock().unwrap(), &query, 50)
}

/// Signs in and decrypts the vault. The master password arrives from the UI, is wiped after use, and errors are short
/// messages without secrets. Runs on a worker thread because key derivation takes a while. A second factor is
/// requested with `{"status":"twofactor"}`; the UI then calls again with `provider` (0 app, 1 e-mail) and `token`.
#[tauri::command]
async fn unlock(
    server: String,
    email: String,
    password: String,
    provider: Option<u8>,
    token: Option<String>,
    vault: State<'_, SharedVault>,
    activity: State<'_, Activity>,
) -> Result<Value, String> {
    let password = Zeroizing::new(password);
    let shared = vault.inner().clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let client = bw::Client::new(&server);
        let second = provider.zip(token.as_deref().filter(|t| !t.trim().is_empty()));
        let second = second.map(|(p, t)| (p, t.trim()));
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
            let v = snap.unlock(&password).map_err(|e| e.to_string())?;
            let skipped = v.skipped.len();
            *shared.lock().unwrap() = Vault::Bitwarden(v, None);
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
            Err(e) => return Err(e.to_string()),
        };
        let synced = match client.sync(&session) {
            Ok(s) => s,
            Err(bw::Error::Network(m)) => return offline(&format!("server not reachable: {m}")),
            Err(e) => return Err(e.to_string()),
        };
        let v = bw::Vault::from_sync(&synced, &session.user_key).map_err(|e| e.to_string())?;
        if let Some(dir) = config_dir() {
            let snap = bw::cache::Snapshot::new(&server, &session, synced);
            let _ = write_private(&dir.join("cache.json"), snap.to_json().to_string().as_bytes());
            let _ = write_private(&dir.join("login.json"), json!({ "server": server, "email": email.trim() }).to_string().as_bytes());
        }
        let skipped = v.skipped.len();
        *shared.lock().unwrap() = Vault::Bitwarden(v, Some(Online { client, session, server: server.clone() }));
        Ok::<Value, String>(json!({ "status": "ok", "skipped": skipped }))
    })
    .await
    .map_err(|e| e.to_string())?;
    activity.touch();
    result
}

/// Server and e-mail of the last successful sign-in, to prefill the form (no secrets).
#[tauri::command]
fn saved_login() -> Value {
    config_dir()
        .and_then(|d| std::fs::read_to_string(d.join("login.json")).ok())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(json!({}))
}

/// Asks the server to send the e-mail login code again.
#[tauri::command]
async fn resend_code(server: String, email: String, password: String) -> Result<(), String> {
    let password = Zeroizing::new(password);
    tauri::async_runtime::spawn_blocking(move || bw::Client::new(&server).request_email_code(email.trim(), &password).map_err(|e| e.to_string()))
        .await
        .map_err(|e| e.to_string())?
}

/// Puts one field of an item on the clipboard and clears it after 30 s if nothing else was copied meanwhile.
/// The value never goes to the UI.
#[tauri::command]
fn copy_field(id: String, field: String, vault: State<'_, SharedVault>, activity: State<'_, Activity>) -> Result<(), String> {
    activity.touch();
    let value: Zeroizing<String> = {
        let guard = vault.lock().unwrap();
        let Vault::Bitwarden(v, _) = &*guard else { return Err("no item".into()) };
        let item = v.get(&id).ok_or("no item")?;
        match field.as_str() {
            "password" => item.password.clone().ok_or("no password")?,
            "username" => Zeroizing::new(item.summary.user.clone()),
            "totp" => {
                let secret = item.totp.as_ref().ok_or("no authenticator key")?;
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|e| e.to_string())?.as_secs();
                Zeroizing::new(bw::totp::current(secret, now).ok_or("unreadable authenticator key")?.0)
            }
            _ => return Err("unknown field".into()),
        }
    };
    // One clipboard object for the whole run: on X11 the contents disappear when the owner is dropped.
    static CLIPBOARD: OnceLock<Mutex<Option<arboard::Clipboard>>> = OnceLock::new();
    let slot = CLIPBOARD.get_or_init(|| Mutex::new(None));
    {
        let mut g = slot.lock().unwrap();
        if g.is_none() {
            *g = Some(arboard::Clipboard::new().map_err(|e| e.to_string())?);
        }
        g.as_mut().unwrap().set_text(value.as_str()).map_err(|e| e.to_string())?;
    }
    let copied = value.clone();
    thread::spawn(move || {
        thread::sleep(std::time::Duration::from_secs(CLEAR_SECS));
        let mut g = slot.lock().unwrap();
        if let Some(cb) = g.as_mut() {
            if cb.get_text().map(|t| t == *copied).unwrap_or(false) {
                let _ = cb.clear();
            }
        }
    });
    Ok(())
}

fn fields_json(f: &bw::Fields) -> Value {
    json!({ "name": f.name, "username": f.username, "password": f.password, "uri": f.uri, "totp": f.totp, "notes": f.notes })
}

fn fields_from(v: &Value) -> bw::Fields {
    let g = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    bw::Fields { name: g("name"), username: g("username"), password: g("password"), uri: g("uri"), totp: g("totp"), notes: g("notes") }
}

/// Re-reads the vault from the server after a change and refreshes the offline snapshot.
fn refresh(state: &mut Vault) -> Result<(), String> {
    let Vault::Bitwarden(v, Some(on)) = state else { return Err("not signed in".into()) };
    let synced = on.client.sync(&on.session).map_err(|e| e.to_string())?;
    *v = bw::Vault::from_sync(&synced, &on.session.user_key).map_err(|e| e.to_string())?;
    if let Some(dir) = config_dir() {
        let snap = bw::cache::Snapshot::new(&on.server, &on.session, synced);
        let _ = write_private(&dir.join("cache.json"), snap.to_json().to_string().as_bytes());
    }
    Ok(())
}

/// Fields of one login for the edit form. The password is sent to the UI only here, when the user opens the item.
#[tauri::command]
fn get_item(id: String, vault: State<'_, SharedVault>, activity: State<'_, Activity>) -> Result<Value, String> {
    activity.touch();
    let guard = vault.lock().unwrap();
    let Vault::Bitwarden(v, on) = &*guard else { return Err("no item".into()) };
    let f = v.editable(&id).ok_or("only logins can be shown here")?;
    let mut out = fields_json(&f);
    out["editable"] = json!(on.is_some());
    Ok(out)
}

/// Creates (`id` empty) or updates a login, then reloads the vault.
#[tauri::command]
async fn save_item(id: Option<String>, fields: Value, vault: State<'_, SharedVault>, activity: State<'_, Activity>) -> Result<(), String> {
    activity.touch();
    let shared = vault.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let f = fields_from(&fields);
        if f.name.trim().is_empty() {
            return Err("A name is required".to_string());
        }
        let mut guard = shared.lock().unwrap();
        {
            let Vault::Bitwarden(v, on) = &*guard else { return Err("no vault".into()) };
            let on = on.as_ref().ok_or("Offline: the vault is read-only")?;
            match id.as_deref().filter(|s| !s.is_empty()) {
                Some(id) => on.client.update_cipher(&on.session, id, v.build_update(id, &f).map_err(|e| e.to_string())?).map(|_| ()),
                None => on.client.create_cipher(&on.session, v.build_new(&f).map_err(|e| e.to_string())?).map(|_| ()),
            }
            .map_err(|e| e.to_string())?;
        }
        refresh(&mut guard)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Moves a login to the trash and reloads the vault.
#[tauri::command]
async fn delete_item(id: String, vault: State<'_, SharedVault>, activity: State<'_, Activity>) -> Result<(), String> {
    activity.touch();
    let shared = vault.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut guard = shared.lock().unwrap();
        {
            let Vault::Bitwarden(_, on) = &*guard else { return Err("no vault".into()) };
            let on = on.as_ref().ok_or("Offline: the vault is read-only")?;
            on.client.trash_cipher(&on.session, &id).map_err(|e| e.to_string())?;
        }
        refresh(&mut guard)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// A random password from the system's random source (rejection sampling, no modulo bias).
#[tauri::command]
fn generate_password(length: Option<usize>) -> Result<String, String> {
    const ALPHABET: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*-_=+?";
    let len = length.unwrap_or(20).clamp(8, 128);
    let limit = 256 - 256 % ALPHABET.len();
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];
    while out.len() < len {
        getrandom::getrandom(&mut buf).map_err(|e| e.to_string())?;
        for b in buf {
            if (b as usize) < limit && out.len() < len {
                out.push(ALPHABET[b as usize % ALPHABET.len()] as char);
            }
        }
    }
    Ok(out)
}

#[tauri::command]
fn lock(vault: State<'_, SharedVault>) {
    *vault.lock().unwrap() = Vault::Locked;
}

#[tauri::command]
fn ui_ready() {
    log!("ui ready (first list rendered)");
}

#[tauri::command]
fn report_paint(t0_us: u64) {
    log!("show -> painted in {:.1}ms", (micros().saturating_sub(t0_us)) as f64 / 1000.0);
}

// ----- local IPC -----

fn handle(app: &AppHandle, vault: &SharedVault, req: &Value) -> Value {
    match req.get("op").and_then(Value::as_str) {
        Some("ping") => json!({ "ok": true, "pong": true, "pid": std::process::id(), "uptime_ms": micros() / 1000 }),
        Some("list") => {
            let q = req.get("query").and_then(Value::as_str).unwrap_or("");
            let mut out = search(&vault.lock().unwrap(), q, 20);
            if out["locked"] == json!(true) {
                return json!({ "ok": false, "error": "locked" });
            }
            out["ok"] = json!(true);
            out
        }
        Some("show") => {
            show_main(app);
            json!({ "ok": true })
        }
        Some("hide") => {
            hide_main(app);
            json!({ "ok": true })
        }
        Some("quit") => {
            let app = app.clone();
            thread::spawn(move || {
                thread::sleep(std::time::Duration::from_millis(50));
                app.exit(0);
            });
            json!({ "ok": true })
        }
        _ => json!({ "ok": false, "error": "unknown-op" }),
    }
}

fn client(app: AppHandle, vault: SharedVault, mut stream: UnixStream) {
    if !peer_is_current_user(&stream) {
        log!("rejected IPC peer");
        return;
    }
    while let Ok(Some(frame)) = read_frame(&mut stream) {
        let t = micros();
        let resp = match serde_json::from_slice::<Value>(&frame) {
            Ok(req) => {
                let r = handle(&app, &vault, &req);
                log!("ipc op={} handled in {}us", req.get("op").and_then(Value::as_str).unwrap_or("?"), micros() - t);
                r
            }
            Err(_) => json!({ "ok": false, "error": "bad-json" }),
        };
        if write_frame(&mut stream, resp.to_string().as_bytes()).is_err() {
            return;
        }
    }
}

fn serve(app: AppHandle, vault: SharedVault) -> std::io::Result<()> {
    let path = socket_path();
    if let Some(dir) = path.parent() {
        create_private_dir(dir)?;
    }
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path)?;
    restrict_socket(&path)?;
    log!("ipc listening on {}", path.display());
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let (app, vault) = (app.clone(), vault.clone());
                thread::spawn(move || client(app, vault, stream));
            }
            Err(e) => log!("ipc accept failed: {e}"),
        }
    }
    Ok(())
}

fn main() {
    START.set(Instant::now()).ok();
    let vault: SharedVault = Arc::new(Mutex::new(match std::env::var("OV_DEMO").ok().and_then(|n| n.parse().ok()) {
        Some(n) => Vault::demo(n),
        None => Vault::Locked,
    }));

    tauri::Builder::default()
        .manage(vault.clone())
        .manage(Activity(Mutex::new(Instant::now())))
        .invoke_handler(tauri::generate_handler![list_items, saved_login, unlock, resend_code, copy_field, get_item, save_item, delete_item, generate_password, lock, ui_ready, report_paint])
        .on_window_event(|window, event| {
            // Closing the window only hides it; the core keeps running in the tray.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .on_page_load(|_, payload| log!("page load: {:?}", payload.event()))
        .setup(move |app| {
            log!("setup start");
            let (watch_app, watch_vault) = (app.handle().clone(), vault.clone());
            thread::spawn(move || {
                let limit = std::env::var("OV_AUTOLOCK_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(300u64);
                loop {
                    thread::sleep(std::time::Duration::from_secs(1));
                    let idle = watch_app.state::<Activity>().0.lock().unwrap().elapsed().as_secs();
                    let mut v = watch_vault.lock().unwrap();
                    if idle >= limit && matches!(*v, Vault::Bitwarden(..)) {
                        *v = Vault::Locked;
                        drop(v);
                        log!("auto-locked after {idle}s idle");
                        let _ = watch_app.emit("ov:locked", ());
                    }
                }
            });
            let handle = app.handle().clone();
            thread::spawn(move || {
                if let Err(e) = serve(handle, vault) {
                    log!("ipc server stopped: {e}");
                }
            });

            let show = MenuItem::with_id(app, "show", "Open", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &quit])?;
            let tray = TrayIconBuilder::new()
                .icon(app.default_window_icon().expect("window icon").clone())
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, ev| match ev.id.as_ref() {
                    "show" => show_main(app),
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, ev| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                        show_main(tray.app_handle());
                    }
                })
                .build(app);
            if let Err(e) = tray {
                log!("tray unavailable: {e}");
            }
            log!("setup done");
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running OmniVault");
}
