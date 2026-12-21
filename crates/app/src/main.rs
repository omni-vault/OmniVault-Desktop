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

use std::fs::Permissions;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::Instant;

use omnivault_ipc::{current_uid, peer_uid, read_frame, socket_path, write_frame};
use serde_json::{json, Value};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use zeroize::Zeroizing;

use omnivault_bitwarden as bw;

static START: OnceLock<Instant> = OnceLock::new();

fn micros() -> u64 {
    START.get().map(|s| s.elapsed().as_micros() as u64).unwrap_or(0)
}

macro_rules! log {
    ($($arg:tt)*) => {
        eprintln!("[ov] +{:>8.1}ms {}", micros() as f64 / 1000.0, format!($($arg)*))
    };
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
    Bitwarden(bw::Vault),
}

type SharedVault = Arc<Mutex<Vault>>;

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
    let rows: Vec<(String, String)> = match vault {
        Vault::Locked => return json!({ "locked": true, "total": 0, "items": [] }),
        Vault::Demo(items) => items
            .iter()
            .filter(|i| q.is_empty() || i.title.to_lowercase().contains(&q) || i.user.to_lowercase().contains(&q))
            .map(|i| (i.title.clone(), i.user.clone()))
            .collect(),
        Vault::Bitwarden(v) => v.list(query).into_iter().map(|s| (s.title, s.user)).collect(),
    };
    json!({
        "locked": false,
        "total": rows.len(),
        "items": rows.iter().take(limit).map(|(t, u)| json!({ "title": t, "user": u })).collect::<Vec<_>>(),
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
fn list_items(query: String, vault: State<'_, SharedVault>) -> Value {
    search(&vault.lock().unwrap(), &query, 50)
}

/// Signs in and decrypts the vault. The master password arrives once from the UI and is wiped after use; errors are
/// short messages without secrets. Runs on a worker thread because the key derivation takes a while.
#[tauri::command]
async fn unlock(server: String, email: String, password: String, vault: State<'_, SharedVault>) -> Result<Value, String> {
    let password = Zeroizing::new(password);
    let shared = vault.inner().clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let client = bw::Client::new(&server);
        let session = client.login(email.trim(), &password).map_err(|e| e.to_string())?;
        let synced = client.sync(&session).map_err(|e| e.to_string())?;
        let v = bw::Vault::from_sync(&synced, &session).map_err(|e| e.to_string())?;
        let skipped = v.skipped.len();
        *shared.lock().unwrap() = Vault::Bitwarden(v);
        Ok::<Value, String>(json!({ "skipped": skipped }))
    })
    .await
    .map_err(|e| e.to_string())?;
    result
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
    match peer_uid(&stream) {
        Ok(uid) if uid == current_uid() => {}
        other => {
            log!("rejected IPC peer: {:?}", other);
            return;
        }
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
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, Permissions::from_mode(0o600))?;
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
        .invoke_handler(tauri::generate_handler![list_items, unlock, lock, ui_ready, report_paint])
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
