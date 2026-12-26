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
use tauri::{AppHandle, Emitter, Manager, WindowEvent};

mod vault_cmds;
use vault_cmds::{Activity, Settings, SharedVault, Vault};

static START: OnceLock<Instant> = OnceLock::new();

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

pub(crate) fn hide_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.hide();
    }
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
            match vault_cmds::ipc_list(&vault.lock().unwrap(), q, 20) {
                Some(mut out) => {
                    out["ok"] = json!(true);
                    out
                }
                None => json!({ "ok": false, "error": "locked" }),
            }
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

/// Registers the one global shortcut that opens the window; an empty string removes it.
pub(crate) fn register_hotkey(app: &AppHandle, hotkey: &str) -> Result<(), String> {
    use tauri_plugin_global_shortcut::GlobalShortcutExt;
    let gs = app.global_shortcut();
    let _ = gs.unregister_all();
    if hotkey.is_empty() {
        return Ok(());
    }
    gs.register(hotkey).map_err(|e| e.to_string())
}

fn main() {
    START.set(Instant::now()).ok();
    let vault: SharedVault = Arc::new(Mutex::new(match std::env::var("OV_DEMO").ok().and_then(|n| n.parse().ok()) {
        Some(n) => Vault::demo(n),
        None => Vault::Locked,
    }));

    tauri::Builder::default()
        .plugin(tauri_plugin_global_shortcut::Builder::new().with_handler(|app, _shortcut, event| {
            use tauri_plugin_global_shortcut::ShortcutState;
            if event.state() == ShortcutState::Pressed {
                show_main(app);
            }
        }).build())
        .manage(vault.clone())
        .manage(Activity::new())
        .manage(Mutex::new(Settings::load()))
        .invoke_handler(tauri::generate_handler![
            vault_cmds::list_items, vault_cmds::saved_accounts, vault_cmds::lock_account, vault_cmds::remove_account, vault_cmds::unlock, vault_cmds::resend_code, vault_cmds::verify_master,
            vault_cmds::copy_field, vault_cmds::totp_code, vault_cmds::get_item, vault_cmds::save_item, vault_cmds::delete_item,
            vault_cmds::restore_item, vault_cmds::purge_item, vault_cmds::folder_save, vault_cmds::folder_delete,
            vault_cmds::attachment_download, vault_cmds::attachment_add, vault_cmds::report, vault_cmds::generate_password,
            vault_cmds::generate_passphrase, vault_cmds::open_url, vault_cmds::settings_get, vault_cmds::settings_set,
            vault_cmds::autotype, vault_cmds::export_vault, vault_cmds::import_data, vault_cmds::lock, ui_ready, report_paint
        ])
        .on_window_event(|window, event| {
            // By default closing the window only hides it; the core keeps running in the tray.
            // With "close to tray" off, closing quits the app.
            if let WindowEvent::CloseRequested { api, .. } = event {
                let to_tray = window.app_handle().state::<Mutex<Settings>>().lock().unwrap().close_to_tray;
                if to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                } else {
                    window.app_handle().exit(0);
                }
            }
        })
        .on_page_load(|_, payload| log!("page load: {:?}", payload.event()))
        .setup(move |app| {
            log!("setup start");
            {
                let hk = app.state::<Mutex<Settings>>().lock().unwrap().hotkey.clone();
                if !hk.is_empty() {
                    if let Err(e) = register_hotkey(app.handle(), &hk) {
                        log!("global shortcut {hk} not registered: {e}");
                    }
                }
            }
            let (watch_app, watch_vault) = (app.handle().clone(), vault.clone());
            thread::spawn(move || {
                loop {
                    thread::sleep(std::time::Duration::from_secs(1));
                    let limit = std::env::var("OV_AUTOLOCK_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or_else(|| watch_app.state::<Mutex<Settings>>().lock().unwrap().autolock_secs);
                    let idle = watch_app.state::<Activity>().idle_secs();
                    let mut v = watch_vault.lock().unwrap();
                    if limit > 0 && idle >= limit && matches!(*v, Vault::Open(..)) {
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
            if app.state::<Mutex<Settings>>().lock().unwrap().show_on_start && std::env::var_os("OV_HIDDEN").is_none() {
                show_main(app.handle());
            }
            log!("setup done");
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running OmniVault");
}
