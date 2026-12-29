#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
//! OmniVault desktop app: tray-resident core with a preloaded, hidden window.
//!
//! * The core stays in the tray and keeps the WebView loaded, so showing the window is cheap.
//! * A local socket (same user only) answers a native-messaging relay: it can show the window, but never reads a vault.
//! * The vault is locked at start; accounts are opened by the commands in `items` and live in `state`.
//!   With `OV_DEMO=<n>` a demo vault is shown instead (used by the measurements).

use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use omnivault_ipc::{connect, create_private_dir, read_frame_within, write_frame_within, Listener, Stream};
use serde_json::{json, Value};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, WebviewUrl, WebviewWindowBuilder, WindowEvent};

mod autotype;
mod browsers;
mod fill;
mod gen;
mod native_hosts;
mod hello;
mod items;
mod keychain;
#[cfg(windows)]
mod key_protection;
mod mirror;
mod misc;
mod protected;
mod security_key;
mod signin;
mod site;
mod state;
mod tools_cmds;
mod trust;
mod updates;
use state::{lock_all, sync_accounts, Activity, Settings, SharedVault, Vault};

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

/// The first size of the window can be larger than a small or strongly scaled screen.
fn fit_to_screen(app: &AppHandle) {
    let Some(w) = app.get_webview_window("main") else { return };
    let first = || w.available_monitors().ok().and_then(|l| l.into_iter().next());
    let (Some(m), Ok(size)) = (w.primary_monitor().ok().flatten().or_else(first), w.outer_size()) else { return };
    // before the window was shown for the first time, some systems report no size: then the configured one counts
    let conf = &app.config().app.windows[0];
    let size = tauri::PhysicalSize::new(size.width.max((conf.width * m.scale_factor()) as u32), size.height.max((conf.height * m.scale_factor()) as u32));
    let room = m.work_area().size;
    // the hidden window may not have its title bar yet, so some space is left for it
    let (max_w, max_h) = (room.width, room.height.saturating_sub((40.0 * m.scale_factor()) as u32));
    log!("screen {}x{}, window {}x{}", room.width, room.height, size.width, size.height);
    if room.width > 0 && room.height > 0 && (size.width > max_w || size.height > max_h) {
        let _ = w.set_size(tauri::PhysicalSize::new(size.width.min(max_w), size.height.min(max_h)));
        let _ = w.set_position(m.work_area().position);
    }
}

/// Where the window was when it was called up: `HOME_OPEN`, `HOME_TRAY` or `HOME_MINIMIZED`.
static HOME: AtomicU8 = AtomicU8::new(HOME_OPEN);
const HOME_OPEN: u8 = 0;
const HOME_TRAY: u8 = 1;
const HOME_MINIMIZED: u8 = 2;

pub(crate) fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let t0 = micros();
        HOME.store(if !w.is_visible().unwrap_or(true) { HOME_TRAY } else if w.is_minimized().unwrap_or(false) { HOME_MINIMIZED } else { HOME_OPEN }, Ordering::Relaxed);
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
        log!("show() returned after {}us", micros() - t0);
        let _ = app.emit("ov:shown", t0);
    }
}

/// When the main window lost the focus.
static BLURRED: Mutex<Option<Instant>> = Mutex::new(None);

/// Whether the main window is the one the user works in.
#[cfg(windows)]
fn in_front(w: &tauri::WebviewWindow) -> bool {
    // is_focused() is false on Windows while the page inside the window holds the focus
    // SAFETY: no arguments; the handle is only compared.
    let front = unsafe { windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow() };
    w.hwnd().is_ok_and(|h| h.0 as usize == front as usize)
}

#[cfg(not(windows))]
fn in_front(w: &tauri::WebviewWindow) -> bool {
    // on X11 the shortcut itself takes the focus a few milliseconds before it is reported
    let just_now = || BLURRED.lock().unwrap().is_some_and(|t| t.elapsed() < Duration::from_millis(150));
    w.is_visible().unwrap_or(false) && (w.is_focused().unwrap_or(false) || just_now())
}

/// The global shortcut brings the main window to the front, and hides it when it is there already.
/// A window with a question of a browser stays as it is.
fn toggle_main(app: &AppHandle) {
    match app.get_webview_window("main") {
        Some(w) if in_front(&w) => hide_main(app),
        _ => show_main(app),
    }
}

pub(crate) fn hide_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.hide();
    }
}

/// Puts the window back to where it was before it was called up. A window that was open stays open, behind the others.
pub(crate) fn send_home(app: &AppHandle) {
    let Some(w) = app.get_webview_window("main") else { return };
    let _ = match HOME.swap(HOME_OPEN, Ordering::Relaxed) {
        HOME_TRAY => w.hide(),
        HOME_MINIMIZED => w.minimize(),
        _ => Ok(()),
    };
}

/// The user went on to another program and left the window open, so from now on that is its place.
pub(crate) fn left_open() {
    HOME.store(HOME_OPEN, Ordering::Relaxed);
}

/// Answer to the question at the first closing: keep running in the tray, or quit now and always.
#[tauri::command]
fn close_choice(app: AppHandle, tray: bool) {
    {
        let settings = app.state::<Mutex<Settings>>();
        let mut s = settings.lock().unwrap();
        (s.close_to_tray, s.tray_explained) = (tray, true);
        s.store_plain();
    }
    if tray {
        hide_main(&app);
    } else {
        app.exit(0);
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

// ----- connected browsers -----

#[tauri::command(async)]
fn browsers_status() -> Value {
    let mut v = browsers::status();
    v["hosts"] = native_hosts::list();
    v
}

#[tauri::command(async)]
fn browsers_open(vault: tauri::State<'_, SharedVault>) -> Result<(), String> {
    if !matches!(*vault.lock().unwrap(), Vault::Open(_)) {
        return Err("locked".into());
    }
    browsers::open_window();
    Ok(())
}

#[tauri::command(async)]
fn browsers_cancel() {
    browsers::close_window();
}

#[tauri::command(async)]
fn browsers_answer(code: String, same: bool) -> Result<(), String> {
    browsers::answer(&code, same)
}

#[tauri::command(async)]
fn browsers_remove(id: String) {
    browsers::remove(&id);
}

#[tauri::command(async)]
fn browsers_host(id: String, on: bool) -> Result<(), String> {
    native_hosts::set(&id, on)
}

#[tauri::command(async)]
fn browsers_accounts(id: String, accounts: Vec<String>) -> Result<(), String> {
    browsers::set_accounts(&id, &accounts)
}

// ----- logins for connected browsers -----

const FILL: &str = "fill";

/// Opens and closes the windows that a question of a browser needs. Never on the main thread: on Windows a window
/// cannot be created while a command of it runs there.
fn fill_step(app: &AppHandle, step: fill::Step) {
    let close = || {
        if let Some(w) = app.get_webview_window(FILL) {
            let _ = w.destroy();
        }
    };
    match step {
        fill::Step::Close => close(),
        fill::Step::Unlock => {
            close();
            show_main(app);
        }
        fill::Step::Confirm => {
            close();
            let window = WebviewWindowBuilder::new(app, FILL, WebviewUrl::App("fill.html".into()))
                .title("OmniVault")
                .inner_size(460.0, 520.0)
                .min_inner_size(340.0, 320.0)
                .center()
                .always_on_top(true)
                .focused(true)
                .content_protected(app.state::<Mutex<Settings>>().lock().unwrap().hide_from_capture)
                .build();
            match window {
                Ok(w) => {
                    let _ = w.set_focus();
                    // over a full-screen window or without the right to come to the front, at least the taskbar shows it
                    let _ = w.request_user_attention(Some(tauri::UserAttentionType::Critical));
                }
                Err(e) => log!("the confirmation did not open: {e}"),
            }
        }
    }
}

#[tauri::command(async)]
fn fill_view(query: String, vault: tauri::State<'_, SharedVault>, activity: tauri::State<'_, Activity>) -> Option<Value> {
    // the window opens because of the browser, and that must not keep OmniVault open
    if !query.is_empty() {
        activity.touch();
    }
    fill::view(&vault, &query, browsers::accounts)
}

/// Signing in to an account that is still locked happens in the main window; the question comes back afterwards.
#[tauri::command(async)]
fn fill_sign_in(no: u64, key: String, app: AppHandle, vault: tauri::State<'_, SharedVault>, activity: tauri::State<'_, Activity>) -> Result<(), String> {
    activity.touch();
    fill::sign_in(&vault, no, &key, browsers::accounts)?;
    fill_step(&app, fill::Step::Unlock);
    let _ = app.emit("ov:sign-in", key);
    Ok(())
}

/// The user gave up signing in.
#[tauri::command(async)]
fn fill_signed_in() {
    fill::back();
}

/// `bind`: also stores the address of the page in the item. The addresses it has stay.
#[tauri::command(async)]
fn fill_choose(no: u64, id: String, bind: bool, app: AppHandle, vault: tauri::State<'_, SharedVault>, activity: tauri::State<'_, Activity>) -> Result<(), String> {
    activity.touch();
    let origin = fill::choose(&vault, no, &id, browsers::accounts)?;
    if let Some(origin) = origin.filter(|_| bind) {
        let mut g = vault.lock().unwrap();
        let saved = state::unlocked(&mut g, &state::Target::Item(id.clone())).and_then(|u| {
            let mut item = u.full(&id)?;
            match item["login"]["uris"].as_array_mut() {
                Some(l) => l.push(json!(origin)),
                None => item["login"]["uris"] = json!([origin]),
            }
            u.save(Some(&id), &item)
        });
        drop(g);
        if let Err(e) = saved {
            log!("the address was not stored: {e}");
            return Err(e);
        }
        let _ = app.emit("ov:changed", ());
    }
    Ok(())
}

#[tauri::command(async)]
fn fill_refuse(no: u64) {
    fill::refuse(no);
}

/// Ends the connection to the browser that asks.
#[tauri::command(async)]
fn fill_disconnect(no: u64) {
    if let Some(id) = fill::browser(no) {
        browsers::remove(&base64::Engine::encode(&base64::engine::general_purpose::STANDARD, id));
    }
}

// ----- local IPC -----

/// Any program of the same user can reach the socket, so nothing about a real vault is answered here. These operations
/// exist for the measurements and work with the demo vault only.
fn refused(vault: &SharedVault, op: &str) -> bool {
    matches!(op, "list" | "hide" | "quit") && !matches!(*vault.lock().unwrap(), Vault::Demo(_))
}

fn handle(app: &AppHandle, vault: &SharedVault, req: &Value) -> Value {
    let op = req.get("op").and_then(Value::as_str);
    if op.map_or(false, |op| refused(vault, op)) {
        return json!({ "ok": false, "error": "not-allowed" });
    }
    match op {
        Some("ping") => json!({ "ok": true, "pong": true, "pid": std::process::id(), "uptime_ms": micros() / 1000 }),
        Some("list") => {
            let q = req.get("query").and_then(Value::as_str).unwrap_or("");
            match items::ipc_list(&vault.lock().unwrap(), q, 20) {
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
                thread::sleep(Duration::from_millis(50));
                app.exit(0);
            });
            json!({ "ok": true })
        }
        _ => json!({ "ok": false, "error": "unknown-op" }),
    }
}

/// Connections open at the same time, and how long one may stay silent. The relay connects again when it needs to.
const MAX_CLIENTS: usize = 16;
const CLIENT_IDLE: Duration = Duration::from_secs(600);

/// Counts an open connection until it is dropped.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn take(open: &Arc<AtomicUsize>) -> Option<Slot> {
        let slot = Slot(open.clone());
        (open.fetch_add(1, Ordering::SeqCst) < MAX_CLIENTS).then_some(slot)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn client(app: AppHandle, vault: SharedVault, mut stream: Stream) {
    let mut browser = browsers::Connection::default();
    let act = browsers::Actions { lock: &|| lock_now(&app), fill: &|step| fill_step(&app, step) };
    talk(&app, &vault, &mut stream, &mut browser, &act);
    if browser.is_waiting() {
        browser.stop_waiting(&vault, &act); // the browser is gone, so nobody waits for the answer
    }
}

fn talk(app: &AppHandle, vault: &SharedVault, stream: &mut Stream, browser: &mut browsers::Connection, act: &browsers::Actions) {
    let write = |stream: &mut Stream, browser: &mut browsers::Connection, answer: &Value| {
        let written = write_frame_within(stream, answer.to_string().as_bytes()).is_ok();
        browser.sent(written);
        written
    };
    let mut since = Instant::now();
    loop {
        let frame = match read_frame_within(stream, if browser.is_waiting() { browsers::LOOK } else { CLIENT_IDLE }) {
            Ok(Some(frame)) => frame,
            Err(e) if browser.is_waiting() && omnivault_ipc::is_idle(&e) => {
                let late = browser.look(vault, act).or_else(|| (since.elapsed() > CLIENT_IDLE).then(|| browser.stop_waiting(vault, act)));
                match late {
                    Some(answer) if !write(stream, browser, &answer) => return,
                    _ => continue,
                }
            }
            _ => return,
        };
        // answers keep the order of the requests
        if browser.is_waiting() {
            let answer = browser.stop_waiting(vault, act);
            if !write(stream, browser, &answer) {
                return;
            }
        }
        let t = micros();
        let resp = match serde_json::from_slice::<Value>(&frame) {
            Ok(req) => {
                let r = browser.answer(vault, &req, act).unwrap_or_else(|| handle(app, vault, &req));
                log!("ipc op={} handled in {}us", req.get("op").and_then(Value::as_str).unwrap_or("?"), micros() - t);
                r
            }
            Err(_) => json!({ "ok": false, "error": "bad-json" }),
        };
        if browser.is_waiting() {
            since = Instant::now();
        } else if !write(stream, browser, &resp) {
            return;
        }
    }
}

fn serve(app: AppHandle, vault: SharedVault) -> std::io::Result<()> {
    // right after an update the previous version may still hold the name for a moment
    let until = Instant::now() + Duration::from_secs(5);
    let mut listener = loop {
        match Listener::bind() {
            Err(_) if updates::just_updated() && Instant::now() < until => thread::sleep(Duration::from_millis(200)),
            r => break r?,
        }
    };
    let open = Arc::new(AtomicUsize::new(0));
    log!("ipc listening");
    native_hosts::refresh();
    loop {
        match listener.accept() {
            Ok(stream) => {
                let Some(slot) = Slot::take(&open) else {
                    log!("ipc connection refused: {MAX_CLIENTS} are open");
                    continue;
                };
                let (app, vault) = (app.clone(), vault.clone());
                thread::spawn(move || {
                    let _slot = slot;
                    client(app, vault, stream);
                });
            }
            Err(e) => {
                log!("ipc accept failed: {e}");
                thread::sleep(Duration::from_millis(100)); // an error that stays must not keep a processor busy
            }
        }
    }
}

/// Locks from outside the window: the tray or a paired browser.
fn lock_now(app: &AppHandle) {
    lock_all(&mut app.state::<SharedVault>().lock().unwrap(), false);
    forget_views(app);
    let _ = app.emit("ov:locked", ());
}

/// Drops what is kept beside the vault when everything is locked: another person's vault, generated passwords, a
/// half-finished sign-in and a copied secret that is still on the clipboard.
pub(crate) fn forget_views(app: &AppHandle) {
    app.state::<gen::Generated>().clear();
    *app.state::<tools_cmds::Emergency>().0.lock().unwrap() = None;
    app.state::<signin::SignIn>().forget();
    items::clear_clipboard();
}

/// A second start only shows the window of the first one.
fn already_running() -> bool {
    let Ok(mut s) = connect() else { return false };
    write_frame_within(&mut s, br#"{"op":"show"}"#).is_ok() && matches!(read_frame_within(&mut s, Duration::from_secs(2)), Ok(Some(_)))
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
    misc::harden_process();
    if updates::command() {
        return;
    }
    updates::wait_for_previous();
    if already_running() || updates::at_start() {
        return;
    }
    omnivault_providers::trust::set(Box::new(trust::Store::new()));
    let vault: SharedVault = Arc::new(Mutex::new(match std::env::var("OV_DEMO").ok().and_then(|n| n.parse().ok()) {
        Some(n) => Vault::demo(n),
        None => Vault::Locked(state::Sealed::from_disk()),
    }));

    // Development builds only: open fixture accounts at start, `[{kind, label, config}]`, to test the window.
    #[cfg(debug_assertions)]
    if let Some(list) = std::env::var("OV_DEV_ACCOUNTS").ok().and_then(|t| serde_json::from_str::<Vec<Value>>(&t).ok()) {
        for a in list {
            let t = |k: &str| a[k].as_str().unwrap_or("").to_string();
            match omnivault_providers::connect(&t("kind"), &a["config"]) {
                Ok(p) => {
                    let key = state::account_key(&t("kind"), &t("label"));
                    state::remember_account(json!({ "key": key, "kind": t("kind"), "server": t("label"), "email": t("label") }));
                    state::add_account(&vault, state::Unlocked::new(key, &t("kind"), &t("label"), &t("label"), state::Backend::Other(p)));
                }
                Err(e) => log!("fixture {}: {e}", t("label")),
            }
        }
    }

    tauri::Builder::default()
        .plugin(tauri_plugin_global_shortcut::Builder::new().with_handler(|app, _shortcut, event| {
            use tauri_plugin_global_shortcut::ShortcutState;
            if event.state() == ShortcutState::Pressed {
                toggle_main(app);
            }
        }).build())
        .plugin(tauri_plugin_dialog::init())
        .manage(gen::Generated::default())
        .manage(tools_cmds::Emergency::default())
        .manage(vault.clone())
        .manage(signin::SignIn::default())
        .manage(Activity::new())
        .manage(Mutex::new(Settings::load()))
        .invoke_handler(tauri::generate_handler![
            items::list_items, items::saved_accounts, items::unlock, signin::unlock_cancel, items::connect, items::resend_code, items::verify_master, items::lock, items::pin_unlock, items::pin_set, items::hello_status, items::hello_unlock, items::hello_setup, items::hello_remove, items::hello_restart, items::hello_activate, items::hello_item, items::hello_confirm, items::hello_items_off, items::lock_account, items::remove_account, items::account_color, items::sync_now, items::get_item, items::totp_code, items::copy_field, items::copy_text, items::save_item, items::delete_item, items::restore_item, items::purge_item, items::bulk, items::transfer, items::folder_save, items::folder_delete, items::organizations, items::share_item, items::permissions, items::share_targets, items::share_set, items::set_collections, items::attachment_download, items::attachment_add, items::attachment_delete,
            tools_cmds::report, tools_cmds::breach_check, tools_cmds::export_checks, tools_cmds::export_vault, tools_cmds::import_file, tools_cmds::sends, tools_cmds::send_save, tools_cmds::send_delete, tools_cmds::send_remove_password, tools_cmds::emergency_list, tools_cmds::emergency_request, tools_cmds::emergency_open, tools_cmds::emergency_item, tools_cmds::emergency_close,
            gen::generate_password, gen::generate_passphrase, gen::generate_username, gen::password_strength, gen::sample_identity, gen::generated_add, gen::generated_list,
            mirror::mirror_list, mirror::mirror_save, mirror::mirror_delete, mirror::mirror_run,
            protected::protection, protected::protection_answer, trust::approve, trust::plain_servers, trust::plain_server_forget,
            updates::update_status, updates::update_check, updates::update_install,
            misc::open_url, misc::settings_get, misc::settings_set, autotype::autotype, autotype::autotype_target, autotype::autotype_options, misc::pick_file, misc::read_qr,
            browsers_status, browsers_open, browsers_cancel, browsers_answer, browsers_remove, browsers_host, browsers_accounts, fill_view, fill_choose, fill_refuse, fill_sign_in, fill_signed_in, fill_disconnect,
            close_choice, ui_ready, report_paint
        ])
        .on_window_event(|window, event| {
            // By default closing the window only hides it; the core keeps running in the tray.
            // With "close to tray" off, closing quits the app.
            if window.label() == FILL && matches!(event, WindowEvent::CloseRequested { .. }) {
                fill::refuse_current();
            }
            if window.label() != "main" {
                return;
            }
            if let WindowEvent::Focused(false) = event {
                *BLURRED.lock().unwrap() = Some(Instant::now());
            }
            if let WindowEvent::CloseRequested { api, .. } = event {
                static ASKED: AtomicBool = AtomicBool::new(false);
                let (to_tray, explained) = {
                    let settings = window.app_handle().state::<Mutex<Settings>>();
                    let s = settings.lock().unwrap();
                    (s.close_to_tray, s.tray_explained)
                };
                if to_tray {
                    api.prevent_close();
                    // the first time the window says where it goes; closing again without an answer hides it anyway
                    if explained || ASKED.swap(true, Ordering::Relaxed) || window.emit("ov:closing", ()).is_err() {
                        let _ = window.hide();
                    }
                } else {
                    window.app_handle().exit(0);
                }
            }
        })
        .on_page_load(|_, payload| log!("page load: {:?}", payload.event()))
        .setup(move |app| {
            log!("setup start");
            autotype::watch();
            let changed_app = app.handle().clone();
            let _ = protected::ON_CHANGE.set(Box::new(move || {
                // apart from the caller, who may hold locks this needs
                let app = changed_app.clone();
                thread::spawn(move || {
                    let settings = app.state::<Mutex<Settings>>();
                    let mut s = settings.lock().unwrap();
                    *s = Settings::load();
                    drop(s);
                    misc::apply_capture(&app);
                    let _ = app.emit("ov:settings", ());
                });
            }));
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
                let (mut last, mut ticks) = (std::time::SystemTime::now(), 0u32);
                loop {
                    thread::sleep(Duration::from_secs(1));
                    ticks += 1;
                    let now = std::time::SystemTime::now();
                    let slept = now.duration_since(last).map_or(false, |d| d.as_secs() > 30); // this loop runs every second
                    last = now;
                    let (max_hours, offline_days) = { let s = watch_app.state::<Mutex<Settings>>(); let s = s.lock().unwrap(); (s.max_session_hours, s.offline_days) };
                    if ticks % 3600 == 1 {
                        state::expire_snapshots(offline_days);
                    }
                    let over = state::session_over(&watch_vault.lock().unwrap(), max_hours);
                    if over {
                        lock_all(&mut watch_vault.lock().unwrap(), true);
                        forget_views(&watch_app);
                        log!("locked after the longest session time");
                        let _ = watch_app.emit("ov:locked", "session");
                        continue;
                    }
                    let with_screen = watch_app.state::<Mutex<Settings>>().lock().unwrap().lock_with_screen;
                    if with_screen && (slept || ticks % 4 == 0) && matches!(*watch_vault.lock().unwrap(), Vault::Open(..)) && (slept || misc::screen_locked()) {
                        lock_all(&mut watch_vault.lock().unwrap(), false);
                        forget_views(&watch_app);
                        log!("locked with the screen");
                        let _ = watch_app.emit("ov:locked", ());
                        continue;
                    }
                    let limit = std::env::var("OV_AUTOLOCK_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or_else(|| watch_app.state::<Mutex<Settings>>().lock().unwrap().autolock_secs);
                    let idle = watch_app.state::<Activity>().idle_secs();
                    let mut v = watch_vault.lock().unwrap();
                    if limit > 0 && idle >= limit && matches!(*v, Vault::Open(..)) {
                        lock_all(&mut v, false);
                        drop(v);
                        forget_views(&watch_app);
                        log!("auto-locked after {idle}s idle");
                        let _ = watch_app.emit("ov:locked", ());
                    }
                }
            });
            updates::watch(app.handle().clone(), vault.clone());
            // beside the start, which does not wait for it
            let (hello_app, hello_vault) = (app.handle().clone(), vault.clone());
            thread::spawn(move || {
                if state::drop_unsafe_session(&hello_vault) {
                    log!("windows hello: key protected by software only, nothing is kept for after a restart");
                    let _ = hello_app.emit("ov:hello-unsafe", ());
                }
            });
            // regular synchronization, outside the vault lock
            let (sync_app, sync_vault) = (app.handle().clone(), vault.clone());
            thread::spawn(move || loop {
                thread::sleep(Duration::from_secs(20));
                let mins = sync_app.state::<Mutex<Settings>>().lock().unwrap().sync_mins;
                if mins > 0 && sync_accounts(&sync_vault, None, Some(Duration::from_secs(mins * 60))).0 {
                    mirror::run(&sync_vault, None);
                    let _ = sync_app.emit("ov:changed", ());
                }
            });
            let handle = app.handle().clone();
            thread::spawn(move || {
                if let Err(e) = serve(handle, vault) {
                    log!("ipc server stopped: {e}");
                }
            });

            let show = MenuItem::with_id(app, "show", "Open", true, None::<&str>)?;
            let lock = MenuItem::with_id(app, "lock", "Lock", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &lock, &quit])?;
            let tray = TrayIconBuilder::new()
                .icon(app.default_window_icon().expect("window icon").clone())
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, ev| match ev.id.as_ref() {
                    "show" => show_main(app),
                    "lock" => lock_now(app),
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
            misc::apply_capture(app.handle());
            fit_to_screen(app.handle());
            if app.state::<Mutex<Settings>>().lock().unwrap().show_on_start && std::env::var_os("OV_HIDDEN").is_none() && !updates::in_background() {
                show_main(app.handle());
            }
            log!("setup done");
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running OmniVault");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connections_are_limited_and_given_back() {
        let open = Arc::new(AtomicUsize::new(0));
        let mut slots: Vec<Slot> = (0..MAX_CLIENTS).map(|_| Slot::take(&open).unwrap()).collect();
        assert!(Slot::take(&open).is_none());
        slots.pop();
        assert!(Slot::take(&open).is_some());
    }

    #[test]
    fn the_socket_answers_nothing_about_a_real_vault() {
        let real: [SharedVault; 2] = [Arc::new(Mutex::new(Vault::Locked(None))), Arc::new(Mutex::new(Vault::Open(vec![])))];
        for vault in &real {
            assert!(["list", "hide", "quit"].iter().all(|op| refused(vault, op)));
            assert!(!refused(vault, "ping") && !refused(vault, "show"));
        }
        assert!(!refused(&Arc::new(Mutex::new(Vault::demo(3))), "list"));
    }
}
