//! Settings, opening addresses and typing into other windows.

use std::time::Duration;

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::items::{Act, Set, Shared};
use crate::state::*;

/// Lets the user choose a file; `save` asks for a new one. Returns the path, or nothing when cancelled.
#[tauri::command]
pub async fn pick_file(app: tauri::AppHandle, save: Option<bool>, extension: Option<String>, name: Option<String>) -> Result<Option<String>, String> {
    use tauri_plugin_dialog::DialogExt;
    crate::items::work(move || {
        let mut d = app.dialog().file();
        if let Some(x) = extension.as_deref() {
            d = d.add_filter(x.to_uppercase(), &[x]);
        }
        let f = if save == Some(true) {
            d.set_file_name(name.unwrap_or_default()).blocking_save_file()
        } else if extension.as_deref() == Some("/") {
            d.blocking_pick_folder()
        } else {
            d.blocking_pick_file()
        };
        Ok(f.and_then(|p| p.into_path().ok()).map(|p| p.display().to_string()))
    })
    .await
}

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

#[tauri::command(async)]
pub fn settings_get(settings: Set<'_>) -> Value {
    let mut v = settings.lock().unwrap().json();
    v["pin"] = json!(has_pin());
    // what this system can do, for the hints next to the settings
    v["canSeeScreenLock"] = json!(can_see_screen_lock());
    v["canHideFromCapture"] = json!(cfg!(any(windows, target_os = "macos")));
    v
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
    if let Some(v) = value["syncMins"].as_u64() {
        s.sync_mins = v.min(24 * 60);
    }
    if let Some(b) = value["breachCheck"].as_bool() {
        s.breach_check = b;
    }
    if let Some(b) = value["lockWithScreen"].as_bool() {
        s.lock_with_screen = b;
    }
    if let Some(v) = value["maxSessionHours"].as_u64() {
        s.max_session_hours = v.min(24 * 7);
    }
    if let Some(v) = value["offlineDays"].as_u64() {
        s.offline_days = v.min(3650);
    }
    if let Some(b) = value["noCopy"].as_bool() {
        s.no_copy = b;
        if b {
            crate::items::clear_clipboard();
        }
    }
    if let Some(b) = value["hideFromCapture"].as_bool() {
        s.hide_from_capture = b;
    }
    if let Some(l) = value["language"].as_str() {
        s.language = l.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(8).collect();
    }
    if let Some(h) = value["hotkey"].as_str() {
        let h = h.trim().to_string();
        if h != s.hotkey {
            crate::register_hotkey(&app, &h).map_err(|err| format!("shortcut not accepted: {err}"))?;
            s.hotkey = h;
        }
    }
    s.store();
    let mut out = s.json();
    drop(s);
    apply_capture(&app);
    out["pin"] = json!(has_pin());
    Ok(out)
}

/// Types the login of an item into the window that had the focus before: the window hides, then user name,
/// Tab and password (or one of them) are typed as key events. `mode`: `both` (default, ends with Enter if `enter`), `user`, `pass`.
#[tauri::command]
pub async fn autotype(app: tauri::AppHandle, id: String, mode: Option<String>, enter: Option<bool>, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    let mode = mode.unwrap_or_else(|| "both".into());
    let (user, pass): (Zeroizing<String>, Zeroizing<String>) = {
        let mut g = vault.lock().unwrap();
        let u = unlocked(&mut g, &Target::Item(id.clone()))?;
        u.check_reprompt(&id)?;
        let get = |p: &str| u.secret(&id, p).unwrap_or_else(|_| Zeroizing::new(String::new()));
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


/// Keeps the window out of screenshots, recordings and shared screens, as the setting says. Linux has no such switch.
pub fn apply_capture(app: &tauri::AppHandle) {
    use tauri::Manager;
    let on = app.state::<std::sync::Mutex<Settings>>().lock().unwrap().hide_from_capture;
    for w in app.webview_windows().values() {
        let _ = w.set_content_protected(on);
    }
}

/// Keeps the memory with the open vaults out of crash dumps, and on Linux away from debuggers of the same user.
/// Development builds stay debuggable.
pub fn harden_process() {
    #[cfg(all(target_os = "linux", not(debug_assertions)))]
    // SAFETY: plain system calls with constant arguments; a failure only leaves things as they were.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        libc::setrlimit(libc::RLIMIT_CORE, &libc::rlimit { rlim_cur: 0, rlim_max: 0 });
    }
    #[cfg(all(windows, not(debug_assertions)))]
    // SAFETY: sets a flag of the current process; a failure only leaves things as they were.
    unsafe {
        use windows_sys::Win32::System::ErrorReporting::*;
        WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP);
    }
}

/// Whether `screen_locked` can work here. On Linux it asks `loginctl`, which some systems do not have.
pub fn can_see_screen_lock() -> bool {
    #[cfg(target_os = "linux")]
    {
        let o = std::process::Command::new("loginctl").args(["show-session", "auto", "-p", "LockedHint", "--value"]).stderr(std::process::Stdio::null()).output();
        o.map_or(false, |o| o.stdout.starts_with(b"yes") || o.stdout.starts_with(b"no"))
    }
    #[cfg(not(target_os = "linux"))]
    cfg!(windows)
}

/// Whether the screen is locked, where the system tells (Windows; Linux desktops with systemd).
pub fn screen_locked() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::RemoteDesktop::*;
        let (mut buf, mut len) = (std::ptr::null_mut(), 0u32);
        // SAFETY: the system fills `buf` with a WTSINFOEXW (its size is checked) and it is freed afterwards.
        unsafe {
            if WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSSessionInfoEx, &mut buf, &mut len) == 0 || buf.is_null() {
                return false;
            }
            let info = buf as *const WTSINFOEXW;
            let locked = len as usize >= std::mem::size_of::<WTSINFOEXW>() && (*info).Level == 1 && (*info).Data.WTSInfoExLevel1.SessionFlags == WTS_SESSIONSTATE_LOCK as i32;
            WTSFreeMemory(buf as *mut _);
            locked
        }
    }
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("loginctl").args(["show-session", "auto", "-p", "LockedHint", "--value"]).stderr(std::process::Stdio::null()).output().map_or(false, |o| o.stdout.starts_with(b"yes"))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    false
}

fn qr_text(gray: image::GrayImage) -> Option<String> {
    let mut p = rqrr::PreparedImage::prepare_from_greyscale(gray.width() as usize, gray.height() as usize, |x, y| gray.get_pixel(x as u32, y as u32).0[0]);
    p.detect_grids().into_iter().filter_map(|g| g.decode().ok()).map(|d| d.1).find(|t| t.to_lowercase().starts_with("otpauth://totp/"))
}

/// Reads an authenticator QR code from a picture (base64) or, without one, from the picture on the clipboard.
#[tauri::command]
pub async fn read_qr(data: Option<String>) -> Result<String, String> {
    use base64::Engine;
    crate::items::work(move || {
        let img = match data {
            Some(d) => image::load_from_memory(&base64::engine::general_purpose::STANDARD.decode(d).map_err(|_| "unreadable file")?).map_err(|_| "This is not a picture".to_string())?,
            None => {
                let i = arboard::Clipboard::new().map_err(e)?.get_image().map_err(|_| "There is no picture on the clipboard".to_string())?;
                image::DynamicImage::ImageRgba8(image::RgbaImage::from_raw(i.width as u32, i.height as u32, i.bytes.into_owned()).ok_or("unreadable picture")?)
            }
        };
        if img.width() as u64 * img.height() as u64 > 60_000_000 {
            return Err("The picture is too large".into());
        }
        let gray = img.to_luma8();
        // dark pages show the code inverted
        let mut inverted = gray.clone();
        image::imageops::invert(&mut inverted);
        qr_text(gray).or_else(|| qr_text(inverted)).ok_or_else(|| "No authenticator QR code found in this picture".into())
    })
    .await
}
