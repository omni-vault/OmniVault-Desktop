//! New versions of the app: looks for them once a day, and installs one after the user agreed. What is accepted is decided
//! in `crates/update`; the window can only say yes, not name a version or an address.

use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use omnivault_update::{self as up, Release, Version};
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager};

use crate::state::{lock_all, read_json, write_json, Settings, SharedVault};

/// Remembers the last successful check and the newest version that was ever announced.
const FILE: &str = "updates.json";
/// Start option of the new version: the previous one is still closing.
const AFTER_UPDATE: &str = "--after-update";
const DAY: u64 = 24 * 3600;
/// Without a successful check for this long the settings warn: somebody could be holding updates back.
const STALE: u64 = 30 * DAY;

static FOUND: Mutex<Option<Release>> = Mutex::new(None);
/// Only one check or installation at a time.
static BUSY: Mutex<()> = Mutex::new(());

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn own_version() -> Version {
    Version::parse(env!("CARGO_PKG_VERSION")).expect("the version of the app has three numbers")
}

fn keys() -> Vec<up::PublicKey> {
    // development builds only: try an update from a local server
    #[cfg(debug_assertions)]
    if let Ok(k) = std::env::var("OV_DEV_UPDATE_KEY") {
        return up::keys(&k);
    }
    up::keys(include_str!("../update-keys.txt"))
}

fn releases() -> String {
    #[cfg(debug_assertions)]
    if let Ok(u) = std::env::var("OV_DEV_UPDATE_URL") {
        return u;
    }
    up::RELEASES.into()
}

/// The folder of the app, if its files have the names an update replaces. Read once at the start, because on Linux the
/// path of a running program follows when its file is renamed.
fn folder() -> Option<PathBuf> {
    static DIR: OnceLock<Option<PathBuf>> = OnceLock::new();
    DIR.get_or_init(|| {
        let exe = std::env::current_exe().ok()?;
        (exe.file_name()?.to_str()? == up::FILES.last()?.0).then(|| exe.parent().map(PathBuf::from))?
    })
    .clone()
}

/// What an answer means for this app: a newer release, or nothing. A release older than one that was already announced is
/// an error, because a genuine but outdated answer could hide an update.
fn judge(r: Release, own: Version, newest: Option<Version>) -> Result<Option<Release>, String> {
    if newest.map_or(false, |n| r.version < n) {
        return Err("The update server offers an older version than before. Nothing was changed".into());
    }
    Ok((r.version > own).then_some(r))
}

fn check() -> Result<(), String> {
    let _one = BUSY.lock().unwrap_or_else(|e| e.into_inner());
    let keys = keys();
    if keys.is_empty() {
        return Err("This build does not look for updates".into());
    }
    let r = up::latest(&releases(), &keys)?;
    let newest = read_json(FILE)["newest"].as_str().and_then(Version::parse);
    let version = r.version;
    let found = judge(r, own_version(), newest)?;
    write_json(FILE, &json!({ "checked": now(), "newest": version.to_string() }));
    *FOUND.lock().unwrap() = found;
    Ok(())
}

fn status() -> Value {
    let checked = read_json(FILE)["checked"].as_u64();
    let found = FOUND.lock().unwrap().clone();
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "supported": !keys().is_empty(),
        "checked": checked,
        "stale": checked.map_or(false, |c| now().saturating_sub(c) > STALE),
        "found": found.map(|r| json!({ "version": r.version.to_string(), "date": r.date })),
        "canInstall": folder().map_or(false, |d| up::can_replace(&d)),
        "page": format!("{}/latest", up::RELEASES),
    })
}

#[tauri::command(async)]
pub fn update_status() -> Value {
    status()
}

#[tauri::command]
pub async fn update_check() -> Result<Value, String> {
    crate::items::work(|| check().map(|_| status())).await
}

/// Installs the release that was found, then starts the new version and ends this one.
#[tauri::command]
pub async fn update_install(app: AppHandle) -> Result<(), String> {
    crate::items::work(move || {
        let _one = BUSY.try_lock().map_err(|_| "OmniVault is already working on an update")?;
        let release = FOUND.lock().unwrap().clone().ok_or("There is no update")?;
        let dir = folder().filter(|d| up::can_replace(d)).ok_or("OmniVault may not change its own folder")?;
        let package = up::download(&releases(), &release)?;
        up::install(&package, &dir)?;
        // the files are new from here on, whatever happens
        *FOUND.lock().unwrap() = None;
        // changes of an account run under this lock, so none is cut off
        let vault = app.state::<SharedVault>().inner().clone();
        let mut vault = vault.lock().unwrap();
        lock_all(&mut vault, false);
        crate::forget_views(&app);
        let _ = app.emit("ov:locked", ());
        let started = std::process::Command::new(dir.join(up::FILES.last().expect("files").0)).arg(AFTER_UPDATE).spawn();
        if started.is_err() {
            return Err("The update is installed. Quit OmniVault and start it again".into());
        }
        app.exit(0);
        Ok(())
    })
    .await
}

pub fn just_updated() -> bool {
    std::env::args().any(|a| a == AFTER_UPDATE)
}

/// Lets the previous version end first; otherwise the new one would only show its window and stop.
pub fn wait_for_previous() {
    folder();
    let until = Instant::now() + Duration::from_secs(15);
    while just_updated() && Instant::now() < until && omnivault_ipc::connect().is_ok() {
        thread::sleep(Duration::from_millis(100));
    }
}

/// Looks for a new version once a day, if the settings allow it.
pub fn watch(app: AppHandle) {
    thread::spawn(move || {
        // the start comes first; and when this version runs so long, the previous one is no longer needed
        thread::sleep(Duration::from_secs(if cfg!(debug_assertions) { 3 } else { 30 }));
        if let Some(d) = folder() {
            up::clean_up(&d);
        }
        // the first time right away, because what was found is not kept over a restart
        let mut next = Instant::now();
        loop {
            let on = app.state::<Mutex<Settings>>().lock().unwrap().update_check;
            if on && Instant::now() >= next && !keys().is_empty() {
                let r = check();
                // offline at the moment: try again in an hour
                next = Instant::now() + Duration::from_secs(if r.is_ok() { DAY } else { 3600 });
                match r {
                    Ok(()) => { let _ = app.emit("ov:update", status()); }
                    Err(e) => eprintln!("[ov] update check: {e}"),
                }
            }
            thread::sleep(Duration::from_secs(60));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(version: &str) -> Release {
        Release { version: Version::parse(version).unwrap(), date: "2026-12-29".into(), file: "x".into(), size: 1, sha256: String::new() }
    }

    #[test]
    fn older_releases_are_never_offered() {
        let v = |s| Version::parse(s).unwrap();
        assert!(judge(release("1.2.0"), v("1.1.0"), None).unwrap().is_some());
        assert!(judge(release("1.1.0"), v("1.1.0"), None).unwrap().is_none());
        assert!(judge(release("1.0.0"), v("1.1.0"), None).unwrap().is_none());
        // 1.3.0 was announced before, so 1.2.0 is an outdated answer, although it is newer than the app
        assert!(judge(release("1.2.0"), v("1.1.0"), Some(v("1.3.0"))).is_err());
        assert!(judge(release("1.3.0"), v("1.1.0"), Some(v("1.3.0"))).unwrap().is_some());
    }
}
