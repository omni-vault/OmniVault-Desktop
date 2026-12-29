//! New versions of the app. What is accepted is decided in `crates/update`; the window can only say yes, not name a version
//! or an address.
//!
//! The person chooses between "auto", "notify" and "off". Nothing is preselected, and before the choice the app does not
//! connect to the update server. "auto" loads a new version silently and installs it when OmniVault starts, or while it
//! rests locked in the tray and nobody would notice. Where only an administrator can replace the files, it never asks for
//! the rights by itself: the window says that the version is ready, and Windows asks after a click.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use omnivault_update::{self as up, Access, Release, Signed, Version};
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager};

use crate::state::{lock_all, read_json, write_json, Activity, Settings, SharedVault, Vault};

/// Remembers the last successful check and the newest version that was ever announced.
const FILE: &str = "updates.json";
/// Start option of the new version: the previous one is still closing.
const AFTER_UPDATE: &str = "--after-update";
/// Start option: stay in the tray, as the previous version did.
const IN_BACKGROUND: &str = "--in-background";
/// Starts nothing, only shows that the program runs here, and prints its version.
const TRY: &str = "--print-version";
/// Used with administrator rights: checks the package in the given folder again and installs it.
const INSTALL: &str = "--install-update";
/// For installers: stores the choice that was made there.
const CHOOSE: &str = "--set-updates";
/// For installers: puts the program files beside this one into the given folder.
const INSTALL_FILES: &str = "--install-files";
/// For installers: whether OmniVault runs, and whether the question about updates is still open. The answer is the exit code
/// 0 for yes and 1 for no.
const IS_RUNNING: &str = "--is-running";
const MUST_ASK: &str = "--update-question";
/// For uninstallers: browsers no longer look for the relay of this app.
const FORGET_BROWSERS: &str = "--forget-browsers";
const DAY: u64 = 24 * 3600;
/// Without a successful check for this long the settings warn: somebody could be holding updates back.
const STALE: u64 = 30 * DAY;
/// A version that is ready but waits longer than this for a good moment is shown.
const PATIENCE: u64 = 3 * DAY;
/// How long nobody used OmniVault before it restarts by itself.
const REST: u64 = 60;

static FOUND: Mutex<Option<Signed>> = Mutex::new(None);
/// Only one check or installation at a time.
static BUSY: Mutex<()> = Mutex::new(());

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn own_version() -> Version {
    Version::parse(env!("CARGO_PKG_VERSION")).expect("the version of the app has three numbers")
}

pub fn mode(v: &Value) -> Option<String> {
    v.as_str().filter(|m| ["auto", "notify", "off"].contains(m)).map(str::to_string)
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
/// path of a running program changes when its file is replaced.
fn folder() -> Option<PathBuf> {
    static DIR: OnceLock<Option<PathBuf>> = OnceLock::new();
    DIR.get_or_init(|| {
        let exe = std::env::current_exe().ok()?;
        (exe.file_name()?.to_str()? == up::FILES.last()?.0).then(|| exe.parent().map(PathBuf::from))?
    })
    .clone()
}

fn access() -> Access {
    folder().map_or(Access::No, |d| up::access(&d))
}

/// Where a loaded package waits.
fn waiting_room() -> Option<PathBuf> {
    Some(crate::config_dir()?.join("update"))
}

/// The package that waits, if it is newer than this app.
fn ready() -> Option<(Release, Vec<u8>)> {
    up::staged(&waiting_room()?, &keys()).filter(|(r, _)| r.version > own_version())
}

/// What an answer means for this app: a newer release, or nothing. A release older than one that was already announced is
/// an error, because a genuine but outdated answer could hide an update.
fn judge(r: &Release, own: Version, newest: Option<Version>) -> Result<bool, String> {
    if newest.map_or(false, |n| r.version < n) {
        return Err("The update server offers an older version than before. Nothing was changed".into());
    }
    Ok(r.version > own)
}

fn check() -> Result<(), String> {
    let _one = BUSY.lock().unwrap_or_else(|e| e.into_inner());
    let keys = keys();
    if keys.is_empty() {
        return Err("This build does not look for updates".into());
    }
    let s = up::latest(&releases(), &keys)?;
    let newest = read_json(FILE)["newest"].as_str().and_then(Version::parse);
    let newer = judge(&s.release, own_version(), newest)?;
    write_json(FILE, &json!({ "checked": now(), "newest": s.release.version.to_string() }));
    *FOUND.lock().unwrap() = newer.then_some(s);
    Ok(())
}

/// Loads the release that was found, unless it already waits.
fn load() -> Result<(Release, Vec<u8>), String> {
    let found = FOUND.lock().unwrap().clone();
    match (found, ready()) {
        (Some(f), Some(r)) if f.release == r.0 => Ok(r),
        (None, Some(r)) => Ok(r),
        (Some(f), _) => {
            let package = up::download(&releases(), &f.release)?;
            up::stage(&waiting_room().ok_or("no settings folder")?, &f, &package)?;
            Ok((f.release, package))
        }
        (None, None) => Err("There is no update".into()),
    }
}

/// Starts the new app once, before it replaces the old one.
fn works(program: &Path, version: Version) -> Result<(), String> {
    let no = || "The new version does not start on this computer. The previous version is unchanged".to_string();
    let mut child = Command::new(program).arg(TRY).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|_| no())?;
    let until = Instant::now() + Duration::from_secs(30);
    let ended = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s.success(),
            Ok(None) if Instant::now() < until => thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };
    let mut said = String::new();
    if let Some(mut o) = child.stdout.take().filter(|_| ended) {
        let _ = std::io::Read::read_to_string(&mut o, &mut said);
    }
    if said.trim() == version.to_string() { Ok(()) } else { Err(no()) }
}

fn install(r: &Release, package: &[u8]) -> Result<(), String> {
    let dir = folder().ok_or("OmniVault cannot replace its own files here")?;
    up::install(package, &dir, r.version, &|p| works(p, r.version))
}

fn start_new(hidden: bool) -> Result<(), String> {
    let mut c = Command::new(folder().expect("installed there").join(up::FILES.last().expect("files").0));
    c.arg(AFTER_UPDATE);
    if hidden {
        c.arg(IN_BACKGROUND);
    }
    c.spawn().map(|_| ()).map_err(|_| "The update is installed. Quit OmniVault and start it again".into())
}

fn status(mode: &str) -> Value {
    let (seen, access) = (read_json(FILE), access());
    let checked = seen["checked"].as_u64();
    let ready = ready().map(|r| r.0);
    let found = FOUND.lock().unwrap().as_ref().map(|s| s.release.clone()).or_else(|| ready.clone());
    let is_ready = found.is_some() && found == ready;
    let waits = waiting_room().and_then(|d| std::fs::metadata(d.join("update.json")).ok()?.modified().ok()?.elapsed().ok()).map_or(0, |d| d.as_secs());
    let stale = (mode == "auto" || mode == "notify") && checked.map_or(false, |c| now().saturating_sub(c) > STALE);
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "supported": !keys().is_empty(),
        "mode": mode,
        "checked": checked,
        "stale": stale,
        "ready": is_ready,
        // in the background means: no bar, unless it needs the person or does not get on
        "show": found.is_some() && show(mode, access, is_ready, waits),
        "found": found.map(|r| json!({ "version": r.version.to_string(), "date": r.date })),
        "access": match access { Access::Yes => "yes", Access::NeedsAdmin => "admin", Access::No => "no" },
        "page": format!("{}/latest", up::RELEASES),
    })
}

fn show(mode: &str, access: Access, ready: bool, waits: u64) -> bool {
    mode != "auto" || access != Access::Yes || !ready || waits > PATIENCE
}

fn mode_now(app: &AppHandle) -> String {
    app.state::<Mutex<Settings>>().lock().unwrap().update_mode.clone()
}

#[tauri::command(async)]
pub fn update_status(app: AppHandle) -> Value {
    status(&mode_now(&app))
}

/// Looks now, because the person clicked; also when the automatic check is off.
#[tauri::command]
pub async fn update_check(app: AppHandle) -> Result<Value, String> {
    crate::items::work(move || check().map(|_| status(&mode_now(&app)))).await
}

/// Installs the release that was found, then starts the new version and ends this one.
#[tauri::command]
pub async fn update_install(app: AppHandle) -> Result<(), String> {
    crate::items::work(move || {
        let _one = BUSY.try_lock().map_err(|_| "OmniVault is already working on an update")?;
        let access = access();
        if access == Access::No {
            return Err("OmniVault cannot replace its own files here".into());
        }
        let (release, package) = load()?;
        if access == Access::Yes {
            install(&release, &package)?;
        } else {
            // a refusal changes nothing, and the package keeps waiting
            admin::install(&waiting_room().ok_or("no settings folder")?)?;
        }
        finish(&app, &mut app.state::<SharedVault>().inner().clone().lock().unwrap(), false)
    })
    .await
}

/// The files are new; the running app follows. Changes of an account run under the lock of the vault, so none is cut off.
fn finish(app: &AppHandle, vault: &mut Vault, hidden: bool) -> Result<(), String> {
    if let Some(d) = waiting_room() {
        up::unstage(&d);
    }
    *FOUND.lock().unwrap() = None;
    lock_all(vault, false);
    crate::forget_views(app);
    let _ = app.emit("ov:locked", ());
    start_new(hidden)?;
    app.exit(0);
    Ok(())
}

// ----- at the start -----

fn has(option: &str) -> bool {
    std::env::args().skip(1).any(|a| a == option)
}

pub fn just_updated() -> bool {
    has(AFTER_UPDATE)
}

pub fn in_background() -> bool {
    has(IN_BACKGROUND)
}

/// Calls that do one thing without opening the app. Returns whether there was one.
pub fn command() -> bool {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [TRY] => println!("{}", env!("CARGO_PKG_VERSION")),
        [CHOOSE, m] => {
            let Some(m) = mode(&json!(m)) else { std::process::exit(2) };
            let mut s = Settings::plain();
            s.update_mode = m;
            s.store_plain();
        }
        [IS_RUNNING] => std::process::exit(omnivault_ipc::connect().is_err() as i32),
        [MUST_ASK] => std::process::exit((keys().is_empty() || !Settings::plain().update_mode.is_empty()) as i32),
        [FORGET_BROWSERS] => crate::native_hosts::forget(),
        [INSTALL_FILES, dir] => {
            let from = std::env::current_exe().ok().and_then(|p| p.parent().map(PathBuf::from)).unwrap_or_default();
            if let Err(e) = up::install_from(&from, Path::new(dir), own_version(), &|p| works(p, own_version())) {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        [INSTALL, dir] => {
            // the folder belongs to the user, so nothing in it is believed without the signature
            let done = up::staged(Path::new(dir), &keys()).filter(|(r, _)| r.version > own_version()).ok_or("There is no update".to_string()).and_then(|(r, p)| install(&r, &p).map(|_| r));
            match done {
                Ok(r) => installed::note_version(true, r.version),
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
        _ => return false,
    }
    true
}

/// Lets the previous version end first; otherwise the new one would only show its window and stop.
pub fn wait_for_previous() {
    folder();
    let until = Instant::now() + Duration::from_secs(15);
    while just_updated() && Instant::now() < until && omnivault_ipc::connect().is_ok() {
        thread::sleep(Duration::from_millis(100));
    }
}

/// Ends an update that was cut off, and installs one that waits. Returns whether the new version was started instead of
/// this one. Whatever fails here, this version starts.
pub fn at_start() -> bool {
    let Some(dir) = folder() else { return false };
    if let Err(e) = up::recover(&dir, Some(own_version())) {
        eprintln!("[ov] an unfinished update could not be ended: {e}");
        return false;
    }
    if just_updated() {
        installed::note_version(false, own_version());
    }
    if just_updated() || Settings::plain().update_mode != "auto" || access() != Access::Yes {
        return false;
    }
    let Some((release, package)) = ready() else { return false };
    let done = install(&release, &package);
    // tried once: after a failure the next daily check loads it again
    if let Some(d) = waiting_room() {
        up::unstage(&d);
    }
    match done.and_then(|_| start_new(in_background())) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("[ov] update: {e}");
            false
        }
    }
}

// ----- in the background -----

/// When the next check is due; empty = now.
static NEXT: Mutex<Option<Instant>> = Mutex::new(None);

/// Whether a restart would go unnoticed: no window, no connected browser, nothing half-finished, and no account that a PIN
/// or Windows Hello could still open, because a restart would ask for its master password again.
fn unnoticed(app: &AppHandle, vault: &Vault) -> bool {
    let b = crate::browsers::status();
    let connected = b["browsers"].as_array().map_or(false, |l| l.iter().any(|x| x["connected"] == true));
    matches!(vault, Vault::Locked(None))
        && app.state::<Activity>().idle_secs() >= rest()
        && !app.webview_windows().values().any(|w| w.is_visible().unwrap_or(true))
        && !connected
        && b["open"] != true
        && b["waiting"].is_null()
}

fn rest() -> u64 {
    if cfg!(debug_assertions) { 5 } else { REST }
}

pub fn watch(app: AppHandle, vault: SharedVault) {
    thread::spawn(move || {
        // the start comes first; and when this version runs so long, the previous one is no longer needed
        thread::sleep(Duration::from_secs(if cfg!(debug_assertions) { 3 } else { 30 }));
        if let Some(d) = folder() {
            up::clean_up_old(&d);
        }
        if keys().is_empty() {
            return;
        }
        loop {
            let mode = mode_now(&app);
            let due = NEXT.lock().unwrap().map_or(true, |n| Instant::now() >= n);
            if due && (mode == "auto" || mode == "notify") {
                let r = check().and_then(|_| {
                    let _one = BUSY.lock().unwrap_or_else(|e| e.into_inner());
                    if mode == "auto" && access() != Access::No && FOUND.lock().unwrap().is_some() { load().map(|_| ()) } else { Ok(()) }
                });
                // offline at the moment: try again in an hour
                *NEXT.lock().unwrap() = Some(Instant::now() + Duration::from_secs(if r.is_ok() { DAY } else { 3600 }));
                if let Err(e) = r {
                    eprintln!("[ov] update: {e}");
                }
                let _ = app.emit("ov:update", status(&mode));
            }
            if mode == "auto" {
                in_a_quiet_moment(&app, &vault);
            }
            thread::sleep(Duration::from_secs(if cfg!(debug_assertions) { 2 } else { 20 }));
        }
    });
}

fn in_a_quiet_moment(app: &AppHandle, vault: &SharedVault) {
    let Ok(_one) = BUSY.try_lock() else { return };
    if !unnoticed(app, &vault.lock().unwrap()) || access() != Access::Yes {
        return;
    }
    let Some((release, package)) = ready() else { return };
    if let Err(e) = install(&release, &package) {
        eprintln!("[ov] update: {e}");
        if let Some(d) = waiting_room() {
            up::unstage(&d);
        }
        return;
    }
    // installing took a moment. If somebody came back meanwhile, the new version simply counts from the next start
    let mut v = vault.lock().unwrap();
    if unnoticed(app, &v) {
        let _ = finish(app, &mut v, true);
    } else if let Some(d) = waiting_room() {
        up::unstage(&d);
        *FOUND.lock().unwrap() = None;
    }
}

mod admin {
    use std::path::Path;

    /// Lets the installed app replace its own files with administrator rights. Windows asks the person first.
    #[cfg(windows)]
    pub fn install(package: &Path) -> Result<(), String> {
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED};
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
        use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
        let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
        let exe = super::folder().ok_or("OmniVault cannot replace its own files here")?.join(omnivault_update::FILES.last().expect("files").0);
        let dir = package.to_str().filter(|p| !p.contains('"') && !p.ends_with('\\')).ok_or("unusual path of the settings folder")?;
        let (verb, exe, args) = (wide("runas"), wide(&exe.to_string_lossy()), wide(&format!("{} \"{dir}\"", super::INSTALL)));
        // SAFETY: all strings end with zero and live until the call returns; the process handle is closed once.
        unsafe {
            let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
            info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
            info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
            info.lpVerb = verb.as_ptr();
            info.lpFile = exe.as_ptr();
            info.lpParameters = args.as_ptr();
            if ShellExecuteExW(&mut info) == 0 {
                return Err(if GetLastError() == ERROR_CANCELLED { "Not installed, because the administrator rights were refused. The present version stays, and the update is ready whenever you want it" } else { "Windows could not ask for administrator rights" }.into());
            }
            if info.hProcess.is_null() {
                return Err("Windows could not ask for administrator rights".into());
            }
            WaitForSingleObject(info.hProcess, INFINITE);
            let mut code = 1;
            GetExitCodeProcess(info.hProcess, &mut code);
            CloseHandle(info.hProcess);
            if code == 0 { Ok(()) } else { Err("The update could not be installed. The previous version is unchanged".into()) }
        }
    }

    #[cfg(not(windows))]
    pub fn install(_: &Path) -> Result<(), String> {
        Err("OmniVault cannot replace its own files here".into())
    }
}

/// The entry in the list of installed apps of Windows, which the installer made, follows the version.
mod installed {
    use omnivault_update::Version;

    #[cfg(windows)]
    pub fn note_version(all_users: bool, version: Version) {
        use std::ptr::null_mut;
        use windows_sys::Win32::System::Registry::{RegGetValueW, RegSetKeyValueW, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_SZ, RRF_RT_REG_SZ};
        let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
        let root = if all_users { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER };
        let (key, place, name) = (wide(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\OmniVault"), wide("InstallLocation"), wide("DisplayVersion"));
        let (mut buf, value) = (vec![0u16; 1024], wide(&version.to_string()));
        let mut len = (buf.len() * 2) as u32;
        // SAFETY: all names end with zero, and the sizes are those of the buffers in bytes.
        unsafe {
            if RegGetValueW(root, key.as_ptr(), place.as_ptr(), RRF_RT_REG_SZ, null_mut(), buf.as_mut_ptr().cast(), &mut len) != 0 {
                return;
            }
            let end = buf.iter().position(|c| *c == 0).unwrap_or(0);
            // the entry can belong to another copy of the app
            let same = super::folder().map_or(false, |d| d.to_string_lossy().eq_ignore_ascii_case(&String::from_utf16_lossy(&buf[..end])));
            if same {
                RegSetKeyValueW(root, key.as_ptr(), name.as_ptr(), REG_SZ, value.as_ptr().cast(), (value.len() * 2) as u32);
            }
        }
    }

    #[cfg(not(windows))]
    pub fn note_version(_: bool, _: Version) {}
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
        assert!(judge(&release("1.2.0"), v("1.1.0"), None).unwrap());
        assert!(!judge(&release("1.1.0"), v("1.1.0"), None).unwrap());
        assert!(!judge(&release("1.0.0"), v("1.1.0"), None).unwrap());
        // 1.3.0 was announced before, so 1.2.0 is an outdated answer, although it is newer than the app
        assert!(judge(&release("1.2.0"), v("1.1.0"), Some(v("1.3.0"))).is_err());
        assert!(judge(&release("1.3.0"), v("1.1.0"), Some(v("1.3.0"))).unwrap());
    }

    #[test]
    fn nothing_is_chosen_for_the_person() {
        assert_eq!(mode(&Value::Null), None);
        assert_eq!(mode(&json!("everything")), None);
        assert_eq!(mode(&json!("off")).as_deref(), Some("off"));
    }

    #[test]
    fn background_updates_show_only_what_needs_the_person() {
        assert!(!show("auto", Access::Yes, true, 0));
        assert!(show("auto", Access::Yes, true, PATIENCE + 1));
        assert!(show("auto", Access::Yes, false, 0)); // could not be loaded
        assert!(show("auto", Access::NeedsAdmin, true, 0) && show("notify", Access::Yes, false, 0));
    }

    #[cfg(unix)]
    #[test]
    fn a_version_that_does_not_start_is_noticed() {
        use std::os::unix::fs::PermissionsExt;
        let p = std::env::temp_dir().join(format!("ov-try-{}", std::process::id()));
        let v = Version::parse("1.2.3").unwrap();
        for (text, good) in [("#!/bin/sh\necho 1.2.3", true), ("#!/bin/sh\necho 1.2.4", false), ("#!/bin/sh\necho 1.2.3; exit 3", false), ("\u{7f}ELF", false)] {
            std::fs::write(&p, text).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(works(&p, v).is_ok(), good, "{text}");
        }
        std::fs::remove_file(p).unwrap();
    }
}
