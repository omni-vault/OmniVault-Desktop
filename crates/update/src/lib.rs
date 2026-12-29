//! Finds, checks and installs new versions of the app.
//!
//! A release has a small file `update.json` with the version and the checksums of the packages, and its minisign signature.
//! The keys for it are kept offline, so neither GitHub nor the build can publish an update alone. The version is part of
//! what is signed; otherwise an old, genuine release with a known hole could be offered as a new one.
//!
//! Nothing here runs by itself: `check` only asks, `download` only reads, `install` replaces the program files.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub use minisign_verify::PublicKey;
use minisign_verify::Signature;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The signed file must say which program it is for: the same keys could sign something else one day.
pub const APP: &str = "org.omnivault.desktop";
pub const RELEASES: &str = "https://github.com/omni-vault/OmniVault-Desktop/releases";
const MANIFEST_LIMIT: u64 = 64 * 1024;
const PACKAGE_LIMIT: u64 = 200 * 1024 * 1024;

/// The package for this system, as named in `update.json`.
pub const TARGET: &str = if cfg!(all(windows, target_arch = "x86_64")) {
    "windows-x86_64"
} else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
    "linux-x86_64"
} else {
    "unknown"
};

/// Program files in the order in which they are replaced. The app is the last one, so that an interruption leaves an app
/// that starts. Whether a package must contain the file is the second value.
pub const FILES: &[(&str, bool)] = if cfg!(windows) {
    &[("WebView2Loader.dll", false), ("omnivault-host.exe", true), ("omnivault-app.exe", true)]
} else {
    &[("omnivault-host", true), ("omnivault-app", true)]
};

/// Three numbers. Anything else, such as a test version, is not offered as an update.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(u32, u32, u32);

impl Version {
    pub fn parse(s: &str) -> Option<Version> {
        let mut n = s.split('.').map(|p| p.parse::<u32>().ok().filter(|v| v.to_string() == p));
        let v = Version(n.next()??, n.next()??, n.next()??);
        n.next().is_none().then_some(v)
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Release {
    pub version: Version,
    pub date: String,
    pub file: String,
    pub size: u64,
    pub sha256: String,
}

impl Release {
    /// Checks the package of this release in a folder, before it is published.
    pub fn check_file(&self, dir: &Path) -> Result<(), String> {
        let data = fs::read(dir.join(&self.file)).map_err(|e| format!("{}: {e}", self.file))?;
        check_package(self, &data)?;
        // the content can only be judged for the system this runs on
        if self.file.contains(TARGET) { unpack(&data).map(|_| ()) } else { Ok(()) }
    }
}

/// Public keys from a text with one key per line; empty lines and lines with `#` are skipped.
pub fn keys(text: &str) -> Vec<PublicKey> {
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).filter_map(|l| PublicKey::from_base64(l).ok()).collect()
}

/// Reads `update.json`, but only if one of the keys has signed exactly these bytes.
pub fn read_manifest(manifest: &[u8], signature: &str, keys: &[PublicKey], target: &str) -> Result<Release, String> {
    let signature = Signature::decode(signature).map_err(|_| "The signature of the update is unreadable")?;
    if !keys.iter().any(|k| k.verify(manifest, &signature, false).is_ok()) {
        return Err("The update is not signed by OmniVault and was refused".into());
    }
    let bad = || "The description of the update is unreadable".to_string();
    let v: Value = serde_json::from_slice(manifest).map_err(|_| bad())?;
    if v["app"] != APP {
        return Err(bad());
    }
    let p = &v["packages"][target];
    if p.is_null() {
        return Err("There is no update for this system".into());
    }
    let text = |v: &Value| v.as_str().map(str::to_string).ok_or_else(bad);
    let r = Release { version: Version::parse(&text(&v["version"])?).ok_or_else(bad)?, date: text(&v["date"])?, file: text(&p["file"])?, size: p["size"].as_u64().ok_or_else(bad)?, sha256: text(&p["sha256"])? };
    let plain = |s: &str| !s.is_empty() && !s.starts_with('.') && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
    if !plain(&r.file) || !plain(&r.date) || r.size > PACKAGE_LIMIT || r.sha256.len() != 64 {
        return Err(bad());
    }
    Ok(r)
}

fn get(url: &str, limit: u64, seconds: u64) -> Result<Vec<u8>, String> {
    // redirects lead to GitHub's storage; https is required there as well
    let agent = ureq::AgentBuilder::new().https_only(url.starts_with("https://")).timeout_connect(Duration::from_secs(20)).timeout(Duration::from_secs(seconds)).build();
    let r = agent.get(url).set("User-Agent", "OmniVault-Desktop").call().map_err(|e| match e {
        ureq::Error::Status(404, _) => "No release was found".to_string(),
        ureq::Error::Status(c, _) => format!("The update server answered with HTTP {c}"),
        ureq::Error::Transport(t) => format!("The update server is not reachable: {t}"),
    })?;
    let mut out = Vec::new();
    r.into_reader().take(limit + 1).read_to_end(&mut out).map_err(|e| format!("The update server is not reachable: {e}"))?;
    if out.len() as u64 > limit {
        return Err("The update server sent more than expected".into());
    }
    Ok(out)
}

/// A release with the bytes that prove it, so that a stored package can be checked again.
#[derive(Clone, Debug)]
pub struct Signed {
    pub release: Release,
    manifest: Vec<u8>,
    signature: String,
}

/// The newest release, whether or not it is newer than this app.
pub fn latest(releases: &str, keys: &[PublicKey]) -> Result<Signed, String> {
    let manifest = get(&format!("{releases}/latest/download/update.json"), MANIFEST_LIMIT, 60)?;
    let signature = get(&format!("{releases}/latest/download/update.json.minisig"), MANIFEST_LIMIT, 60)?;
    let signature = String::from_utf8_lossy(&signature).into_owned();
    Ok(Signed { release: read_manifest(&manifest, &signature, keys, TARGET)?, manifest, signature })
}

const STAGED: [&str; 3] = ["package.zip", "update.json.minisig", "update.json"];

/// Keeps a checked package for later.
pub fn stage(dir: &Path, s: &Signed, package: &[u8]) -> Result<(), String> {
    unstage(dir);
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    // update.json comes last: without it there is no package
    for (name, data) in STAGED.iter().zip([package, s.signature.as_bytes(), &s.manifest]) {
        write_new(&dir.join(name), data).map_err(|e| { unstage(dir); format!("The update could not be stored: {e}") })?;
    }
    Ok(())
}

/// The kept package. Signature and checksum are checked again, because other programs can change the folder.
pub fn staged(dir: &Path, keys: &[PublicKey]) -> Option<(Release, Vec<u8>)> {
    let read = |name: &str, limit: u64| -> Option<Vec<u8>> {
        let mut out = Vec::new();
        fs::File::open(dir.join(name)).ok()?.take(limit).read_to_end(&mut out).ok()?;
        Some(out)
    };
    let r = read_manifest(&read(STAGED[2], MANIFEST_LIMIT)?, &String::from_utf8(read(STAGED[1], MANIFEST_LIMIT)?).ok()?, keys, TARGET).ok()?;
    let package = read(STAGED[0], r.size + 1)?;
    check_package(&r, &package).ok()?;
    Some((r, package))
}

pub fn unstage(dir: &Path) {
    for name in STAGED.iter().rev() {
        let _ = fs::remove_file(dir.join(name));
    }
}

/// Loads the package and compares it with the signed checksum.
pub fn download(releases: &str, r: &Release) -> Result<Vec<u8>, String> {
    let data = get(&format!("{releases}/download/v{}/{}", r.version, r.file), r.size, 900)?;
    check_package(r, &data)?;
    Ok(data)
}

fn check_package(r: &Release, data: &[u8]) -> Result<(), String> {
    let sum: String = Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect();
    if data.len() as u64 != r.size || sum != r.sha256 {
        return Err("The downloaded update is damaged or was changed. Nothing was installed".into());
    }
    Ok(())
}

/// The known program files of a package, in the order of `FILES`. Everything else in it is ignored, and no path of the
/// package is used.
fn unpack(package: &[u8]) -> Result<Vec<(&'static str, Vec<u8>)>, String> {
    let broken = |e: &dyn std::fmt::Display| format!("The update package is unreadable: {e}");
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(package)).map_err(|e| broken(&e))?;
    let names: Vec<String> = zip.file_names().filter_map(|n| n.ok()).map(|n| n.to_string()).collect();
    let mut out = Vec::new();
    for (file, needed) in FILES {
        let Some(name) = names.iter().find(|n| n.rsplit('/').next() == Some(file)) else {
            if *needed {
                return Err(broken(&format!("{file} is missing")));
            }
            continue;
        };
        let mut data = Vec::new();
        zip.by_name(name).map_err(|e| broken(&e))?.take(PACKAGE_LIMIT).read_to_end(&mut data).map_err(|e| broken(&e))?;
        out.push((*file, data));
    }
    Ok(out)
}

/// Whether the program files in a folder can be replaced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Yes,
    /// Only an administrator can, as after an installation for all users.
    NeedsAdmin,
    /// The drive offers no safe way to do it, for example a memory stick with FAT.
    No,
}

pub fn access(dir: &Path) -> Access {
    let name = |x: &str| dir.join(format!("omnivault-update-{}.{x}", std::process::id()));
    let (probe, link) = (name("tmp"), name("tmp2"));
    let r = match fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
        Err(_) if cfg!(windows) => Access::NeedsAdmin,
        Err(_) => Access::No,
        Ok(_) if fs::hard_link(&probe, &link).is_ok() => Access::Yes,
        Ok(_) => Access::No,
    };
    let _ = fs::remove_file(link);
    let _ = fs::remove_file(probe);
    r
}

/// Notes in the folder of the app which files are being replaced. It exists only while an update is at work.
const JOURNAL: &str = "omnivault-update.json";
const OLD_NAMES: u32 = 20;
/// The new files wait in a folder of their own under their real names, so that the new app can be tried there with the
/// library it needs. It is on the same drive, which moving them into place in one step requires.
const FRESH: &str = "omnivault-new";

fn fresh(dir: &Path, file: &str) -> PathBuf {
    dir.join(FRESH).join(file)
}

fn with_suffix(dir: &Path, file: &str, suffix: &str) -> PathBuf {
    dir.join(format!("{file}{suffix}"))
}

/// Keeps the present file under a second name. It can still be running, for example as the relay of an open browser, and
/// older copies can be as well.
fn keep_old(dir: &Path, file: &str) -> std::io::Result<String> {
    for n in 0..OLD_NAMES {
        let name = format!("{file}.old{n}");
        let _ = fs::remove_file(dir.join(&name));
        match fs::hard_link(dir.join(file), dir.join(&name)) {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            r => return r.map(|_| name),
        }
    }
    Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "files of earlier updates are still in use"))
}

/// Replaces the program files in `dir`. `works` gets the new app before anything is replaced and says whether it starts on
/// this computer.
///
/// The app can be started at every moment, also when this is cut off by a crash or a power failure: its file is replaced
/// last and in one step, while the old one still has a second name. Until then the old version counts, and `recover` puts
/// the other files back.
pub fn install(package: &[u8], dir: &Path, version: Version, works: &dyn Fn(&Path) -> Result<(), String>) -> Result<(), String> {
    install_until(unpack(package)?, dir, version, works, &mut || false)
}

/// Puts the program files of the folder `from` into `dir`, for an installer. Works in the same way over an installed
/// version, also a running one.
pub fn install_from(from: &Path, dir: &Path, version: Version, works: &dyn Fn(&Path) -> Result<(), String>) -> Result<(), String> {
    let mut files = Vec::new();
    for (file, needed) in FILES {
        match fs::read(from.join(file)) {
            Ok(data) => files.push((*file, data)),
            Err(e) if *needed => return Err(format!("{file}: {e}")),
            Err(_) => {}
        }
    }
    install_until(files, dir, version, works, &mut || false)
}

/// `cut` is asked before every change; the tests stop there like a power failure does.
fn install_until(files: Vec<(&'static str, Vec<u8>)>, dir: &Path, version: Version, works: &dyn Fn(&Path) -> Result<(), String>, cut: &mut dyn FnMut() -> bool) -> Result<(), String> {
    let failed = |what: &str, e: std::io::Error| format!("The update could not be installed ({what}: {e}). The previous version is unchanged");
    recover(dir, None).map_err(|e| failed(JOURNAL, e))?;
    clean_up(dir);
    let power = || Err("cut off".to_string());
    let app = FILES.last().expect("files").0;
    // everything is written before the first file is replaced, so a full disk changes nothing
    let prepare = |cut: &mut dyn FnMut() -> bool| -> Result<bool, String> {
        fs::create_dir_all(dir.join(FRESH)).map_err(|e| failed(FRESH, e))?;
        for (file, data) in &files {
            if cut() {
                return Ok(false);
            }
            write_new(&fresh(dir, file), data).map_err(|e| failed(file, e))?;
        }
        works(&fresh(dir, app))?;
        let mut old = serde_json::Map::new();
        for (file, _) in &files {
            if cut() {
                return Ok(false);
            }
            let name = if dir.join(file).exists() { Value::from(keep_old(dir, file).map_err(|e| failed(file, e))?) } else { Value::Null };
            old.insert(file.to_string(), name);
        }
        if cut() {
            return Ok(false);
        }
        let tmp = dir.join(format!("{JOURNAL}.new"));
        write_new(&tmp, serde_json::json!({ "version": version.to_string(), "old": old }).to_string().as_bytes()).and_then(|_| fs::rename(&tmp, dir.join(JOURNAL))).map_err(|e| failed(JOURNAL, e))?;
        sync_dir(dir);
        Ok(true)
    };
    match prepare(cut) {
        Ok(true) => {}
        Ok(false) => return power(),
        Err(e) => {
            clean_up(dir);
            return Err(e);
        }
    }
    for (file, _) in &files {
        if cut() {
            return power();
        }
        if let Err(e) = replace(&fresh(dir, file), &dir.join(file)) {
            let e = failed(file, e);
            let _ = recover(dir, None);
            clean_up(dir);
            return Err(e);
        }
        sync_dir(dir);
    }
    if cut() {
        return power();
    }
    let _ = fs::remove_file(dir.join(JOURNAL));
    let _ = fs::remove_dir(dir.join(FRESH));
    Ok(())
}

/// Ends an update that was cut off. `own` is the version of the running app: if it is the new one, the update was complete.
/// Otherwise the files that were already replaced get their old contents back. Without `own` the update counts as failed,
/// unless the app itself was already replaced.
pub fn recover(dir: &Path, own: Option<Version>) -> std::io::Result<()> {
    let journal = dir.join(JOURNAL);
    let text = match fs::read(&journal) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        r => r?,
    };
    // the journal is put in place complete, so an unreadable one was not written by an update
    let v: Value = serde_json::from_slice(&text).unwrap_or(Value::Null);
    let app = FILES.last().expect("files").0;
    let complete = match own {
        Some(own) => v["version"].as_str().and_then(Version::parse) == Some(own),
        None => !fresh(dir, app).exists(),
    };
    if !complete {
        for (file, _) in FILES {
            let now = dir.join(file);
            match v["old"].get(*file) {
                Some(Value::Null) => match fs::remove_file(&now) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                },
                // names are only taken from the list of files, never paths from the journal
                Some(Value::String(old)) if *file != app && old.strip_prefix(&format!("{file}.old")).map_or(false, |n| n.parse::<u32>().is_ok()) && dir.join(old).exists() => {
                    // the new file may already run and needs a second name as well; the old one is copied, so that this
                    // can be repeated when it is cut off, too
                    keep_old_beside(dir, file, old)?;
                    let back = with_suffix(dir, file, ".back");
                    write_new(&back, &fs::read(dir.join(old))?)?;
                    replace(&back, &now)?;
                }
                _ => {}
            }
        }
        sync_dir(dir);
    }
    fs::remove_file(journal)
}

/// Like `keep_old`, but leaves the copy alone that is about to come back.
fn keep_old_beside(dir: &Path, file: &str, wanted: &str) -> std::io::Result<()> {
    for n in 0..OLD_NAMES {
        let name = format!("{file}.old{n}");
        if name == wanted {
            continue;
        }
        let _ = fs::remove_file(dir.join(&name));
        match fs::hard_link(dir.join(file), dir.join(&name)) {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            r => return r,
        }
    }
    Err(std::io::ErrorKind::AlreadyExists.into())
}

/// Replaces a file in one step. Virus scanners look at new programs and keep them open for a moment.
fn replace(new: &Path, now: &Path) -> std::io::Result<()> {
    let mut tries = if cfg!(windows) { 20 } else { 1 };
    loop {
        tries -= 1;
        match fs::rename(new, now) {
            Err(_) if tries > 0 => std::thread::sleep(Duration::from_millis(150)),
            r => return r,
        }
    }
}

/// Makes the new names last through a power failure. Windows does this with its own journal.
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    let _ = fs::File::open(dir).and_then(|d| d.sync_all());
    #[cfg(not(unix))]
    let _ = dir;
}

fn write_new(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut f = fs::File::create(path)?;
    f.write_all(data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(0o755))?;
    }
    f.sync_all()
}

/// Deletes what an earlier update left behind, from the running app. An installer can be at work in the same folder at this
/// moment, so recent files stay until the next time.
pub fn clean_up_old(dir: &Path) {
    let age = fs::metadata(dir.join(FRESH)).and_then(|m| m.modified()).ok().map(|t| t.elapsed().unwrap_or_default());
    if age.map_or(true, |a| a > Duration::from_secs(3600)) {
        clean_up(dir);
    }
}

/// Deletes what an update left behind. Files still in use stay until the next call, and so does everything while an update
/// is not finished.
fn clean_up(dir: &Path) {
    if dir.join(JOURNAL).exists() {
        return;
    }
    for (file, _) in FILES {
        for suffix in (0..OLD_NAMES).map(|n| format!(".old{n}")).chain([".back".into()]) {
            let _ = fs::remove_file(with_suffix(dir, file, &suffix));
        }
        let _ = fs::remove_file(fresh(dir, file));
    }
    let _ = fs::remove_dir(dir.join(FRESH));
    let _ = fs::remove_file(dir.join(format!("{JOURNAL}.new")));
}

#[cfg(test)]
mod tests;
