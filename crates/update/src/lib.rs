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

/// The newest release, whether or not it is newer than this app.
pub fn latest(releases: &str, keys: &[PublicKey]) -> Result<Release, String> {
    let manifest = get(&format!("{releases}/latest/download/update.json"), MANIFEST_LIMIT, 60)?;
    let signature = get(&format!("{releases}/latest/download/update.json.minisig"), MANIFEST_LIMIT, 60)?;
    read_manifest(&manifest, &String::from_utf8_lossy(&signature), keys, TARGET)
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

/// Whether this user may replace the program files. After an installation for all users only an administrator can.
pub fn can_replace(dir: &Path) -> bool {
    let probe = dir.join(format!("omnivault-update-{}.tmp", std::process::id()));
    let ok = fs::OpenOptions::new().write(true).create_new(true).open(&probe).is_ok();
    let _ = fs::remove_file(probe);
    ok
}

fn with_suffix(dir: &Path, file: &str, suffix: &str) -> PathBuf {
    dir.join(format!("{file}{suffix}"))
}

/// A name for the replaced file. An earlier one can still be in use by a relay that a browser keeps open.
fn free_old_name(dir: &Path, file: &str) -> Result<PathBuf, String> {
    (0..20).map(|n| with_suffix(dir, file, &format!(".old{n}"))).find(|p| !p.exists() || fs::remove_file(p).is_ok()).ok_or_else(|| "Files of earlier updates are still in use. Restart the computer and try again".into())
}

/// Replaces the program files in `dir`. Running programs keep working, because their files are only renamed. When a step
/// fails, the files that were already replaced are put back.
pub fn install(package: &[u8], dir: &Path) -> Result<(), String> {
    let files = unpack(package)?;
    let failed = |what: &str, e: std::io::Error| format!("The update could not be installed ({what}: {e}). The previous version is unchanged");
    let clean = || for (f, _) in &files { let _ = fs::remove_file(with_suffix(dir, f, ".new")); };
    // everything is written before the first file is replaced, so a full disk changes nothing
    for (file, data) in &files {
        if let Err(e) = write_new(&with_suffix(dir, file, ".new"), data) {
            clean();
            return Err(failed(file, e));
        }
    }
    let mut done: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    for (file, _) in &files {
        if let Err(e) = replace(dir, file, &mut done) {
            for (now, before) in done.iter().rev() {
                let _ = fs::remove_file(now);
                if let Some(b) = before {
                    let _ = fs::rename(b, now);
                }
            }
            clean();
            return Err(e);
        }
    }
    Ok(())
}

fn replace(dir: &Path, file: &str, done: &mut Vec<(PathBuf, Option<PathBuf>)>) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("The update could not be installed ({file}: {e}). The previous version is unchanged");
    let now = dir.join(file);
    let before = if now.exists() {
        let old = free_old_name(dir, file)?;
        fs::rename(&now, &old).map_err(failed)?;
        Some(old)
    } else {
        None
    };
    // noted before the next step, so that a failure there brings the old file back
    done.push((now.clone(), before));
    fs::rename(with_suffix(dir, file, ".new"), &now).map_err(failed)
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

/// Deletes the files that an update replaced. Those still in use stay until the next call.
pub fn clean_up(dir: &Path) {
    for (file, _) in FILES {
        for n in 0..20 {
            let _ = fs::remove_file(with_suffix(dir, file, &format!(".old{n}")));
        }
        let _ = fs::remove_file(with_suffix(dir, file, ".new"));
    }
}

#[cfg(test)]
mod tests;
