//! Tells browsers where the relay (`omnivault-host`) is. Only the published extension may start it.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

const NAME: &str = "org.omnivault.desktop";
const FIREFOX_ID: &str = "omnivault@royaltysoft.works";
const CHROME_ID: &str = "nkikoegklogmlgcecbmfcamcgjmpjkpi";

#[allow(dead_code)] // each system reads only its own place
struct Browser {
    id: &'static str,
    name: &'static str,
    /// Windows: key below HKCU\Software. Linux and macOS (untested): folder below the home directory.
    windows: &'static str,
    linux: &'static str,
    mac: &'static str,
}

/// Browsers built from Firefox, such as Zen or LibreWolf, use Firefox's place.
const BROWSERS: &[Browser] = &[
    Browser { id: "firefox", name: "Firefox, Zen, LibreWolf", windows: "Mozilla", linux: ".mozilla/native-messaging-hosts", mac: "Mozilla/NativeMessagingHosts" },
    Browser { id: "chrome", name: "Chrome", windows: r"Google\Chrome", linux: ".config/google-chrome/NativeMessagingHosts", mac: "Google/Chrome/NativeMessagingHosts" },
    Browser { id: "edge", name: "Edge", windows: r"Microsoft\Edge", linux: ".config/microsoft-edge/NativeMessagingHosts", mac: "Microsoft Edge/NativeMessagingHosts" },
    Browser { id: "brave", name: "Brave", windows: r"BraveSoftware\Brave-Browser", linux: ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts", mac: "BraveSoftware/Brave-Browser/NativeMessagingHosts" },
    Browser { id: "vivaldi", name: "Vivaldi", windows: "Vivaldi", linux: ".config/vivaldi/NativeMessagingHosts", mac: "Vivaldi/NativeMessagingHosts" },
    Browser { id: "chromium", name: "Chromium", windows: "Chromium", linux: ".config/chromium/NativeMessagingHosts", mac: "Chromium/NativeMessagingHosts" },
];

fn relay() -> Option<PathBuf> {
    let p = std::env::current_exe().ok()?.with_file_name(if cfg!(windows) { "omnivault-host.exe" } else { "omnivault-host" });
    p.is_file().then_some(p)
}

fn manifest(b: &Browser, relay: &Path) -> Value {
    let mut m = json!({ "name": NAME, "description": "OmniVault", "path": relay, "type": "stdio" });
    if b.id == "firefox" {
        m["allowed_extensions"] = json!([FIREFOX_ID]);
    } else {
        m["allowed_origins"] = json!([format!("chrome-extension://{CHROME_ID}/")]);
    }
    m
}

/// Browsers of this computer, and whether they know the relay of this very app. After the app was moved they do not.
pub fn list() -> Value {
    let relay = relay();
    BROWSERS
        .iter()
        .filter_map(|b| {
            let set = system::manifest_file(b).and_then(|f| std::fs::read(f).ok()).and_then(|t| serde_json::from_slice::<Value>(&t).ok());
            let current = set.is_some() && relay.as_ref().map(|r| manifest(b, r)) == set;
            (set.is_some() || system::exists(b)).then(|| json!({ "id": b.id, "name": b.name, "set": current }))
        })
        .collect()
}

/// Browsers that were set up for another copy of the app, such as an older version in another folder, get the relay of the
/// running one: an older relay does not know everything that the extension and this app expect from it.
pub fn refresh() {
    let Some(relay) = relay() else { return };
    for b in BROWSERS {
        let Some(old) = system::manifest_file(b).and_then(|f| std::fs::read(f).ok()) else { continue };
        let new = manifest(b, &relay);
        if serde_json::from_slice::<Value>(&old).ok().as_ref() != Some(&new) {
            if let Err(e) = system::write(b, new.to_string().as_bytes()) {
                eprintln!("the relay for {} was not updated: {e}", b.name);
            }
        }
    }
}

/// Removes the entries that point to the relay beside this app, before it is uninstalled.
pub fn forget() {
    let Some(relay) = relay() else { return };
    for b in BROWSERS {
        let set = system::manifest_file(b).and_then(|f| std::fs::read(f).ok()).and_then(|t| serde_json::from_slice::<Value>(&t).ok());
        if set.as_ref() == Some(&manifest(b, &relay)) {
            let _ = system::remove(b);
        }
    }
}

pub fn set(id: &str, on: bool) -> Result<(), String> {
    let b = BROWSERS.iter().find(|b| b.id == id).ok_or("unknown browser")?;
    if !on {
        return system::remove(b).map_err(|e| e.to_string());
    }
    let relay = relay().ok_or("The file omnivault-host is missing beside the app")?;
    system::write(b, manifest(b, &relay).to_string().as_bytes()).map_err(|e| e.to_string())
}

#[cfg(not(windows))]
mod system {
    use super::*;
    use std::io;

    fn folder(b: &Browser) -> Option<PathBuf> {
        let home = PathBuf::from(std::env::var_os("HOME").filter(|h| !h.is_empty())?);
        Some(if cfg!(target_os = "macos") { home.join("Library/Application Support").join(b.mac) } else { home.join(b.linux) })
    }

    pub fn manifest_file(b: &Browser) -> Option<PathBuf> {
        Some(folder(b)?.join(format!("{NAME}.json")))
    }

    pub fn exists(b: &Browser) -> bool {
        folder(b).and_then(|f| f.parent().map(Path::is_dir)).unwrap_or(false)
    }

    pub fn write(b: &Browser, data: &[u8]) -> io::Result<()> {
        let f = manifest_file(b).ok_or(io::ErrorKind::NotFound)?;
        std::fs::create_dir_all(f.parent().ok_or(io::ErrorKind::NotFound)?)?;
        crate::write_private(&f, data)
    }

    pub fn remove(b: &Browser) -> io::Result<()> {
        match manifest_file(b).map(std::fs::remove_file) {
            Some(Err(e)) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

#[cfg(windows)]
mod system {
    use super::*;
    use std::io;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{RegCloseKey, RegDeleteKeyW, RegGetValueW, RegOpenKeyExW, RegSetKeyValueW, HKEY_CURRENT_USER, KEY_READ, REG_SZ, RRF_RT_REG_SZ};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn check(code: u32) -> io::Result<()> {
        if code == ERROR_SUCCESS { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) }
    }

    fn key(b: &Browser) -> Vec<u16> {
        wide(&format!(r"Software\{}\NativeMessagingHosts\{NAME}", b.windows))
    }

    /// Where the manifests are kept; the registry only points to them.
    fn own_file(b: &Browser) -> Option<PathBuf> {
        Some(crate::config_dir()?.join(format!("native-host-{}.json", b.id)))
    }

    pub fn manifest_file(b: &Browser) -> Option<PathBuf> {
        let (key, mut buf) = (key(b), vec![0u16; 1024]);
        let mut len = (buf.len() * 2) as u32;
        // SAFETY: the key ends with zero, and `len` is the size of the buffer in bytes.
        check(unsafe { RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), null(), RRF_RT_REG_SZ, null_mut(), buf.as_mut_ptr().cast(), &mut len) }).ok()?;
        let end = buf.iter().position(|c| *c == 0)?;
        Some(PathBuf::from(String::from_utf16(&buf[..end]).ok()?))
    }

    pub fn exists(b: &Browser) -> bool {
        let (key, mut h) = (wide(&format!(r"Software\{}", b.windows)), null_mut());
        // SAFETY: the key ends with zero; an opened handle is closed at once.
        unsafe {
            let found = RegOpenKeyExW(HKEY_CURRENT_USER, key.as_ptr(), 0, KEY_READ, &mut h) == ERROR_SUCCESS;
            if found {
                RegCloseKey(h);
            }
            found
        }
    }

    pub fn write(b: &Browser, data: &[u8]) -> io::Result<()> {
        let f = own_file(b).ok_or(io::ErrorKind::NotFound)?;
        crate::write_private(&f, data)?;
        let (key, value) = (key(b), wide(&f.to_string_lossy()));
        // SAFETY: both strings end with zero, and the size is given in bytes.
        check(unsafe { RegSetKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), null(), REG_SZ, value.as_ptr().cast(), (value.len() * 2) as u32) })
    }

    pub fn remove(b: &Browser) -> io::Result<()> {
        // SAFETY: the key ends with zero.
        let code = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, key(b).as_ptr()) };
        if let Some(f) = own_file(b) {
            let _ = std::fs::remove_file(f);
        }
        if code == ERROR_FILE_NOT_FOUND { Ok(()) } else { check(code) }
    }
}
