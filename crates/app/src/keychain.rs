//! One small secret of OmniVault in the keychain of the system: the Windows Credential Manager or, on Linux, the Secret
//! Service (GNOME Keyring, KWallet, KeePassXC). A locked or missing keychain is an error and never opens a prompt,
//! because this runs at the start. Every program of the same user can usually read and change what is in there.

use std::fmt::Write;

use sha2::{Digest, Sha256};

/// `Ok(None)`: the keychain works and has nothing.
pub type Found = Result<Option<Vec<u8>>, String>;

/// Settings in another folder, as with a portable version, get an entry of their own.
fn name() -> String {
    let dir = crate::config_dir().unwrap_or_default();
    let dir = dir.canonicalize().unwrap_or(dir);
    let mut out = "OmniVault settings ".to_string();
    for b in &Sha256::digest(dir.to_string_lossy().as_bytes())[..6] {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn get() -> Found {
    used::get(&name())
}

pub fn set(secret: &[u8]) -> Result<(), String> {
    used::set(&name(), secret)
}

#[cfg(not(test))]
use system as used;

#[cfg(test)]
pub mod used {
    use std::sync::Mutex;

    /// Stand-in for tests: `None` = there is no keychain.
    pub static CONTENT: Mutex<Option<Option<Vec<u8>>>> = Mutex::new(None);

    pub fn get(_: &str) -> super::Found {
        CONTENT.lock().unwrap().clone().ok_or("no keychain".into())
    }

    pub fn set(_: &str, secret: &[u8]) -> Result<(), String> {
        let mut g = CONTENT.lock().unwrap();
        g.as_mut().map(|c| *c = Some(secret.to_vec())).ok_or("no keychain".into())
    }
}

#[cfg(windows)]
mod system {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_FOUND};
    use windows_sys::Win32::Security::Credentials::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    pub fn get(name: &str) -> super::Found {
        let target = wide(name);
        let mut found: *mut CREDENTIALW = std::ptr::null_mut();
        // SAFETY: `target` ends with a zero; Windows fills `found` only on success, and it is freed once below.
        unsafe {
            if CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut found) == 0 {
                return match GetLastError() {
                    ERROR_NOT_FOUND => Ok(None),
                    n => Err(format!("credential manager: error {n}")),
                };
            }
            let c = &*found;
            let secret = if c.CredentialBlob.is_null() { Vec::new() } else { std::slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize).to_vec() };
            CredFree(found.cast());
            Ok(Some(secret))
        }
    }

    pub fn set(name: &str, secret: &[u8]) -> Result<(), String> {
        let (mut target, mut user, mut blob) = (wide(name), wide("OmniVault"), secret.to_vec());
        // SAFETY: all pointers belong to buffers that outlive the call; unused fields may be zero.
        unsafe {
            let mut c: CREDENTIALW = std::mem::zeroed();
            c.Type = CRED_TYPE_GENERIC;
            c.TargetName = target.as_mut_ptr();
            c.UserName = user.as_mut_ptr();
            c.CredentialBlob = blob.as_mut_ptr();
            c.CredentialBlobSize = blob.len() as u32;
            c.Persist = CRED_PERSIST_LOCAL_MACHINE;
            if CredWriteW(&c, 0) == 0 {
                return Err(format!("credential manager: error {}", GetLastError()));
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
#[cfg_attr(test, allow(dead_code))]
mod system {
    use std::collections::HashMap;
    use std::time::Duration;

    use dbus::arg::{RefArg, Variant};
    use dbus::blocking::{stdintf::org_freedesktop_dbus::Properties, Connection, Proxy};
    use dbus::Path;

    const SERVICE: &str = "org.freedesktop.secrets";
    const COLLECTION: &str = "org.freedesktop.Secret.Collection";
    const ITEM: &str = "org.freedesktop.Secret.Item";
    const WAIT: Duration = Duration::from_secs(2);
    /// Session, parameters, value, type.
    type Secret = (Path<'static>, Vec<u8>, Vec<u8>, String);

    fn e(x: dbus::Error) -> String {
        format!("secret service: {x}")
    }

    fn at<'a>(c: &'a Connection, path: Path<'static>) -> Proxy<'a, &'a Connection> {
        c.with_proxy(SERVICE, path, WAIT)
    }

    /// The session and the default collection, if it is unlocked.
    fn open(c: &Connection) -> Result<(Path<'static>, Path<'static>), String> {
        let service = at(c, "/org/freedesktop/secrets".into());
        let (collection,): (Path<'static>,) = service.method_call("org.freedesktop.Secret.Service", "ReadAlias", ("default",)).map_err(e)?;
        if &*collection == "/" || at(c, collection.clone()).get::<bool>(COLLECTION, "Locked").map_err(e)? {
            return Err("secret service: no unlocked keyring".into());
        }
        // "plain": the value passes only the bus of this user
        let (_, session): (Variant<Box<dyn RefArg>>, Path<'static>) = service.method_call("org.freedesktop.Secret.Service", "OpenSession", ("plain", Variant(""))).map_err(e)?;
        Ok((session, collection))
    }

    fn attributes(name: &str) -> HashMap<&'static str, String> {
        HashMap::from([("application", "omnivault".to_string()), ("name", name.to_string())])
    }

    pub fn get(name: &str) -> super::Found {
        let c = Connection::new_session().map_err(e)?;
        let (session, collection) = open(&c)?;
        let (items,): (Vec<Path<'static>>,) = at(&c, collection).method_call(COLLECTION, "SearchItems", (attributes(name),)).map_err(e)?;
        let Some(item) = items.into_iter().next() else { return Ok(None) };
        let (secret,): (Secret,) = at(&c, item).method_call(ITEM, "GetSecret", (session,)).map_err(e)?;
        Ok(Some(secret.2))
    }

    pub fn set(name: &str, secret: &[u8]) -> Result<(), String> {
        let c = Connection::new_session().map_err(e)?;
        let (session, collection) = open(&c)?;
        let properties: HashMap<&str, Variant<Box<dyn RefArg>>> = HashMap::from([
            ("org.freedesktop.Secret.Item.Label", Variant(Box::new("OmniVault settings".to_string()) as Box<dyn RefArg>)),
            ("org.freedesktop.Secret.Item.Attributes", Variant(Box::new(attributes(name).into_iter().map(|(k, v)| (k.to_string(), v)).collect::<HashMap<String, String>>()) as Box<dyn RefArg>)),
        ]);
        let value: Secret = (session, Vec::new(), secret.to_vec(), "application/octet-stream".into());
        let (item, _prompt): (Path<'static>, Path<'static>) = at(&c, collection).method_call(COLLECTION, "CreateItem", (properties, value, true)).map_err(e)?;
        // a path of "/" means that the keyring wants to ask first
        if &*item == "/" { Err("secret service: not stored".into()) } else { Ok(()) }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
#[cfg_attr(test, allow(dead_code))]
mod system {
    pub fn get(_: &str) -> super::Found {
        Err("not supported".into())
    }

    pub fn set(_: &str, _: &[u8]) -> Result<(), String> {
        Err("not supported".into())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::system::{get, set};

    #[test]
    fn keychain_of_windows() {
        const NAME: &str = "OmniVault test";
        for v in [&b"r one"[..], b"f two"] {
            set(NAME, v).unwrap();
            assert_eq!(get(NAME), Ok(Some(v.to_vec())));
        }
        assert_eq!(get("OmniVault test, never written"), Ok(None));
    }
}
