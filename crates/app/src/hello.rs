//! Windows Hello: a key that only a confirmed Windows Hello prompt can open.
//!
//! Windows creates a key pair for OmniVault whose private half never leaves Windows (nor the TPM, where there is one)
//! and signs only after face, fingerprint or the Windows Hello PIN. The signature of a stored random text is the same
//! every time (RSA with PKCS #1 v1.5 padding), so its hash can encrypt a secret of our own. That secret is the
//! private half of the key pair that seals sessions when OmniVault locks, exactly as with the PIN. There is no
//! yes-or-no question that another program could skip: without the signature the secret cannot be decrypted.
//!
//! `hello.json` holds nothing readable without Windows Hello. With "also after a restart" the open accounts are kept in
//! `hello-session`, encrypted and authenticated with a key derived from the same secret. The public key in `hello.json`
//! is deliberately not used for that file: another program could replace it with its own and would get a readable copy.

use std::sync::{Mutex, MutexGuard};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use omnivault_bitwarden::crypto::{self, SymKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::state::{e, read_json, write_json};
use crate::{config_dir, write_private};

const FILE: &str = "hello.json";
const SESSION_FILE: &str = "hello-session";
/// Accounts whose session contains a master password: these are never written to the disk.
const NEVER_ON_DISK: &[&str] = &["kdbx", "passbolt"];

/// The secret behind Windows Hello.
pub type Secret = Zeroizing<[u8; 32]>;

/// Key of the session file, only while accounts are open and "also after a restart" is on.
static SESSION_KEY: Mutex<Option<Secret>> = Mutex::new(None);
/// Windows shows one prompt at a time.
static PROMPT: Mutex<()> = Mutex::new(());

fn session_key() -> MutexGuard<'static, Option<Secret>> {
    SESSION_KEY.lock().unwrap_or_else(|p| p.into_inner())
}

pub fn is_set() -> bool {
    read_json(FILE)["public"].is_string()
}

/// Whether accounts are kept for after a restart.
pub fn keeps_session() -> bool {
    read_json(FILE)["restart"].as_bool() == Some(true)
}

/// Whether the session file is wanted, but its key is not known yet: after signing in with the master password.
pub fn needs_activation() -> bool {
    keeps_session() && session_key().is_none()
}

const MISSING: &str = "Windows no longer has the key for OmniVault, for example because Windows Hello was reset. Set it up again in the settings";

/// Where Windows keeps the key for OmniVault.
#[derive(Debug, Clone, PartialEq)]
pub enum Protection {
    Tpm,
    Software,
    /// Windows no longer has it, for example after Windows Hello was reset.
    Missing,
    /// Windows did not tell clearly; with the step that failed.
    Unknown(String),
}

/// Asks Windows about the key itself, without a prompt. An active TPM says little: Windows Hello keeps its keys in files
/// when it was set up before the TPM was turned on.
fn protection() -> Protection {
    match read_json(FILE)["name"].as_str() {
        Some(name) => system::protection(name),
        None => Protection::Unknown("not set up".into()),
    }
}

/// Whether this system has Windows Hello at all, whether it is set up there and here, how the key is protected, and the
/// choices made.
pub fn status() -> Value {
    let c = read_json(FILE);
    let set = c["public"].is_string();
    let (kept_in, reason) = match set.then(protection) {
        None => (Value::Null, String::new()),
        Some(Protection::Tpm) => (json!("tpm"), String::new()),
        Some(Protection::Software) => (json!("software"), String::new()),
        Some(Protection::Missing) => (json!("missing"), String::new()),
        Some(Protection::Unknown(why)) => (json!("unknown"), why),
    };
    json!({ "system": system::EXISTS, "ready": system::EXISTS && system::ready(), "tpm": system::has_tpm(), "protection": kept_in, "reason": reason,
        "set": set, "restart": c["restart"].as_bool() == Some(true), "items": item_accounts() })
}

/// Whether accounts may be kept for after a restart. Without a TPM, a copy of the disk would be enough to try out the
/// Windows Hello PIN.
pub fn check_restart() -> Result<(), String> {
    if !is_set() {
        return Err("Windows Hello is not set up in OmniVault".into());
    }
    match protection() {
        Protection::Tpm => Ok(()),
        Protection::Software => Err("The Windows Hello key is protected by software only".into()),
        Protection::Missing => Err(MISSING.into()),
        Protection::Unknown(_) => Err("Windows does not say how the Windows Hello key is protected".into()),
    }
}

/// Whether accounts are kept for after a restart although the key turns out to be protected by software only. A key
/// Windows says nothing about does not count here: that can be a passing error.
pub fn keeps_session_unsafely() -> bool {
    keeps_session() && protection() == Protection::Software
}

/// Whether OmniVault is set up for a key that Windows no longer has. What depended on it cannot be opened any more.
pub fn lost_key() -> bool {
    is_set() && protection() == Protection::Missing
}

/// The public key sessions are sealed for at locking time.
pub fn public_key() -> Option<[u8; 32]> {
    B64.decode(read_json(FILE)["public"].as_str()?).ok()?.try_into().ok()
}

fn wrapping_key(signature: &[u8]) -> SymKey {
    let hash: [u8; 32] = Sha256::new().chain_update(b"OmniVault Windows Hello v1\0").chain_update(signature).finalize().into();
    crypto::stretch_master_key(&Zeroizing::new(hash))
}

fn session_key_of(secret: &Secret) -> Secret {
    crypto::hmac_sha256(&secret[..], b"OmniVault Windows Hello session file v1")
}

/// The signature must be the same every time. PKCS #1 v1.5 signatures are, so it is checked to be one.
fn is_repeatable(spki: &[u8], data: &[u8], signature: &[u8]) -> bool {
    use rsa::pkcs8::DecodePublicKey;
    rsa::PublicKey::from_public_key_der(spki).map_or(false, |k| k.verify(rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), &Sha256::digest(data), signature).is_ok())
}

/// Sets Windows Hello up: Windows asks once for the new key and once for its first use.
pub fn setup() -> Result<(), String> {
    let _one = PROMPT.try_lock().map_err(|_| "Windows Hello is already asking")?;
    if is_set() {
        return Err("Windows Hello is already set up".into());
    }
    let mut random = Zeroizing::new([0u8; 72]);
    getrandom::fill(&mut *random).map_err(e)?;
    let name = format!("OmniVault-{}", random[..8].iter().map(|b| format!("{b:02x}")).collect::<String>());
    let challenge = &random[8..40];
    let secret: Secret = Zeroizing::new(random[40..].try_into().unwrap());
    let made = (|| {
        let spki = system::create(&name)?;
        let signature = Zeroizing::new(system::sign(&name, challenge)?);
        if !is_repeatable(&spki, challenge, &signature) {
            return Err("Windows Hello works differently than expected on this computer and cannot be used".to_string());
        }
        crypto::encrypt_sym(&secret[..], &wrapping_key(&signature)).map_err(e)
    })();
    let private = made.map_err(|err| {
        system::delete(&name);
        err
    })?;
    let public = crypto_box::SecretKey::from(*secret).public_key();
    write_json(FILE, &json!({ "v": 1, "name": name, "challenge": B64.encode(challenge), "public": B64.encode(public.as_bytes()), "private": private }));
    if !is_set() {
        system::delete(&name);
        return Err("The settings could not be saved".into());
    }
    Ok(())
}

/// Shows the Windows Hello prompt and opens the secret. Slow: call from a worker thread, without the vault lock.
pub fn open_secret() -> Result<Secret, String> {
    let _one = PROMPT.try_lock().map_err(|_| "Windows Hello is already asking")?;
    let c = read_json(FILE);
    let (Some(name), Some(challenge), Some(private)) = (c["name"].as_str(), c["challenge"].as_str().and_then(|t| B64.decode(t).ok()), c["private"].as_str()) else {
        return Err("Windows Hello is not set up in OmniVault".into());
    };
    let signature = Zeroizing::new(system::sign(name, &challenge)?);
    crypto::decrypt_sym(private, &wrapping_key(&signature)).ok().and_then(|k| Some(Zeroizing::new(<[u8; 32]>::try_from(&k[..]).ok()?))).ok_or_else(|| "Windows Hello did not open the stored key. Set it up again in the settings".into())
}

/// Removes the key from Windows and everything that depended on it.
pub fn remove() {
    if let Some(name) = read_json(FILE)["name"].as_str() {
        system::delete(name);
    }
    forget_session();
    deactivate();
    if let Some(d) = config_dir() {
        let _ = std::fs::remove_file(d.join(FILE));
    }
}

// ----- items that ask for the master password -----

/// Accounts whose items that ask for the master password also accept Windows Hello.
pub fn item_accounts() -> Vec<String> {
    read_json(FILE)["items"].as_array().into_iter().flatten().filter_map(|k| k.as_str().map(String::from)).collect()
}

pub fn allow_items(key: &str, on: bool) {
    let mut c = read_json(FILE);
    if !c["public"].is_string() {
        return;
    }
    let mut l = item_accounts();
    l.retain(|k| k != key);
    if on {
        l.push(key.into());
    }
    c["items"] = json!(l);
    write_json(FILE, &c);
}

// ----- the session file -----

/// Turns "also after a restart" on or off. Before turning it on: `check_restart`, then `activate`.
pub fn set_restart(on: bool) {
    let mut c = read_json(FILE);
    if c.is_object() {
        c["restart"] = json!(on);
        write_json(FILE, &c);
    }
    if !on {
        forget_session();
        deactivate();
    }
}

/// Remembers the key of the session file while accounts are open.
pub fn activate(secret: &Secret) {
    if keeps_session() {
        *session_key() = Some(session_key_of(secret));
    }
}

pub fn deactivate() {
    *session_key() = None;
}

/// The key of the session file, to be sealed together with the sessions: after unlocking with the PIN the file can then
/// be kept up to date without another prompt.
pub fn export_key() -> Value {
    session_key().as_ref().map_or(Value::Null, |k| json!(B64.encode(&k[..])))
}

pub fn import_key(v: &Value) {
    if let (true, Some(k)) = (keeps_session(), v.as_str().and_then(|t| B64.decode(t).ok()).map(Zeroizing::new)) {
        *session_key() = <[u8; 32]>::try_from(&k[..]).ok().map(Zeroizing::new);
    }
}

pub fn storable(kind: &str) -> bool {
    !NEVER_ON_DISK.contains(&kind)
}

/// Writes the session file, if it is wanted and its key is known. `accounts` are entries of `Unlocked::resume`.
pub fn write_session(accounts: impl FnOnce() -> Vec<Value>) {
    let guard = session_key();
    let (Some(key), Some(dir)) = (guard.as_ref(), config_dir()) else { return };
    let list = accounts();
    if list.is_empty() {
        return forget_session();
    }
    let plain = Zeroizing::new(json!({ "accounts": list, "since": crate::state::session_since(), "hours": crate::state::Settings::load().max_session_hours }).to_string());
    if let Ok(data) = crypto::encrypt_sym(plain.as_bytes(), &crypto::stretch_master_key(key)) {
        let _ = write_private(&dir.join(SESSION_FILE), data.as_bytes());
    }
}

pub fn load_session() -> Option<String> {
    if !is_set() || !keeps_session() {
        return None;
    }
    std::fs::read_to_string(config_dir()?.join(SESSION_FILE)).ok().filter(|t| !t.is_empty())
}

pub fn read_session(data: &str, secret: &Secret) -> Result<Zeroizing<Vec<u8>>, String> {
    crypto::decrypt_sym(data, &crypto::stretch_master_key(&session_key_of(secret))).map_err(|_| "The sealed session cannot be read".into())
}

pub fn forget_session() {
    if let Some(d) = config_dir() {
        let _ = std::fs::remove_file(d.join(SESSION_FILE));
    }
}

// ----- the operating system -----

#[cfg(windows)]
mod system {
    use windows::core::{Array, HSTRING};
    use windows::Security::Credentials::*;
    use windows::Security::Cryptography::{Core::CryptographicPublicKeyBlobType, CryptographicBuffer};
    use windows::Storage::Streams::IBuffer;

    pub const EXISTS: bool = true;

    fn failed(err: windows::core::Error) -> String {
        eprintln!("[ov] windows hello: {err}");
        "Windows Hello failed".into()
    }

    fn check(s: KeyCredentialStatus) -> Result<(), String> {
        Err(match s {
            KeyCredentialStatus::Success => return Ok(()),
            KeyCredentialStatus::UserCanceled | KeyCredentialStatus::UserPrefersPassword => "Windows Hello was cancelled",
            KeyCredentialStatus::NotFound => super::MISSING,
            KeyCredentialStatus::SecurityDeviceLocked => "Windows Hello is locked after too many attempts",
            _ => "Windows Hello failed",
        }
        .into())
    }

    fn bytes(b: &IBuffer) -> windows::core::Result<Vec<u8>> {
        let mut a = Array::<u8>::new();
        CryptographicBuffer::CopyToByteArray(b, &mut a)?;
        Ok(a.to_vec())
    }

    /// Whether the person set up Windows Hello in Windows (at least its PIN).
    pub fn ready() -> bool {
        KeyCredentialManager::IsSupportedAsync().and_then(|o| o.join()).unwrap_or(false)
    }

    pub fn protection(name: &str) -> super::Protection {
        let public = || -> windows::core::Result<Option<Vec<u8>>> {
            let r = KeyCredentialManager::OpenAsync(&HSTRING::from(name))?.join()?;
            if r.Status()? == KeyCredentialStatus::NotFound {
                return Ok(None);
            }
            bytes(&r.Credential()?.RetrievePublicKeyWithBlobType(CryptographicPublicKeyBlobType::BCryptPublicKey)?).map(Some)
        };
        match public() {
            Ok(None) => super::Protection::Missing,
            Ok(Some(k)) => crate::key_protection::of(&k),
            Err(err) => super::Protection::Unknown(format!("open {:08X}", err.code().0 as u32)),
        }
    }

    /// Whether there is an active TPM 2.0, only to explain why a key is not in one.
    pub fn has_tpm() -> bool {
        use windows_sys::Win32::System::TpmBaseServices::*;
        let mut info = TPM_DEVICE_INFO { structVersion: 1, ..Default::default() };
        // SAFETY: the system fills the structure whose size is passed along.
        let r = unsafe { Tbsi_GetDeviceInfo(std::mem::size_of::<TPM_DEVICE_INFO>() as u32, &mut info as *mut _ as *mut _) };
        r == 0 && info.tpmVersion == TPM_VERSION_20
    }

    /// The prompt of a desktop program often opens behind its window: bring it to the front as soon as it is there.
    fn with_prompt<T>(f: impl FnOnce() -> T) -> T {
        use std::sync::atomic::{AtomicBool, Ordering};
        use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, SetForegroundWindow};
        let done = std::sync::Arc::new(AtomicBool::new(false));
        let stop = done.clone();
        std::thread::spawn(move || {
            let class: Vec<u16> = "Credential Dialog Xaml Host\0".encode_utf16().collect();
            for _ in 0..50 {
                std::thread::sleep(std::time::Duration::from_millis(100));
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                // SAFETY: `class` is a terminated string that lives during the call.
                unsafe {
                    let w = FindWindowW(class.as_ptr(), std::ptr::null());
                    if !w.is_null() {
                        SetForegroundWindow(w);
                        return;
                    }
                }
            }
        });
        let r = f();
        done.store(true, Ordering::Relaxed);
        r
    }

    /// Creates a key pair and returns its public key (SubjectPublicKeyInfo).
    pub fn create(name: &str) -> Result<Vec<u8>, String> {
        if !ready() {
            return Err("Set up Windows Hello in the Windows settings first".into());
        }
        let r = with_prompt(|| KeyCredentialManager::RequestCreateAsync(&HSTRING::from(name), KeyCredentialCreationOption::FailIfExists)?.join()).map_err(failed)?;
        check(r.Status().map_err(failed)?)?;
        let key = r.Credential().and_then(|c| c.RetrievePublicKeyWithBlobType(CryptographicPublicKeyBlobType::X509SubjectPublicKeyInfo)).map_err(failed)?;
        bytes(&key).map_err(failed)
    }

    pub fn sign(name: &str, data: &[u8]) -> Result<Vec<u8>, String> {
        let r = KeyCredentialManager::OpenAsync(&HSTRING::from(name)).and_then(|o| o.join()).map_err(failed)?;
        check(r.Status().map_err(failed)?)?;
        let key = r.Credential().map_err(failed)?;
        let data = CryptographicBuffer::CreateFromByteArray(data).map_err(failed)?;
        let r = with_prompt(|| key.RequestSignAsync(&data)?.join()).map_err(failed)?;
        check(r.Status().map_err(failed)?)?;
        r.Result().and_then(|b| bytes(&b)).map_err(failed)
    }

    pub fn delete(name: &str) {
        let _ = KeyCredentialManager::DeleteAsync(&HSTRING::from(name)).and_then(|o| o.join());
    }
}

/// Development builds on other systems: a stand-in to test everything around the prompt. `OV_DEV_HELLO` names a folder
/// for its keys; a file `answer` in it with `cancel` or `locked` changes what the "person" does,
/// a file `protection` with `software` or `unknown` where the key is.
#[cfg(all(not(windows), debug_assertions))]
mod system {
    use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
    use sha2::{Digest, Sha256};

    pub const EXISTS: bool = true;

    fn dir() -> Option<std::path::PathBuf> {
        std::env::var_os("OV_DEV_HELLO").map(Into::into)
    }

    fn answer() -> Result<std::path::PathBuf, String> {
        let d = dir().ok_or("Set up Windows Hello in the Windows settings first")?;
        match std::fs::read_to_string(d.join("answer")).unwrap_or_default().trim() {
            "cancel" => Err("Windows Hello was cancelled".into()),
            "locked" => Err("Windows Hello is locked after too many attempts".into()),
            _ => Ok(d),
        }
    }

    pub fn ready() -> bool {
        dir().is_some()
    }

    pub fn has_tpm() -> bool {
        dir().map_or(false, |d| !d.join("no-tpm").exists())
    }

    pub fn protection(name: &str) -> super::Protection {
        if !dir().map_or(false, |d| d.join(name).exists()) {
            return super::Protection::Missing;
        }
        match dir().and_then(|d| std::fs::read_to_string(d.join("protection")).ok()).unwrap_or_default().trim() {
            "software" => super::Protection::Software,
            "unknown" => super::Protection::Unknown("stand-in".into()),
            _ if has_tpm() => super::Protection::Tpm,
            _ => super::Protection::Software,
        }
    }

    pub fn create(name: &str) -> Result<Vec<u8>, String> {
        let d = answer()?;
        let key = rsa::PrivateKey::new(&mut rand::rng(), 1024).map_err(|e| e.to_string())?;
        std::fs::write(d.join(name), key.to_pkcs8_der().map_err(|e| e.to_string())?.as_bytes()).map_err(|e| e.to_string())?;
        Ok(key.to_public_key().to_public_key_der().map_err(|e| e.to_string())?.into_vec())
    }

    pub fn sign(name: &str, data: &[u8]) -> Result<Vec<u8>, String> {
        let der = std::fs::read(answer()?.join(name)).map_err(|_| super::MISSING)?;
        let key = rsa::PrivateKey::from_pkcs8_der(&der).map_err(|e| e.to_string())?;
        key.sign(rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), &Sha256::digest(data)).map_err(|e| e.to_string())
    }

    pub fn delete(name: &str) {
        if let Some(d) = dir() {
            let _ = std::fs::remove_file(d.join(name));
        }
    }
}

#[cfg(all(not(windows), not(debug_assertions)))]
mod system {
    pub const EXISTS: bool = false;
    const NONE: &str = "Windows Hello exists only on Windows";

    pub fn ready() -> bool {
        false
    }
    pub fn has_tpm() -> bool {
        false
    }
    pub fn protection(_: &str) -> super::Protection {
        super::Protection::Unknown(NONE.into())
    }
    pub fn create(_: &str) -> Result<Vec<u8>, String> {
        Err(NONE.into())
    }
    pub fn sign(_: &str, _: &[u8]) -> Result<Vec<u8>, String> {
        Err(NONE.into())
    }
    pub fn delete(_: &str) {}
}

#[cfg(all(test, not(windows)))]
pub(crate) mod tests {
    use super::*;
    use crate::items::tests::{bitwarden, config, kdbx};
    use crate::state::*;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    /// A folder for the stand-in and an empty configuration.
    fn fresh() -> PathBuf {
        let d = std::env::temp_dir().join(format!("ov-hello-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::env::set_var("OV_DEV_HELLO", &d);
        remove();
        let _ = set_pin("");
        d
    }

    fn shared(l: Vec<Unlocked>) -> SharedVault {
        Arc::new(Mutex::new(Vault::Open(l)))
    }

    fn kinds(v: &SharedVault) -> Vec<String> {
        match &*v.lock().unwrap() {
            Vault::Open(l) => l.iter().map(|u| u.kind.clone()).collect(),
            _ => vec![],
        }
    }

    fn sealed(v: &SharedVault) -> (bool, bool) {
        match &*v.lock().unwrap() {
            Vault::Locked(Some(s)) => (s.by_pin(), s.by_hello()),
            _ => (false, false),
        }
    }

    /// What starting the app again does.
    fn restarted() -> SharedVault {
        deactivate();
        Arc::new(Mutex::new(Vault::Locked(Sealed::from_disk())))
    }

    fn turn_on_restart(v: &SharedVault) {
        let secret = open_secret().unwrap();
        check_restart().unwrap();
        set_restart(true);
        activate(&secret);
        store_session(&v.lock().unwrap());
    }

    #[test]
    fn opens_after_locking_and_only_with_the_prompt() {
        let _g = config();
        let d = fresh();
        let v = shared(vec![kdbx("hello")]);
        setup().unwrap();
        assert!(setup().is_err(), "a second setup must not replace the key");
        lock_all(&mut v.lock().unwrap(), false);
        assert_eq!(sealed(&v), (false, true));
        std::fs::write(d.join("answer"), "cancel").unwrap();
        assert_eq!(unlock_hello(&v).unwrap_err(), "Windows Hello was cancelled");
        assert_eq!(sealed(&v), (false, true), "cancelling loses nothing");
        std::fs::remove_file(d.join("answer")).unwrap();
        assert_eq!(unlock_hello(&v), Ok(0));
        assert_eq!(kinds(&v), ["kdbx"]);
        // nothing is kept for after a restart unless that was chosen
        lock_all(&mut v.lock().unwrap(), false);
        assert!(!config_dir().unwrap().join(SESSION_FILE).exists());
        assert_eq!(sealed(&restarted()), (false, false));
        // locking with "forget" leaves nothing to open
        assert_eq!(unlock_hello(&v), Ok(0));
        lock_all(&mut v.lock().unwrap(), true);
        assert!(unlock_hello(&v).is_err());
        remove();
    }

    #[test]
    fn another_key_or_changed_file_opens_nothing() {
        let _g = config();
        let d = fresh();
        setup().unwrap();
        let v = shared(vec![kdbx("hello2")]);
        lock_all(&mut v.lock().unwrap(), false);
        let good = read_json(FILE);
        let mut bad = good.clone();
        bad["challenge"] = json!(B64.encode([7u8; 32]));
        write_json(FILE, &bad);
        assert!(unlock_hello(&v).is_err());
        write_json(FILE, &good);
        // Windows Hello was reset: the key is gone
        let name = d.join(good["name"].as_str().unwrap());
        let key = std::fs::read(&name).unwrap();
        std::fs::remove_file(&name).unwrap();
        assert!(unlock_hello(&v).unwrap_err().contains("no longer has the key"));
        std::fs::write(&name, key).unwrap();
        assert_eq!(unlock_hello(&v), Ok(0));
        remove();
        assert!(!name.exists(), "removing deletes the key in Windows");
    }

    #[test]
    fn restart_keeps_accounts_without_master_passwords() {
        let _g = config();
        let d = fresh();
        setup().unwrap();
        let v = shared(vec![bitwarden(), kdbx("hello3")]);
        for (kept_in, tells) in [("software", "software only"), ("unknown", "does not say")] {
            std::fs::write(d.join("protection"), kept_in).unwrap();
            assert!(check_restart().unwrap_err().contains(tells));
            assert_eq!(status()["protection"], kept_in);
        }
        std::fs::remove_file(d.join("protection")).unwrap();
        assert_eq!(status()["protection"], "tpm");
        turn_on_restart(&v);
        let file = config_dir().unwrap().join(SESSION_FILE);
        assert!(file.exists());
        lock_all(&mut v.lock().unwrap(), false);
        assert!(session_key().is_none(), "the key of the file does not stay in memory while locked");
        // in this run everything opens again, after a restart only what holds no master password
        assert_eq!(unlock_hello(&v), Ok(0));
        assert_eq!(kinds(&v), ["bitwarden", "kdbx"]);
        lock_all(&mut v.lock().unwrap(), false);
        let v = restarted();
        assert_eq!(sealed(&v), (false, true));
        assert_eq!(unlock_hello(&v), Ok(0));
        assert_eq!(kinds(&v), ["bitwarden"]);
        // a changed file is refused
        let good = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, good.replacen('A', "B", 1)).unwrap();
        assert!(unlock_hello(&restarted()).is_err());
        std::fs::write(&file, good).unwrap();
        // "use the master password" and turning the choice off delete the file
        lock_all(&mut v.lock().unwrap(), true);
        assert!(!file.exists());
        let v = shared(vec![bitwarden()]);
        turn_on_restart(&v);
        set_restart(false);
        assert!(!file.exists() && !needs_activation());
        remove();
    }

    /// Set up by an earlier version, or before Windows Hello moved out of the TPM.
    #[test]
    fn software_key_ends_an_earlier_choice() {
        let _g = config();
        let d = fresh();
        setup().unwrap();
        let v = shared(vec![bitwarden()]);
        turn_on_restart(&v);
        let file = config_dir().unwrap().join(SESSION_FILE);
        std::fs::write(d.join("protection"), "unknown").unwrap();
        assert!(!drop_unsafe_session(&v) && file.exists(), "a passing error deletes nothing");
        std::fs::write(d.join("protection"), "software").unwrap();
        let locked = restarted();
        assert_eq!(sealed(&locked), (false, true));
        assert!(drop_unsafe_session(&locked));
        assert_eq!(sealed(&locked), (false, false));
        assert!(!file.exists() && !keeps_session() && is_set(), "unlocking after a lock stays set up");
        assert!(!drop_unsafe_session(&v));
        remove();
    }

    /// Windows Hello was reset in Windows: the settings must tell, and setting up again must work from there.
    #[test]
    fn lost_key_is_told_and_replaced() {
        let _g = config();
        let d = fresh();
        setup().unwrap();
        assert!(!lost_key());
        allow_items("bw1", true);
        let v = shared(vec![bitwarden()]);
        turn_on_restart(&v);
        std::fs::remove_file(d.join(read_json(FILE)["name"].as_str().unwrap())).unwrap();
        assert!(lost_key());
        assert_eq!((status()["protection"].as_str(), status()["set"].as_bool()), (Some("missing"), Some(true)));
        assert_eq!(check_restart().unwrap_err(), open_secret().unwrap_err());
        renew_lost_hello(&v);
        assert!(!is_set() && !keeps_session() && !config_dir().unwrap().join(SESSION_FILE).exists());
        setup().unwrap();
        assert_eq!(status()["protection"], "tpm");
        assert!(item_accounts().is_empty(), "chosen again, with the master password");
        renew_lost_hello(&v);
        assert!(is_set(), "a key that is there stays");
        remove();
    }

    /// Sets the beginning of the running session back by `secs`, as if that much time had passed.
    fn age_session(secs: u64) {
        assert!(continue_session(Some(session_since() - secs), 0));
    }

    #[test]
    fn the_longest_session_also_ends_after_a_restart_or_with_the_pin() {
        let _g = config();
        fresh();
        Settings { max_session_hours: 4, ..Settings::load() }.store().unwrap();
        setup().unwrap();
        set_pin("1234").unwrap();
        let v = shared(vec![bitwarden()]);
        assert!(!session_over(&v.lock().unwrap(), 4));
        turn_on_restart(&v);
        age_session(3 * 3600);
        lock_all(&mut v.lock().unwrap(), false);
        // three hours: goes on, and the PIN does not start a new session
        unlock_pin(&v, "1234").unwrap();
        assert!(!session_over(&v.lock().unwrap(), 4) && session_over(&v.lock().unwrap(), 3) && !session_over(&v.lock().unwrap(), 0));
        // the file for after a restart carries the beginning as well
        let v = restarted();
        unlock_hello(&v).unwrap();
        assert!(session_over(&v.lock().unwrap(), 3));
        age_session(3600);
        lock_all(&mut v.lock().unwrap(), false);
        let v = restarted();
        assert!(unlock_hello(&v).unwrap_err().contains("longest session"));
        assert!(kinds(&v).is_empty() && sealed(&v) == (false, false), "everything is thrown away");
        assert!(Sealed::from_disk().is_none(), "also the file");
        Settings { max_session_hours: 0, ..Settings::load() }.store().unwrap();
        remove();
        let _ = set_pin("");
    }

    /// Another program replaces the public key: the session file must not become readable for it.
    #[test]
    fn foreign_public_key_does_not_reach_the_session_file() {
        let _g = config();
        fresh();
        setup().unwrap();
        let v = shared(vec![bitwarden()]);
        turn_on_restart(&v);
        let foreign = crypto_box::SecretKey::from([9u8; 32]);
        let mut c = read_json(FILE);
        c["public"] = json!(B64.encode(foreign.public_key().as_bytes()));
        write_json(FILE, &c);
        lock_all(&mut v.lock().unwrap(), false);
        let data = std::fs::read_to_string(config_dir().unwrap().join(SESSION_FILE)).unwrap();
        assert!(read_session(&data, &Zeroizing::new(foreign.to_bytes())).is_err());
        assert!(read_session(&data, &open_secret().unwrap()).is_ok());
        // after signing in with the master password nothing is written until Windows Hello confirmed once
        forget_session();
        let v = shared(vec![]);
        assert!(needs_activation());
        add_account(&v, bitwarden());
        assert!(!config_dir().unwrap().join(SESSION_FILE).exists());
        remove();
    }

    #[test]
    fn pin_and_hello_side_by_side() {
        let _g = config();
        fresh();
        setup().unwrap();
        set_pin("1234").unwrap();
        let v = shared(vec![bitwarden()]);
        turn_on_restart(&v);
        lock_all(&mut v.lock().unwrap(), false);
        assert_eq!(sealed(&v), (true, true));
        assert_eq!(unlock_pin(&v, "1234"), Ok(0));
        assert!(!needs_activation(), "the PIN also brings back the key of the session file");
        lock_all(&mut v.lock().unwrap(), false);
        for _ in 0..PIN_TRIES {
            assert!(unlock_pin(&v, "0000").is_err());
        }
        assert_eq!(sealed(&v), (false, true), "wrong PINs do not use up Windows Hello");
        assert_eq!(unlock_hello(&v), Ok(0));
        lock_all(&mut v.lock().unwrap(), false);
        remove_hello(&v);
        assert_eq!(sealed(&v), (true, false));
        set_pin("").unwrap();
    }
}
