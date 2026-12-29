//! Finds out where Windows keeps a Windows Hello key: in the TPM or in files that only software protects.
//!
//! A computer can have an active TPM and still keep the key in files: Windows Hello goes on as it was first set up. Only
//! the key itself tells. Its storage provider has the property `NgcKeyImplType` for that, which Microsoft does not
//! document but `certutil -csp "Microsoft Passport Key Storage Provider" -key -v` shows. Whatever cannot be read
//! clearly is reported as unknown and never as "in the TPM". Nothing here shows a prompt or changes a key.

use windows_sys::core::w;
use windows_sys::Win32::Security::Cryptography::*;

use crate::hello::Protection;

/// Closes provider and key handles, also after an error.
struct Handle(usize);

impl Drop for Handle {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: the handle was opened here and is closed once.
            unsafe { NCryptFreeObject(self.0) };
        }
    }
}

/// Memory that the provider allocated.
struct Buffer(*mut core::ffi::c_void);

impl Drop for Buffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by NCryptEnumKeys and freed once.
            unsafe { NCryptFreeBuffer(self.0) };
        }
    }
}

const NO_MORE_ITEMS: i32 = 0x8009002Au32 as i32;

/// Looks for the key by its public half, because the names of Windows Hello keys are not documented either.
/// `public` is a BCRYPT_RSAPUBLIC_BLOB.
pub fn of(public: &[u8]) -> Protection {
    let unknown = |step: &str, code: i32| Protection::Unknown(format!("{step} {:08X}", code as u32));
    let Some(wanted) = modulus(public) else { return unknown("public", 0) };
    let mut provider = Handle(0);
    // SAFETY: all pointers refer to locals that live during the calls; sizes are passed along.
    unsafe {
        let r = NCryptOpenStorageProvider(&mut provider.0, w!("Microsoft Passport Key Storage Provider"), 0);
        if r != 0 {
            return unknown("provider", r);
        }
        let mut state = Buffer(std::ptr::null_mut());
        let mut last = 0;
        for _ in 0..10_000 {
            let mut name: *mut NCryptKeyName = std::ptr::null_mut();
            let r = NCryptEnumKeys(provider.0, std::ptr::null(), &mut name, &mut state.0, NCRYPT_SILENT_FLAG);
            if r != 0 {
                return if r == NO_MORE_ITEMS { unknown("no such key", last) } else { unknown("list", r) };
            }
            let owner = Buffer(name.cast());
            let mut key = Handle(0);
            let r = NCryptOpenKey(provider.0, &mut key.0, (*name).pszName, (*name).dwLegacyKeySpec, NCRYPT_SILENT_FLAG);
            drop(owner);
            if r != 0 {
                last = r;
                continue;
            }
            let (mut blob, mut len) = ([0u8; 2048], 0u32);
            let r = NCryptExportKey(key.0, 0, BCRYPT_RSAPUBLIC_BLOB, std::ptr::null(), blob.as_mut_ptr(), blob.len() as u32, &mut len, NCRYPT_SILENT_FLAG);
            if r != 0 {
                last = r;
                continue;
            }
            if modulus(&blob[..(len as usize).min(blob.len())]) != Some(wanted) {
                continue;
            }
            let (mut kind, mut len) = ([0u8; 4], 0u32);
            let r = NCryptGetProperty(key.0, w!("NgcKeyImplType"), kind.as_mut_ptr(), 4, &mut len, NCRYPT_SILENT_FLAG);
            if r != 0 || len != 4 {
                return unknown("property", r);
            }
            return from_flags(u32::from_le_bytes(kind));
        }
    }
    unknown("list", 0)
}

fn from_flags(flags: u32) -> Protection {
    match (flags & NCRYPT_IMPL_HARDWARE_FLAG != 0, flags & NCRYPT_IMPL_SOFTWARE_FLAG != 0) {
        (true, false) => Protection::Tpm,
        (false, true) => Protection::Software,
        _ => Protection::Unknown(format!("type {flags:08X}")),
    }
}

/// The modulus in a BCRYPT_RSAPUBLIC_BLOB: six numbers (magic, bits, length of exponent and modulus, two unused), then
/// exponent and modulus.
fn modulus(blob: &[u8]) -> Option<&[u8]> {
    let n = |i: usize| Some(u32::from_le_bytes(blob.get(i * 4..i * 4 + 4)?.try_into().ok()?) as usize);
    if n(0)? as u32 != BCRYPT_RSAPUBLIC_MAGIC || n(2)? > 512 || n(3)? > 2048 || n(3)? < 128 {
        return None;
    }
    blob.get(24 + n(2)?..24 + n(2)? + n(3)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob(fill: u8) -> Vec<u8> {
        let mut b: Vec<u8> = [BCRYPT_RSAPUBLIC_MAGIC, 2048, 3, 256, 0, 0].iter().flat_map(|n: &u32| n.to_le_bytes()).collect();
        b.extend([1, 0, 1]);
        b.extend([fill; 256]);
        b
    }

    #[test]
    fn flags_and_blobs() {
        assert_eq!(from_flags(1), Protection::Tpm);
        assert_eq!(from_flags(17), Protection::Tpm);
        assert_eq!(from_flags(2), Protection::Software);
        for odd in [0, 3, 8] {
            assert!(matches!(from_flags(odd), Protection::Unknown(_)));
        }
        assert_eq!(modulus(&blob(7)), Some(&[7u8; 256][..]));
        assert_eq!(modulus(&blob(7)[..200]), None);
        assert_eq!(modulus(b"short"), None);
    }

    /// The real provider, without a matching key: the answer must be "unknown", not a guess, and no prompt may appear.
    #[test]
    fn a_missing_key_is_unknown() {
        let p = of(&blob(7));
        println!("{p:?}");
        assert!(matches!(p, Protection::Unknown(_)));
    }
}
