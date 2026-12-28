//! Asks a security key (FIDO2/U2F) for a signature. Windows lets only its own dialog talk to security keys; elsewhere
//! Firefox's library talks to keys on USB. The origin in the signed data comes from the account's server address.

use omnivault_bitwarden::signin::{KeyAnswer, KeyRequest};
use omnivault_bitwarden::Error;

fn failed(m: impl Into<String>) -> Error {
    Error::SignIn(m.into())
}

#[cfg(windows)]
pub fn sign(app: &tauri::AppHandle, r: &KeyRequest, stopped: &(dyn Fn() -> bool + Sync)) -> Result<KeyAnswer, Error> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tauri::Manager;
    use windows::core::{BOOL, HSTRING, PCWSTR};
    use windows::Win32::Networking::WindowsWebServices::*;

    let hwnd = app.get_webview_window("main").and_then(|w| w.hwnd().ok()).ok_or_else(|| failed("no window"))?;
    let mut client_data = r.client_data.clone();
    let data = WEBAUTHN_CLIENT_DATA { dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION, cbClientDataJSON: client_data.len() as u32, pbClientDataJSON: client_data.as_mut_ptr(), pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256 };
    let mut ids = r.allowed.clone();
    let mut list: Vec<WEBAUTHN_CREDENTIAL> = ids.iter_mut().map(|id| WEBAUTHN_CREDENTIAL { dwVersion: WEBAUTHN_CREDENTIAL_CURRENT_VERSION, cbId: id.len() as u32, pbId: id.as_mut_ptr(), pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY }).collect();
    let (rp_id, app_id) = (HSTRING::from(&r.rp_id), r.app_id.as_ref().map(HSTRING::from));
    let mut app_id_used = BOOL(0);
    // SAFETY: plain call without arguments
    let cancel = unsafe { WebAuthNGetCancellationId() }.ok();
    let mut cancel_id = cancel.unwrap_or_default();
    let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
        dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_3, // app id and cancellation; since the first release
        dwTimeoutMilliseconds: r.timeout.as_millis() as u32,
        CredentialList: WEBAUTHN_CREDENTIALS { cCredentials: list.len() as u32, pCredentials: list.as_mut_ptr() },
        dwUserVerificationRequirement: match r.verification.as_str() {
            "required" => WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            "preferred" => WEBAUTHN_USER_VERIFICATION_REQUIREMENT_PREFERRED,
            _ => WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED,
        },
        pwszU2fAppId: app_id.as_ref().map_or(PCWSTR::null(), |a| PCWSTR(a.as_ptr())),
        pbU2fAppId: if app_id.is_some() { &mut app_id_used } else { std::ptr::null_mut() },
        pCancellationId: if cancel.is_some() { &mut cancel_id } else { std::ptr::null_mut() },
        ..Default::default()
    };
    let done = AtomicBool::new(false);
    let result = std::thread::scope(|s| {
        s.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                if let (true, Some(id)) = (stopped(), cancel) {
                    // SAFETY: the id outlives the call
                    let _ = unsafe { WebAuthNCancelCurrentOperation(&id) };
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        });
        // SAFETY: everything the structures point to lives until the end of this function
        let r = unsafe { WebAuthNAuthenticatorGetAssertion(hwnd, &rp_id, &data, Some(&options)) };
        done.store(true, Ordering::Relaxed);
        r
    });
    let a = match result {
        Ok(a) if !a.is_null() => a,
        Err(_) if stopped() => return Err(Error::Cancelled),
        Err(e) if e.code().0 as u32 == 0x8009_0036 => return Err(Error::Cancelled), // NTE_USER_CANCELLED
        Err(e) => return Err(failed(format!("The security key did not answer: {}", e.message()))),
        Ok(_) => return Err(failed("The security key did not answer")),
    };
    // SAFETY: Windows filled the structure; the bytes are copied before it is freed
    unsafe {
        let copy = |p: *const u8, n: u32| if p.is_null() || n == 0 { Vec::new() } else { std::slice::from_raw_parts(p, n as usize).to_vec() };
        let x = &*a;
        let answer = KeyAnswer {
            credential_id: copy(x.Credential.pbId, x.Credential.cbId),
            authenticator_data: copy(x.pbAuthenticatorData, x.cbAuthenticatorData),
            signature: copy(x.pbSignature, x.cbSignature),
            user_handle: Some(copy(x.pbUserId, x.cbUserId)).filter(|u| !u.is_empty()),
            app_id_used: app_id_used.as_bool(),
        };
        WebAuthNFreeAssertion(a);
        Ok(answer)
    }
}

#[cfg(not(windows))]
pub fn sign(_app: &tauri::AppHandle, r: &KeyRequest, stopped: &(dyn Fn() -> bool + Sync)) -> Result<KeyAnswer, Error> {
    use authenticator::authenticatorservice::{AuthenticatorService, SignArgs};
    use authenticator::ctap2::server::{AuthenticationExtensionsClientInputs, PublicKeyCredentialDescriptor, UserVerificationRequirement};
    use authenticator::statecallback::StateCallback;
    use authenticator::{StatusPinUv, StatusUpdate};
    use sha2::{Digest, Sha256};
    use std::sync::mpsc::channel;
    use std::time::{Duration, Instant};

    let broken = |e: &dyn std::fmt::Display| failed(format!("The security key did not answer: {e}"));
    let mut service = AuthenticatorService::new().map_err(|e| broken(&e))?;
    service.add_u2f_usb_hid_platform_transports();
    let args = SignArgs {
        client_data_hash: Sha256::digest(&r.client_data).into(),
        origin: r.origin.clone(),
        relying_party_id: r.rp_id.clone(),
        allow_list: r.allowed.iter().map(|id| PublicKeyCredentialDescriptor { id: id.clone(), transports: vec![] }).collect(),
        user_verification_req: match r.verification.as_str() {
            "required" => UserVerificationRequirement::Required,
            "preferred" => UserVerificationRequirement::Preferred,
            _ => UserVerificationRequirement::Discouraged,
        },
        user_presence_req: true,
        extensions: AuthenticationExtensionsClientInputs { app_id: r.app_id.clone(), ..Default::default() },
        pin: None,
        use_ctap1_fallback: false,
    };
    let (status_tx, status) = channel();
    let (tx, rx) = channel();
    let callback = StateCallback::new(Box::new(move |result| {
        let _ = tx.send(result);
    }));
    service.sign(r.timeout.as_millis() as u64, args, status_tx, callback).map_err(|e| broken(&e))?;
    let end = Instant::now() + r.timeout + Duration::from_secs(2);
    let result = loop {
        if let Ok(result) = rx.recv_timeout(Duration::from_millis(100)) {
            break result.map_err(|e| broken(&e));
        }
        let pin = status.try_iter().any(|u| matches!(u, StatusUpdate::PinUvError(StatusPinUv::PinRequired(_) | StatusPinUv::InvalidPin(..))));
        let stop = if pin {
            failed("This security key wants a PIN, which works only under Windows so far. Sign in with the API key instead.")
        } else if stopped() {
            Error::Cancelled
        } else if Instant::now() > end {
            failed("No security key answered. Please try again.")
        } else {
            continue;
        };
        let _ = service.cancel();
        break Err(stop);
    };
    let a = result?;
    let only = if let [id] = r.allowed.as_slice() { Some(id.clone()) } else { None };
    Ok(KeyAnswer {
        // a key may leave the id out when only one was allowed
        credential_id: a.assertion.credentials.map(|c| c.id).or(only).ok_or_else(|| failed("The security key did not answer"))?,
        authenticator_data: a.assertion.auth_data.to_vec(),
        signature: a.assertion.signature,
        user_handle: a.assertion.user.map(|u| u.id).filter(|u| !u.is_empty()),
        app_id_used: a.extensions.app_id.unwrap_or(false),
    })
}
