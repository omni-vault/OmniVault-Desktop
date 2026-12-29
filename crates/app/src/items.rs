//! Commands of the window for items, folders and attachments. Secrets stay in the core except where a command exists
//! to show or edit them. Commands are `async` so that a slow disk or server never blocks the window.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use omnivault_bitwarden as bw;
use omnivault_providers::{self as providers, Summary};
use serde_json::{json, Value};
use tauri::State;
use zeroize::Zeroizing;

use crate::protected::{self, Holder};
use crate::signin;
use crate::state::*;

pub type Shared<'a> = State<'a, SharedVault>;
pub type Act<'a> = State<'a, Activity>;
pub type Set<'a> = State<'a, Mutex<Settings>>;

/// Runs a closure on a worker thread.
pub async fn work<T: Send + 'static>(f: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(e)?
}

/// Runs a change of one account under the vault lock on a worker thread.
pub async fn with<T: Send + 'static>(vault: Shared<'_>, target: Target, f: impl FnOnce(&mut Unlocked) -> Result<T, String> + Send + 'static) -> Result<T, String> {
    let shared = vault.inner().clone();
    work(move || f(unlocked(&mut shared.lock().unwrap(), &target)?)).await
}

// ----- listing -----

fn summary_json(u: &Unlocked, s: &Summary) -> Value {
    json!({
        "id": u.public_id(s), "type": s.kind, "title": s.title, "subtitle": s.subtitle, "folderId": u.public_folder(s), "favorite": u.is_favorite(s),
        "password": s.has_password, "totp": s.has_totp, "attachments": s.has_attachments, "reprompt": s.reprompt,
        "organization": s.organization, "uri": s.uris.first(), "account": u.key,
    })
}

fn locked_json(vault: &Vault) -> Value {
    json!({ "locked": true, "pin": matches!(vault, Vault::Locked(Some(s)) if s.by_pin()), "hello": matches!(vault, Vault::Locked(Some(s)) if s.by_hello()), "total": 0, "items": [] })
}

pub fn list_json(vault: &Vault, query: &str, view: &str, account: Option<&str>, limit: usize) -> Option<Value> {
    match vault {
        Vault::Locked(_) => None,
        Vault::Demo(items) => {
            let q = query.to_lowercase();
            let hits: Vec<Value> = items
                .iter()
                .enumerate()
                .filter(|(_, i)| q.is_empty() || i.title.to_lowercase().contains(&q) || i.user.to_lowercase().contains(&q))
                .map(|(n, i)| json!({ "id": format!("demo-{n}"), "type": 1, "title": i.title, "subtitle": i.user, "password": true, "totp": false }))
                .collect();
            Some(json!({ "locked": false, "total": hits.len(), "items": hits.iter().take(limit).collect::<Vec<_>>(), "counts": {}, "folders": [], "online": false, "accounts": [] }))
        }
        Vault::Open(list) => {
            let q = query.trim().to_lowercase();
            let trash = view == "trash";
            // the selected account narrows everything: items, counts and folders
            let shown: Vec<&Unlocked> = list.iter().filter(|u| account.map_or(true, |a| u.key == a)).collect();
            let mut hits: Vec<(&Unlocked, &Summary, bool)> = Vec::new();
            let (mut live_n, mut fav_n, mut trash_n, mut nofolder) = (0usize, 0usize, 0usize, 0usize);
            let mut by_type = [0usize; 6];
            let mut folders: Vec<(String, Value)> = Vec::new();
            for u in &shown {
                let names = u.folders();
                let mut per_folder = vec![0usize; names.len()];
                let index: std::collections::HashMap<&str, usize> = names.iter().enumerate().map(|(n, f)| (f.0.as_str(), n)).collect();
                let account_hit = !q.is_empty() && list.len() > 1 && u.label.to_lowercase().contains(&q);
                for s in u.summaries() {
                    let fav = u.is_favorite(s);
                    let folder = u.public_folder(s);
                    let fi = folder.as_deref().and_then(|f| index.get(f)).copied();
                    if s.deleted {
                        trash_n += 1;
                    } else {
                        live_n += 1;
                        fav_n += fav as usize;
                        by_type[(s.kind as usize).min(5)] += 1;
                        match fi {
                            Some(n) => per_folder[n] += 1,
                            None => nofolder += 1,
                        }
                    }
                    let keep = s.deleted == trash
                        && match view {
                            "favorites" => fav,
                            "nofolder" => fi.is_none(),
                            v if v.starts_with("type:") => v[5..].parse::<u64>().map_or(false, |k| s.kind == k),
                            v if v.starts_with("folder:") => folder.as_deref() == Some(&v[7..]),
                            _ => true,
                        };
                    let hit = |t: &str| t.to_lowercase().contains(&q);
                    if keep && (q.is_empty() || account_hit || hit(&s.title) || hit(&s.subtitle) || s.uris.iter().any(|x| hit(x)) || fi.map_or(false, |n| hit(&names[n].1))) {
                        hits.push((u, s, fav));
                    }
                }
                folders.extend(names.iter().zip(per_folder).map(|((id, name), n)| (name.to_lowercase(), json!({ "id": id, "name": name, "account": u.key, "count": n }))));
            }
            hits.sort_by_cached_key(|(_, s, fav)| (!fav, s.title.to_lowercase()));
            folders.sort_by(|a, b| a.0.cmp(&b.0));
            let colors = account_colors();
            let accounts: Vec<Value> = list.iter().map(|u| json!({
                "key": u.key, "kind": u.kind, "email": u.label, "server": u.server, "online": u.is_online(), "caps": u.caps().json(), "color": colors.get(&u.key),
                "count": u.summaries().filter(|s| !s.deleted).count(), "syncedSecs": u.synced.elapsed().as_secs(),
            })).collect();
            Some(json!({
                "locked": false, "total": hits.len(), "online": !shown.is_empty() && shown.iter().any(|u| u.caps().write),
                "items": hits.iter().take(limit).map(|(u, s, _)| summary_json(u, s)).collect::<Vec<_>>(),
                "counts": {
                    "all": live_n, "favorites": fav_n, "trash": trash_n, "nofolder": nofolder,
                    "type1": by_type[1], "type2": by_type[2], "type3": by_type[3], "type4": by_type[4], "type5": by_type[5],
                },
                "folders": folders.into_iter().map(|f| f.1).collect::<Vec<_>>(), "accounts": accounts,
            }))
        }
    }
}

/// For the measurements over the local socket (demo vault only, see `refused` in `main`): titles and user names.
pub fn ipc_list(vault: &Vault, query: &str, limit: usize) -> Option<Value> {
    let out = list_json(vault, query, "all", None, limit)?;
    // the relay gets the minimum: no flags, no folders
    let items: Vec<Value> = out["items"].as_array().into_iter().flatten().map(|i| json!({ "title": i["title"], "user": i["subtitle"] })).collect();
    Some(json!({ "locked": false, "total": out["total"], "items": items }))
}

#[tauri::command(async)]
pub fn list_items(query: String, view: Option<String>, account: Option<String>, limit: Option<usize>, vault: Shared<'_>, activity: Act<'_>) -> Value {
    activity.touch();
    let g = vault.lock().unwrap();
    list_json(&g, &query, view.as_deref().unwrap_or("all"), account.as_deref(), limit.unwrap_or(500)).unwrap_or_else(|| locked_json(&g))
}

// ----- sign-in -----

/// Accounts signed in before (nothing secret), with whether each one is unlocked now.
#[tauri::command(async)]
pub fn saved_accounts(vault: Shared<'_>) -> Value {
    let open: Vec<String> = match &*vault.lock().unwrap() {
        Vault::Open(l) => l.iter().map(|u| u.key.clone()).collect(),
        _ => Vec::new(),
    };
    Value::Array(saved_accounts_list().into_iter().map(|mut a| {
        a["unlocked"] = json!(a["key"].as_str().map_or(false, |k| open.iter().any(|o| o == k)));
        if a["kind"].is_null() {
            a["kind"] = json!("bitwarden");
        }
        a
    }).collect())
}

/// Makes sure that a saved Bitwarden account still has the address the user confirmed, before anything is sent there. The
/// offline copy is opened for that, if the settings are not verified yet; it is returned, so that it is opened only once.
fn confirm_address(key: &str, server: &str, email: &str, password: &str, copy: Option<&bw::cache::Snapshot>) -> Result<Option<bw::Vault>, String> {
    let mut local = None;
    if !(protected::writable() && protected::address_known(key, server)) {
        local = copy.and_then(|c| c.unlock(password).ok()); // only the server knows a password that was just changed
        if let Some(v) = &local {
            protected::opened(&[Holder::bitwarden(key, v.user_key())]);
        }
    }
    protected::check_address(key, server, email)?;
    Ok(local)
}

/// Signs in to a Bitwarden or Vaultwarden server and decrypts the vault. The master password arrives from the UI, is
/// wiped after use, and errors are short messages without secrets. Runs on a worker thread because key derivation
/// takes a while. A second factor is requested with `{"status":"twofactor"}`; the UI then calls again with `provider`
/// (0 app, 1 e-mail, 3 YubiKey) and `token`; Duo (2, 6) and a security key (7) need no token, they are asked here. `{"status":"newdevice"}` asks for the code of the "new device" e-mail,
/// sent back with `provider` 99. With `client_id` and `client_secret` the personal API key is used,
/// with `sso` (the organization's identifier) the organization's sign-in in the browser, where `browser_text` is shown
/// at the end. For a `saved` account the server gets nothing before the address is known to be the right one: the offline
/// copy is unlocked first, because the account's key opens the protected settings with the address.
#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn unlock(server: String, email: String, password: String, provider: Option<u8>, token: Option<String>, client_id: Option<String>, client_secret: Option<String>, sso: Option<String>, browser_text: Option<String>, saved: Option<bool>, app: tauri::AppHandle, vault: Shared<'_>, activity: Act<'_>, settings: Set<'_>) -> Result<Value, String> {
    activity.touch();
    let password = Zeroizing::new(password);
    let shared = vault.inner().clone();
    let secret = Zeroizing::new(client_secret.unwrap_or_default());
    let offline_days = settings.lock().unwrap().offline_days;
    let result = work(move || {
        expire_snapshots(offline_days);
        let email = email.trim().to_string();
        let key = account_key(&server, &email);
        let snap = snapshot_path(&key).and_then(|p| std::fs::read_to_string(p).ok()).and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| bw::cache::Snapshot::from_json(&v).ok()).filter(|s| s.email.eq_ignore_ascii_case(&email));
        let mut local = if saved == Some(true) { confirm_address(&key, &server, &email, &password, snap.as_ref())? } else { None };
        crate::trust::check_server(&server)?;
        let mut client = client_for(&server);
        let extra = provider.zip(token.as_deref().map(str::trim).filter(|t| !t.is_empty())).map(|(p, t)| if p == 99 { bw::Extra::NewDevice(t) } else { bw::Extra::TwoFactor(p, t) });
        client.known_kdf = crate::trust::known_kdf(&key).or_else(|| snap.as_ref().map(|s| s.kdf().clone()));
        let open = |vault: bw::Vault, online: Option<Online>, verifier| {
            let skipped = vault.skipped.len();
            let u = Unlocked::new(key.clone(), "bitwarden", &email, &server, Backend::Bw(Bitwarden { vault, online: online.map(std::sync::Arc::new), verifier }));
            u.persist();
            add_account(&shared, u);
            skipped
        };
        let offline = |why: &str, local: Option<bw::Vault>| -> Result<Value, String> {
            // no network: unlock from the last snapshot, the master password still decides
            let snap = snap.as_ref().ok_or_else(|| why.to_string())?;
            let v = match local {
                Some(v) => v,
                None => snap.unlock(&password).map_err(e)?,
            };
            let skipped = open(v, None, snap.verifier());
            Ok(json!({ "status": "ok", "helloAsks": crate::hello::needs_activation(), "skipped": skipped, "offline": true, "account": key }))
        };
        let api_key = client_id.as_deref().map(str::trim).filter(|c| !c.is_empty());
        let signed_in = match api_key {
            Some(id) => client.login_api_key(&email, &password, id, &secret),
            None => {
                let organization = sso.as_deref().map(str::trim).filter(|s| !s.is_empty());
                let steps = signin::Steps { app: &app, client: &client, account: &key, organization, browser_text: browser_text.as_deref().unwrap_or("") };
                client.credentials(&email, &password).and_then(|c| steps.run(&c, provider, extra))
            }
        };
        let session = match signed_in {
            Ok(s) => s,
            Err(bw::Error::TwoFactor(p)) => {
                // e-mail codes are sent by the server on request
                if p.providers.iter().any(|x| x == "1") && !p.providers.iter().any(|x| ["0", "2", "3", "6", "7"].contains(&x.as_str())) {
                    let _ = client.request_email_code(&email, &password);
                }
                return Ok(json!({ "status": "twofactor", "providers": p.providers }));
            }
            Err(bw::Error::NewDevice) => return Ok(json!({ "status": "newdevice" })),
            Err(bw::Error::Network(m)) => return offline(&format!("server not reachable: {m}"), local.take()),
            Err(err) => return Err(crate::trust::bw_error(&key, err)),
        };
        crate::trust::remember_kdf(&key, &session.kdf);
        let synced = match client.sync(&session) {
            Ok(s) => s,
            Err(bw::Error::Network(m)) => return offline(&format!("server not reachable: {m}"), local.take()),
            Err(err) => return Err(e(err)),
        };
        let v = bw::Vault::from_sync(&synced, &session.user_key).map_err(e)?;
        remember_account(json!({ "key": key, "kind": "bitwarden", "server": server, "email": email, "clientId": api_key, "sso": sso.as_deref().map(str::trim).filter(|s| !s.is_empty()) }));
        protected::remember_address(&key, &server);
        let verifier = bw::cache::Verifier::from_session(&session);
        let read_only = v.is_read_only();
        let skipped = open(v, Some(Online { client, session }), verifier);
        Ok(json!({ "status": "ok", "helloAsks": crate::hello::needs_activation(), "skipped": skipped, "account": key, "readOnly": read_only }))
    })
    .await;
    activity.touch();
    result
}

/// Opens an account of another kind. `config` holds its settings, `secrets` what must not be remembered; `label` is
/// the name to show. The settings are kept for the next start.
#[tauri::command]
pub async fn connect(kind: String, label: String, config: Value, secrets: Value, saved: Option<bool>, vault: Shared<'_>, activity: Act<'_>) -> Result<Value, String> {
    let shared = vault.inner().clone();
    let r = work(move || {
        let mut all = config.clone();
        for (k, v) in secrets.as_object().into_iter().flatten() {
            all[k] = v.clone();
        }
        let place = ["path", "url", "server", "program"].iter().find_map(|k| config[*k].as_str().filter(|s| !s.is_empty())).unwrap_or(&kind).to_string();
        let user = config["username"].as_str().unwrap_or("");
        let key = account_key(&format!("{kind}:{place}"), user);
        let addresses: Vec<&str> = ["url", "server"].iter().filter_map(|k| config[*k].as_str().filter(|s| !s.trim().is_empty())).collect();
        for a in &addresses {
            if saved == Some(true) {
                protected::check_address(&key, a, if label.trim().is_empty() { user } else { label.trim() })?;
            }
            crate::trust::check_server(a)?;
        }
        let p = providers::connect(&kind, &all)?;
        for a in addresses {
            protected::remember_address(&key, a);
        }
        let label = match label.trim() {
            "" if kind == "passbolt" => place.split("://").last().unwrap_or(&place).to_string(), // the user is a long ID
            "" if !user.is_empty() => user.to_string(),
            "" => place.trim_end_matches(['/', '\\']).rsplit(['/', '\\']).next().unwrap_or(&place).to_string(),
            l => l.to_string(),
        };
        let mut keep = config.clone();
        keep.as_object_mut().map(|o| o.remove("create"));
        for (k, v) in p.learned().as_object().into_iter().flatten() {
            keep[k] = v.clone();
        }
        remember_account(json!({ "key": key, "kind": kind, "server": place, "email": label, "config": keep }));
        add_account(&shared, Unlocked::new(key.clone(), &kind, &label, &place, Backend::Other(p)));
        Ok(json!({ "status": "ok", "helloAsks": crate::hello::needs_activation(), "account": key }))
    })
    .await;
    activity.touch();
    r
}

/// Asks the server to send the e-mail login code again.
#[tauri::command]
pub async fn resend_code(server: String, email: String, password: String, saved: Option<bool>) -> Result<(), String> {
    let password = Zeroizing::new(password);
    work(move || {
        let key = account_key(&server, &email);
        if saved == Some(true) {
            protected::check_address(&key, &server, email.trim())?;
        }
        crate::trust::check_server(&server)?;
        let mut client = client_for(&server);
        client.known_kdf = crate::trust::known_kdf(&key);
        client.request_email_code(email.trim(), &password).map_err(|err| crate::trust::bw_error(&key, err))
    })
    .await
}

/// Master password check for items that ask for it; opens them for 60 seconds. With `hello`, Windows Hello is accepted
/// for this account from now on.
#[tauri::command]
pub async fn verify_master(password: String, id: Option<String>, hello: Option<bool>, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    let password = Zeroizing::new(password);
    let shared = vault.inner().clone();
    work(move || {
        // derive outside the lock: Argon2 takes a moment
        let target = id.map_or(Target::Account(None), Target::Item);
        let (key, verifier) = {
            let mut g = shared.lock().unwrap();
            let u = unlocked(&mut g, &target)?;
            (u.key.clone(), u.bw()?.verifier.clone_data())
        };
        if !verifier.check(&password) {
            return Err("Wrong master password".to_string());
        }
        if hello == Some(true) {
            crate::hello::allow_items(&key, true);
        }
        unlocked(&mut shared.lock().unwrap(), &Target::Account(Some(key)))?.reprompt_until = Some(std::time::Instant::now() + Duration::from_secs(60));
        Ok(())
    })
    .await
}

/// Locks everything. `forget` also drops what the PIN or Windows Hello could open again.
#[tauri::command(async)]
pub fn lock(forget: Option<bool>, app: tauri::AppHandle, vault: Shared<'_>) {
    lock_all(&mut vault.lock().unwrap(), forget.unwrap_or(false));
    crate::forget_views(&app);
}

#[tauri::command]
pub async fn pin_unlock(pin: String, vault: Shared<'_>, activity: Act<'_>) -> Result<usize, String> {
    let pin = Zeroizing::new(pin);
    let shared = vault.inner().clone();
    let r = work(move || unlock_pin(&shared, &pin)).await;
    activity.touch();
    r
}

/// Sets the PIN, or removes it with an empty text.
#[tauri::command]
pub async fn pin_set(pin: String, vault: Shared<'_>) -> Result<(), String> {
    if !matches!(*vault.lock().unwrap(), Vault::Open(_)) {
        return Err("locked".into());
    }
    let pin = Zeroizing::new(pin);
    work(move || set_pin(&pin)).await
}

// ----- Windows Hello -----

fn is_open(vault: &SharedVault) -> Result<(), String> {
    if matches!(*vault.lock().unwrap(), Vault::Open(_)) { Ok(()) } else { Err("locked".into()) }
}

/// Runs `f` with the secret behind a Windows Hello prompt, if the accounts are still open afterwards.
fn after_prompt(shared: &SharedVault, f: impl FnOnce(&mut Vault, &crate::hello::Secret) -> Result<(), String>) -> Result<(), String> {
    is_open(shared)?;
    let secret = crate::hello::open_secret()?;
    let mut g = shared.lock().unwrap();
    if !matches!(*g, Vault::Open(_)) {
        return Err("locked".into());
    }
    f(&mut g, &secret)
}

#[tauri::command]
pub async fn hello_status() -> Result<Value, String> {
    work(|| Ok(crate::hello::status())).await
}

#[tauri::command]
pub async fn hello_unlock(vault: Shared<'_>, activity: Act<'_>) -> Result<usize, String> {
    let shared = vault.inner().clone();
    let r = work(move || unlock_hello(&shared)).await;
    activity.touch();
    r
}

#[tauri::command]
pub async fn hello_setup(vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    let shared = vault.inner().clone();
    let r = work(move || {
        is_open(&shared)?;
        renew_lost_hello(&shared);
        crate::hello::setup()
    })
    .await;
    activity.touch();
    r
}

#[tauri::command]
pub async fn hello_remove(vault: Shared<'_>) -> Result<(), String> {
    let shared = vault.inner().clone();
    work(move || {
        remove_hello(&shared);
        Ok(())
    })
    .await
}

/// Keeps the open accounts for after a restart, or stops that and deletes them.
#[tauri::command]
pub async fn hello_restart(on: bool, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    let shared = vault.inner().clone();
    let r = work(move || {
        if !on {
            crate::hello::set_restart(false);
            return Ok(());
        }
        crate::hello::check_restart()?;
        after_prompt(&shared, |v, secret| {
            crate::hello::set_restart(true);
            crate::hello::activate(secret);
            store_session(v);
            Ok(())
        })
    })
    .await;
    activity.touch();
    r
}

/// After signing in with the master password: asks once, so that the accounts can be kept for after a restart.
#[tauri::command]
pub async fn hello_activate(vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    let shared = vault.inner().clone();
    let r = work(move || {
        if !crate::hello::needs_activation() {
            return Ok(());
        }
        after_prompt(&shared, |v, secret| {
            crate::hello::activate(secret);
            store_session(v);
            Ok(())
        })
    })
    .await;
    activity.touch();
    r
}

/// Whether Windows Hello can be offered for an item that asks for the master password, and whether its account accepts it.
#[tauri::command(async)]
pub fn hello_item(id: String, vault: Shared<'_>) -> Result<Value, String> {
    let key = unlocked(&mut vault.lock().unwrap(), &Target::Item(id))?.key.clone();
    Ok(json!({ "set": crate::hello::is_set(), "allowed": crate::hello::item_accounts().contains(&key) }))
}

/// Windows Hello instead of the master password for items that ask for it; opens them for 60 seconds.
#[tauri::command]
pub async fn hello_confirm(id: String, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    let shared = vault.inner().clone();
    let r = work(move || {
        let key = unlocked(&mut shared.lock().unwrap(), &Target::Item(id))?.key.clone();
        if !crate::hello::item_accounts().contains(&key) {
            return Err("This account asks for the master password".into());
        }
        after_prompt(&shared, |v, _| {
            unlocked(v, &Target::Account(Some(key)))?.reprompt_until = Some(std::time::Instant::now() + Duration::from_secs(60));
            Ok(())
        })
    })
    .await;
    activity.touch();
    r
}

/// Items of this account ask for the master password again.
#[tauri::command(async)]
pub fn hello_items_off(key: String) {
    crate::hello::allow_items(&key, false);
}

/// Locks one account; when it was the last one open, everything is locked.
#[tauri::command(async)]
pub fn lock_account(key: String, app: tauri::AppHandle, vault: Shared<'_>) {
    let mut g = vault.lock().unwrap();
    if let Vault::Open(list) = &mut *g {
        list.retain(|u| u.key != key);
        if list.is_empty() {
            lock_all(&mut g, true);
            drop(g);
            crate::forget_views(&app);
        } else {
            store_session(&g);
        }
    }
}

/// Forgets a saved account: locks it and deletes its offline snapshot. The account itself stays as it is.
#[tauri::command(async)]
pub fn remove_account(key: String, app: tauri::AppHandle, vault: Shared<'_>) {
    lock_account(key.clone(), app, vault.clone());
    crate::hello::allow_items(&key, false);
    save_accounts_list(&saved_accounts_list().into_iter().filter(|a| a["key"].as_str() != Some(key.as_str())).collect::<Vec<_>>());
    if let Some(p) = snapshot_path(&key) {
        let _ = std::fs::remove_file(p);
    }
    protected::removed(&key);
}

/// Color of an account in the lists.
#[tauri::command(async)]
pub fn account_color(key: String, color: String) -> Result<(), String> {
    let ok = color.is_empty() || (color.len() == 7 && color.starts_with('#') && color[1..].chars().all(|c| c.is_ascii_hexdigit()));
    if !ok {
        return Err("not a color".into());
    }
    remember_account(json!({ "key": key, "color": color }));
    Ok(())
}

/// Synchronizes now (one account or all).
#[tauri::command]
pub async fn sync_now(account: Option<String>, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    let shared = vault.inner().clone();
    work(move || {
        let (_, errors) = sync_accounts(&shared, account.as_deref(), None);
        crate::mirror::run(&shared, None);
        if errors.is_empty() { Ok(()) } else { Err(errors.join("\n")) }
    })
    .await
}

// ----- reading -----

/// The whole item for the detail and edit views. Secrets leave the core here, when the user opens an item.
#[tauri::command(async)]
pub fn get_item(id: String, vault: Shared<'_>, activity: Act<'_>) -> Result<Value, String> {
    activity.touch();
    let mut g = vault.lock().unwrap();
    let u = unlocked(&mut g, &Target::Item(id.clone()))?;
    u.check_reprompt(&id)?;
    let mut out = u.view(&id)?;
    out["editable"] = json!(u.caps().write && out["canEdit"].as_bool() != Some(false));
    out["account"] = json!(u.key);
    Ok(out)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// A TOTP code of the item and the seconds it stays valid.
#[tauri::command(async)]
pub fn totp_code(id: String, vault: Shared<'_>) -> Result<Value, String> {
    let mut g = vault.lock().unwrap();
    let u = unlocked(&mut g, &Target::Item(id.clone()))?;
    u.check_reprompt(&id)?;
    let key = u.secret(&id, "login.totp")?;
    let (code, remaining) = bw::totp::current(&key, now_secs()).ok_or("unreadable authenticator key")?;
    Ok(json!({ "code": code, "remaining": remaining }))
}

/// Writes a text with the marks that keep it out of the clipboard history: on Windows also out of the synchronization
/// with other devices, on Linux a hint that clipboard managers such as Klipper follow.
fn set_private_text(cb: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
    let set = cb.set();
    #[cfg(windows)]
    let set = arboard::SetExtWindows::exclude_from_monitoring(set);
    #[cfg(target_os = "linux")]
    let set = arboard::SetExtLinux::exclude_from_history(set);
    set.text(text)
}

// One clipboard object for the whole run: on X11 the contents disappear when the owner is dropped. Next to it the text
// that is due to be cleared.
static CLIPBOARD: Mutex<(Option<arboard::Clipboard>, Option<Zeroizing<String>>)> = Mutex::new((None, None));

/// Clears the clipboard now if it still holds what the app copied last (and clearing is not turned off).
pub fn clear_clipboard() {
    let mut g = CLIPBOARD.lock().unwrap();
    let Some(ours) = g.1.take() else { return };
    if let Some(cb) = g.0.as_mut() {
        if cb.get_text().map_or(false, |t| t == *ours) {
            let _ = cb.clear();
        }
    }
}

/// Puts a text on the clipboard and clears it after `secs` if nothing else was copied meanwhile.
pub fn to_clipboard(value: Zeroizing<String>, secs: u64) -> Result<(), String> {
    {
        let mut g = CLIPBOARD.lock().unwrap();
        if g.0.is_none() {
            g.0 = Some(arboard::Clipboard::new().map_err(e)?);
        }
        set_private_text(g.0.as_mut().unwrap(), &value).map_err(e)?;
        g.1 = (secs > 0).then(|| value.clone());
    }
    if secs > 0 {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(secs));
            // something else was copied meanwhile: that has its own time
            if CLIPBOARD.lock().unwrap().1.as_ref() == Some(&value) {
                clear_clipboard();
            }
        });
    }
    Ok(())
}

/// Seconds until a copy is cleared, or an error if copying is turned off.
fn copy_allowed(settings: &Mutex<Settings>) -> Result<u64, String> {
    let s = settings.lock().unwrap();
    if s.no_copy { Err("Copying is turned off in the settings".into()) } else { Ok(s.clipboard_secs) }
}

/// Puts one secret on the clipboard. `path` is `totp`, `notes`, `<section>.<field>` or `field.<index>`. The value never
/// goes to the UI.
#[tauri::command(async)]
pub fn copy_field(id: String, path: String, vault: Shared<'_>, activity: Act<'_>, settings: Set<'_>) -> Result<(), String> {
    activity.touch();
    let value: Zeroizing<String> = {
        let mut g = vault.lock().unwrap();
        let u = unlocked(&mut g, &Target::Item(id.clone()))?;
        u.check_reprompt(&id)?;
        if path == "totp" {
            let key = u.secret(&id, "login.totp").map_err(|_| "no authenticator key")?;
            Zeroizing::new(bw::totp::current(&key, now_secs()).ok_or("unreadable authenticator key")?.0)
        } else {
            u.secret(&id, &path).map_err(|_| "nothing to copy".to_string())?
        }
    };
    copy_allowed(&settings).and_then(|secs| to_clipboard(value, secs))
}

/// Copies a text the window already has (generated passwords, links), with the same automatic clearing.
#[tauri::command(async)]
pub fn copy_text(text: String, activity: Act<'_>, settings: Set<'_>) -> Result<(), String> {
    activity.touch();
    copy_allowed(&settings).and_then(|secs| to_clipboard(Zeroizing::new(text), secs))
}

// ----- changing -----

/// Creates (`id` empty) or updates an item (same JSON shape as `get_item`).
#[tauri::command]
pub async fn save_item(id: Option<String>, item: Value, account: Option<String>, vault: Shared<'_>, activity: Act<'_>) -> Result<String, String> {
    activity.touch();
    if item["name"].as_str().map_or(true, |n| n.trim().is_empty()) {
        return Err("A name is required".into());
    }
    let id = id.filter(|s| !s.is_empty());
    let target = id.clone().map_or(Target::Account(account), Target::Item);
    with(vault, target, move |u| {
        if let Some(i) = &id {
            u.check_reprompt(i)?;
        }
        u.save(id.as_deref(), &item)
    })
    .await
}

/// Moves an item to the trash.
#[tauri::command]
pub async fn delete_item(id: String, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    with(vault, Target::Item(id.clone()), move |u| {
        u.check_reprompt(&id)?;
        u.trash(&id)
    })
    .await
}

#[tauri::command]
pub async fn restore_item(id: String, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    with(vault, Target::Item(id.clone()), move |u| u.restore(&id)).await
}

/// Deletes a trashed item for good.
#[tauri::command]
pub async fn purge_item(id: String, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    with(vault, Target::Item(id.clone()), move |u| u.purge(&id)).await
}

/// The same action on several items: `trash`, `restore`, `purge`, `favorite`, `unfavorite` or `folder` (with `folder`).
/// Items that fail do not stop the others; returns `{done, errors}`.
#[tauri::command]
pub async fn bulk(ids: Vec<String>, action: String, folder: Option<String>, vault: Shared<'_>, activity: Act<'_>) -> Result<Value, String> {
    activity.touch();
    let shared = vault.inner().clone();
    work(move || {
        let (mut done, mut errors) = (0, Vec::new());
        for id in &ids {
            // the lock is taken per item, so the window can list meanwhile
            let mut g = shared.lock().unwrap();
            let r = unlocked(&mut g, &Target::Item(id.clone())).and_then(|u| {
                let title = u.summary(id).map(|s| s.title.clone()).unwrap_or_default();
                u.check_reprompt(id).map_err(|_| "asks for the master password; change it on its own".to_string()).and_then(|_| match action.as_str() {
                    "trash" => u.trash(id),
                    "restore" => u.restore(id),
                    "purge" => u.purge(id),
                    "favorite" | "unfavorite" | "folder" => {
                        let mut v = u.view(id)?;
                        if action == "folder" {
                            if let Some(f) = folder.as_deref().filter(|f| !f.is_empty()) {
                                if !u.folders().iter().any(|x| x.0 == f) {
                                    return Err("the folder belongs to another account".into());
                                }
                            }
                            v["folderId"] = json!(folder.as_deref().filter(|f| !f.is_empty()));
                        } else {
                            v["favorite"] = json!(action == "favorite");
                        }
                        u.save(Some(id), &v).map(|_| ())
                    }
                    _ => Err("unknown action".into()),
                }).map_err(|x| format!("{title}: {x}"))
            });
            match r {
                Ok(()) => done += 1,
                Err(x) => errors.push(x),
            }
        }
        Ok(json!({ "done": done, "errors": errors }))
    })
    .await
}

/// Copies items to another account (and folder there); with `remove` they are moved, i.e. the original goes to the
/// trash after the copy was stored. What the target cannot store goes into the notes; an original with passkeys that
/// would be lost, or with files that could not be copied, always stays.
#[tauri::command]
pub async fn transfer(ids: Vec<String>, account: String, folder: Option<String>, remove: bool, vault: Shared<'_>, activity: Act<'_>) -> Result<Value, String> {
    activity.touch();
    let shared = vault.inner().clone();
    work(move || {
        let (mut done, mut errors, mut notes) = (0, Vec::new(), Vec::new());
        for id in &ids {
            let mut g = shared.lock().unwrap();
            match transfer_one(&mut g, id, &account, folder.as_deref(), remove) {
                Ok(n) => {
                    done += 1;
                    notes.extend(n);
                }
                Err(x) => errors.push(x),
            }
        }
        Ok(json!({ "done": done, "errors": errors, "notes": notes }))
    })
    .await
}

pub fn transfer_one(g: &mut Vault, id: &str, account: &str, folder: Option<&str>, remove: bool) -> Result<Option<String>, String> {
    let to = Target::Account(Some(account.to_string()));
    let caps = unlocked(g, &to)?.caps();
    let src = unlocked(g, &Target::Item(id.to_string()))?;
    if src.key == account {
        return Err("The item is already in this account".into());
    }
    let title = src.summary(id).map(|s| s.title.clone()).unwrap_or_default();
    let t = |x: String| format!("{title}: {x}");
    src.check_reprompt(id).map_err(|_| t("asks for the master password; open it first".into()))?;
    let full = src.full(id).map_err(t)?;
    let mut files = Vec::new();
    let mut kept: Option<&str> = None;
    for a in full["attachments"].as_array().into_iter().flatten() {
        if !caps.attachments {
            kept = Some("its files cannot be stored there");
            break;
        }
        files.push(src.attachment(id, a["id"].as_str().unwrap_or("")).map_err(t)?);
    }
    let (mut item, lost) = providers::adapt(&full, &caps);
    item["folderId"] = json!(folder.filter(|f| !f.is_empty()));
    if lost.contains(&"passkeys") {
        kept = Some("its passkeys cannot be stored there");
    }
    let dst = unlocked(g, &to)?;
    let new_id = dst.save(None, &item).map_err(t)?;
    for (name, data) in files {
        if dst.add_attachment(&new_id, &name, &data).is_err() {
            kept = Some("a file could not be copied");
        }
    }
    if remove {
        if let Some(why) = kept {
            return Ok(Some(t(format!("copied, but the original stays: {why}"))));
        }
        unlocked(g, &Target::Item(id.to_string()))?.trash(id).map_err(|x| t(format!("copied, but the original could not be removed: {x}")))?;
    }
    Ok(kept.filter(|_| !remove).map(|why| t(format!("copied, but {why}"))))
}

/// Creates (`id` empty) or renames a folder.
#[tauri::command]
pub async fn folder_save(id: Option<String>, name: String, account: Option<String>, vault: Shared<'_>, activity: Act<'_>) -> Result<String, String> {
    activity.touch();
    let id = id.filter(|s| !s.is_empty());
    let name = name.trim().to_string();
    if name.is_empty() {
        return Err("A folder name is required".into());
    }
    with(vault, id.clone().map_or(Target::Account(account), Target::Folder), move |u| u.save_folder(id.as_deref(), &name)).await
}

/// Deletes a folder; its items stay in the vault without a folder.
#[tauri::command]
pub async fn folder_delete(id: String, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    with(vault, Target::Folder(id.clone()), move |u| u.delete_folder(&id)).await
}

// ----- organizations (Bitwarden) -----

#[tauri::command(async)]
pub fn organizations(account: Option<String>, vault: Shared<'_>) -> Result<Value, String> {
    Ok(unlocked(&mut vault.lock().unwrap(), &Target::Account(account))?.bw()?.vault.organizations())
}

/// Moves a personal item into an organization, into the given collections. This cannot be undone here.
#[tauri::command]
pub async fn share_item(id: String, organization: String, collections: Vec<String>, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    if collections.is_empty() {
        return Err("Choose at least one collection".into());
    }
    with(vault, Target::Item(id.clone()), move |u| {
        u.check_reprompt(&id)?;
        u.changes += 1;
        let on = u.online()?;
        let c = u.bw()?.vault.build_share(&id, &organization).map_err(e)?;
        on.client.share_cipher(&on.session, &id, c, &collections).map_err(e)?;
        u.reload_item(&id)
    })
    .await
}

/// Replaces the collections of an organization item.
#[tauri::command]
pub async fn set_collections(id: String, collections: Vec<String>, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    if collections.is_empty() {
        return Err("Choose at least one collection".into());
    }
    with(vault, Target::Item(id.clone()), move |u| {
        u.changes += 1;
        let on = u.online()?;
        on.client.set_collections(&on.session, &id, &collections).map_err(e)?;
        u.reload_item(&id).or_else(|_| u.reload()) // the item may be out of reach now
    })
    .await
}

// ----- sharing with users and groups (Passbolt) -----

fn place(id: String, folder: bool) -> Target {
    if folder { Target::Folder(id) } else { Target::Item(id) }
}

#[tauri::command]
pub async fn permissions(id: String, folder: bool, vault: Shared<'_>) -> Result<Value, String> {
    with(vault, place(id.clone(), folder), move |u| u.permissions(&id, folder)).await
}

#[tauri::command]
pub async fn share_targets(account: String, query: String, vault: Shared<'_>) -> Result<Value, String> {
    with(vault, Target::Account(Some(account)), move |u| match &u.backend {
        Backend::Other(p) => p.share_targets(&query),
        _ => Err("Sharing is not possible in this account".into()),
    })
    .await
}

/// Changes who has access; returns the names inside a folder that could not be shared.
#[tauri::command]
pub async fn share_set(id: String, folder: bool, changes: Value, vault: Shared<'_>, activity: Act<'_>) -> Result<Vec<String>, String> {
    activity.touch();
    with(vault, place(id.clone(), folder), move |u| {
        if !folder {
            u.check_reprompt(&id)?;
        }
        u.share(&id, folder, &changes)
    })
    .await
}

// ----- attachments -----

pub fn downloads_dir() -> PathBuf {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let d = home.join("Downloads");
    let _ = std::fs::create_dir_all(&d);
    d
}

pub fn safe_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("attachment");
    let cleaned: String = base.chars().map(|c| if c.is_control() || "<>:\"|?*".contains(c) { '_' } else { c }).collect();
    let cleaned = cleaned.trim().trim_matches('.').to_string();
    if cleaned.is_empty() { "attachment".into() } else { cleaned }
}

pub fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if !first.exists() {
        return first;
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, x)) => (s.to_string(), format!(".{x}")),
        None => (name.to_string(), String::new()),
    };
    (1..1000).map(|n| dir.join(format!("{stem} ({n}){ext}"))).find(|p| !p.exists()).unwrap_or(first)
}

/// Downloads, decrypts and saves an attachment to the Downloads folder; returns the path.
#[tauri::command]
pub async fn attachment_download(id: String, attachment: String, vault: Shared<'_>, activity: Act<'_>) -> Result<String, String> {
    activity.touch();
    with(vault, Target::Item(id.clone()), move |u| {
        u.check_reprompt(&id)?;
        let (name, data) = u.attachment(&id, &attachment)?;
        let path = unique_path(&downloads_dir(), &safe_name(&name));
        crate::write_private(&path, &data).map_err(e)?;
        Ok(path.display().to_string())
    })
    .await
}

/// Encrypts a file (given base64 by the UI) and attaches it to an item.
#[tauri::command]
pub async fn attachment_add(id: String, name: String, data: String, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    let bytes = Zeroizing::new(B64.decode(data).map_err(|_| "unreadable file".to_string())?);
    if bytes.len() > 100 * 1024 * 1024 {
        return Err("Files up to 100 MB are supported".into());
    }
    with(vault, Target::Item(id.clone()), move |u| {
        u.check_reprompt(&id)?;
        u.add_attachment(&id, &safe_name(&name), &bytes)
    })
    .await
}

/// Removes an attachment for good.
#[tauri::command]
pub async fn attachment_delete(id: String, attachment: String, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    with(vault, Target::Item(id.clone()), move |u| {
        u.check_reprompt(&id)?;
        u.delete_attachment(&id, &attachment)
    })
    .await
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Arc;

    /// An empty Bitwarden account opened offline.
    pub(crate) fn bitwarden() -> Unlocked {
        let kdf = bw::crypto::KdfConfig::Pbkdf2 { iterations: 1000 };
        let user_key = bw::crypto::random_key().unwrap();
        let master = bw::crypto::derive_master_key("pw", "a@example.org", &kdf).unwrap();
        let protected = bw::crypto::encrypt_sym(&user_key.to_bytes(), &bw::crypto::stretch_master_key(&master)).unwrap();
        let sync = json!({ "profile": {}, "folders": [], "ciphers": [] });
        let snap = bw::cache::Snapshot::from_json(&json!({ "version": 1, "server": "https://x.example", "email": "a@example.org", "kdf": { "kdf": 0, "iterations": 1000 }, "key": protected, "sync": sync })).unwrap();
        Unlocked::new("bw1".into(), "bitwarden", "a@example.org", "https://x.example", Backend::Bw(Bitwarden { vault: bw::Vault::from_sync(&sync, &user_key).unwrap(), online: None, verifier: snap.verifier() }))
    }

    fn open(seed: &Value, name: &str) -> Unlocked {
        let (server, email, pw) = (seed["origin"].as_str().unwrap(), seed[name]["email"].as_str().unwrap(), seed[name]["password"].as_str().unwrap());
        let client = bw::Client::new(server);
        let session = client.login(email, pw).unwrap();
        let vault = bw::Vault::from_sync(&client.sync(&session).unwrap(), &session.user_key).unwrap();
        let verifier = bw::cache::Verifier::from_session(&session);
        Unlocked::new(account_key(server, email), "bitwarden", email, server, Backend::Bw(Bitwarden { vault, online: Some(Arc::new(Online { client, session })), verifier }))
    }

    pub(crate) fn kdbx(name: &str) -> Unlocked {
        let p = std::env::temp_dir().join(format!("ov-app-{}-{name}.kdbx", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let p = p.to_string_lossy().to_string();
        let b = providers::connect("kdbx", &json!({ "path": p, "password": "pw", "create": true })).unwrap();
        Unlocked::new(account_key(&p, name), "kdbx", name, &p, Backend::Other(b))
    }

    pub(crate) fn config() -> std::sync::MutexGuard<'static, ()> {
        static ONE: Mutex<()> = Mutex::new(());
        let g = ONE.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("OMNIVAULT_CONFIG_DIR", std::env::temp_dir().join(format!("ov-app-cfg-{}", std::process::id())));
        protected::start_new();
        g
    }

    fn copy_of(u: &Unlocked) -> bw::cache::Snapshot {
        let Backend::Bw(b) = &u.backend else { panic!() };
        bw::cache::Snapshot::from_verifier(&u.server, &b.verifier, b.vault.to_sync())
    }

    /// Nothing is sent to a saved account's server before its address is confirmed, and the offline copy answers that.
    #[test]
    fn the_offline_copy_confirms_the_address_of_a_saved_account() {
        let _g = config();
        let u = bitwarden();
        let copy = copy_of(&u);
        let check = |server: &str, password: &str, copy: Option<&bw::cache::Snapshot>| confirm_address("bw1", server, "a@example.org", password, copy).map(|v| v.is_some());
        let shared: SharedVault = Arc::new(Mutex::new(Vault::Locked(None)));
        Settings::load(); // as at the start, before there is an account
        remember_account(json!({ "key": "bw1", "kind": "bitwarden", "server": "https://x.example", "email": "a@example.org" }));
        protected::remember_address("bw1", "https://x.example");
        add_account(&shared, u);
        // after a restart, also without a keychain
        *crate::keychain::used::CONTENT.lock().unwrap() = None;
        let asks = |r: Result<bool, String>| r.is_err_and(|x| crate::trust::is_question(&x) && x.contains("address"));
        for (server, password, with_copy, asked) in [("https://x.example", "pw", true, false), ("https://evil.example", "pw", true, true), ("https://x.example", "new password", true, true), ("https://x.example", "pw", false, true)] {
            protected::restart();
            let r = check(server, password, with_copy.then_some(&copy));
            assert!(if asked { asks(r) } else { r == Ok(true) }, "{server} {password} {with_copy}");
        }
        protected::restart();
        check("https://x.example", "pw", Some(&copy)).unwrap();
        assert_eq!(check("https://x.example", "pw", Some(&copy)), Ok(false), "known now, so the copy is not opened again");
    }

    /// Two accounts open at once (needs a seeded Vaultwarden: `OV_VW_SEED=seed.json cargo test -p omnivault-app`).
    #[test]
    fn two_accounts_side_by_side() {
        let Ok(path) = std::env::var("OV_VW_SEED") else { return };
        let _g = config();
        let seed: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let (a, b) = (open(&seed, "pbkdf2"), open(&seed, "argon2id"));
        let (ka, kb) = (a.key.clone(), b.key.clone());
        assert_ne!(ka, kb);
        assert_eq!(ka, account_key(seed["origin"].as_str().unwrap(), &seed["pbkdf2"]["email"].as_str().unwrap().to_uppercase()), "key ignores case and trailing slash");
        let live = |u: &Unlocked| u.summaries().filter(|s| !s.deleted).count();
        let (na, nb) = (live(&a), live(&b));
        let mut v = Vault::Open(vec![a, b]);
        // merged view and per-account view
        let all = list_json(&v, "", "all", None, 500).unwrap();
        assert_eq!(all["counts"]["all"].as_u64().unwrap() as usize, na + nb);
        assert_eq!(all["accounts"].as_array().unwrap().len(), 2);
        let only_b = list_json(&v, "", "all", Some(&kb), 500).unwrap();
        assert_eq!(only_b["counts"]["all"].as_u64().unwrap() as usize, nb);
        assert!(only_b["items"].as_array().unwrap().iter().all(|i| i["account"] == kb.as_str()));
        assert!(only_b["folders"].as_array().unwrap().iter().all(|f| f["account"] == kb.as_str()));
        // an item and a folder find their own account
        let item = all["items"].as_array().unwrap().iter().find(|i| i["account"] == ka.as_str()).unwrap()["id"].as_str().unwrap().to_string();
        assert_eq!(unlocked(&mut v, &Target::Item(item)).unwrap().key, ka);
        let folder = all["folders"].as_array().unwrap().iter().find(|f| f["account"] == ka.as_str()).unwrap();
        assert_eq!(unlocked(&mut v, &Target::Folder(folder["id"].as_str().unwrap().into())).unwrap().key, ka);
        // the search finds items by the name of their folder
        let by_folder = list_json(&v, folder["name"].as_str().unwrap(), "all", None, 500).unwrap();
        assert!(by_folder["items"].as_array().unwrap().iter().any(|i| i["title"] == "GitHub"));
        assert!(unlocked(&mut v, &Target::Account(Some("nope".into()))).is_err());
        assert!(unlocked(&mut v, &Target::Item("no-such-id".into())).is_err());

        // a third account of another kind; items move between them, with files and without losing anything
        let k = kdbx("mixed");
        let kk = k.key.clone();
        if let Vault::Open(l) = &mut v {
            l.push(k);
        }
        let card = json!({ "type": 3, "name": "My card", "notes": "", "fields": [], "card": { "number": "4111111111111111", "brand": "Visa" } });
        let u = unlocked(&mut v, &Target::Account(Some(kb.clone()))).unwrap();
        let id = u.save(None, &card).unwrap();
        u.add_attachment(&id, "scan.txt", b"scan").unwrap();
        assert_eq!(transfer_one(&mut v, &id, &kk, None, true).unwrap(), None);
        assert!(unlocked(&mut v, &Target::Item(id.clone())).unwrap().summary(&id).unwrap().deleted);
        let u = unlocked(&mut v, &Target::Account(Some(kk.clone()))).unwrap();
        let s = u.summaries().next().unwrap().clone();
        let nid = u.public_id(&s);
        assert!(nid.starts_with(&kk) && s.has_attachments);
        assert!(u.view(&nid).unwrap()["notes"].as_str().unwrap().contains("Number: 4111111111111111"));
        // back again, as a note
        assert_eq!(transfer_one(&mut v, &nid, &kb, None, false).unwrap(), None);
        let u = unlocked(&mut v, &Target::Account(Some(kb.clone()))).unwrap();
        let back = u.summaries().find(|s| s.title == "My card" && !s.deleted).unwrap().id.clone();
        let att = u.view(&back).unwrap()["attachments"][0]["id"].as_str().unwrap().to_string();
        assert_eq!(&**u.attachment(&back, &att).unwrap().1, b"scan");
        // clean up, and a synchronization that sees the same
        for i in [&back, &id] {
            if !u.summary(i).unwrap().deleted {
                u.trash(i).unwrap();
            }
            u.purge(i).unwrap();
        }
        let shared: SharedVault = Arc::new(Mutex::new(v));
        assert_eq!(sync_accounts(&shared, None, None), (true, vec![]));

        // PIN: sealed sessions open again and can still write
        set_pin("1234").unwrap();
        lock_all(&mut shared.lock().unwrap(), false);
        assert!(locked_json(&shared.lock().unwrap())["pin"].as_bool().unwrap());
        assert!(unlock_pin(&shared, "0000").unwrap_err().contains("4 attempts"));
        unlock_pin(&shared, "1234").unwrap();
        let mut g = shared.lock().unwrap();
        assert_eq!(list_json(&g, "", "all", None, 500).unwrap()["accounts"].as_array().unwrap().len(), 3);
        let u = unlocked(&mut g, &Target::Account(Some(kb.clone()))).unwrap();
        let id = u.save(None, &json!({ "type": 2, "name": "after pin", "notes": "x", "fields": [] })).unwrap();
        u.trash(&id).unwrap();
        u.purge(&id).unwrap();
        set_pin("").unwrap();
        // locking one account leaves the others
        if let Vault::Open(l) = &mut *g {
            l.retain(|u| u.key != ka);
        }
        assert_eq!(list_json(&g, "", "all", None, 500).unwrap()["accounts"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn copying_can_be_turned_off_and_old_offline_copies_expire() {
        let _g = config();
        let s = Settings::load();
        assert!(!s.no_copy && s.offline_days == 0 && s.hide_from_capture && s.max_session_hours == 0, "defaults");
        assert_eq!(copy_allowed(&Mutex::new(s.clone())), Ok(30));
        assert!(copy_allowed(&Mutex::new(Settings { no_copy: true, ..s })).is_err());
        let (old, new) = (snapshot_path("old").unwrap(), snapshot_path("new").unwrap());
        std::fs::create_dir_all(old.parent().unwrap()).unwrap();
        for f in [&old, &new] {
            std::fs::write(f, "{}").unwrap();
        }
        let ago = std::time::SystemTime::now() - Duration::from_secs(8 * 86_400);
        std::fs::File::options().write(true).open(&old).unwrap().set_modified(ago).unwrap();
        expire_snapshots(0);
        assert!(old.exists());
        expire_snapshots(7);
        assert!(!old.exists() && new.exists());
        let _ = std::fs::remove_file(new);
    }

    #[test]
    fn pin_runs_out_of_attempts() {
        let _g = config();
        assert!(set_pin("12").is_err() && set_pin("abcd").is_err());
        set_pin("4321").unwrap();
        let shared: SharedVault = Arc::new(Mutex::new(Vault::Open(vec![kdbx("pin")])));
        lock_all(&mut shared.lock().unwrap(), false);
        for left in (1..PIN_TRIES).rev() {
            assert!(unlock_pin(&shared, "1111").unwrap_err().contains(&format!("{left} attempts")));
        }
        assert!(unlock_pin(&shared, "1111").unwrap_err().contains("Too many"));
        assert!(unlock_pin(&shared, "4321").is_err(), "the sealed session is gone");
        set_pin("").unwrap();
    }

    #[test]
    fn ids_of_other_accounts_do_not_collide() {
        let _g = config();
        let (mut a, mut b) = (kdbx("ida"), kdbx("idb"));
        let f = a.save_folder(None, "F").unwrap();
        let id = a.save(None, &json!({ "type": 1, "name": "x", "folderId": f, "login": { "username": "u", "password": "p", "uris": [] }, "fields": [] })).unwrap();
        assert_eq!(a.view(&id).unwrap()["folderId"], f.as_str());
        assert!(b.view(&id).is_err() && b.trash(&id).is_err());
        assert_eq!(&*a.secret(&id, "login.password").unwrap(), "p");
        let v = Vault::Open(vec![b, a]);
        assert_eq!(list_json(&v, "", &format!("folder:{f}"), None, 10).unwrap()["total"], 1);
    }
}
