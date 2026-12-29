//! Accounts and settings: what is unlocked, how an account of any kind is read and changed, locking with a PIN and
//! the regular synchronization.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use omnivault_bitwarden as bw;
use omnivault_providers::{self as providers, Caps, Provider, Summary};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::protected::{self, Holder};
use crate::{config_dir, hello, write_private};

pub fn e<E: std::fmt::Display>(err: E) -> String {
    err.to_string()
}

// ----- accounts -----

pub struct Online {
    pub client: bw::Client,
    pub session: bw::Session,
}

pub struct Bitwarden {
    pub vault: bw::Vault,
    /// `None` after an offline unlock: the vault is read-only then.
    pub online: Option<Arc<Online>>,
    pub verifier: bw::cache::Verifier,
}

pub enum Backend {
    Bw(Bitwarden),
    Other(Box<dyn Provider>),
}

pub struct Unlocked {
    /// Stable id of the account (hash of server and e-mail); names the offline snapshot file.
    pub key: String,
    pub kind: String,
    /// What the user sees: the e-mail address or a name.
    pub label: String,
    /// Server address or file path.
    pub server: String,
    pub backend: Backend,
    /// Favorites of accounts that cannot store them (public ids).
    pub local_favorites: HashSet<String>,
    /// Items that ask for the master password stay open until then (after a successful `verify_master`).
    pub reprompt_until: Option<Instant>,
    /// Counts local changes, so that a synchronization that started earlier does not undo them.
    pub changes: u64,
    pub synced: Instant,
}

pub struct DemoItem {
    pub title: String,
    pub user: String,
}

pub enum Vault {
    /// Locked; with a PIN or Windows Hello set, the sealed sessions wait in memory.
    Locked(Option<Sealed>),
    Demo(Vec<DemoItem>),
    /// One or more accounts, all unlocked, shown together.
    Open(Vec<Unlocked>),
}

pub type SharedVault = Arc<Mutex<Vault>>;

impl Vault {
    /// Deterministic demo data standing in for a decrypted vault (used by the measurements).
    pub fn demo(n: usize) -> Self {
        Vault::Demo((0..n).map(|i| DemoItem { title: format!("example-{i}.com"), user: format!("user{i}@example.org") }).collect())
    }
}

/// Item and folder ids of other accounts than Bitwarden get the account key in front: a file path is only unique
/// inside its store.
fn public(key: &str, id: &str) -> String {
    format!("{key}/{id}")
}

impl Unlocked {
    fn local<'a>(&self, id: &'a str) -> &'a str {
        match self.backend {
            Backend::Bw(_) => id,
            Backend::Other(_) => id.strip_prefix(self.key.as_str()).and_then(|r| r.strip_prefix('/')).unwrap_or("\0"),
        }
    }

    fn out(&self, id: &str) -> String {
        match self.backend {
            Backend::Bw(_) => id.to_string(),
            Backend::Other(_) => public(&self.key, id),
        }
    }

    pub fn bw(&self) -> Result<&Bitwarden, String> {
        match &self.backend {
            Backend::Bw(b) => Ok(b),
            _ => Err("Only Bitwarden and Vaultwarden accounts can do this".into()),
        }
    }

    pub fn caps(&self) -> Caps {
        match &self.backend {
            Backend::Bw(b) => Caps { write: b.online.is_some() && !b.vault.is_read_only(), ..Caps::ALL },
            Backend::Other(p) => p.caps(),
        }
    }

    /// The session, for changes; offline accounts are read only.
    pub fn online(&self) -> Result<Arc<Online>, String> {
        self.bw()?.online.clone().ok_or_else(|| "Offline: the vault is read-only.".to_string())
    }

    /// The session for commands that change something on the server.
    fn writer(&self) -> Result<Arc<Online>, String> {
        if self.bw()?.vault.is_read_only() {
            return Err("This account is read-only".into());
        }
        self.online()
    }

    pub fn is_online(&self) -> bool {
        match &self.backend {
            Backend::Bw(b) => b.online.is_some(),
            Backend::Other(_) => true,
        }
    }

    pub fn summaries(&self) -> Box<dyn Iterator<Item = &Summary> + '_> {
        match &self.backend {
            Backend::Bw(b) => Box::new(b.vault.summaries()),
            Backend::Other(p) => Box::new(p.items().iter()),
        }
    }

    pub fn summary(&self, id: &str) -> Option<&Summary> {
        match &self.backend {
            Backend::Bw(b) => b.vault.summary(id),
            Backend::Other(p) => p.items().iter().find(|s| s.id == self.local(id)),
        }
    }

    pub fn is_favorite(&self, s: &Summary) -> bool {
        s.favorite || (!self.local_favorites.is_empty() && self.local_favorites.contains(&self.out(&s.id)))
    }

    pub fn public_id(&self, s: &Summary) -> String {
        self.out(&s.id)
    }

    pub fn public_folder(&self, s: &Summary) -> Option<String> {
        s.folder_id.as_deref().map(|f| self.out(f))
    }

    /// `(public id, name)`.
    pub fn folders(&self) -> Vec<(String, String)> {
        let list = match &self.backend {
            Backend::Bw(b) => b.vault.folders(),
            Backend::Other(p) => p.folders(),
        };
        list.iter().map(|f| (self.out(&f.0), f.1.clone())).collect()
    }

    fn with_public_ids(&self, mut v: Value) -> Value {
        if let Backend::Other(_) = self.backend {
            v["id"] = json!(self.out(v["id"].as_str().unwrap_or_default()));
            v["folderId"] = v["folderId"].as_str().map_or(Value::Null, |f| json!(self.out(f)));
            if self.local_favorites.contains(v["id"].as_str().unwrap_or_default()) {
                v["favorite"] = json!(true);
            }
        }
        v
    }

    /// The whole item for display and editing.
    pub fn view(&self, id: &str) -> Result<Value, String> {
        match &self.backend {
            Backend::Bw(b) => b.vault.view(id).map_err(e),
            Backend::Other(p) => p.view(self.local(id)).map(|v| self.with_public_ids(v)),
        }
    }

    /// Like `view`, with complete passkeys, for copies and exports.
    pub fn full(&self, id: &str) -> Result<Value, String> {
        match &self.backend {
            Backend::Bw(b) => b.vault.full(id).map_err(e),
            Backend::Other(_) => self.view(id),
        }
    }

    pub fn secret(&self, id: &str, path: &str) -> Result<Zeroizing<String>, String> {
        match &self.backend {
            Backend::Bw(b) => b.vault.secret(id, path).map_err(e),
            Backend::Other(p) => providers::secret(&p.view(self.local(id))?, path).map(Zeroizing::new).ok_or_else(|| "not set".into()),
        }
    }

    /// Creates (`id` none) or changes an item; returns its id.
    pub fn save(&mut self, id: Option<&str>, item: &Value) -> Result<String, String> {
        self.changes += 1;
        let caps = self.caps();
        if !caps.write {
            return Err(if !self.is_online() { "Offline: the vault is read-only." } else { "This account is read-only" }.into());
        }
        if let Backend::Bw(_) = self.backend {
            let on = self.online()?;
            let v = &self.bw()?.vault;
            let reply = match id {
                Some(id) => on.client.update_cipher(&on.session, id, v.build_update(id, item).map_err(e)?).map_err(e)?,
                None => on.client.create_cipher(&on.session, v.build_new(item).map_err(e)?).map_err(e)?,
            };
            let new_id = reply["id"].as_str().unwrap_or("").to_string();
            // Only this item changed: take the server's copy instead of reloading everything. If that copy cannot be
            // read for any reason, fall back to a full reload.
            if new_id.is_empty() || self.bw_mut()?.vault.upsert_cipher(&reply).is_err() {
                self.reload()?;
            } else {
                self.persist();
            }
            return Ok(new_id);
        }
        let mut plain = item.clone();
        let folder = item["folderId"].as_str().map(|f| self.local(f).to_string()).filter(|f| f != "\0");
        plain["folderId"] = json!(folder);
        let local = id.map(|i| self.local(i).to_string());
        let Backend::Other(p) = &mut self.backend else { unreachable!() };
        let new_id = match &local {
            Some(i) => p.update(i, &plain)?,
            None => p.create(&plain)?,
        };
        let new_id = self.out(&new_id);
        if !caps.favorites {
            if let Some(old) = id {
                self.local_favorites.remove(old);
            }
            if item["favorite"].as_bool() == Some(true) {
                self.local_favorites.insert(new_id.clone());
            }
            save_local_favorites(&self.key, &self.local_favorites);
        }
        Ok(new_id)
    }

    /// Creates many items (import) and writes snapshots or files once.
    pub fn create_many(&mut self, items: &[Value]) -> Vec<Result<String, String>> {
        self.changes += 1;
        if let Backend::Bw(_) = self.backend {
            let out = items.iter().map(|i| {
                let on = self.online()?;
                let b = self.bw_mut()?;
                let r = on.client.create_cipher(&on.session, b.vault.build_new(i).map_err(e)?).map_err(e)?;
                b.vault.upsert_cipher(&r).map_err(e)?;
                Ok(r["id"].as_str().unwrap_or("").to_string())
            }).collect();
            self.persist();
            return out;
        }
        let local: Vec<Value> = items.iter().map(|i| {
            let mut i = i.clone();
            i["folderId"] = json!(i["folderId"].as_str().map(|f| self.local(f).to_string()).filter(|f| f != "\0"));
            i
        }).collect();
        let r = match &mut self.backend {
            Backend::Other(p) => p.create_many(&local),
            _ => unreachable!(),
        };
        r.into_iter().map(|x| x.map(|id| self.out(&id))).collect()
    }

    /// Who has access to an item or folder of an account that can share.
    pub fn permissions(&self, id: &str, folder: bool) -> Result<Value, String> {
        match &self.backend {
            Backend::Other(p) => p.permissions(self.local(id), folder),
            _ => Err("Sharing is not possible in this account".into()),
        }
    }

    pub fn share(&mut self, id: &str, folder: bool, changes: &Value) -> Result<Vec<String>, String> {
        self.changes += 1;
        let id = self.local(id).to_string();
        match &mut self.backend {
            Backend::Other(p) => p.share(&id, folder, changes),
            _ => Err("Sharing is not possible in this account".into()),
        }
    }

    pub fn bw_mut(&mut self) -> Result<&mut Bitwarden, String> {
        match &mut self.backend {
            Backend::Bw(b) => Ok(b),
            _ => Err("Only Bitwarden and Vaultwarden accounts can do this".into()),
        }
    }

    /// Fetches one item again after a change the server answers without the item.
    pub fn reload_item(&mut self, id: &str) -> Result<(), String> {
        let on = self.online()?;
        let c = on.client.get_cipher(&on.session, id).map_err(e)?;
        self.bw_mut()?.vault.upsert_cipher(&c).map_err(e)?;
        self.persist();
        Ok(())
    }

    pub fn trash(&mut self, id: &str) -> Result<(), String> {
        self.changes += 1;
        if let Backend::Bw(_) = self.backend {
            let on = self.writer()?;
            on.client.trash_cipher(&on.session, id).map_err(e)?;
            return self.reload_item(id);
        }
        let l = self.local(id).to_string();
        match &mut self.backend {
            Backend::Other(p) => p.delete(&l),
            _ => unreachable!(),
        }
    }

    pub fn restore(&mut self, id: &str) -> Result<(), String> {
        self.changes += 1;
        if let Backend::Bw(_) = self.backend {
            let on = self.writer()?;
            on.client.restore_cipher(&on.session, id).map_err(e)?;
            return self.reload_item(id);
        }
        let l = self.local(id).to_string();
        match &mut self.backend {
            Backend::Other(p) => p.restore(&l),
            _ => unreachable!(),
        }
    }

    /// Deletes an item from the trash for good.
    pub fn purge(&mut self, id: &str) -> Result<(), String> {
        if !self.summary(id).map_or(false, |s| s.deleted) {
            return Err("Only items in the trash can be deleted for good".into());
        }
        self.changes += 1;
        if let Backend::Bw(_) = self.backend {
            let on = self.writer()?;
            on.client.delete_cipher(&on.session, id).map_err(e)?;
            self.bw_mut()?.vault.remove_cipher(id);
            self.persist();
            return Ok(());
        }
        let l = self.local(id).to_string();
        match &mut self.backend {
            Backend::Other(p) => p.purge(&l),
            _ => unreachable!(),
        }
    }

    /// Creates (`id` none) or renames a folder; returns its id.
    pub fn save_folder(&mut self, id: Option<&str>, name: &str) -> Result<String, String> {
        self.changes += 1;
        if let Backend::Bw(_) = self.backend {
            let on = self.writer()?;
            let enc = self.bw()?.vault.encrypt_folder_name(name).map_err(e)?;
            let id = match id {
                Some(id) => on.client.rename_folder(&on.session, id, &enc).map(|_| id.to_string()).map_err(e)?,
                None => on.client.create_folder(&on.session, &enc).map_err(e)?,
            };
            self.reload()?;
            return Ok(id);
        }
        let l = id.map(|i| self.local(i).to_string());
        let r = match (&mut self.backend, l) {
            (Backend::Other(p), Some(l)) => p.rename_folder(&l, name).map(|_| l)?,
            (Backend::Other(p), None) => p.create_folder(name)?,
            _ => unreachable!(),
        };
        Ok(self.out(&r))
    }

    /// Deletes a folder; its items stay in the vault without a folder.
    pub fn delete_folder(&mut self, id: &str) -> Result<(), String> {
        self.changes += 1;
        if let Backend::Bw(_) = self.backend {
            let on = self.writer()?;
            on.client.delete_folder(&on.session, id).map_err(e)?;
            return self.reload();
        }
        let l = self.local(id).to_string();
        match &mut self.backend {
            Backend::Other(p) => p.delete_folder(&l),
            _ => unreachable!(),
        }
    }

    /// File name and decrypted content.
    pub fn attachment(&self, id: &str, attachment: &str) -> Result<(String, Zeroizing<Vec<u8>>), String> {
        match &self.backend {
            Backend::Bw(b) => {
                let on = self.online()?;
                let enc = on.client.download_attachment(&on.session, id, attachment).map_err(e)?;
                let v = b.vault.view(id).map_err(e)?;
                let name = v["attachments"].as_array().and_then(|a| a.iter().find(|x| x["id"] == attachment)).and_then(|x| x["fileName"].as_str()).unwrap_or("attachment").to_string();
                Ok((name, b.vault.decrypt_attachment(id, attachment, &enc).map_err(e)?))
            }
            Backend::Other(p) => p.attachment(self.local(id), attachment).map(|(n, d)| (n, Zeroizing::new(d))),
        }
    }

    pub fn add_attachment(&mut self, id: &str, name: &str, data: &[u8]) -> Result<(), String> {
        self.changes += 1;
        if let Backend::Bw(_) = self.backend {
            let on = self.writer()?;
            let (n, k, enc) = self.bw()?.vault.encrypt_attachment(id, name, data).map_err(e)?;
            on.client.upload_attachment(&on.session, id, &n, &k, &enc).map_err(e)?;
            return self.reload_item(id);
        }
        let l = self.local(id).to_string();
        match &mut self.backend {
            Backend::Other(p) => p.add_attachment(&l, name, data),
            _ => unreachable!(),
        }
    }

    pub fn delete_attachment(&mut self, id: &str, attachment: &str) -> Result<(), String> {
        self.changes += 1;
        if let Backend::Bw(_) = self.backend {
            let on = self.writer()?;
            on.client.delete_attachment(&on.session, id, attachment).map_err(e)?;
            return self.reload_item(id);
        }
        let l = self.local(id).to_string();
        match &mut self.backend {
            Backend::Other(p) => p.delete_attachment(&l, attachment),
            _ => unreachable!(),
        }
    }

    /// Items that ask for the master password stay closed until `verify_master` succeeded.
    pub fn check_reprompt(&self, id: &str) -> Result<(), String> {
        let needs = self.summary(id).map_or(false, |s| s.reprompt);
        if needs && matches!(self.backend, Backend::Bw(_)) && !self.reprompt_until.map_or(false, |t| t > Instant::now()) {
            return Err("reprompt".into());
        }
        Ok(())
    }

    /// Reads everything again, under the vault lock (after changes that touch many items).
    pub fn reload(&mut self) -> Result<(), String> {
        if let Backend::Bw(_) = self.backend {
            let on = self.online()?;
            let synced = on.client.sync(&on.session).map_err(e)?;
            self.bw_mut()?.vault = bw::Vault::from_sync(&synced, &on.session.user_key).map_err(e)?;
            self.persist();
        } else if let Backend::Other(p) = &mut self.backend {
            p.sync()?;
        }
        self.synced = Instant::now();
        Ok(())
    }

    /// Writes the offline snapshot (Bitwarden only: everything in it is encrypted).
    pub fn persist(&self) {
        if let (Backend::Bw(b), Some(path)) = (&self.backend, snapshot_path(&self.key)) {
            if let Some(on) = &b.online {
                let snap = bw::cache::Snapshot::new(&self.server, &on.session, b.vault.to_sync());
                let _ = write_private(&path, snap.to_json().to_string().as_bytes());
            }
        }
    }

    pub fn new(key: String, kind: &str, label: &str, server: &str, backend: Backend) -> Unlocked {
        Unlocked { local_favorites: load_local_favorites(&key), key, kind: kind.into(), label: label.into(), server: server.into(), backend, reprompt_until: None, changes: 0, synced: Instant::now() }
    }

    /// What unlocking with the PIN or Windows Hello needs to open this account again. Contains secrets.
    fn resume(&self) -> Value {
        let mut o = json!({ "key": self.key, "kind": self.kind, "label": self.label, "server": self.server });
        match &self.backend {
            Backend::Bw(b) => {
                o["snapshot"] = bw::cache::Snapshot::from_verifier(&self.server, &b.verifier, b.vault.to_sync()).to_json();
                o["userKey"] = json!(B64.encode(&*b.vault.user_key().to_bytes()));
                if let Some(on) = &b.online {
                    o["tokens"] = on.session.export();
                    o["device"] = json!(on.client.device_id);
                }
            }
            Backend::Other(p) => o["config"] = p.resume(),
        }
        o
    }

    fn from_resume(v: &Value) -> Result<Unlocked, String> {
        let t = |k: &str| v[k].as_str().unwrap_or_default();
        let backend = if t("kind") == "bitwarden" {
            let snap = bw::cache::Snapshot::from_json(&v["snapshot"]).map_err(e)?;
            let key = bw::crypto::SymKey::from_bytes(&B64.decode(t("userKey")).map_err(e)?).map_err(e)?;
            let (vault, session) = snap.resume(key, &v["tokens"]).map_err(e)?;
            let verifier = snap.verifier();
            let online = v["tokens"].is_object().then(|| {
                let mut client = bw::Client::new(t("server"));
                client.device_id = t("device").into();
                Arc::new(Online { client, session })
            });
            Backend::Bw(Bitwarden { vault, online, verifier })
        } else {
            Backend::Other(providers::connect(t("kind"), &v["config"])?)
        };
        Ok(Unlocked::new(t("key").into(), t("kind"), t("label"), t("server"), backend))
    }
}

/// Which account a command acts on.
#[derive(Clone)]
pub enum Target {
    /// The account that holds this item.
    Item(String),
    /// The account that holds this folder.
    Folder(String),
    /// The account with this key; the first one when none is given.
    Account(Option<String>),
}

pub fn unlocked<'a>(v: &'a mut Vault, t: &Target) -> Result<&'a mut Unlocked, String> {
    let list = match v {
        Vault::Open(l) => l,
        _ => return Err("locked".into()),
    };
    let found = match t {
        Target::Item(id) => list.iter().position(|u| u.summary(id).is_some()),
        Target::Folder(id) => list.iter().position(|u| u.folders().iter().any(|f| &f.0 == id)),
        Target::Account(Some(k)) => list.iter().position(|u| &u.key == k),
        Target::Account(None) => if list.is_empty() { None } else { Some(0) },
    };
    match found {
        Some(n) => Ok(&mut list[n]),
        None => Err(match t { Target::Account(_) => "account not unlocked".into(), _ => "no such item".into() }),
    }
}

/// Adds an unlocked account; an account that is already open is replaced.
pub fn add_account(shared: &SharedVault, u: Unlocked) {
    let mut g = shared.lock().unwrap();
    match &mut *g {
        Vault::Open(list) => match list.iter().position(|x| x.key == u.key) {
            Some(n) => list[n] = u,
            None => list.push(u),
        },
        other => *other = Vault::Open(vec![u]),
    }
    store_session(&g);
    let open: Vec<Holder> = match &*g {
        Vault::Open(l) => l.iter().map(Holder::of).collect(),
        _ => Vec::new(),
    };
    drop(g);
    protected::opened(&open);
}

/// Stable identifier of an account: FNV-1a over server and lower-cased e-mail, as 12 hex digits.
pub fn account_key(server: &str, email: &str) -> String {
    let text = format!("{}\n{}", server.trim().trim_end_matches('/').to_lowercase(), email.trim().to_lowercase());
    let mut h: u64 = 0xcbf29ce484222325;
    for b in text.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{:012x}", h & 0xffff_ffff_ffff)
}

pub fn snapshot_path(key: &str) -> Option<PathBuf> {
    config_dir().map(|d| d.join(format!("cache-{key}.json")))
}

pub(crate) fn read_json(name: &str) -> Value {
    config_dir().and_then(|d| std::fs::read_to_string(d.join(name)).ok()).and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(Value::Null)
}

pub(crate) fn write_json(name: &str, v: &Value) {
    if let Some(dir) = config_dir() {
        let _ = write_private(&dir.join(name), v.to_string().as_bytes());
    }
}

/// The accounts that were signed in before: `[{key, kind, server, email, color, config}]`, without secrets. Older
/// versions kept one account in `login.json` and `cache.json`; that account is moved over here.
pub fn saved_accounts_list() -> Vec<Value> {
    if let Value::Array(l) = read_json("accounts.json") {
        return l;
    }
    let Some(dir) = config_dir() else { return Vec::new() };
    let old = read_json("login.json");
    let (Some(server), Some(email)) = (old["server"].as_str(), old["email"].as_str()) else { return Vec::new() };
    let key = account_key(server, email);
    let _ = std::fs::rename(dir.join("cache.json"), dir.join(format!("cache-{key}.json")));
    let list = vec![json!({ "key": key, "server": server, "email": email })];
    save_accounts_list(&list);
    let _ = std::fs::remove_file(dir.join("login.json"));
    list
}

pub fn save_accounts_list(list: &[Value]) {
    write_json("accounts.json", &json!(list));
}

/// Remembers an account for the next start (nothing secret in `entry`).
pub fn remember_account(entry: Value) {
    let mut l = saved_accounts_list();
    match l.iter_mut().find(|a| a["key"] == entry["key"]) {
        Some(a) => {
            for (k, v) in entry.as_object().into_iter().flatten() {
                a[k] = v.clone();
            }
        }
        None => l.push(entry),
    }
    save_accounts_list(&l);
}

fn load_local_favorites(key: &str) -> HashSet<String> {
    read_json("favorites.json")[key].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(String::from)).collect()
}

fn save_local_favorites(key: &str, f: &HashSet<String>) {
    let mut v = read_json("favorites.json");
    if !v.is_object() {
        v = json!({});
    }
    v[key] = json!(f);
    write_json("favorites.json", &v);
}

/// Identifies this installation to Bitwarden servers. Kept, because a server treats every new id as a new device.
pub fn device_id() -> String {
    static ID: OnceLock<String> = OnceLock::new();
    ID.get_or_init(|| {
        if let Some(id) = read_json("device.json")["id"].as_str() {
            return id.to_string();
        }
        let id = bw::Client::new("").device_id;
        write_json("device.json", &json!({ "id": id }));
        id
    })
    .clone()
}

pub fn client_for(server: &str) -> bw::Client {
    let mut c = bw::Client::new(server);
    c.device_id = device_id();
    c
}

// ----- PIN and Windows Hello -----

/// Sessions sealed at locking time. Only the PIN or Windows Hello opens them, and only while the app runs. `disk` is
/// what Windows Hello may open after a restart.
#[derive(Default)]
pub struct Sealed {
    pin: Option<Vec<u8>>,
    hello: Option<Vec<u8>>,
    disk: Option<String>,
    tries: u32,
}

impl Sealed {
    pub fn by_pin(&self) -> bool {
        self.pin.is_some()
    }

    pub fn by_hello(&self) -> bool {
        self.hello.is_some() || self.disk.is_some()
    }

    fn usable(self) -> Option<Sealed> {
        (self.by_pin() || self.by_hello()).then_some(self)
    }

    /// What an earlier run left for Windows Hello.
    pub fn from_disk() -> Option<Sealed> {
        Sealed { disk: hello::load_session(), ..Sealed::default() }.usable()
    }
}

const PIN_KDF: bw::crypto::KdfConfig = bw::crypto::KdfConfig::Argon2id { iterations: 3, memory_mib: 64, parallelism: 1 };
pub const PIN_TRIES: u32 = 5;

pub fn has_pin() -> bool {
    read_json("pin.json")["public"].is_string()
}

/// Sets (or with an empty text removes) the PIN. Locking happens on a timer, without the PIN, hence a key pair: the
/// public key seals, the private key is stored encrypted under a key derived from the PIN.
pub fn set_pin(pin: &str) -> Result<(), String> {
    let Some(dir) = config_dir() else { return Err("no configuration folder".into()) };
    if pin.is_empty() {
        let _ = std::fs::remove_file(dir.join("pin.json"));
        return Ok(());
    }
    if !(4..=12).contains(&pin.chars().count()) || !pin.chars().all(|c| c.is_ascii_digit()) {
        return Err("The PIN needs 4 to 12 digits".into());
    }
    let mut raw = Zeroizing::new([0u8; 48]);
    getrandom::fill(&mut *raw).map_err(e)?;
    let secret: [u8; 32] = raw[..32].try_into().unwrap();
    let secret = crypto_box::SecretKey::from(secret);
    let salt = B64.encode(&raw[32..]);
    let key = bw::crypto::stretch_master_key(&*bw::crypto::derive_key(pin, &salt, &PIN_KDF).map_err(e)?);
    let private = bw::crypto::encrypt_sym(&secret.to_bytes(), &key).map_err(e)?;
    write_json("pin.json", &json!({ "v": 1, "salt": salt, "public": B64.encode(secret.public_key().as_bytes()), "private": private }));
    Ok(())
}

fn pin_public_key() -> Option<[u8; 32]> {
    B64.decode(read_json("pin.json")["public"].as_str()?).ok()?.try_into().ok()
}

fn seal(list: &[Unlocked]) -> Option<Sealed> {
    let (pin, hello) = (pin_public_key(), hello::public_key());
    if pin.is_none() && hello.is_none() {
        return None;
    }
    let plain = Zeroizing::new(json!({ "accounts": list.iter().map(Unlocked::resume).collect::<Vec<_>>(), "sessionKey": hello::export_key(), "since": session_since(), "hours": Settings::load().max_session_hours }).to_string());
    let sealed = |k: Option<[u8; 32]>| crypto_box::PublicKey::from(k?).seal(&mut crypto_box::aead::OsRng, plain.as_bytes()).ok();
    Sealed { pin: sealed(pin), hello: sealed(hello), ..Sealed::default() }.usable()
}

/// Brings the session file for Windows Hello up to date with the open accounts, if it is wanted.
pub fn store_session(v: &Vault) {
    if let Vault::Open(l) = v {
        hello::write_session(|| l.iter().filter(|u| hello::storable(&u.kind)).map(Unlocked::resume).collect());
    }
}

/// Locks everything. With a PIN or Windows Hello set the sessions are sealed first; `forget` skips that and also
/// deletes what Windows Hello could open after a restart.
pub fn lock_all(v: &mut Vault, forget: bool) {
    if let Vault::Open(l) = v {
        crate::browsers::learn(l);
    }
    crate::browsers::close_window();
    crate::fill::forget();
    if forget {
        hello::forget_session();
    } else {
        store_session(v);
    }
    let sealed = match v {
        Vault::Open(l) if !forget => seal(l),
        Vault::Locked(s) if !forget => s.take(),
        _ => None,
    };
    hello::deactivate();
    if sealed.is_none() {
        *session() = None;
    }
    *v = Vault::Locked(sealed);
}

/// Whether this is the PIN, while the accounts are open (before an export). Slow: call from a worker thread.
pub fn pin_matches(pin: &str) -> bool {
    let p = read_json("pin.json");
    bw::crypto::derive_key(pin, p["salt"].as_str().unwrap_or(""), &PIN_KDF).map_or(false, |k| bw::crypto::decrypt_sym(p["private"].as_str().unwrap_or(""), &bw::crypto::stretch_master_key(&k)).is_ok())
}

/// Deletes offline copies that were not renewed for `days` days (0 = keep them all).
pub fn expire_snapshots(days: u64) {
    if days == 0 {
        return;
    }
    let Some(dir) = config_dir() else { return };
    for f in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = f.file_name().to_string_lossy().to_string();
        let age = f.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
        if name.starts_with("cache-") && name.ends_with(".json") && age.map_or(false, |a| a.as_secs() > days * 86_400) {
            let _ = std::fs::remove_file(f.path());
        }
    }
}

/// When the running session began, that is when the first master password was entered. Unlocking with the PIN or Windows
/// Hello goes on with the same session, so the time is sealed together with it.
static SESSION: Mutex<Option<(Instant, SystemTime)>> = Mutex::new(None);

fn session() -> MutexGuard<'static, Option<(Instant, SystemTime)>> {
    SESSION.lock().unwrap_or_else(|p| p.into_inner())
}

/// Beginning of the running session in seconds since 1970; it begins now if there was none.
pub fn session_since() -> u64 {
    let (_, wall) = *session().get_or_insert_with(|| (Instant::now(), SystemTime::now()));
    wall.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Goes on with a session that began at `since`; false if it is older than `hours` (0 = no limit).
pub fn continue_session(since: Option<u64>, hours: u64) -> bool {
    let now = SystemTime::now();
    let start = since.map(|s| SystemTime::UNIX_EPOCH + Duration::from_secs(s)).unwrap_or(SystemTime::UNIX_EPOCH);
    match now.duration_since(start) {
        Ok(age) if hours == 0 || age.as_secs() < hours * 3600 => {
            // the monotonic clock may not reach back that far; then the other one alone counts
            *session() = Some((Instant::now().checked_sub(age).unwrap_or_else(Instant::now), start));
            true
        }
        // a beginning in the future: the clock was set back, so the age is unknown
        Err(_) if hours == 0 => true,
        _ => false,
    }
}

/// Whether the session has lasted `hours`. Called regularly.
pub fn session_over(v: &Vault, hours: u64) -> bool {
    if matches!(v, Vault::Open(_)) {
        session_since();
    }
    // the monotonic clock may stand still while the computer sleeps, the other one can be set back
    let age = session().map(|(start, wall)| start.elapsed().max(wall.elapsed().unwrap_or_default()));
    hours > 0 && !matches!(v, Vault::Demo(_)) && age.map_or(false, |a| a.as_secs() >= hours * 3600)
}

/// Opens the sealed sessions. After too many wrong PINs they are thrown away. Slow: call from a worker thread.
pub fn unlock_pin(shared: &SharedVault, pin: &str) -> Result<usize, String> {
    let data = match &*shared.lock().unwrap() {
        Vault::Locked(Some(Sealed { pin: Some(d), .. })) => d.clone(),
        _ => return Err("The PIN works only after locking; sign in with the master password".into()),
    };
    let p = read_json("pin.json");
    let key = bw::crypto::stretch_master_key(&*bw::crypto::derive_key(pin, p["salt"].as_str().unwrap_or(""), &PIN_KDF).map_err(e)?);
    let private = bw::crypto::decrypt_sym(p["private"].as_str().unwrap_or(""), &key).ok().and_then(|k| <[u8; 32]>::try_from(&k[..]).ok());
    let Some(private) = private else {
        let mut g = shared.lock().unwrap();
        if let Vault::Locked(s) = &mut *g {
            let left = s.as_mut().map(|s| { s.tries += 1; PIN_TRIES.saturating_sub(s.tries) }).unwrap_or(0);
            if left == 0 {
                // Windows Hello counts its own attempts and stays usable
                *s = s.take().and_then(|s| Sealed { pin: None, ..s }.usable());
                return Err("Wrong PIN. Too many attempts: sign in with the master password".into());
            }
            return Err(format!("Wrong PIN, {left} attempts left"));
        }
        return Err("Wrong PIN".into());
    };
    let plain = Zeroizing::new(crypto_box::SecretKey::from(private).unseal(&data).map_err(|_| "The sealed session cannot be read".to_string())?);
    open_sealed(shared, &plain, None)
}

/// Asks Windows Hello and opens the sealed sessions. Slow: call from a worker thread.
pub fn unlock_hello(shared: &SharedVault) -> Result<usize, String> {
    let (memory, disk) = match &*shared.lock().unwrap() {
        Vault::Locked(Some(s)) if s.by_hello() => (s.hello.clone(), s.disk.clone()),
        _ => return Err("Windows Hello works only after locking; sign in with the master password".into()),
    };
    let secret = hello::open_secret()?;
    let plain = match (memory, disk) {
        (Some(m), _) => Zeroizing::new(crypto_box::SecretKey::from(*secret).unseal(&m).map_err(|_| "The sealed session cannot be read".to_string())?),
        (None, d) => hello::read_session(&d.unwrap_or_default(), &secret)?,
    };
    open_sealed(shared, &plain, Some(&secret))
}

/// Opens the accounts of a sealed session; returns how many could not be opened.
fn open_sealed(shared: &SharedVault, plain: &[u8], secret: Option<&hello::Secret>) -> Result<usize, String> {
    let v: Value = serde_json::from_slice(plain).map_err(e)?;
    let (mut open, mut failed) = (Vec::new(), Vec::new());
    for a in v["accounts"].as_array().into_iter().flatten() {
        match Unlocked::from_resume(a) {
            Ok(u) => open.push(u),
            Err(x) => failed.push(x),
        }
    }
    if open.is_empty() {
        return Err(failed.pop().unwrap_or_else(|| "Nothing to unlock".into()));
    }
    protected::opened(&open.iter().map(Holder::of).collect::<Vec<_>>());
    let mut hours = Settings::load().max_session_hours;
    if !protected::readable() {
        // the limit from when the session was sealed
        hours = [hours, v["hours"].as_u64().unwrap_or(0)].into_iter().filter(|h| *h > 0).min().unwrap_or(0);
    }
    let mut g = shared.lock().unwrap();
    // the sessions may have been thrown away while the prompt was open
    if !matches!(*g, Vault::Locked(Some(_))) {
        return Err("locked".into());
    }
    if !continue_session(v["since"].as_u64(), hours) {
        lock_all(&mut g, true);
        return Err("The longest session time is over: sign in with the master password".into());
    }
    match secret {
        Some(s) => hello::activate(s),
        None => hello::import_key(&v["sessionKey"]),
    }
    *g = Vault::Open(open);
    Ok(failed.len())
}

/// Stops keeping accounts for after a restart if Windows protects the key by software only. Asks Windows, so call it from
/// a worker thread. Returns whether something was dropped.
pub fn drop_unsafe_session(shared: &SharedVault) -> bool {
    if !hello::keeps_session_unsafely() {
        return false;
    }
    let mut g = shared.lock().unwrap();
    hello::set_restart(false);
    if let Vault::Locked(s) = &mut *g {
        *s = s.take().and_then(|s| Sealed { disk: None, ..s }.usable());
    }
    true
}

/// Before setting up again: clears what is left of a key that Windows no longer has. Call it from a worker thread.
pub fn renew_lost_hello(shared: &SharedVault) {
    if hello::lost_key() {
        remove_hello(shared);
    }
}

/// Removes Windows Hello, also from what is sealed at the moment.
pub fn remove_hello(shared: &SharedVault) {
    let mut g = shared.lock().unwrap();
    hello::remove();
    if let Vault::Locked(s) = &mut *g {
        *s = s.take().and_then(|s| Sealed { hello: None, disk: None, ..s }.usable());
    }
}

// ----- synchronization -----

/// Synchronizes accounts whose last run is older than `max_age` (all when `None`). The network part runs without the
/// vault lock, so the window stays usable. Returns whether anything was read, and the errors by account label.
pub fn sync_accounts(shared: &SharedVault, only: Option<&str>, max_age: Option<Duration>) -> (bool, Vec<String>) {
    let due: Vec<(String, String)> = match &*shared.lock().unwrap() {
        Vault::Open(l) => l.iter().filter(|u| only.map_or(true, |k| u.key == k) && max_age.map_or(true, |m| u.synced.elapsed() >= m)).map(|u| (u.key.clone(), u.label.clone())).collect(),
        _ => vec![],
    };
    let (mut any, mut errors) = (false, Vec::new());
    for (key, label) in due {
        match sync_one(shared, &key) {
            Ok(()) => any = true,
            Err(x) if x == "locked" => {}
            // a question is answered in the window, which recognizes it only on its own
            Err(x) if crate::trust::is_question(&x) => return (any, vec![x]),
            Err(x) => errors.push(format!("{label}: {x}")),
        }
    }
    if any {
        store_session(&shared.lock().unwrap());
    }
    (any, errors)
}

fn sync_one(shared: &SharedVault, key: &str) -> Result<(), String> {
    let target = Target::Account(Some(key.into()));
    for _ in 0..2 {
        let (on, changes) = {
            let mut g = shared.lock().unwrap();
            let u = unlocked(&mut g, &target)?;
            u.synced = Instant::now(); // also after an error: the next regular run tries again
            match &u.backend {
                Backend::Bw(b) => match &b.online {
                    Some(on) => (on.clone(), u.changes),
                    None => return Err("offline; lock and unlock the account to connect again".into()),
                },
                Backend::Other(_) => return u.reload(),
            }
        };
        let synced = on.client.sync(&on.session).map_err(e)?;
        let v = bw::Vault::from_sync(&synced, &on.session.user_key).map_err(e)?;
        let mut g = shared.lock().unwrap();
        let u = unlocked(&mut g, &target)?;
        if u.changes == changes {
            u.bw_mut()?.vault = v;
            u.persist();
            return Ok(());
        }
    }
    Ok(()) // changed twice meanwhile: the next run brings it up to date
}

// ----- settings -----

/// Time of the last user action; the vault locks itself after the configured idle time.
pub struct Activity(Mutex<Instant>);

impl Activity {
    pub fn new() -> Activity {
        Activity(Mutex::new(Instant::now()))
    }
    pub fn touch(&self) {
        *self.0.lock().unwrap() = Instant::now();
    }
    pub fn idle_secs(&self) -> u64 {
        self.0.lock().unwrap().elapsed().as_secs()
    }
}

#[derive(Clone)]
pub struct Settings {
    /// Seconds without use until the vault locks; 0 = never.
    pub autolock_secs: u64,
    /// Seconds until a copied secret leaves the clipboard; 0 = keep.
    pub clipboard_secs: u64,
    /// Nothing may be copied to the clipboard from OmniVault.
    pub no_copy: bool,
    /// Global shortcut that opens the window with the search focused; empty = none.
    pub hotkey: String,
    /// Closing the window hides it to the tray (true) or quits the app (false).
    pub close_to_tray: bool,
    /// The user was told once that closing leaves the app in the tray.
    pub tray_explained: bool,
    /// Show the window when the app starts (true) or start in the tray only (false).
    pub show_on_start: bool,
    /// Minutes between automatic synchronizations; 0 = only by hand.
    pub sync_mins: u64,
    /// The breach check may ask the service (only prefixes of hashes leave the computer).
    pub breach_check: bool,
    /// Lock when the screen is locked or the computer was asleep.
    pub lock_with_screen: bool,
    /// Hours after which the master passwords are needed again, also while the app is in use; 0 = no limit.
    pub max_session_hours: u64,
    /// Keep the window out of screenshots and shared screens (Windows, macOS).
    pub hide_from_capture: bool,
    /// Days after which an offline copy that was not renewed is deleted; 0 = never.
    pub offline_days: u64,
    /// What to do about new versions: "auto", "notify" or "off". Empty = not decided yet, which means no connection.
    pub update_mode: String,
    /// Interface language; empty = as the system.
    pub language: String,
}

pub const DEFAULT_HOTKEY: &str = "CommandOrControl+Shift+Space";

impl Settings {
    /// The settings that apply now. The security settings are kept encrypted, see `protected`.
    pub fn load() -> Settings {
        let plain = read_json("settings.json");
        Settings::of(&plain, &protected::settings(&plain))
    }

    /// Without the security settings: for calls that end again at once.
    pub fn plain() -> Settings {
        Settings::of(&read_json("settings.json"), &json!({}))
    }

    pub fn of(v: &Value, protected: &Value) -> Settings {
        let (n, b) = (|k: &str, d: u64| protected[k].as_u64().unwrap_or(d), |k: &str, d: bool| protected[k].as_bool().unwrap_or(d));
        Settings {
            autolock_secs: n("autolockSecs", 300), clipboard_secs: n("clipboardSecs", 30), no_copy: b("noCopy", false), hotkey: v["hotkey"].as_str().unwrap_or(DEFAULT_HOTKEY).to_string(),
            close_to_tray: v["closeToTray"] != false, tray_explained: v["trayExplained"] == true, show_on_start: v["showOnStart"] != false, sync_mins: n("syncMins", 10), breach_check: b("breachCheck", false), lock_with_screen: b("lockWithScreen", true),
            max_session_hours: n("maxSessionHours", 0), hide_from_capture: b("hideFromCapture", true), offline_days: n("offlineDays", 0), update_mode: crate::updates::mode(&v["updateMode"]).unwrap_or_default(),
            language: v["language"].as_str().unwrap_or("").to_string(),
        }
    }
    pub fn json(&self) -> Value {
        json!({ "autolockSecs": self.autolock_secs, "clipboardSecs": self.clipboard_secs, "noCopy": self.no_copy, "hotkey": self.hotkey, "closeToTray": self.close_to_tray, "trayExplained": self.tray_explained, "showOnStart": self.show_on_start,
            "syncMins": self.sync_mins, "breachCheck": self.breach_check, "lockWithScreen": self.lock_with_screen,
            "maxSessionHours": self.max_session_hours, "hideFromCapture": self.hide_from_capture, "offlineDays": self.offline_days, "updateMode": self.update_mode, "language": self.language })
    }
    /// The security settings.
    pub fn protected(&self) -> Value {
        let v = self.json();
        json!(protected::SETTINGS.iter().map(|k| (k.to_string(), v[*k].clone())).collect::<serde_json::Map<_, _>>())
    }

    pub fn store(&self) -> Result<(), String> {
        self.store_plain();
        let before = Settings::load().protected();
        let now = self.protected();
        // only what was changed: while the stored settings are unknown, stricter ones apply that nobody chose
        for k in protected::SETTINGS.iter().filter(|k| now[**k] != before[**k]) {
            protected::put(&["settings", k], now[*k].clone())?;
        }
        Ok(())
    }

    /// Stores everything but the security settings. What an earlier version left in the file stays until it was moved.
    pub fn store_plain(&self) {
        let (mut file, v) = (read_json("settings.json"), self.json());
        if !file.is_object() {
            file = json!({});
        }
        for (k, x) in v.as_object().into_iter().flatten().filter(|(k, _)| !protected::SETTINGS.contains(&k.as_str())) {
            file[k] = x.clone();
        }
        write_json("settings.json", &file);
    }
}

/// Colors of the saved accounts by key.
pub fn account_colors() -> HashMap<String, Value> {
    saved_accounts_list().into_iter().filter_map(|a| Some((a["key"].as_str()?.to_string(), a["color"].clone()))).collect()
}
