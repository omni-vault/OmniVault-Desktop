//! KeePass databases (`.kdbx`) opened directly, without KeePass or KeePassXC running. KDBX 4 can be changed; KDBX 3 and
//! `.kdb` are read only.

use crate::io::Imported;
use crate::{login, summarize, text, uris, Caps, Provider, Result, Summary};
use keepass::config::DatabaseVersion;
use keepass::db::{fields, Entry, EntryId, EntryRef, GroupId, GroupRef, Times, Value as Field};
use keepass::{Database, DatabaseKey};
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const OTP: &str = "otp";

fn open(bytes: &[u8], password: &str, keyfile: Option<&[u8]>) -> Result<(Database, DatabaseKey)> {
    let mut key = DatabaseKey::new();
    if !password.is_empty() || keyfile.is_none() {
        key = key.with_password(password);
    }
    if let Some(mut k) = keyfile {
        key = key.with_keyfile(&mut k).map_err(|e| format!("Unreadable key file: {e}"))?;
    }
    use keepass::db::DatabaseOpenError as E;
    let db = Database::parse(bytes, key.clone()).map_err(|e| match e {
        E::Key(_) | E::Cryptography(_) => "Wrong password or key file".to_string(),
        E::UnsupportedVersion | E::VersionParse(_) => "Not a KeePass database this app can read".into(),
        // a wrong key shows up in the block or header checks of the format
        e if e.to_string().to_lowercase().contains("key") || e.to_string().to_lowercase().contains("hash") || e.to_string().to_lowercase().contains("hmac") => "Wrong password or key file".into(),
        e => format!("The database could not be read: {e}"),
    })?;
    Ok((db, key))
}

/// Authenticator key of an entry: `otp` (KeePassXC), KeePass 2's `TimeOtp-*` or the older TrayTotp fields.
fn totp_of(e: &Entry) -> String {
    let get = |k: &str| e.get(k).unwrap_or("").trim().to_string();
    if !get(OTP).is_empty() {
        return get(OTP);
    }
    let secret = get("TimeOtp-Secret-Base32");
    if !secret.is_empty() {
        let (d, p, a) = (get("TimeOtp-Length"), get("TimeOtp-Period"), get("TimeOtp-Algorithm"));
        if d.is_empty() && p.is_empty() && a.is_empty() {
            return secret;
        }
        let alg = if a.contains("512") { "SHA512" } else if a.contains("256") { "SHA256" } else { "SHA1" };
        return format!("otpauth://totp/x?secret={}&digits={}&period={}&algorithm={alg}", secret.replace(' ', ""), if d.is_empty() { "6" } else { &d }, if p.is_empty() { "30" } else { &p });
    }
    let seed = get("TOTP Seed");
    if seed.is_empty() {
        return seed;
    }
    match get("TOTP Settings").split_once(';') {
        Some((p, d)) if d.chars().all(|c| c.is_ascii_digit()) => format!("otpauth://totp/x?secret={}&digits={d}&period={p}", seed.replace(' ', "")),
        _ => seed,
    }
}

fn is_url_field(k: &str) -> bool {
    k == "KP2A_URL" || k.starts_with("KP2A_URL_")
}

/// Fields the view shows in a place of their own.
fn is_known(k: &str) -> bool {
    fields::KNOWN_FIELDS.contains(&k) || k == OTP || is_url_field(k) || k.starts_with("TimeOtp-") || k == "TOTP Seed" || k == "TOTP Settings"
}

fn view(e: &EntryRef, folder: Option<String>, deleted: bool) -> Value {
    let get = |k: &str| e.get(k).unwrap_or("").to_string();
    let mut urls = vec![get(fields::URL)];
    let mut extra: Vec<&String> = e.fields.keys().filter(|k| is_url_field(k)).collect();
    extra.sort();
    urls.extend(extra.iter().map(|k| get(k)));
    urls.retain(|u| !u.is_empty());
    let mut custom: Vec<(&String, &Field<String>)> = e.fields.iter().filter(|(k, _)| !is_known(k)).collect();
    custom.sort_by(|a, b| a.0.cmp(b.0));
    let mut history = Vec::new();
    let mut last = get(fields::PASSWORD);
    if let Some(h) = &e.history {
        let mut versions: Vec<&Entry> = h.get_entries().iter().collect();
        versions.sort_by_key(|v| std::cmp::Reverse(v.times.last_modification)); // newest first; equal times keep the library's order
        for v in versions {
            let p = v.get_password().unwrap_or("");
            if !p.is_empty() && p != last {
                history.push(json!({ "password": p, "lastUsedDate": v.times.last_modification.map(|t| format!("{}Z", t.format("%Y-%m-%dT%H:%M:%S"))) }));
                last = p.to_string();
            }
        }
        history.reverse(); // oldest first, as Bitwarden's order in the view
    }
    let mut att: Vec<Value> = e.attachments_named().map(|(n, a)| json!({ "id": n, "fileName": n, "size": a.data.get().len(), "sizeName": size_name(a.data.get().len()) })).collect();
    att.sort_by(|a, b| a["fileName"].as_str().cmp(&b["fileName"].as_str()));
    let is_login = !get(fields::USERNAME).is_empty() || !get(fields::PASSWORD).is_empty() || !urls.is_empty() || !totp_of(e).is_empty();
    let is_note = !is_login && !get(fields::NOTES).is_empty();
    let mut out = json!({
        "id": e.id().uuid().to_string(), "type": if is_note { 2 } else { 1 }, "name": get(fields::TITLE), "notes": get(fields::NOTES), "favorite": e.tags.iter().any(|t| t == "Favorite"),
        "folderId": folder, "deleted": deleted, "reprompt": false,
        "revisionDate": e.times.last_modification.map(|t| format!("{}Z", t.format("%Y-%m-%dT%H:%M:%S"))),
        "fields": custom.iter().map(|(k, v)| json!({ "name": k, "value": v.get(), "type": v.is_protected() as u8 })).collect::<Vec<_>>(),
        "history": history, "attachments": att, "tags": e.tags,
    });
    if !is_note {
        out["login"] = json!({ "username": get(fields::USERNAME), "password": get(fields::PASSWORD), "totp": totp_of(e), "uris": urls, "passkeys": [] });
    }
    out
}

pub(crate) fn size_name(n: usize) -> String {
    match n {
        0..=1023 => format!("{n} B"),
        1024..=1048575 => format!("{:.1} KB", n as f64 / 1024.0),
        _ => format!("{:.1} MB", n as f64 / 1048576.0),
    }
}

fn walk(g: &GroupRef, prefix: &str, id: Option<String>, bin: Option<GroupId>, deleted: bool, folders: &mut Vec<(String, String)>, items: &mut Vec<Value>) {
    for e in g.entries() {
        items.push(view(&e, id.clone().filter(|_| !deleted), deleted));
    }
    for c in g.groups() {
        let gone = deleted || Some(c.id()) == bin;
        let name = if prefix.is_empty() { c.name.clone() } else { format!("{prefix}/{}", c.name) };
        let gid = c.id().uuid().to_string();
        if !gone {
            folders.push((gid.clone(), name.clone()));
        }
        walk(&c, &name, Some(gid), bin, gone, folders, items);
    }
}

fn read_all(db: &Database) -> (Vec<(String, String)>, Vec<Value>) {
    let (mut folders, mut items) = (Vec::new(), Vec::new());
    walk(&db.root(), "", None, db.recycle_bin().map(|b| b.id()), false, &mut folders, &mut items);
    folders.sort_by_key(|f| f.1.to_lowercase());
    (folders, items)
}

/// Items of a database for the file import (the recycle bin stays behind).
pub fn import(bytes: &[u8], password: &str) -> Result<(Vec<Imported>, Vec<String>)> {
    let (db, _) = open(bytes, password, None)?;
    let (folders, items) = read_all(&db);
    let trash = items.iter().filter(|i| i["deleted"] == true).count();
    let out = items.into_iter().filter(|i| i["deleted"] != true).map(|mut i| {
        let folder = folders.iter().find(|f| Some(f.0.as_str()) == i["folderId"].as_str()).map(|f| f.1.clone());
        let files = entry_id(text(&i, "id")).and_then(|x| db.entry(x)).map(|e| e.attachments_named().map(|(n, a)| (n.to_string(), a.data.get().clone())).collect()).unwrap_or_default();
        i["attachments"] = json!([]);
        Imported { folder, item: i, files }
    }).collect();
    Ok((out, if trash > 0 { vec![format!("{trash} items in the recycle bin are not imported")] } else { vec![] }))
}

/// KeePass 2 XML export (KeePass, KeePassXC).
pub fn import_xml(xml: &str) -> Result<Vec<Imported>> {
    use quick_xml::{events::Event, Reader};
    type Fields = std::collections::HashMap<String, Field<String>>;
    struct Group { name: String, uuid: String }
    let mut r = Reader::from_str(xml);
    #[allow(clippy::type_complexity)]
    let (mut path, mut groups, mut out): (Vec<String>, Vec<Group>, Vec<(Vec<String>, bool, Fields)>) = (vec![], vec![], vec![]);
    let (mut bin, mut entry, mut key, mut value, mut protected, mut buf): (String, Option<Fields>, String, String, bool, String) = Default::default();
    loop {
        match r.read_event().map_err(|e| format!("Not a valid XML file: {e}"))? {
            Event::Start(t) => {
                let name = String::from_utf8_lossy(t.name().as_ref()).to_string();
                buf.clear();
                match name.as_str() {
                    "Group" => groups.push(Group { name: String::new(), uuid: String::new() }),
                    "Entry" if !path.iter().any(|p| p == "History") => entry = Some(Fields::new()),
                    "String" => { key.clear(); value.clear(); protected = false; }
                    "Value" => protected = t.attributes().flatten().any(|a| matches!(a.key.as_ref(), b"Protected" | b"ProtectInMemory") && a.value.as_ref().eq_ignore_ascii_case(b"true")),
                    _ => {}
                }
                path.push(name);
            }
            Event::Text(t) => buf.push_str(&t.xml_content().map_err(|e| e.to_string())?),
            Event::GeneralRef(g) => {
                let g = String::from_utf8_lossy(&g).to_string();
                match g.as_str() {
                    "amp" => buf.push('&'), "lt" => buf.push('<'), "gt" => buf.push('>'), "quot" => buf.push('"'), "apos" => buf.push('\''),
                    n => if let Some(c) = n.strip_prefix("#x").and_then(|h| u32::from_str_radix(h, 16).ok()).or_else(|| n.strip_prefix('#').and_then(|d| d.parse().ok())).and_then(char::from_u32) { buf.push(c) },
                }
            }
            Event::CData(t) => buf.push_str(&String::from_utf8_lossy(&t)),
            Event::End(_) => {
                let name = path.pop().unwrap_or_default();
                let parent = path.last().map(String::as_str).unwrap_or("");
                let in_history = path.iter().any(|p| p == "History");
                match (name.as_str(), parent) {
                    ("RecycleBinUUID", _) => bin = buf.trim().to_string(),
                    ("Name", "Group") => if let Some(g) = groups.last_mut() { g.name = std::mem::take(&mut buf) },
                    ("UUID", "Group") => if let Some(g) = groups.last_mut() { g.uuid = buf.trim().to_string() },
                    ("Key", "String") => key = std::mem::take(&mut buf),
                    ("Value", "String") => value = std::mem::take(&mut buf),
                    ("String", "Entry") if !in_history => if let Some(e) = entry.as_mut() {
                        e.insert(key.clone(), if protected { Field::protected(value.clone()) } else { Field::unprotected(value.clone()) });
                    },
                    ("Entry", _) if !in_history => if let Some(e) = entry.take() {
                        let gone = groups.iter().any(|g| !g.uuid.is_empty() && g.uuid == bin);
                        out.push((groups.iter().skip(1).map(|g| g.name.clone()).collect(), gone, e));
                    },
                    ("Group", _) => { groups.pop(); }
                    _ => {}
                }
                buf.clear();
            }
            Event::Empty(t) => if t.name().as_ref() == b"Value" { value.clear() },
            Event::Eof => break,
            _ => {}
        }
    }
    // the same mapping as for an opened database
    let mut db = Database::new();
    let mut ids = Vec::new();
    for (folder, gone, e) in out.into_iter().filter(|x| !x.1) {
        debug_assert!(!gone);
        let mut root = db.root_mut();
        let mut n = root.add_entry();
        n.fields = e;
        ids.push((n.id(), folder.join("/")));
    }
    if ids.is_empty() {
        return Err("No entries in this KeePass file".into());
    }
    Ok(ids.into_iter().filter_map(|(id, folder)| Some(Imported { folder: Some(folder).filter(|f| !f.is_empty()), item: view(&db.entry(id)?, None, false), files: vec![] })).collect())
}

fn entry_id(id: &str) -> Option<EntryId> {
    Some(EntryId::from_uuid(id.parse().ok()?))
}

fn group_id(id: &str) -> Option<GroupId> {
    Some(GroupId::from_uuid(id.parse().ok()?))
}

pub struct Kdbx {
    path: PathBuf,
    password: Zeroizing<String>,
    keyfile_path: Option<PathBuf>,
    key: DatabaseKey,
    db: Database,
    /// Content of the file as last read or written: a change by another program must not be overwritten.
    seen: u64,
    backed_up: bool,
    items: Vec<Summary>,
    folders: Vec<(String, String)>,
}

fn hash(b: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    b.hash(&mut h);
    h.finish()
}

impl Kdbx {
    pub fn open(path: &str, password: &str, keyfile: Option<&str>) -> Result<Kdbx> {
        let path = PathBuf::from(path.trim());
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let keyfile_path = keyfile.map(str::trim).filter(|k| !k.is_empty()).map(PathBuf::from);
        let kf = keyfile_path.as_ref().map(|p| std::fs::read(p).map(Zeroizing::new).map_err(|e| format!("{}: {e}", p.display()))).transpose()?;
        let (db, key) = open(&bytes, password, kf.as_ref().map(|k| k.as_slice()))?;
        let mut k = Kdbx { path, password: Zeroizing::new(password.into()), keyfile_path, key, db, seen: hash(&bytes), backed_up: false, items: vec![], folders: vec![] };
        k.index();
        Ok(k)
    }

    /// Creates an empty database (KDBX 4, Argon2) at `path`; refuses to overwrite a file.
    pub fn create(path: &str, password: &str) -> Result<Kdbx> {
        let p = Path::new(path.trim());
        if p.exists() {
            return Err("This file already exists".into());
        }
        let mut db = Database::new();
        db.meta.database_name = p.file_stem().map(|s| s.to_string_lossy().to_string());
        db.root_mut().name = "Root".into();
        let key = DatabaseKey::new().with_password(password);
        let mut buf = Vec::new();
        db.save(&mut buf, key).map_err(|e| e.to_string())?;
        write_atomic(p, &buf)?;
        Kdbx::open(path, password, None)
    }

    fn index(&mut self) {
        let (folders, items) = read_all(&self.db);
        self.items = items.iter().map(summarize).collect();
        self.folders = folders;
    }

    fn writable(&self) -> bool {
        matches!(self.db.config.version, DatabaseVersion::KDB4(_))
    }

    /// Applies a change to a copy and keeps it only when the file was written.
    fn change<T>(&mut self, f: impl FnOnce(&mut Database) -> Result<T>) -> Result<T> {
        if !self.writable() {
            return Err("This database has an old format (KDBX 3 or KDB) and is read only here. Save it as KDBX 4 in KeePass or KeePassXC to change it.".into());
        }
        let disk = std::fs::read(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        if hash(&disk) != self.seen {
            self.sync()?;
            return Err("The database was changed by another program. It has been loaded again; please repeat the change.".into());
        }
        let mut db = self.db.clone();
        let out = f(&mut db)?;
        if !matches!(db.config.version, DatabaseVersion::KDB4(1)) {
            db.upgrade().map_err(|e| e.to_string())?;
        }
        let mut buf = Vec::new();
        db.save(&mut buf, self.key.clone()).map_err(|e| format!("The database could not be written: {e}"))?;
        // read back before anything on disk is replaced
        let check = Database::parse(&buf, self.key.clone()).map_err(|e| format!("The new file failed its check, nothing was changed: {e}"))?;
        if check.num_entries() != db.num_entries() || check.num_groups() != db.num_groups() || check.num_attachments() != db.num_attachments() {
            return Err("The new file failed its check, nothing was changed".into());
        }
        if !self.backed_up {
            let mut b = self.path.clone().into_os_string();
            b.push(".bak");
            write_atomic(Path::new(&b), &disk)?;
            self.backed_up = true;
        }
        write_atomic(&self.path, &buf)?;
        self.seen = hash(&buf);
        self.db = db;
        self.index();
        Ok(out)
    }

    fn entry(&self, id: &str) -> Result<EntryRef<'_>> {
        entry_id(id).and_then(|i| self.db.entry(i)).ok_or_else(|| "no such item".into())
    }
}

/// Writes next to the target and renames, so that a crash never leaves half a database.
fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let e = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut tmp = path.to_path_buf().into_os_string();
    tmp.push(".ov-tmp");
    let tmp = PathBuf::from(tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        o.mode(std::fs::metadata(path).map(|m| m.permissions().mode() & 0o777).unwrap_or(0o600));
    }
    let mut f = o.open(&tmp).map_err(e)?;
    f.write_all(data).and_then(|_| f.sync_all()).map_err(e)?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(e)
}

/// Writes the edited values into an entry; fields that did not change keep their protection.
fn apply(e: &mut Entry, plain: &Value) {
    let mut set = |k: &str, v: &str, protect: bool| {
        if v.is_empty() && !matches!(k, fields::TITLE | fields::USERNAME | fields::PASSWORD | fields::URL | fields::NOTES) {
            e.fields.remove(k);
        } else if e.get(k) != Some(v) {
            let p = protect || e.fields.get(k).map_or(false, |f| f.is_protected());
            e.set(k, if p { Field::protected(v.to_string()) } else { Field::unprotected(v.to_string()) });
        }
    };
    set(fields::TITLE, text(plain, "name"), false);
    set(fields::NOTES, text(plain, "notes"), false);
    if plain["login"].is_object() {
        let u = uris(plain);
        set(fields::USERNAME, login(plain, "username"), false);
        set(fields::PASSWORD, login(plain, "password"), true);
        set(fields::URL, u.first().map_or("", |x| x), false);
        for n in 0..u.len().max(20) {
            let k = if n == 0 { "KP2A_URL".to_string() } else { format!("KP2A_URL_{n}") };
            set(&k, u.get(n + 1).map_or("", |x| x), false);
        }
    }
    if plain["login"].is_object() && login(plain, "totp") != totp_of(e) {
        for k in ["TimeOtp-Secret-Base32", "TimeOtp-Length", "TimeOtp-Period", "TimeOtp-Algorithm", "TOTP Seed", "TOTP Settings"] {
            e.fields.remove(k);
        }
        let t = login(plain, "totp");
        if t.is_empty() {
            e.fields.remove(OTP);
        } else {
            // KeePassXC wants the otpauth form
            let secret: String = t.chars().filter(|c| !c.is_whitespace()).collect();
            let v = if t.starts_with("otpauth://") { t.to_string() } else { format!("otpauth://totp/{}?secret={secret}&period=30&digits=6", pct(if text(plain, "name").is_empty() { "OmniVault" } else { text(plain, "name") })) };
            e.set(OTP, Field::protected(v));
        }
    }
    if let Some(list) = plain["fields"].as_array() {
        let names: Vec<&str> = list.iter().map(|f| text(f, "name")).collect();
        e.fields.retain(|k, _| is_known(k) || names.contains(&k.as_str()));
        for f in list.iter().filter(|f| !text(f, "name").is_empty() && !is_known(text(f, "name"))) {
            let v = text(f, "value").to_string();
            e.set(text(f, "name"), if f["type"].as_u64() == Some(1) { Field::protected(v) } else { Field::unprotected(v) });
        }
    }
    if let Some(fav) = plain["favorite"].as_bool() {
        e.tags.retain(|t| t != "Favorite");
        if fav {
            e.tags.push("Favorite".into());
        }
    }
    e.times.last_modification = Some(Times::now());
}

fn add(db: &mut Database, plain: &Value) -> Result<String> {
    let gid = plain["folderId"].as_str().and_then(group_id).unwrap_or_else(|| db.root().id());
    let mut g = db.group_mut(gid).ok_or("no such folder")?;
    let mut e = g.add_entry();
    e.times.creation = Some(Times::now());
    apply(&mut e, plain);
    Ok(e.id().uuid().to_string())
}

fn pct(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

impl Provider for Kdbx {
    fn caps(&self) -> Caps {
        let w = self.writable();
        Caps { write: w, types: &[1, 2], folders: w, moves: w, attachments: true, passkeys: false, ..Caps::ALL }
    }

    fn sync(&mut self) -> Result<()> {
        let bytes = std::fs::read(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        if hash(&bytes) == self.seen {
            return Ok(());
        }
        self.db = Database::parse(&bytes, self.key.clone()).map_err(|e| format!("The database could not be read again: {e}"))?;
        self.seen = hash(&bytes);
        self.index();
        Ok(())
    }

    fn items(&self) -> &[Summary] {
        &self.items
    }

    fn folders(&self) -> &[(String, String)] {
        &self.folders
    }

    fn view(&self, id: &str) -> Result<Value> {
        let s = self.items.iter().find(|i| i.id == id).ok_or("no such item")?;
        Ok(view(&self.entry(id)?, s.folder_id.clone(), s.deleted))
    }

    fn create(&mut self, plain: &Value) -> Result<String> {
        self.change(|db| add(db, plain))
    }

    fn create_many(&mut self, items: &[Value]) -> Vec<Result<String>> {
        match self.change(|db| Ok(items.iter().map(|i| add(db, i)).collect::<Vec<_>>())) {
            Ok(v) => v,
            Err(e) => items.iter().map(|_| Err(e.clone())).collect(),
        }
    }

    fn update(&mut self, id: &str, plain: &Value) -> Result<String> {
        let eid = entry_id(id).ok_or("no such item")?;
        self.change(|db| {
            let root = db.root().id();
            let mut e = db.entry_mut(eid).ok_or("no such item")?;
            let target = plain["folderId"].as_str().and_then(group_id).unwrap_or(root);
            if e.as_ref().parent().id() != target {
                e.move_to(target).map_err(|e| e.to_string())?;
                e.times.location_changed = Some(Times::now());
            }
            apply(&mut e.track_changes(), plain);
            Ok(id.to_string())
        })
    }

    fn delete(&mut self, id: &str) -> Result<()> {
        let eid = entry_id(id).ok_or("no such item")?;
        self.change(|db| {
            if db.recycle_bin().is_none() {
                if db.meta.recyclebin_enabled == Some(false) {
                    db.entry_mut(eid).ok_or("no such item")?.track_changes().remove();
                    return Ok(());
                }
                let mut root = db.root_mut();
                let mut b = root.add_group();
                b.name = "Recycle Bin".into();
                b.set_icon_builtin(43);
                b.enable_autotype = Some(false);
                b.enable_searching = Some(false);
                let uuid = b.id().uuid();
                db.meta.recyclebin_uuid = Some(uuid);
                db.meta.recyclebin_enabled = Some(true);
                db.meta.recyclebin_changed = Some(Times::now());
            }
            let bin = db.recycle_bin().map(|b| b.id()).ok_or("no recycle bin")?;
            let mut e = db.entry_mut(eid).ok_or("no such item")?;
            e.move_to(bin).map_err(|e| e.to_string())?;
            e.times.location_changed = Some(Times::now());
            Ok(())
        })
    }

    fn restore(&mut self, id: &str) -> Result<()> {
        let eid = entry_id(id).ok_or("no such item")?;
        self.change(|db| {
            let root = db.root().id();
            let bin = db.recycle_bin().map(|b| b.id());
            // back to where it was if the file remembers that and the group is still there
            let back = db.entry(eid).and_then(|e| e.previous_parent().map(|g| g.id())).filter(|g| Some(*g) != bin).unwrap_or(root);
            let mut e = db.entry_mut(eid).ok_or("no such item")?;
            e.move_to(back).map_err(|e| e.to_string())?;
            e.times.location_changed = Some(Times::now());
            Ok(())
        })
    }

    fn purge(&mut self, id: &str) -> Result<()> {
        let eid = entry_id(id).ok_or("no such item")?;
        self.change(|db| {
            db.entry_mut(eid).ok_or("no such item")?.track_changes().remove();
            Ok(())
        })
    }

    fn create_folder(&mut self, name: &str) -> Result<String> {
        self.change(|db| {
            // `a/b` creates `b` inside `a`
            let mut at = db.root().id();
            for part in name.split('/').map(str::trim).filter(|p| !p.is_empty()) {
                let found = db.group(at).and_then(|g| g.group_by_name(part).map(|x| x.id()));
                at = match found {
                    Some(x) => x,
                    None => {
                        let mut g = db.group_mut(at).ok_or("no such folder")?;
                        let mut n = g.add_group();
                        n.name = part.into();
                        n.id()
                    }
                };
            }
            Ok(at.uuid().to_string())
        })
    }

    fn rename_folder(&mut self, id: &str, name: &str) -> Result<()> {
        let gid = group_id(id).ok_or("no such folder")?;
        let name = name.rsplit('/').next().unwrap_or(name).trim().to_string();
        self.change(|db| {
            db.group_mut(gid).ok_or("no such folder")?.name = name;
            Ok(())
        })
    }

    fn delete_folder(&mut self, id: &str) -> Result<()> {
        let gid = group_id(id).ok_or("no such folder")?;
        self.change(|db| {
            let g = db.group(gid).ok_or("no such folder")?;
            if g.groups().next().is_some() {
                return Err("This folder contains other folders".into());
            }
            let ids: Vec<EntryId> = g.entry_ids().collect();
            let parent = g.parent().map(|p| p.id()).ok_or("The top folder cannot be deleted")?;
            for e in ids {
                if let Some(mut e) = db.entry_mut(e) {
                    e.move_to(parent).map_err(|e| e.to_string())?;
                }
            }
            db.group_mut(gid).ok_or("no such folder")?.track_changes().remove().map_err(|e| e.to_string())
        })
    }

    fn attachment(&self, id: &str, attachment: &str) -> Result<(String, Vec<u8>)> {
        let e = self.entry(id)?;
        let a = e.attachment_by_name(attachment).ok_or("no such attachment")?;
        Ok((attachment.into(), a.data.get().clone()))
    }

    fn add_attachment(&mut self, id: &str, name: &str, data: &[u8]) -> Result<()> {
        let eid = entry_id(id).ok_or("no such item")?;
        self.change(|db| {
            let mut e = db.entry_mut(eid).ok_or("no such item")?;
            let mut name = name.to_string();
            while e.as_ref().attachment_by_name(&name).is_some() {
                name = format!("_{name}");
            }
            e.track_changes().add_attachment(name, Field::protected(data.to_vec()));
            Ok(())
        })
    }

    fn delete_attachment(&mut self, id: &str, attachment: &str) -> Result<()> {
        let eid = entry_id(id).ok_or("no such item")?;
        self.change(|db| {
            db.entry_mut(eid).ok_or("no such item")?.track_changes().as_mut().remove_attachment_by_name(attachment);
            Ok(())
        })
    }

    fn resume(&self) -> Value {
        json!({ "path": self.path, "password": self.password.as_str(), "keyfile": self.keyfile_path })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> String {
        let d = std::env::temp_dir().join(format!("ov-kdbx-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&d);
        d.to_string_lossy().to_string()
    }

    #[test]
    fn create_change_reopen() {
        let p = tmp("a.kdbx");
        let mut k = Kdbx::create(&p, "pw").unwrap();
        assert!(Kdbx::create(&p, "pw").is_err());
        let f = k.create_folder("Work/Web").unwrap();
        let mut item = json!({ "type": 1, "name": "GH", "notes": "n", "favorite": true, "folderId": f, "login": { "username": "u", "password": "one", "totp": "JBSWY3DPEHPK3PXP", "uris": ["https://a", "https://b"] }, "fields": [{ "name": "pin", "value": "12", "type": 1 }] });
        let id = k.create(&item).unwrap();
        item["login"]["password"] = json!("two");
        k.update(&id, &item).unwrap();
        k.add_attachment(&id, "a.txt", b"hello").unwrap();
        assert_eq!(Kdbx::open(&p, "wrong", None).err().as_deref(), Some("Wrong password or key file"));

        let mut k = Kdbx::open(&p, "pw", None).unwrap();
        let v = k.view(&id).unwrap();
        assert_eq!((login(&v, "password"), v["history"][0]["password"].as_str(), v["fields"][0]["type"].as_u64(), uris(&v).len(), v["favorite"].as_bool()), ("two", Some("one"), Some(1), 2, Some(true)));
        assert!(login(&v, "totp").starts_with("otpauth://totp/GH?secret=JBSWY3DPEHPK3PXP"));
        assert_eq!(k.folders().iter().map(|f| f.1.as_str()).collect::<Vec<_>>(), vec!["Work", "Work/Web"]);
        assert_eq!(k.attachment(&id, "a.txt").unwrap().1, b"hello");
        k.delete(&id).unwrap();
        assert!(k.items()[0].deleted && !k.folders().iter().any(|f| f.1.contains("Recycle")));
        k.restore(&id).unwrap();
        assert!(!k.items()[0].deleted);
        k.delete_folder(&f).unwrap();
        k.delete(&id).unwrap();
        k.purge(&id).unwrap();
        assert!(k.items().is_empty());
    }

    #[test]
    fn changes_by_others_are_not_overwritten() {
        let p = tmp("b.kdbx");
        let mut a = Kdbx::create(&p, "pw").unwrap();
        let mut b = Kdbx::open(&p, "pw", None).unwrap();
        let note = |n: &str| json!({ "type": 2, "name": n, "notes": "x", "fields": [] });
        b.create(&note("from b")).unwrap();
        assert!(a.create(&note("from a")).unwrap_err().contains("another program"));
        assert_eq!(a.items().len(), 1); // loaded again
        a.create(&note("from a")).unwrap();
        assert_eq!(Kdbx::open(&p, "pw", None).unwrap().items().len(), 2);
    }

    #[test]
    fn xml_export() {
        let x = r#"<?xml version="1.0"?><KeePassFile><Meta><RecycleBinUUID>BIN=</RecycleBinUUID></Meta><Root><Group><UUID>R</UUID><Name>Root</Name>
          <Entry><String><Key>Title</Key><Value>Top</Value></String><String><Key>Password</Key><Value ProtectInMemory="True">a&amp;b</Value></String><History><Entry><String><Key>Title</Key><Value>Old</Value></String></Entry></History></Entry>
          <Group><UUID>G</UUID><Name>Web</Name><Entry><String><Key>Title</Key><Value>In</Value></String><String><Key>UserName</Key><Value>u</Value></String><String><Key>extra</Key><Value>v</Value></String></Entry></Group>
          <Group><UUID>BIN=</UUID><Name>Bin</Name><Entry><String><Key>Title</Key><Value>Gone</Value></String></Entry></Group></Group></Root></KeePassFile>"#;
        let i = import_xml(x).unwrap();
        assert_eq!(i.len(), 2);
        assert_eq!((text(&i[0].item, "name"), login(&i[0].item, "password"), i[1].folder.as_deref(), text(&i[1].item["fields"][0], "name")), ("Top", "a&b", Some("Web"), "extra"));
    }
}
