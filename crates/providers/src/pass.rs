//! `pass` and `gopass` stores: a folder of files encrypted with GnuPG. Only `gpg` is needed; its agent asks for the
//! passphrase. First line = password, then `key: value` lines, then free text.

use crate::{hcvault::parallel, login, program, summarize, text, uris, Caps, Provider, Result, Summary};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

const LIMIT: Duration = Duration::from_secs(180); // someone may have to type a passphrase

pub struct Pass {
    dir: PathBuf,
    gpg: PathBuf,
    /// Decrypt every entry for the list (user names, addresses, one-time codes), not only when it is opened.
    all: bool,
    items: Vec<Summary>,
    folders: Vec<(String, String)>,
}

pub fn default_dir() -> PathBuf {
    std::env::var_os("PASSWORD_STORE_DIR").map(PathBuf::from).unwrap_or_else(|| {
        let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from).unwrap_or_default();
        home.join(".password-store")
    })
}

fn expand(p: &str) -> PathBuf {
    match p.trim().strip_prefix("~/") {
        Some(r) => std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from).unwrap_or_default().join(r),
        None => PathBuf::from(p.trim()),
    }
}

/// Site and user name a path stands for: `web/github.com`, `github.com/ada`.
fn hints(id: &str) -> (String, String) {
    let p: Vec<&str> = id.split('/').collect();
    let is_host = |s: &str| s.contains('.') && !s.contains('@') && !s.contains(' ') && s.rsplit('.').next().map_or(false, |t| t.len() > 1 && t.chars().all(|c| c.is_ascii_alphabetic()));
    match p.as_slice() {
        [.., h, u] if is_host(h) => (format!("https://{h}"), u.to_string()),
        [.., h] if is_host(h) => (format!("https://{h}"), String::new()),
        [.., u] if u.contains('@') => (String::new(), u.to_string()),
        _ => Default::default(),
    }
}

pub fn parse(id: &str, body: &str) -> Value {
    let mut lines = body.trim_end_matches(['\n', '\r']).lines();
    let password = lines.next().unwrap_or("");
    let (mut user, mut totp, mut urls, mut fields, mut notes) = (String::new(), String::new(), Vec::new(), Vec::new(), Vec::new());
    for l in lines {
        if l.trim().starts_with("otpauth://") {
            totp = l.trim().into();
            continue;
        }
        let kv = l.split_once(':').map(|(k, v)| (k.trim(), v.trim())).filter(|(k, v)| !k.is_empty() && !v.is_empty() && k.chars().all(|c| c.is_alphanumeric() || " _-.".contains(c)));
        match kv {
            Some((k, v)) => match k.to_lowercase().as_str() {
                "login" | "user" | "username" if user.is_empty() => user = v.into(),
                "url" | "uri" | "website" => urls.push(v.to_string()),
                "totp" | "otp" | "otpauth" if totp.is_empty() => totp = v.into(),
                _ if notes.is_empty() && k.len() <= 40 => fields.push(json!({ "name": k, "value": v, "type": 0 })),
                _ => notes.push(l),
            },
            None => notes.push(l),
        }
    }
    let (folder, name) = id.rsplit_once('/').map_or((None, id), |(f, n)| (Some(f), n));
    json!({ "id": id, "type": 1, "name": name, "notes": notes.join("\n").trim(), "favorite": false, "folderId": folder, "deleted": false, "fields": fields, "history": [], "attachments": [],
        "login": { "username": user, "password": password, "totp": totp, "uris": urls, "passkeys": [] } })
}

pub fn serialize(p: &Value) -> Zeroizing<String> {
    let mut l = vec![login(p, "password").to_string()];
    if !login(p, "username").is_empty() {
        l.push(format!("login: {}", login(p, "username")));
    }
    l.extend(uris(p).iter().map(|u| format!("url: {u}")));
    let t = login(p, "totp");
    if !t.is_empty() {
        l.push(if t.starts_with("otpauth://") { t.into() } else { format!("totp: {t}") });
    }
    for f in p["fields"].as_array().into_iter().flatten() {
        let name: String = text(f, "name").chars().filter(|c| c.is_alphanumeric() || " _-.".contains(*c)).take(40).collect();
        if !name.trim().is_empty() && !text(f, "value").is_empty() {
            l.push(format!("{}: {}", name.trim(), text(f, "value").replace('\n', " ")));
        }
    }
    if !text(p, "notes").is_empty() {
        l.push(text(p, "notes").into());
    }
    Zeroizing::new(l.join("\n") + "\n")
}

/// A path inside the store: no empty or hidden parts, nothing that leaves it.
fn safe(p: &str) -> Result<String> {
    let v: Vec<String> = p.split('/').map(str::trim).filter(|x| !x.is_empty()).map(|x| x.chars().map(|c| if c.is_control() || "\\<>:\"|?*".contains(c) { '_' } else { c }).collect::<String>().trim_start_matches('.').to_string()).filter(|x| !x.is_empty()).collect();
    if v.is_empty() { Err("Invalid name".into()) } else { Ok(v.join("/")) }
}

impl Pass {
    /// `c`: `path` (empty = the usual place), `program` (gpg), `decrypt` (`open` or `all`).
    pub fn open(c: &Value) -> Result<Pass> {
        let dir = if text(c, "path").trim().is_empty() { default_dir() } else { expand(text(c, "path")) };
        if !dir.join(".gpg-id").is_file() {
            return Err(format!("{} is not a password store (no .gpg-id)", dir.display()));
        }
        let gpg = program::find("gpg", text(c, "program")).or_else(|e| if text(c, "program").is_empty() { program::find("gpg2", "") } else { Err(e) })?;
        // changes are recorded with git: ask about it now rather than fail unseen after a change
        if let (true, Ok(git)) = (dir.join(".git").exists(), program::find("git", "")) {
            crate::trust::program(&git)?;
        }
        let mut p = Pass { dir, gpg, all: text(c, "decrypt") == "all", items: vec![], folders: vec![] };
        p.sync()?;
        // proves that the key is there and unlocks it once
        if let Some(first) = p.items.first() {
            p.view(&first.id.clone())?;
        }
        Ok(p)
    }

    fn file(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.gpg"))
    }

    fn decrypt(&self, id: &str) -> Result<Value> {
        let args = ["--quiet".into(), "--yes".into(), "--batch".into(), "--decrypt".into(), "--".into(), self.file(id).into_os_string()];
        let o = program::run(&self.gpg, &args, None, LIMIT)?.check().map_err(|m| format!("gpg: {m}"))?;
        Ok(parse(id, &Zeroizing::new(o.text())))
    }

    /// Key ids of the nearest `.gpg-id` above an entry.
    fn recipients(&self, id: &str) -> Result<Vec<String>> {
        let mut d = self.file(id);
        while d.pop() && d.starts_with(&self.dir) {
            if let Ok(t) = std::fs::read_to_string(d.join(".gpg-id")) {
                let l: Vec<String> = t.lines().map(|l| l.split('#').next().unwrap_or("").trim().to_string()).filter(|l| !l.is_empty()).collect();
                if !l.is_empty() {
                    return Ok(l);
                }
            }
        }
        Err("no key found in .gpg-id".into())
    }

    fn write(&self, id: &str, p: &Value) -> Result<()> {
        let path = self.file(id);
        std::fs::create_dir_all(path.parent().unwrap_or(&self.dir)).map_err(|e| e.to_string())?;
        let mut args: Vec<std::ffi::OsString> = ["--quiet", "--yes", "--batch", "--compress-algo=none", "--no-encrypt-to", "--trust-model", "always", "--encrypt"].iter().map(|s| (*s).into()).collect();
        for r in self.recipients(id)? {
            args.push("--recipient".into());
            args.push(r.into());
        }
        let o = program::run(&self.gpg, &args, Some(serialize(p).as_bytes()), LIMIT)?.check().map_err(|m| format!("gpg: {m}"))?;
        let tmp = path.with_extension("gpg.tmp");
        std::fs::write(&tmp, &*o.out).and_then(|_| std::fs::rename(&tmp, &path)).map_err(|e| e.to_string())
    }

    /// Records a change when the store is a git repository, as `pass` does. Nothing is pushed.
    fn commit(&self, message: &str) {
        if !self.dir.join(".git").exists() {
            return;
        }
        if let Ok(git) = program::find("git", "") {
            let d = self.dir.display().to_string();
            let _ = program::run(&git, &["-C", &d, "add", "-A", "--", "."], None, LIMIT);
            let _ = program::run(&git, &["-C", &d, "commit", "-q", "-m", message], None, LIMIT);
        }
    }
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<String>, folders: &mut Vec<(String, String)>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let path = e.path();
        if name.starts_with('.') {
            continue;
        }
        let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy().replace('\\', "/");
        if path.is_dir() {
            folders.push((rel.clone(), rel));
            walk(root, &path, out, folders);
        } else if let Some(id) = rel.strip_suffix(".gpg") {
            out.push(id.to_string());
        }
    }
}

impl Provider for Pass {
    fn caps(&self) -> Caps {
        Caps { types: &[1], favorites: false, trash: false, attachments: false, passkeys: false, history: false, ..Caps::ALL }
    }

    fn sync(&mut self) -> Result<()> {
        let (mut ids, mut folders) = (Vec::new(), Vec::new());
        walk(&self.dir, &self.dir, &mut ids, &mut folders);
        ids.sort();
        folders.sort();
        self.items = if self.all {
            parallel(&ids, |id| self.decrypt(id)).into_iter().zip(&ids).map(|(r, id)| r.map(|v| summarize(&v)).unwrap_or_else(|_| named(id))).collect()
        } else {
            ids.iter().map(|id| named(id)).collect()
        };
        self.folders = folders;
        Ok(())
    }

    fn items(&self) -> &[Summary] {
        &self.items
    }

    fn folders(&self) -> &[(String, String)] {
        &self.folders
    }

    fn view(&self, id: &str) -> Result<Value> {
        if !self.items.iter().any(|i| i.id == id) {
            return Err("no such item".into());
        }
        self.decrypt(id)
    }

    fn create(&mut self, p: &Value) -> Result<String> {
        let mut id = safe(&format!("{}/{}", text(p, "folderId"), text(p, "name")))?;
        let base = id.clone();
        let mut n = 2;
        while self.file(&id).exists() {
            id = format!("{base}-{n}");
            n += 1;
        }
        self.write(&id, p)?;
        self.commit(&format!("Add {id} with OmniVault."));
        self.sync()?;
        Ok(id)
    }

    fn update(&mut self, id: &str, p: &Value) -> Result<String> {
        if !self.items.iter().any(|i| i.id == id) {
            return Err("no such item".into());
        }
        let to = safe(&format!("{}/{}", text(p, "folderId"), text(p, "name")))?;
        if to != id && self.file(&to).exists() {
            return Err(format!("There already is an entry named {to}"));
        }
        self.write(&to, p)?;
        if to != id {
            std::fs::remove_file(self.file(id)).map_err(|e| e.to_string())?;
        }
        self.commit(&format!("Edit {to} with OmniVault."));
        self.sync()?;
        Ok(to)
    }

    fn delete(&mut self, id: &str) -> Result<()> {
        if !self.items.iter().any(|i| i.id == id) {
            return Err("no such item".into());
        }
        std::fs::remove_file(self.file(id)).map_err(|e| e.to_string())?;
        self.commit(&format!("Remove {id} with OmniVault."));
        self.sync()
    }

    fn create_folder(&mut self, name: &str) -> Result<String> {
        let id = safe(name)?;
        std::fs::create_dir_all(self.dir.join(&id)).map_err(|e| e.to_string())?;
        self.sync()?;
        Ok(id)
    }

    fn resume(&self) -> Value {
        json!({ "path": self.dir, "program": self.gpg, "decrypt": if self.all { "all" } else { "open" } })
    }
}

/// An entry known by its path only.
fn named(id: &str) -> Summary {
    let (site, user) = hints(id);
    let mut s = summarize(&parse(id, ""));
    s.subtitle = user;
    s.uris = Some(site).filter(|x| !x.is_empty()).into_iter().collect();
    s.has_password = true;
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_round_trip() {
        let v = parse("web/github.com", "pw\nlogin: ada\nurl: https://github.com\notpauth://totp/x?secret=A\nteam: core\nfree text\nkey: in text\n");
        assert_eq!((login(&v, "password"), login(&v, "username"), text(&v, "notes"), text(&v["fields"][0], "name"), text(&v, "folderId")), ("pw", "ada", "free text\nkey: in text", "team", "web"));
        assert_eq!(&*serialize(&v), "pw\nlogin: ada\nurl: https://github.com\notpauth://totp/x?secret=A\nteam: core\nfree text\nkey: in text\n");
        assert_eq!(hints("web/github.com/ada"), ("https://github.com".into(), "ada".into()));
        assert_eq!(safe("../../etc/passwd").unwrap(), "etc/passwd");
        assert!(safe(" / ").is_err());
    }

    /// Real gpg with a throw-away key.
    #[test]
    fn store_with_gpg() {
        if program::find("gpg", "").is_err() || cfg!(windows) {
            return;
        }
        let root = std::env::temp_dir().join(format!("ov-pass-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (home, store) = (root.join("gnupg"), root.join("store"));
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(store.join("web")).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&home, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        std::env::set_var("GNUPGHOME", &home);
        let gpg = program::find("gpg", "").unwrap();
        program::run(&gpg, &["--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--quick-generate-key", "ov-test@example.org", "default", "default", "never"], None, LIMIT).unwrap().check().map_err(|e| e.to_string()).unwrap();
        std::fs::write(store.join(".gpg-id"), "ov-test@example.org # test\n").unwrap();
        for all in ["open", "all"] {
            let mut p = Pass::open(&json!({ "path": store, "decrypt": all })).unwrap();
            let id = p.create(&json!({ "type": 1, "name": "github.com", "folderId": "web", "notes": "n", "login": { "username": "ada", "password": "one", "uris": ["https://github.com"] }, "fields": [] })).unwrap();
            assert_eq!(id, "web/github.com");
            assert_eq!(p.items()[0].subtitle, if all == "all" { "ada" } else { "" });
            let mut v = p.view(&id).unwrap();
            assert_eq!(login(&v, "password"), "one");
            v["name"] = json!("renamed");
            v["login"]["password"] = json!("two");
            let id = p.update(&id, &v).unwrap();
            assert_eq!((id.as_str(), p.items().len(), login(&p.view(&id).unwrap(), "password")), ("web/renamed", 1, "two"));
            assert!(!std::fs::read(p.file(&id)).unwrap().windows(3).any(|w| w == b"two"));
            p.delete(&id).unwrap();
            assert!(p.items().is_empty());
        }
        assert!(Pass::open(&json!({ "path": root })).is_err());
        let _ = std::process::Command::new("gpgconf").args(["--kill", "all"]).status();
        let _ = std::fs::remove_dir_all(&root);
    }
}
