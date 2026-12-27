//! HashiCorp Vault and OpenBao: KV secrets engine version 2 over the HTTP API, with a token or userpass. A secret's
//! path becomes folder and title; well-known keys become login fields, every other key a hidden custom field.
//! Writes use check-and-set, deletes are soft (trash and undelete).

use crate::{login, summarize, text, uris, Caps, Provider, Result, Summary};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const MAX_ENTRIES: usize = 5000;
const MAX_DEPTH: usize = 12;
const PARALLEL: usize = 6;

/// Keys read as login fields (first match wins); the first name is the one written for new entries.
const ROLES: &[(&str, &[&str])] = &[
    ("username", &["username", "login", "user"]), ("password", &["password"]), ("url", &["url", "uri", "website"]), ("notes", &["notes"]), ("totp", &["totp", "otp"]),
];

struct Entry {
    path: String,
    data: Option<Map<String, Value>>,
    version: u64,
    changed: Value,
}

struct Token {
    value: Zeroizing<String>,
    renewable: bool,
    ttl: u64,
    since: Instant,
}

pub struct HcVault {
    base: String,
    namespace: String,
    mount: String,
    prefix: Vec<String>,
    agent: ureq::Agent,
    token: Mutex<Token>,
    entries: BTreeMap<String, Entry>,
    items: Vec<Summary>,
    folders: Vec<(String, String)>,
}

fn parts(p: &str) -> Vec<String> {
    p.split('/').map(str::trim).filter(|x| !x.is_empty() && *x != "." && *x != "..").map(String::from).collect()
}

fn enc(p: &[String]) -> String {
    p.iter().map(|s| s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect::<String>()).collect::<Vec<_>>().join("/")
}

fn plain(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        x => x.to_string(),
    }
}

/// Which key of a secret holds which role.
fn roles(d: &Map<String, Value>) -> BTreeMap<&'static str, String> {
    ROLES.iter().filter_map(|(role, names)| Some((*role, names.iter().find_map(|n| d.keys().find(|k| k.to_lowercase() == *n))?.clone()))).collect()
}

enum Fail {
    NotFound(Value),
    Denied(String),
    Conflict,
    Other(String),
}

impl From<Fail> for String {
    fn from(f: Fail) -> String {
        match f {
            Fail::NotFound(_) => "Not found on the server".into(),
            Fail::Denied(m) => format!("Access denied: the token is invalid, expired or not allowed to use this path ({m})"),
            Fail::Conflict => "The entry was changed on the server in the meantime. Synchronize and repeat the change.".into(),
            Fail::Other(m) => m,
        }
    }
}

impl HcVault {
    /// `c`: `url`, `auth` (`token` or `userpass`), `username`, `password` (token or password), `mount`, `prefix`, `namespace`.
    pub fn open(c: &Value) -> Result<HcVault> {
        let base = text(c, "url").trim().trim_end_matches('/').to_string();
        if !(base.starts_with("https://") || base.starts_with("http://")) {
            return Err("Enter the full server address (https://…)".into());
        }
        let mount = parts(if text(c, "mount").trim().is_empty() { "secret" } else { text(c, "mount") }).join("/");
        let secret = Zeroizing::new(text(c, "password").trim().to_string());
        let mut v = HcVault {
            base, namespace: text(c, "namespace").trim().into(), mount, prefix: parts(text(c, "prefix")), agent: ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).build(),
            token: Mutex::new(Token { value: secret.clone(), renewable: false, ttl: 0, since: Instant::now() }), entries: BTreeMap::new(), items: vec![], folders: vec![],
        };
        let info = if text(c, "auth") == "userpass" {
            let user = text(c, "username").trim();
            v.token = Mutex::new(Token { value: Zeroizing::default(), renewable: false, ttl: 0, since: Instant::now() });
            let r = v.call("POST", &format!("auth/userpass/login/{}", enc(&[user.to_string()])), Some(json!({ "password": secret.as_str() }))).map_err(|f| match f {
                Fail::Other(m) if m.contains("invalid") => "Wrong user name or password".to_string(),
                f => f.into(),
            })?;
            let t = Zeroizing::new(r["auth"]["client_token"].as_str().ok_or("The server sent no token")?.to_string());
            (t, r["auth"]["renewable"].clone(), r["auth"]["lease_duration"].clone())
        } else {
            let r = v.call("GET", "auth/token/lookup-self", None).map_err(|f| if matches!(f, Fail::Denied(_)) { "The token is invalid or expired".to_string() } else { f.into() })?;
            (secret, r["data"]["renewable"].clone(), r["data"]["ttl"].clone())
        };
        v.token = Mutex::new(Token { value: info.0, renewable: info.1.as_bool().unwrap_or(false), ttl: info.2.as_u64().unwrap_or(0), since: Instant::now() });
        v.sync()?;
        Ok(v)
    }

    fn call(&self, method: &str, path: &str, body: Option<Value>) -> std::result::Result<Value, Fail> {
        let mut req = self.agent.request(method, &format!("{}/v1/{path}", self.base)).set("X-Vault-Request", "true");
        let token = self.token.lock().unwrap_or_else(|e| e.into_inner()).value.clone();
        if !token.is_empty() {
            req = req.set("X-Vault-Token", &token);
        }
        if !self.namespace.is_empty() {
            req = req.set("X-Vault-Namespace", &self.namespace);
        }
        let r = match body {
            Some(b) => req.send_json(b),
            None => req.call(),
        };
        let (status, r) = match r {
            Ok(r) => (r.status(), r),
            Err(ureq::Error::Status(s, r)) => (s, r),
            Err(ureq::Error::Transport(t)) => return Err(Fail::Other(format!("server not reachable: {t}"))),
        };
        let v: Value = r.into_string().ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(Value::Null);
        if (200..300).contains(&status) {
            return Ok(v);
        }
        let msg = v["errors"].as_array().into_iter().flatten().filter_map(Value::as_str).collect::<Vec<_>>().join("; ");
        Err(match status {
            404 => Fail::NotFound(v),
            403 => Fail::Denied(msg),
            400 if msg.contains("check-and-set") => Fail::Conflict,
            503 if msg.to_lowercase().contains("sealed") => Fail::Other("The server is sealed; unseal it first".into()),
            429 => Fail::Other("Too many requests; wait a minute".into()),
            _ => Fail::Other(format!("server error {status}: {msg}")),
        })
    }

    /// Renews a renewable token once less than half of its lifetime is left.
    fn renew(&self) {
        let due = { let t = self.token.lock().unwrap_or_else(|e| e.into_inner()); t.renewable && t.ttl > 0 && t.since.elapsed().as_secs() > t.ttl / 2 };
        if due {
            if let Ok(r) = self.call("POST", "auth/token/renew-self", Some(json!({}))) {
                let mut t = self.token.lock().unwrap_or_else(|e| e.into_inner());
                t.ttl = r["auth"]["lease_duration"].as_u64().unwrap_or(t.ttl);
                t.since = Instant::now();
            }
        }
    }

    fn full(&self, rel: &str) -> String {
        enc(&[self.prefix.clone(), parts(rel)].concat())
    }

    fn read(&self, rel: &str) -> std::result::Result<Option<Entry>, Fail> {
        let make = |d: &Value, data: Option<Map<String, Value>>| Entry { path: rel.into(), data, version: d["metadata"]["version"].as_u64().unwrap_or(0), changed: d["metadata"]["created_time"].clone() };
        match self.call("GET", &format!("{}/data/{}", self.mount, self.full(rel)), None) {
            Ok(r) => Ok(Some(make(&r["data"], Some(r["data"]["data"].as_object().cloned().unwrap_or_default())))),
            // a deleted current version answers 404 with its metadata
            Err(Fail::NotFound(r)) if r["data"]["metadata"].is_object() && r["data"]["metadata"]["destroyed"] != true => Ok(Some(make(&r["data"], None))),
            Err(Fail::NotFound(_)) => Ok(None),
            Err(f) => Err(f),
        }
    }

    fn index(&mut self) {
        let mut folders = BTreeSet::new();
        for p in self.entries.values().filter(|e| e.data.is_some()).map(|e| &e.path) {
            let mut at = p.as_str();
            while let Some((dir, _)) = at.rsplit_once('/') {
                folders.insert(dir.to_string());
                at = dir;
            }
        }
        // folders created here exist only as names until something is stored in them
        folders.extend(self.folders.iter().map(|f| f.0.clone()));
        self.folders = folders.into_iter().map(|f| (f.clone(), f)).collect();
        self.items = self.entries.values().map(|e| summarize(&view(e))).collect();
    }

    fn write(&mut self, rel: &str, data: Map<String, Value>, cas: u64) -> std::result::Result<(), Fail> {
        self.renew();
        let r = self.call("POST", &format!("{}/data/{}", self.mount, self.full(rel)), Some(json!({ "data": data, "options": { "cas": cas } })))?;
        self.entries.insert(rel.into(), Entry { path: rel.into(), data: Some(data), version: r["data"]["version"].as_u64().unwrap_or(cas + 1), changed: r["data"]["created_time"].clone() });
        Ok(())
    }

    fn entry(&self, id: &str) -> Result<&Entry> {
        self.entries.get(id).ok_or_else(|| "no such item".into())
    }
}

fn view(e: &Entry) -> Value {
    let (folder, name) = e.path.rsplit_once('/').map_or((None, e.path.as_str()), |(f, n)| (Some(f), n));
    let empty = Map::new();
    let d = e.data.as_ref().unwrap_or(&empty);
    let r = roles(d);
    let get = |k: &str| r.get(k).map(|x| plain(&d[x])).unwrap_or_default();
    let fields: Vec<Value> = d.iter().filter(|(k, _)| !r.values().any(|x| x == *k)).map(|(k, v)| json!({ "name": k, "value": plain(v), "type": 1 })).collect();
    let is_note = !r.contains_key("password") && !r.contains_key("username") && !r.contains_key("url");
    let mut out = json!({ "id": e.path, "type": if is_note { 2 } else { 1 }, "name": name, "notes": get("notes"), "folderId": folder, "deleted": e.data.is_none(), "favorite": false,
        "revisionDate": e.changed, "fields": fields, "history": [], "attachments": [], "versions": e.version });
    if !is_note {
        out["login"] = json!({ "username": get("username"), "password": get("password"), "totp": get("totp").trim(), "uris": get("url").split_whitespace().collect::<Vec<_>>(), "passkeys": [] });
    }
    out
}

/// Editor values → secret data; key names and values that did not change stay as they were (numbers stay numbers).
fn data(p: &Value, old: Option<&Map<String, Value>>) -> Map<String, Value> {
    let empty = Map::new();
    let old = old.unwrap_or(&empty);
    let r = roles(old);
    let mut out = Map::new();
    let mut put = |key: String, v: String| {
        if !v.is_empty() && !key.is_empty() && !out.contains_key(&key) {
            let same = old.get(&key).filter(|o| plain(o) == v).cloned();
            out.insert(key, same.unwrap_or(json!(v)));
        }
    };
    for (role, v) in [("username", login(p, "username").to_string()), ("password", login(p, "password").into()), ("url", uris(p).join("\n")), ("notes", text(p, "notes").into()), ("totp", login(p, "totp").into())] {
        put(r.get(role).cloned().unwrap_or_else(|| role.to_string()), v);
    }
    for f in p["fields"].as_array().into_iter().flatten() {
        put(text(f, "name").trim().into(), text(f, "value").into());
    }
    out
}

fn target(p: &Value) -> Result<String> {
    let name = parts(text(p, "name"));
    if name.is_empty() {
        return Err("A name is required".into());
    }
    Ok([parts(text(p, "folderId")), name].concat().join("/"))
}

impl Provider for HcVault {
    fn caps(&self) -> Caps {
        Caps { types: &[1, 2], favorites: false, attachments: false, passkeys: false, history: false, ..Caps::ALL }
    }

    fn sync(&mut self) -> Result<()> {
        self.renew();
        // walk the tree level by level, then read every entry
        let (mut paths, mut level) = (Vec::new(), vec![String::new()]);
        for depth in 0..MAX_DEPTH {
            let found = parallel(&level, |dir| {
                let p = self.full(dir);
                match self.call("GET", &format!("{}/metadata/{p}{}?list=true", self.mount, if p.is_empty() { "" } else { "/" }), None) {
                    Ok(r) => Ok(r["data"]["keys"].as_array().into_iter().flatten().filter_map(Value::as_str).map(|k| if dir.is_empty() { k.to_string() } else { format!("{dir}/{k}") }).collect()),
                    Err(Fail::NotFound(r)) if depth == 0 && r["errors"].to_string().contains("no handler") => Err(format!("There is no KV engine (version 2) at \"{}\"", self.mount)),
                    Err(Fail::NotFound(_)) => Ok(vec![]),
                    Err(Fail::Denied(_)) if depth > 0 => Ok(vec![]), // a folder the token may not list
                    Err(f) => Err(f.into()),
                }
            });
            let mut next = Vec::new();
            for r in found {
                for k in r? {
                    match k.strip_suffix('/') {
                        Some(d) => next.push(d.to_string()),
                        None if paths.len() < MAX_ENTRIES => paths.push(k),
                        None => {}
                    }
                }
            }
            level = next;
            if level.is_empty() {
                break;
            }
        }
        let mut entries = BTreeMap::new();
        for r in parallel(&paths, |p| self.read(p)) {
            match r {
                Ok(Some(e)) => { entries.insert(e.path.clone(), e); }
                Ok(None) | Err(Fail::Denied(_)) => {}
                Err(f) => return Err(f.into()),
            }
        }
        self.entries = entries;
        self.folders.clear();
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
        Ok(view(self.entry(id)?))
    }

    fn create(&mut self, p: &Value) -> Result<String> {
        let rel = target(p)?;
        self.write(&rel, data(p, None), 0).map_err(|f| if matches!(f, Fail::Conflict) { format!("There already is an entry at {rel}") } else { f.into() })?;
        self.index();
        Ok(rel)
    }

    fn update(&mut self, id: &str, p: &Value) -> Result<String> {
        let rel = target(p)?;
        let old = self.entry(id)?;
        let (d, version) = (data(p, old.data.as_ref()), old.version);
        if rel == id {
            self.write(&rel, d, version)?;
        } else {
            // a new path: created only if nothing lives there; the old one stays restorable in the trash
            self.write(&rel, d, 0).map_err(|f| if matches!(f, Fail::Conflict) { format!("There already is an entry at {rel}") } else { f.into() })?;
            self.delete(id)?;
        }
        self.index();
        Ok(rel)
    }

    fn delete(&mut self, id: &str) -> Result<()> {
        self.entry(id)?;
        self.renew();
        self.call("DELETE", &format!("{}/data/{}", self.mount, self.full(id)), None)?;
        if let Some(e) = self.entries.get_mut(id) {
            e.data = None;
        }
        self.index();
        Ok(())
    }

    fn restore(&mut self, id: &str) -> Result<()> {
        let v = self.entry(id)?.version;
        self.call("POST", &format!("{}/undelete/{}", self.mount, self.full(id)), Some(json!({ "versions": [v] })))?;
        if let Some(e) = self.read(id)? {
            self.entries.insert(id.into(), e);
        }
        self.index();
        Ok(())
    }

    /// Removes the entry with all its versions.
    fn purge(&mut self, id: &str) -> Result<()> {
        self.entry(id)?;
        self.call("DELETE", &format!("{}/metadata/{}", self.mount, self.full(id)), None)?;
        self.entries.remove(id);
        self.index();
        Ok(())
    }

    /// A folder is a path; on the server it exists as soon as an entry is stored in it.
    fn create_folder(&mut self, name: &str) -> Result<String> {
        let id = parts(name).join("/");
        self.folders.push((id.clone(), id.clone()));
        self.index();
        Ok(id)
    }

    fn resume(&self) -> Value {
        json!({ "url": self.base, "namespace": self.namespace, "mount": self.mount, "prefix": self.prefix.join("/"), "auth": "token", "password": self.token.lock().unwrap_or_else(|e| e.into_inner()).value.as_str() })
    }
}

/// Runs `f` over the items on a few threads; results keep the order.
pub(crate) fn parallel<A: Sync, B: Send>(items: &[A], f: impl Fn(&A) -> B + Sync) -> Vec<B> {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let out: Mutex<Vec<(usize, B)>> = Mutex::new(Vec::with_capacity(items.len()));
    std::thread::scope(|s| {
        for _ in 0..PARALLEL.min(items.len()) {
            s.spawn(|| loop {
                let n = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(i) = items.get(n) else { break };
                let r = f(i);
                out.lock().unwrap_or_else(|e| e.into_inner()).push((n, r));
            });
        }
    });
    let mut v = out.into_inner().unwrap_or_else(|e| e.into_inner());
    v.sort_by_key(|x| x.0);
    v.into_iter().map(|x| x.1).collect()
}
