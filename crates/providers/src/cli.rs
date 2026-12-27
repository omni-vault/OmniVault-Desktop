//! 1Password, LastPass and Dashlane through their official command-line programs (`op`, `lpass`, `dcli`). Signing in
//! happens in those programs. Lists hold no secrets; an item is read again when it is opened. Secrets are passed over
//! stdin, never as arguments.

use crate::{kdbx::size_name, login, program, summarize, text, uris, Caps, Provider, Result, Summary};
use serde_json::{json, Map, Value};
use std::path::PathBuf;
use std::time::Duration;

const LIMIT: Duration = Duration::from_secs(90); // the desktop app of 1Password may ask for a fingerprint
const CHANGED: &str = "The item was changed elsewhere in the meantime. Synchronize and repeat the change.";

fn check_id(id: &str) -> Result<&str> {
    if !id.is_empty() && id.len() <= 128 && !id.starts_with('-') && !id.chars().any(|c| c.is_control() || c.is_whitespace()) { Ok(id) } else { Err("invalid id".into()) }
}

/// Lets a program write a file into a private folder and returns the content.
fn through_file(f: impl FnOnce(&str) -> Result<()>) -> Result<Vec<u8>> {
    let mut r = [0u8; 12];
    getrandom::getrandom(&mut r).map_err(|e| e.to_string())?;
    let dir = std::env::temp_dir().join(format!("ov-{}", r.iter().map(|b| format!("{b:02x}")).collect::<String>()));
    #[cfg(unix)]
    let made = std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700).create(&dir);
    #[cfg(not(unix))]
    let made = std::fs::create_dir(&dir);
    made.map_err(|e| e.to_string())?;
    let p = dir.join("file");
    let out = f(&p.display().to_string()).and_then(|_| std::fs::read(&p).map_err(|e| e.to_string()));
    let _ = std::fs::remove_dir_all(&dir);
    out
}

// ----- 1Password -----

pub struct OnePassword {
    op: PathBuf,
    items: Vec<Summary>,
    vaults: Vec<(String, String)>,
}

const CARD_IDS: &[(&str, &str)] = &[("cardholder", "cardholderName"), ("type", "brand"), ("ccnum", "number"), ("cvv", "code")];
const IDENTITY_IDS: &[(&str, &str)] = &[("firstname", "firstName"), ("initial", "middleName"), ("lastname", "lastName"), ("company", "company"), ("email", "email"), ("defphone", "phone"), ("username", "username")];
const ADDRESS: &[(&str, &str)] = &[("street", "address1"), ("city", "city"), ("state", "state"), ("zip", "postalCode"), ("country", "country")];

fn op_kind(category: &str) -> u64 {
    match category { "SECURE_NOTE" | "DOCUMENT" => 2, "CREDIT_CARD" => 3, "IDENTITY" => 4, _ => 1 }
}

fn op_revision(d: &Value) -> Value {
    match &d["version"] { Value::Null => d["updated_at"].clone(), v => json!(v.to_string().trim_matches('"')) }
}

fn as_text(v: &Value) -> String {
    match v { Value::String(s) => s.clone(), Value::Null => String::new(), x => x.to_string() }
}

fn op_custom(f: &Value, category: &str) -> bool {
    let id = text(f, "id");
    f["purpose"].is_null() && matches!(text(f, "type"), "STRING" | "CONCEALED") && !text(f, "label").is_empty()
        && !(category == "CREDIT_CARD" && (CARD_IDS.iter().any(|x| x.0 == id) || matches!(id, "expiry" | "validFrom")))
        && !(category == "IDENTITY" && (IDENTITY_IDS.iter().any(|x| x.0 == id) || id == "address"))
}

/// `YYYYMM`, `YYYY/MM` or `MM/YYYY` → (month without zero, year).
fn op_expiry(v: &str) -> (String, String) {
    let (a, b) = match v.split_once('/') { Some(x) => x, None if v.len() == 6 => v.split_at(4), None => return Default::default() };
    let (y, m) = if a.len() == 4 { (a, b) } else { (b, a) };
    (m.trim_start_matches('0').into(), y.into())
}

fn op_parse(d: &Value) -> Value {
    let cat = text(d, "category");
    let kind = op_kind(cat);
    let (mut l, mut card, mut ident, mut fields, mut notes, mut history) = (json!({ "username": "", "password": "", "totp": "", "passkeys": [] }), Map::new(), Map::new(), Vec::new(), String::new(), Vec::new());
    for f in d["fields"].as_array().into_iter().flatten() {
        let v = as_text(&f["value"]);
        let id = text(f, "id");
        match (text(f, "purpose"), text(f, "type")) {
            ("USERNAME", _) => l["username"] = json!(v),
            ("PASSWORD", _) => {
                l["password"] = json!(v);
                history = f["password_details"]["history"].as_array().into_iter().flatten().filter_map(|h| Some(json!({ "password": h.as_str().or_else(|| h["value"].as_str())?, "lastUsedDate": h["time"].as_i64().map(crate::io::date) }))).collect();
            }
            ("NOTES", _) => notes = v,
            (_, "OTP") if !v.is_empty() => l["totp"] = json!(v),
            _ if kind == 3 && CARD_IDS.iter().any(|x| x.0 == id) => { card.insert(CARD_IDS.iter().find(|x| x.0 == id).unwrap().1.into(), json!(v)); }
            _ if kind == 3 && id == "expiry" => {
                let (m, y) = op_expiry(&v);
                card.insert("expMonth".into(), json!(m));
                card.insert("expYear".into(), json!(y));
            }
            _ if kind == 4 && IDENTITY_IDS.iter().any(|x| x.0 == id) => { ident.insert(IDENTITY_IDS.iter().find(|x| x.0 == id).unwrap().1.into(), json!(v)); }
            _ if kind == 4 && id == "address" => match &f["value"] {
                Value::Object(o) => for (from, to) in ADDRESS { ident.insert((*to).into(), json!(o.get(*from).map(as_text).unwrap_or_default())); },
                _ => { ident.insert("address1".into(), json!(v)); }
            },
            _ if op_custom(f, cat) && !v.is_empty() => fields.push(json!({ "name": f["label"], "value": v, "type": (text(f, "type") == "CONCEALED") as u8 })),
            _ => {}
        }
    }
    let size = |n: u64| if n > 0 { size_name(n as usize) } else { String::new() };
    let mut att: Vec<Value> = d["files"].as_array().into_iter().flatten().filter(|f| f["id"].is_string()).map(|f| json!({ "id": f["id"], "fileName": f["name"], "sizeName": size(f["size"].as_u64().unwrap_or(0)) })).collect();
    if cat == "DOCUMENT" && att.is_empty() {
        att.push(json!({ "id": "document", "fileName": d["title"], "sizeName": "" }));
    }
    let mut out = json!({ "id": d["id"], "type": kind, "name": text(d, "title"), "notes": notes, "folderId": d["vault"]["id"], "favorite": d["favorite"].as_bool().unwrap_or(false), "deleted": false,
        "fields": fields, "history": history, "attachments": att, "revision": op_revision(d), "revisionDate": d["updated_at"] });
    match kind {
        1 => {
            l["uris"] = d["urls"].as_array().into_iter().flatten().filter_map(|u| u["href"].as_str()).map(|u| json!(u)).collect();
            out["login"] = l;
        }
        3 => out["card"] = Value::Object(card),
        4 => out["identity"] = Value::Object(ident),
        _ => {}
    }
    out
}

fn op_field(f: &Value) -> Value {
    let mut r = [0u8; 4];
    let _ = getrandom::getrandom(&mut r);
    json!({ "id": format!("ov{:08x}", u32::from_le_bytes(r)), "type": if f["type"].as_u64() == Some(1) { "CONCEALED" } else { "STRING" }, "label": text(f, "name"), "value": text(f, "value") })
}

fn address_line(i: &Value) -> String {
    ["address1", "postalCode", "city", "state", "country"].iter().map(|k| text(i, k).trim()).filter(|x| !x.is_empty()).collect::<Vec<_>>().join(", ")
}

impl OnePassword {
    pub fn open(c: &Value) -> Result<OnePassword> {
        let mut o = OnePassword { op: program::find("op", text(c, "program"))?, items: vec![], vaults: vec![] };
        o.sync().map_err(|m| if m.contains("sign") || m.contains("account") { format!("1Password: {m}. Turn on \"Integrate with 1Password CLI\" in the 1Password app (Settings, Developer) or run \"op signin\".") } else { m })?;
        Ok(o)
    }

    fn json(&self, args: &[&str], input: Option<&Value>) -> Result<Value> {
        let mut a = args.to_vec();
        a.extend(["--format", "json"]);
        let input = input.map(|v| zeroize::Zeroizing::new(v.to_string()));
        let o = program::run(&self.op, &a, input.as_ref().map(|s| s.as_bytes()), LIMIT)?.check()?;
        serde_json::from_str(o.text().trim()).or_else(|_| if o.out.is_empty() { Ok(Value::Null) } else { Err("The 1Password program sent no valid JSON".to_string()) })
    }

    /// The edited values as 1Password fields: `(field id, value)` of cards and identities.
    fn typed(cat: &str, p: &Value) -> Result<Vec<(&'static str, String)>> {
        if cat == "CREDIT_CARD" {
            let c = &p["card"];
            // the card type is derived by 1Password from the number
            let mut v: Vec<_> = CARD_IDS.iter().filter(|x| x.0 != "type").map(|(id, k)| (*id, text(c, k).to_string())).collect();
            let (m, y) = (text(c, "expMonth").trim(), text(c, "expYear").trim());
            v.push(("expiry", match (m.parse::<u8>(), y.len()) {
                _ if m.is_empty() && y.is_empty() => String::new(),
                (Ok(m @ 1..=12), 2 | 4) if y.chars().all(|c| c.is_ascii_digit()) => format!("{}{y}{m:02}", if y.len() == 2 { "20" } else { "" }),
                _ => return Err("Invalid expiry date".into()),
            }));
            return Ok(v);
        }
        Ok(IDENTITY_IDS.iter().map(|(id, k)| (*id, text(&p["identity"], k).to_string())).collect())
    }

    /// Puts card or identity values into the item; fields it does not have yet come from the program's template.
    fn put_typed(&self, doc: &mut Value, cat: &str, p: &Value) -> Result<()> {
        let mut want = Self::typed(cat, p)?;
        let known = |f: &Value| if cat == "CREDIT_CARD" && text(f, "type") == "CREDIT_CARD_NUMBER" { "ccnum".to_string() } else { text(f, "id").to_string() };
        for f in doc["fields"].as_array_mut().into_iter().flatten() {
            if let Some(n) = want.iter().position(|w| w.0 == known(f)) {
                f["value"] = json!(want.remove(n).1);
            }
        }
        want.retain(|w| !w.1.is_empty());
        if want.is_empty() {
            return Ok(());
        }
        let tpl = self.json(&["item", "template", "get", if cat == "CREDIT_CARD" { "Credit Card" } else { "Identity" }], None)?;
        for f in tpl["fields"].as_array().into_iter().flatten() {
            if let Some(n) = want.iter().position(|w| w.0 == known(f)) {
                let mut f = f.clone();
                f["value"] = json!(want.remove(n).1);
                if let Some(sid) = f["section"]["id"].as_str().map(String::from) {
                    if !doc["sections"].as_array().into_iter().flatten().any(|s| s["id"] == sid.as_str()) {
                        let sec = tpl["sections"].as_array().into_iter().flatten().find(|s| s["id"] == sid.as_str()).cloned().unwrap_or(f["section"].clone());
                        if !doc["sections"].is_array() {
                            doc["sections"] = json!([]);
                        }
                        doc["sections"].as_array_mut().unwrap().push(sec);
                    }
                }
                doc["fields"].as_array_mut().ok_or("no fields")?.push(f);
            }
        }
        match want.first() { Some(w) => Err(format!("1Password's template has no field {}", w.0)), None => Ok(()) }
    }
}

/// Sets, adds or (for one-time codes) removes a built-in field.
fn op_put(fields: &mut Vec<Value>, find: impl Fn(&Value) -> bool, value: &str, new: Value) {
    match fields.iter().position(|f| find(f)) {
        Some(n) if value.is_empty() && new["type"] == "OTP" => { fields.remove(n); }
        Some(n) => fields[n]["value"] = json!(value),
        None if !value.is_empty() => {
            let mut f = new;
            f["value"] = json!(value);
            fields.push(f);
        }
        None => {}
    }
}

fn op_common(doc: &mut Value, cat: &str, p: &Value) {
    let mut fields = doc["fields"].as_array().cloned().unwrap_or_default();
    doc["title"] = p["name"].clone();
    if cat == "LOGIN" {
        op_put(&mut fields, |f| f["purpose"] == "USERNAME", login(p, "username"), json!({ "id": "username", "type": "STRING", "purpose": "USERNAME" }));
        op_put(&mut fields, |f| f["purpose"] == "PASSWORD", login(p, "password"), json!({ "id": "password", "type": "CONCEALED", "purpose": "PASSWORD" }));
        op_put(&mut fields, |f| f["type"] == "OTP", login(p, "totp"), json!({ "id": "onetimepassword", "label": "one-time password", "type": "OTP" }));
        doc["urls"] = uris(p).iter().enumerate().map(|(n, u)| json!({ "href": u, "primary": n == 0 })).collect();
    }
    op_put(&mut fields, |f| f["purpose"] == "NOTES", text(p, "notes"), json!({ "id": "notesPlain", "type": "STRING", "purpose": "NOTES" }));
    if let Some(custom) = p["fields"].as_array() {
        // unchanged fields keep their id and section
        let old: Vec<Value> = fields.iter().filter(|f| op_custom(f, cat)).cloned().collect();
        fields.retain(|f| !op_custom(f, cat));
        for c in custom.iter().filter(|c| !text(c, "name").is_empty()) {
            match old.iter().find(|o| o["label"] == c["name"] && (text(o, "type") == "CONCEALED") == (c["type"].as_u64() == Some(1))) {
                Some(o) => { let mut o = o.clone(); o["value"] = c["value"].clone(); fields.push(o); }
                None => fields.push(op_field(c)),
            }
        }
    }
    doc["fields"] = json!(fields);
}

impl Provider for OnePassword {
    fn caps(&self) -> Caps {
        // "Recently Deleted" can neither be shown nor emptied through the program
        Caps { types: &[1, 2, 3, 4], trash: false, passkeys: false, attachments: false, ..Caps::ALL }
    }

    fn sync(&mut self) -> Result<()> {
        let list = self.json(&["item", "list"], None)?;
        self.items = list.as_array().into_iter().flatten().map(|i| {
            let mut s = summarize(&json!({ "id": i["id"], "type": op_kind(text(i, "category")), "name": i["title"], "folderId": i["vault"]["id"], "favorite": i["favorite"],
                "login": { "uris": i["urls"].as_array().into_iter().flatten().filter_map(|u| u["href"].as_str()).collect::<Vec<_>>() } }));
            s.subtitle = text(i, "additional_information").trim_matches('—').into();
            s.has_password = s.kind == 1;
            s
        }).collect();
        self.vaults = self.json(&["vault", "list"], None)?.as_array().into_iter().flatten().map(|v| (text(v, "id").into(), text(v, "name").into())).collect();
        self.vaults.sort_by_key(|v| v.1.to_lowercase());
        Ok(())
    }

    fn items(&self) -> &[Summary] {
        &self.items
    }

    fn folders(&self) -> &[(String, String)] {
        &self.vaults
    }

    fn view(&self, id: &str) -> Result<Value> {
        Ok(op_parse(&self.json(&["item", "get", check_id(id)?], None)?))
    }

    fn create(&mut self, p: &Value) -> Result<String> {
        let cat = match p["type"].as_u64() { Some(1) => "LOGIN", Some(2) => "SECURE_NOTE", Some(3) => "CREDIT_CARD", Some(4) => "IDENTITY", _ => return Err("This type cannot be stored here".into()) };
        let mut p = p.clone();
        let mut doc = json!({ "title": p["name"], "category": cat, "fields": [] });
        if matches!(cat, "CREDIT_CARD" | "IDENTITY") {
            if cat == "IDENTITY" && !address_line(&p["identity"]).is_empty() {
                // the program does not accept addresses: they go into the notes
                p["notes"] = json!(format!("{}\n{}", text(&p, "notes"), address_line(&p["identity"])).trim());
            }
            doc = self.json(&["item", "template", "get", if cat == "IDENTITY" { "Identity" } else { "Credit Card" }], None)?;
            self.put_typed(&mut doc, cat, &p)?;
        }
        op_common(&mut doc, cat, &p);
        let mut a = vec!["item", "create", "-"];
        if let Some(v) = p["folderId"].as_str() {
            a.extend(["--vault", check_id(v)?]);
        }
        if p["favorite"] == true {
            a.push("--favorite");
        }
        let r = self.json(&a, Some(&doc))?;
        self.sync()?;
        Ok(text(&r, "id").into())
    }

    fn update(&mut self, id: &str, p: &Value) -> Result<String> {
        let mut doc = self.json(&["item", "get", check_id(id)?], None)?;
        if !p["revision"].is_null() && p["revision"] != op_revision(&doc) {
            return Err(CHANGED.into());
        }
        let cat = text(&doc, "category").to_string();
        if cat == "IDENTITY" && address_line(&op_parse(&doc)["identity"]) != address_line(&p["identity"]) {
            return Err("The address cannot be changed through the 1Password program; change it in the 1Password app".into());
        }
        if matches!(cat.as_str(), "CREDIT_CARD" | "IDENTITY") {
            self.put_typed(&mut doc, &cat, p)?;
        }
        op_common(&mut doc, &cat, p);
        self.json(&["item", "edit", id, "--favorite", if p["favorite"] == true { "true" } else { "false" }], Some(&doc))?;
        let mut out = id.to_string();
        let from = text(&doc["vault"], "id").to_string();
        if let Some(to) = p["folderId"].as_str().filter(|t| *t != from) {
            let r = self.json(&["item", "move", id, "--current-vault", check_id(&from)?, "--destination-vault", check_id(to)?], None)?;
            out = r["id"].as_str().unwrap_or(id).into(); // a moved item may get a new id
        }
        self.sync()?;
        Ok(out)
    }

    fn delete(&mut self, id: &str) -> Result<()> {
        program::run(&self.op, &["item", "delete", check_id(id)?], None, LIMIT)?.check()?;
        self.sync()
    }

    fn create_folder(&mut self, name: &str) -> Result<String> {
        if name.starts_with('-') {
            return Err("Invalid name".into());
        }
        let r = self.json(&["vault", "create", name], None)?;
        self.sync()?;
        Ok(text(&r, "id").into())
    }

    fn attachment(&self, id: &str, attachment: &str) -> Result<(String, Vec<u8>)> {
        let doc = self.json(&["item", "get", check_id(id)?], None)?;
        let vault = text(&doc["vault"], "id").to_string();
        let plain = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric());
        if attachment == "document" {
            let data = through_file(|p| program::run(&self.op, &["document", "get", id, "--vault", check_id(&vault)?, "--out-file", p], None, LIMIT)?.check().map(|_| ()))?;
            return Ok((text(&doc, "title").into(), data));
        }
        let f = doc["files"].as_array().into_iter().flatten().find(|f| f["id"] == attachment).ok_or("no such attachment")?;
        if !plain(&vault) || !plain(id) || !plain(attachment) {
            return Err("invalid id".into());
        }
        let data = through_file(|p| program::run(&self.op, &["read", "--out-file", p, &format!("op://{vault}/{id}/{attachment}")], None, LIMIT)?.check().map(|_| ()))?;
        Ok((text(f, "name").into(), data))
    }

    fn resume(&self) -> Value {
        json!({ "program": self.op })
    }
}

// ----- LastPass -----

pub struct LastPass {
    lpass: PathBuf,
    items: Vec<Summary>,
    folders: Vec<(String, String)>,
}

const SEP: char = '\u{1f}';

impl LastPass {
    pub fn open(c: &Value) -> Result<LastPass> {
        let mut l = LastPass { lpass: program::find("lpass", text(c, "program"))?, items: vec![], folders: vec![] };
        if !program::run(&l.lpass, &["status", "-q"], None, LIMIT)?.ok {
            return Err("LastPass: not signed in. Run \"lpass login <e-mail>\" in a terminal first.".into());
        }
        l.sync()?;
        Ok(l)
    }

    fn run(&self, args: &[&str], input: Option<&str>) -> Result<program::Output> {
        program::run(&self.lpass, args, input.map(str::as_bytes), LIMIT)?.check()
    }

    fn show(&self, id: &str) -> Result<Value> {
        let v: Value = serde_json::from_str(&self.run(&["show", "--json", check_id(id)?], None)?.text()).unwrap_or(Value::Null);
        if v[0].is_object() { Ok(v[0].clone()) } else { Err("no such item".into()) }
    }

    /// Attachments are the `att-…` fields before the notes.
    fn files(&self, id: &str) -> Result<Vec<(String, String)>> {
        let o = self.run(&["show", "--color=never", "--title-format=", &format!("--format=%fn{SEP}%fv"), check_id(id)?], None)?.text();
        let ok = |n: &str| n.strip_prefix("att-").map_or(false, |r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit() || c == '-'));
        Ok(o.lines().filter_map(|l| l.split_once(SEP)).take_while(|(n, _)| !matches!(*n, "Reprompt" | "Notes")).filter(|(n, _)| ok(n)).map(|(n, v)| (n.into(), v.into())).collect())
    }

    fn body(p: &Value) -> String {
        let one = |s: &str| s.replace(['\n', '\r'], " ");
        let mut l = vec![format!("Username: {}", one(login(p, "username"))), format!("Password: {}", one(login(p, "password")))];
        if let Some(u) = uris(p).first() {
            l.push(format!("URL: {}", one(u)));
        }
        l.push(format!("Notes: {}", text(p, "notes"))); // last: everything after it belongs to the notes
        l.join("\n") + "\n"
    }

    fn name(p: &Value) -> Result<String> {
        let n = [text(p, "folderId"), text(p, "name")].iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join("/");
        if n.starts_with('-') || n.is_empty() { Err("Invalid name".into()) } else { Ok(n) }
    }
}

impl Provider for LastPass {
    fn caps(&self) -> Caps {
        Caps { types: &[1], folders: false, moves: false, favorites: false, trash: false, fields: false, totp: false, multi_uri: false, attachments: false, passkeys: false, history: false, ..Caps::ALL }
    }

    fn sync(&mut self) -> Result<()> {
        let o = self.run(&["ls", "--format", "%ai\t%aN\t%au\t%al"], None)?.text();
        let mut folders = std::collections::BTreeSet::new();
        self.items = o.lines().filter_map(|l| {
            let c: Vec<&str> = l.split('\t').collect();
            let (id, full) = (c.first().filter(|x| !x.is_empty())?, c.get(1)?);
            let (group, name) = full.rsplit_once('/').map_or((None, *full), |(g, n)| (Some(g), n));
            if let Some(g) = group.filter(|g| !g.is_empty()) {
                folders.insert(g.to_string());
            }
            if name.is_empty() {
                return None; // a group itself
            }
            let url = c.get(3).filter(|u| !u.is_empty() && **u != "http://" && **u != "http://sn");
            let mut s = summarize(&json!({ "id": id, "type": if c.get(3) == Some(&"http://sn") { 2 } else { 1 }, "name": name, "folderId": group.filter(|g| !g.is_empty()), "login": { "username": c.get(2).unwrap_or(&""), "uris": url.into_iter().collect::<Vec<_>>() } }));
            s.has_password = s.kind == 1;
            Some(s)
        }).collect();
        self.folders = folders.into_iter().map(|f| (f.clone(), f)).collect();
        Ok(())
    }

    fn items(&self) -> &[Summary] {
        &self.items
    }

    fn folders(&self) -> &[(String, String)] {
        &self.folders
    }

    fn view(&self, id: &str) -> Result<Value> {
        let e = self.show(id)?;
        let url = Some(text(&e, "url")).filter(|u| !u.is_empty() && *u != "http://" && *u != "http://sn");
        let note = text(&e, "username").is_empty() && text(&e, "password").is_empty() && url.is_none();
        let files: Vec<Value> = self.files(id)?.into_iter().map(|(i, n)| json!({ "id": i, "fileName": n, "sizeName": "" })).collect();
        let mut v = json!({ "id": id, "type": if note { 2 } else { 1 }, "name": text(&e, "name"), "notes": text(&e, "note"), "folderId": Some(text(&e, "group")).filter(|g| !g.is_empty()), "favorite": false, "deleted": false,
            "fields": [], "history": [], "attachments": files, "revision": e["last_modified_gmt"] });
        if !note {
            v["login"] = json!({ "username": text(&e, "username"), "password": text(&e, "password"), "totp": "", "uris": url.into_iter().collect::<Vec<_>>(), "passkeys": [] });
        }
        Ok(v)
    }

    fn create(&mut self, p: &Value) -> Result<String> {
        let before: Vec<String> = self.items.iter().map(|i| i.id.clone()).collect();
        self.run(&["add", &Self::name(p)?, "--non-interactive", "--sync=now"], Some(&Self::body(p)))?;
        self.sync()?; // the program does not print the new id
        self.items.iter().find(|i| i.title == text(p, "name") && !before.contains(&i.id)).map(|i| i.id.clone()).ok_or_else(|| "Saved, but LastPass has not listed the new entry yet; synchronize in a moment".into())
    }

    fn update(&mut self, id: &str, p: &Value) -> Result<String> {
        if !p["revision"].is_null() && self.show(id)?["last_modified_gmt"] != p["revision"] {
            return Err(CHANGED.into());
        }
        if self.items.iter().any(|i| i.id == id && (i.title != text(p, "name") || i.folder_id.as_deref() != p["folderId"].as_str())) {
            return Err("The LastPass program cannot rename or move entries here; do that in LastPass".into());
        }
        self.run(&["edit", check_id(id)?, "--non-interactive", "--sync=now"], Some(&Self::body(p)))?;
        self.sync()?;
        Ok(id.into())
    }

    fn delete(&mut self, id: &str) -> Result<()> {
        self.run(&["rm", check_id(id)?, "--sync=now"], None)?;
        self.sync()
    }

    fn attachment(&self, id: &str, attachment: &str) -> Result<(String, Vec<u8>)> {
        let name = self.files(id)?.into_iter().find(|f| f.0 == attachment).ok_or("no such attachment")?.1;
        let o = self.run(&["show", &format!("--attach={attachment}"), "--quiet", id], None)?;
        Ok((name, o.out.to_vec()))
    }

    fn resume(&self) -> Value {
        json!({ "program": self.lpass })
    }
}

// ----- Dashlane (read only) -----

pub struct Dashlane {
    dcli: PathBuf,
    items: Vec<Summary>,
}

const DL_KINDS: &[&str] = &["password", "note", "secret", "id"];
/// Bookkeeping keys of a personal ID.
const DL_INTERNAL: &[&str] = &["id", "anonid", "kwtype", "type", "localeformat", "spaceid", "creationdatetime", "creationdate", "usermodificationdatetime", "lastbackuptime", "lastuse", "linkedidentity", "attachments", "checked"];

fn strip_ansi(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            it.by_ref().find(|c| c.is_ascii_alphabetic());
        } else {
            out.push(c);
        }
    }
    out
}

impl Dashlane {
    pub fn open(c: &Value) -> Result<Dashlane> {
        let mut d = Dashlane { dcli: program::find("dcli", text(c, "program"))?, items: vec![] };
        let st = strip_ansi(&program::run(&d.dcli, &["status"], None, LIMIT)?.text()).to_lowercase();
        if !st.contains("logged in: yes") {
            return Err("Dashlane: not signed in. Run \"dcli sync\" in a terminal first.".into());
        }
        if st.contains("locked: yes") {
            return Err("Dashlane is locked. Run \"dcli sync\" in a terminal; the master password must be saved there (dcli configure save-master-password true).".into());
        }
        d.read()?;
        Ok(d)
    }

    fn fetch(&self, kind: &str) -> Result<Vec<Value>> {
        let o = program::run(&self.dcli, &[kind, "--output", "json"], None, LIMIT)?;
        let err = strip_ansi(&o.err);
        if !o.ok {
            if kind == "id" && err.contains("unknown command") {
                return Ok(vec![]); // older versions
            }
            let line = err.lines().map(str::trim).find_map(|l| l.strip_prefix("error:")).map(|l| l.trim().to_string());
            return Err(format!("Dashlane: {}", line.unwrap_or_else(|| "the program needs input. Run \"dcli sync\" in a terminal once".into())));
        }
        // warnings can come before the JSON line
        let t = strip_ansi(&o.text());
        std::iter::once(t.trim()).chain(t.lines().rev().map(str::trim).filter(|l| l.starts_with('['))).find_map(|c| serde_json::from_str::<Vec<Value>>(c).ok()).ok_or_else(|| "The Dashlane program sent no valid JSON".into())
    }

    fn read(&mut self) -> Result<()> {
        let mut items = Vec::new();
        for k in DL_KINDS {
            items.extend(self.fetch(k)?.iter().map(|e| summarize(&dl_view(k, e))));
        }
        self.items = items;
        Ok(())
    }
}

fn dl_view(kind: &str, e: &Value) -> Value {
    let t = |k: &str| text(e, k).trim().to_string();
    let first = |ks: &[&str]| ks.iter().map(|k| t(k)).find(|x| !x.is_empty()).unwrap_or_default();
    let mut v = json!({ "id": format!("{kind}:{}", t("id")), "favorite": false, "deleted": false, "fields": [], "history": [], "attachments": [], "notes": "" });
    match kind {
        "password" => {
            let user = first(&["login", "email", "secondaryLogin"]);
            v["type"] = json!(1);
            v["name"] = json!(first(&["title", "url"]));
            v["notes"] = json!(text(e, "note"));
            v["login"] = json!({ "username": user, "password": text(e, "password"), "totp": first(&["otpUrl", "otpSecret"]), "uris": Some(t("url")).filter(|u| !u.is_empty()).into_iter().collect::<Vec<_>>(), "passkeys": [] });
            let mut extra: Vec<Value> = Vec::new();
            for k in ["email", "secondaryLogin"] {
                if !t(k).is_empty() && t(k) != user && !extra.iter().any(|x| x["value"] == t(k)) {
                    extra.push(json!({ "name": k, "value": t(k), "type": 0 }));
                }
            }
            v["fields"] = json!(extra);
        }
        "id" => {
            let mut full = first(&["fullname", "socialSecurityFullname"]);
            if full.is_empty() {
                full = [t("firstName"), t("middleName"), t("lastName"), t("lastName2")].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" ");
            }
            let label = match t("type").as_str() { "PASSPORT" => "Passport", "IDCARD" => "ID card", "DRIVERLICENCE" => "Driver's license", "SOCIALSECURITYSTATEMENT" => "Social security", "FISCALSTATEMENT" => "Tax number", _ => "Identity" };
            let mut i = json!({ "title": t("title"), "firstName": t("firstName"), "middleName": t("middleName"), "lastName": (format!("{} {}", t("lastName"), t("lastName2")).trim()), "username": t("pseudo"), "ssn": t("socialSecurityNumber") });
            if t("firstName").is_empty() {
                i["firstName"] = json!(full);
            }
            let mut used = vec!["title", "firstName", "middleName", "lastName", "lastName2", "pseudo", "socialSecurityNumber", "fullname", "socialSecurityFullname"];
            match t("type").as_str() {
                "PASSPORT" => { i["passportNumber"] = json!(t("number")); used.push("number"); }
                "DRIVERLICENCE" => { i["licenseNumber"] = json!(t("number")); used.push("number"); }
                _ => {}
            }
            let mut f: Vec<Value> = e.as_object().into_iter().flatten().filter(|(k, x)| !used.contains(&k.as_str()) && !DL_INTERNAL.contains(&k.to_lowercase().as_str()) && x.as_str().map_or(false, |s| !s.trim().is_empty()))
                .map(|(k, x)| json!({ "name": k, "value": x, "type": k.to_lowercase().contains("number") as u8 })).collect();
            f.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
            v["type"] = json!(4);
            v["name"] = json!(if full.is_empty() { label.to_string() } else { format!("{label} · {full}") });
            v["identity"] = i;
            v["fields"] = json!(f);
        }
        _ => {
            v["type"] = json!(2);
            v["name"] = json!(t("title"));
            v["notes"] = json!(text(e, "content"));
        }
    }
    v
}

impl Provider for Dashlane {
    fn caps(&self) -> Caps {
        Caps { write: false, types: &[], folders: false, moves: false, favorites: false, trash: false, attachments: false, passkeys: false, history: false, ..Caps::ALL }
    }

    fn sync(&mut self) -> Result<()> {
        program::run(&self.dcli, &["sync"], None, LIMIT)?.check().map_err(|m| strip_ansi(&m))?;
        self.read()
    }

    fn items(&self) -> &[Summary] {
        &self.items
    }

    fn folders(&self) -> &[(String, String)] {
        &[]
    }

    fn view(&self, id: &str) -> Result<Value> {
        let (kind, local) = id.split_once(':').filter(|(k, _)| DL_KINDS.contains(k)).ok_or("no such item")?;
        self.fetch(kind)?.iter().find(|e| text(e, "id").trim() == local).map(|e| dl_view(kind, e)).ok_or_else(|| "no such item".into())
    }

    fn create(&mut self, _p: &Value) -> Result<String> {
        Err("Dashlane's program can only read".into())
    }

    fn update(&mut self, _id: &str, _p: &Value) -> Result<String> {
        Err("Dashlane's program can only read".into())
    }

    fn delete(&mut self, _id: &str) -> Result<()> {
        Err("Dashlane's program can only read".into())
    }

    fn resume(&self) -> Value {
        json!({ "program": self.dcli })
    }
}
