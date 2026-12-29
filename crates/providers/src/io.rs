//! File import and export. Everything happens in memory; items use the shape described in the crate documentation,
//! passkeys travel in `login.fido2`.

use crate::{kdbx, login, text, uris, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use omnivault_bitwarden::crypto::{self, KdfConfig};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io::{Cursor, Read};
use zeroize::Zeroizing;

/// Largest file that is read, and the largest uncompressed export inside an archive.
pub const MAX_BYTES: usize = 256 * 1024 * 1024;
const MAX_TEXT: u64 = 64 * 1024 * 1024;

pub struct Imported {
    pub folder: Option<String>,
    pub item: Value,
    pub files: Vec<(String, Vec<u8>)>,
}

pub enum Outcome {
    /// Items and remarks about what is not taken over.
    Items(&'static str, Vec<Imported>, Vec<String>),
    /// The file has a password of its own; call again with it.
    NeedPassword(&'static str),
    /// A Bitwarden export encrypted with the account's key: only that account can open it.
    AccountRestricted(Value),
}

pub fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let (mut rows, mut row, mut cur, mut quoted) = (Vec::new(), Vec::new(), String::new(), false);
    let mut it = text.trim_start_matches('\u{feff}').chars().peekable();
    while let Some(c) = it.next() {
        match (c, quoted) {
            ('"', true) if it.peek() == Some(&'"') => {
                cur.push('"');
                it.next();
            }
            ('"', true) => quoted = false,
            ('"', false) => quoted = true,
            (',', false) => row.push(std::mem::take(&mut cur)),
            ('\r', false) if it.peek() == Some(&'\n') => {}
            ('\n' | '\r', false) => {
                row.push(std::mem::take(&mut cur));
                rows.push(std::mem::take(&mut row));
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() || !row.is_empty() {
        row.push(cur);
        rows.push(row);
    }
    rows.retain(|r| r.len() > 1 || !r[0].is_empty());
    rows
}

/// Column names of the usual exports (Bitwarden, LastPass, Chrome, Firefox, 1Password, NordPass, Dashlane, KeePass, Safari).
const COLUMNS: &[(&str, &[&str])] = &[
    ("name", &["name", "title", "account", "itemname", "entryname"]),
    ("username", &["username", "loginusername", "user", "loginname", "login", "accountusername"]),
    ("email", &["email", "loginemail", "emailaddress"]),
    ("password", &["password", "loginpassword", "pass", "accountpassword"]),
    ("uri", &["uri", "url", "urls", "loginuri", "website", "websiteurl", "link", "loginurl"]),
    ("totp", &["totp", "logintotp", "otpauth", "otp", "otpsecret", "twofactor", "2fa", "authkey", "verificationcode"]),
    ("notes", &["notes", "note", "comment", "comments", "extra", "description"]),
    ("type", &["type"]),
    ("favorite", &["favorite", "fav", "favourite", "starred"]),
    ("folder", &["folder", "grouping", "group", "category", "collection"]),
    ("fields", &["fields"]),
    ("reprompt", &["reprompt"]),
];

fn import_csv(t: &str) -> Result<Vec<Imported>> {
    let rows = parse_csv(t);
    if rows.len() < 2 {
        return Err("The CSV file has no rows with data".into());
    }
    let norm = |h: &str| h.to_lowercase().chars().filter(|c| !matches!(c, ' ' | '_' | '-' | '\t')).collect::<String>();
    let head: Vec<String> = rows[0].iter().map(|h| norm(h)).collect();
    let idx: HashMap<&str, usize> = COLUMNS.iter().filter_map(|(f, names)| Some((*f, names.iter().find_map(|n| head.iter().position(|h| h == n))?))).collect();
    if !["name", "username", "password", "uri"].iter().any(|k| idx.contains_key(k)) {
        return Err("Unknown CSV columns: no name, user name, password or address found".into());
    }
    let bitwarden = head.iter().any(|h| h == "loginuri") && idx.contains_key("fields");
    let mut out = Vec::new();
    for r in rows.iter().skip(1) {
        let g = |k: &str| idx.get(k).and_then(|i| r.get(*i)).map(|s| s.trim().to_string()).unwrap_or_default();
        let user = Some(g("username")).filter(|u| !u.is_empty()).unwrap_or_else(|| g("email"));
        let addr: Vec<String> = g("uri").split(['\n', ',']).map(|u| u.trim().to_string()).filter(|u| !u.is_empty() && u != "http://sn").collect();
        let mut fields = Vec::new();
        let mut notes = vec![g("notes")];
        if bitwarden {
            fields.extend(g("fields").lines().filter_map(|l| l.split_once(": ")).map(|(k, v)| json!({ "name": k, "value": v, "type": 0 })));
        }
        // columns nobody asked for stay readable in the notes
        for (i, v) in r.iter().enumerate() {
            if !idx.values().any(|x| *x == i) && !v.trim().is_empty() {
                notes.push(format!("{}: {}", rows[0].get(i).map(|h| h.trim()).unwrap_or("Field"), v.trim()));
            }
        }
        let notes = notes.into_iter().filter(|n| !n.is_empty()).collect::<Vec<_>>().join("\n");
        let has_login = !user.is_empty() || !g("password").is_empty() || !addr.is_empty() || !g("totp").is_empty();
        let is_note = norm(&g("type")).contains("note") || (!has_login && !notes.is_empty());
        let name = [g("name"), user.clone(), addr.first().cloned().unwrap_or_default()].into_iter().find(|n| !n.is_empty());
        let Some(name) = name.or_else(|| (!g("password").is_empty() || !notes.is_empty()).then(|| "(no name)".to_string())) else { continue };
        let fav = matches!(g("favorite").to_lowercase().as_str(), "1" | "true" | "yes");
        let mut item = json!({ "type": if is_note { 2 } else { 1 }, "name": name, "notes": notes, "favorite": fav, "fields": fields, "reprompt": g("reprompt") == "1" });
        if !is_note {
            item["login"] = json!({ "username": user, "password": g("password"), "totp": g("totp"), "uris": addr });
        }
        out.push(Imported { folder: Some(g("folder")).filter(|f| !f.is_empty()), item, files: vec![] });
    }
    Ok(out)
}

/// A decrypted Bitwarden JSON export.
pub fn import_bitwarden(doc: &Value) -> Result<Vec<Imported>> {
    let folders: HashMap<&str, &str> = ["folders", "collections"].iter().flat_map(|k| doc[*k].as_array().into_iter().flatten()).filter_map(|f| Some((f["id"].as_str()?, f["name"].as_str()?))).collect();
    let mut out = Vec::new();
    for it in doc["items"].as_array().ok_or("No items in this file")? {
        let kind = it["type"].as_u64().unwrap_or(0);
        if !(1..=5).contains(&kind) || !it["deletedDate"].is_null() {
            continue;
        }
        let strings = |v: &Value| -> Value { Value::Object(v.as_object().into_iter().flatten().filter_map(|(k, x)| Some((k.clone(), json!(x.as_str()?)))).collect()) };
        let mut p = json!({ "type": kind, "name": Some(text(it, "name")).filter(|n| !n.is_empty()).unwrap_or("(no name)"), "notes": text(it, "notes"),
            "favorite": it["favorite"].as_bool().unwrap_or(false), "reprompt": it["reprompt"].as_u64() == Some(1) });
        p["fields"] = it["fields"].as_array().into_iter().flatten().filter(|f| f["type"].as_u64().unwrap_or(0) <= 2).map(|f| json!({ "name": text(f, "name"), "value": text(f, "value"), "type": f["type"].as_u64().unwrap_or(0) })).collect();
        p["history"] = it["passwordHistory"].as_array().cloned().map(Value::Array).unwrap_or(json!([]));
        match kind {
            1 => {
                let l = &it["login"];
                let addr: Vec<&str> = l["uris"].as_array().into_iter().flatten().filter_map(|u| u["uri"].as_str()).collect();
                p["login"] = json!({ "username": text(l, "username"), "password": text(l, "password"), "totp": text(l, "totp"), "uris": addr });
                let pk: Vec<Value> = l["fido2Credentials"].as_array().into_iter().flatten().filter(|f| !text(f, "keyValue").is_empty()).cloned().collect();
                if !pk.is_empty() {
                    p["login"]["fido2"] = json!(pk);
                }
            }
            3 => p["card"] = strings(&it["card"]),
            4 => p["identity"] = strings(&it["identity"]),
            5 => p["sshKey"] = strings(&it["sshKey"]),
            _ => {}
        }
        let folder = it["folderId"].as_str().or_else(|| it["collectionIds"][0].as_str()).and_then(|f| folders.get(f)).map(|f| f.to_string());
        out.push(Imported { folder, item: p, files: vec![] });
    }
    Ok(out)
}

/// Settings a file may ask for (Bitwarden's own bounds), so that a file cannot keep the computer busy for hours.
fn export_kdf(doc: &Value) -> Result<KdfConfig> {
    let n = |k: &str| doc[k].as_u64().unwrap_or(0) as u32;
    let bad = || "The key derivation of this file is outside the usual limits".to_string();
    match doc["kdfType"].as_u64().unwrap_or(0) {
        0 if (1..=2_000_000).contains(&n("kdfIterations")) => Ok(KdfConfig::Pbkdf2 { iterations: n("kdfIterations") }),
        1 if (1..=10).contains(&n("kdfIterations")) && (16..=1024).contains(&n("kdfMemory")) && (1..=16).contains(&n("kdfParallelism")) => {
            Ok(KdfConfig::Argon2id { iterations: n("kdfIterations"), memory_mib: n("kdfMemory"), parallelism: n("kdfParallelism") })
        }
        _ => Err(bad()),
    }
}

/// Key of a password-protected export: the same derivation as an account's, with the salt in place of the e-mail address.
fn export_key(password: &str, salt: &str, kdf: &KdfConfig) -> Result<crypto::SymKey> {
    Ok(crypto::stretch_master_key(&*crypto::derive_key(password, salt, kdf).map_err(|e| e.to_string())?))
}

fn open_protected(doc: &Value, password: &str) -> Result<Value> {
    let key = export_key(password, text(doc, "salt"), &export_kdf(doc)?)?;
    crypto::decrypt_string(text(doc, "encKeyValidation_DO_NOT_EDIT"), &key).map_err(|_| "Wrong password for this file".to_string())?;
    let plain = crypto::decrypt_string(text(doc, "data"), &key).map_err(|_| "The encrypted file is damaged".to_string())?;
    serde_json::from_str(&plain).map_err(|_| "The encrypted file is damaged".to_string())
}

fn import_proton(doc: &Value) -> Result<Vec<Imported>> {
    let mut out = Vec::new();
    for vault in doc["vaults"].as_object().into_iter().flatten().map(|(_, v)| v) {
        for entry in vault["items"].as_array().into_iter().flatten() {
            if entry["state"].as_u64() == Some(2) {
                continue; // trash
            }
            let d = if entry["data"].is_object() { &entry["data"] } else { entry };
            let (meta, c) = (&d["metadata"], &d["content"]);
            let kind = text(d, "type");
            let fields: Vec<Value> = d["extraFields"].as_array().into_iter().flatten().filter_map(|f| {
                let v = f["data"]["content"].as_str().or_else(|| f["data"]["totpUri"].as_str())?;
                Some(json!({ "name": text(f, "fieldName"), "value": v, "type": if matches!(text(f, "type"), "hidden" | "totp") { 1 } else { 0 } }))
            }).collect();
            let mut item = json!({ "name": Some(text(meta, "name")).filter(|n| !n.is_empty()).unwrap_or("(no name)"), "notes": text(meta, "note"), "fields": fields, "favorite": entry["pinned"].as_bool().unwrap_or(false) });
            match kind {
                "login" => {
                    let user = [text(c, "itemUsername"), text(c, "username"), text(c, "itemEmail"), text(c, "email")].into_iter().find(|u| !u.is_empty()).unwrap_or("");
                    item["type"] = json!(1);
                    item["login"] = json!({ "username": user, "password": text(c, "password"), "totp": text(c, "totpUri"), "uris": c["urls"].as_array().cloned().unwrap_or_default() });
                }
                "creditCard" => {
                    let exp = text(c, "expirationDate"); // MMYYYY or YYYY-MM
                    let (y, m) = exp.split_once('-').unwrap_or_else(|| if exp.len() == 6 { (&exp[2..], &exp[..2]) } else { ("", "") });
                    item["type"] = json!(3);
                    item["card"] = json!({ "cardholderName": text(c, "cardholderName"), "number": text(c, "number"), "code": text(c, "verificationNumber"), "expMonth": m.trim_start_matches('0'), "expYear": y });
                }
                _ => {
                    item["type"] = json!(2);
                    let mut n = text(meta, "note").to_string();
                    for (k, v) in c.as_object().into_iter().flatten().filter_map(|(k, v)| Some((k, v.as_str().filter(|s| !s.is_empty())?))) {
                        n.push_str(&format!("{}{k}: {v}", if n.is_empty() { "" } else { "\n" }));
                    }
                    item["notes"] = json!(n);
                }
            }
            out.push(Imported { folder: vault["name"].as_str().map(String::from), item, files: vec![] });
        }
    }
    if out.is_empty() { Err("No items found in this Proton Pass export".into()) } else { Ok(out) }
}

type Zip<'a> = zip::ZipArchive<Cursor<&'a [u8]>>;

fn zip_read(z: &mut Zip, name: &str, limit: u64) -> Result<Vec<u8>> {
    let f = z.by_name(name).map_err(|e| format!("Unreadable archive: {e}"))?;
    let mut out = Vec::new();
    f.take(limit + 1).read_to_end(&mut out).map_err(|e| format!("Unreadable archive: {e}"))?;
    if out.len() as u64 > limit { Err("A file in the archive is too large".into()) } else { Ok(out) }
}

/// 1Password `.1pux`: `export.data` (JSON) and attachments under `files/<document id>…`.
fn import_1pux(z: &mut Zip) -> Result<(Vec<Imported>, Vec<String>)> {
    let doc: Value = serde_json::from_slice(&zip_read(z, "export.data", MAX_TEXT)?).map_err(|_| "Not a 1Password export".to_string())?;
    let names: Vec<String> = z.file_names().flatten().filter(|n| n.starts_with("files/")).map(|n| n.into_owned()).collect();
    let (mut out, mut archived, mut missing) = (Vec::new(), 0, 0);
    let brand = |b: &str| match b.to_lowercase().as_str() {
        "visa" | "visaelectron" => "Visa".to_string(), "mc" | "mastercard" => "Mastercard".into(), "amex" => "American Express".into(), "discover" => "Discover".into(),
        "diners" => "Diners Club".into(), "jcb" => "JCB".into(), "maestro" => "Maestro".into(), "unionpay" => "UnionPay".into(), _ => b.to_string(),
    };
    for vault in doc["accounts"].as_array().into_iter().flatten().flat_map(|a| a["vaults"].as_array().into_iter().flatten()) {
        for w in vault["items"].as_array().into_iter().flatten() {
            let it = if w["item"].is_object() { &w["item"] } else { w };
            if text(it, "state") == "archived" {
                archived += 1;
                continue;
            }
            let (d, ov) = (&it["details"], &it["overview"]);
            let kind = match text(it, "categoryUuid") { "001" | "005" => 1, "002" => 3, "004" => 4, _ => 2 };
            let (mut l, mut card, mut ident, mut fields, mut files) = (json!({ "username": "", "password": text(d, "password"), "totp": "" }), Map::new(), Map::new(), Vec::new(), Vec::new());
            let mut addr: Vec<String> = Vec::new();
            for u in ov["urls"].as_array().into_iter().flatten().filter_map(|x| x["url"].as_str()).chain(ov["url"].as_str()) {
                if !u.trim().is_empty() && !addr.iter().any(|x| x == u.trim()) {
                    addr.push(u.trim().into());
                }
            }
            for f in d["loginFields"].as_array().into_iter().flatten().filter(|f| !text(f, "value").is_empty()) {
                match text(f, "designation") {
                    k @ ("username" | "password") if text(&l, k).is_empty() => l[k] = f["value"].clone(),
                    _ => fields.push(json!({ "name": Some(text(f, "name")).filter(|n| !n.is_empty()).unwrap_or(text(f, "id")), "value": f["value"], "type": if text(f, "fieldType") == "P" { 1 } else { 0 } })),
                }
            }
            let mut docs: Vec<(String, String)> = Vec::new();
            for sec in d["sections"].as_array().into_iter().flatten() {
                for f in sec["fields"].as_array().into_iter().flatten() {
                    let Some((vk, v)) = f["value"].as_object().and_then(|o| o.iter().next()) else { continue };
                    if vk == "file" {
                        docs.push((text(v, "documentId").into(), text(v, "fileName").into()));
                        continue;
                    }
                    let ym = v.as_u64().map(|n| n.to_string()).or_else(|| v.as_str().map(String::from)).filter(|s| vk == "monthYear" && s.len() == 6);
                    let val = match (vk.as_str(), v) {
                        _ if ym.is_some() => format!("{}/{}", &ym.as_ref().unwrap()[4..], &ym.as_ref().unwrap()[..4]),
                        ("date", Value::Number(n)) => n.as_i64().map(date).unwrap_or_default(),
                        ("email", Value::Object(_)) => text(v, "email_address").into(),
                        ("sshKey", Value::Object(_)) => text(v, "privateKey").into(),
                        ("address", Value::Object(_)) => [text(v, "street").to_string(), format!("{} {}", text(v, "zip"), text(v, "city")).trim().into(), text(v, "state").into(), text(v, "country").into()].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(", "),
                        (_, Value::String(s)) => s.clone(),
                        (_, Value::Null) => String::new(),
                        (_, x) => x.to_string(),
                    };
                    if val.is_empty() {
                        continue;
                    }
                    let id = text(f, "id");
                    if vk == "totp" && text(&l, "totp").is_empty() && kind == 1 {
                        l["totp"] = json!(val);
                        continue;
                    }
                    if kind == 3 {
                        let k = match id { "cardholder" => "cardholderName", "ccnum" => "number", "cvv" => "code", "type" => "brand", _ => "" };
                        if !k.is_empty() && !card.contains_key(k) {
                            card.insert(k.into(), json!(if k == "brand" { brand(&val) } else { val }));
                            continue;
                        }
                        if id == "expiry" && ym.is_some() {
                            let ym = ym.unwrap();
                            card.insert("expMonth".into(), json!(ym[4..].trim_start_matches('0')));
                            card.insert("expYear".into(), json!(&ym[..4]));
                            continue;
                        }
                    }
                    if kind == 4 {
                        let k = match id { "firstname" => "firstName", "initial" => "middleName", "lastname" => "lastName", "company" | "email" | "username" => id, "defphone" | "cellphone" | "homephone" | "busphone" => "phone", _ => "" };
                        if !k.is_empty() && !ident.contains_key(k) {
                            ident.insert(k.into(), json!(val));
                            continue;
                        }
                        if vk == "address" && v.is_object() && !ident.contains_key("address1") {
                            for (to, from) in [("address1", "street"), ("city", "city"), ("state", "state"), ("postalCode", "zip"), ("country", "country")] {
                                ident.insert(to.into(), json!(text(v, from)));
                            }
                            continue;
                        }
                    }
                    let label = [text(f, "title"), id, text(sec, "title")].into_iter().find(|x| !x.is_empty()).unwrap_or("Field");
                    fields.push(json!({ "name": label, "value": val, "type": if vk == "concealed" || vk == "sshKey" { 1 } else { 0 } }));
                }
            }
            if d["documentAttributes"].is_object() {
                docs.push((text(&d["documentAttributes"], "documentId").into(), text(&d["documentAttributes"], "fileName").into()));
            }
            for (id, fname) in docs {
                match names.iter().find(|n| !id.is_empty() && n.starts_with(&format!("files/{id}"))) {
                    Some(n) => files.push((if fname.is_empty() { n[6 + id.len()..].trim_start_matches('_').to_string() } else { fname }, zip_read(z, n, 100 * 1024 * 1024)?)),
                    None => missing += 1,
                }
            }
            let tags: Vec<&str> = ov["tags"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            if !tags.is_empty() {
                fields.push(json!({ "name": "Tags", "value": tags.join(", "), "type": 0 }));
            }
            let mut item = json!({ "type": kind, "name": Some(text(ov, "title")).filter(|n| !n.is_empty()).unwrap_or("(no name)"), "notes": text(d, "notesPlain"), "fields": fields, "favorite": it["favIndex"].as_f64().map_or(false, |n| n > 0.0) });
            match kind {
                1 => {
                    l["uris"] = json!(addr);
                    item["login"] = l;
                }
                3 => item["card"] = Value::Object(card),
                4 => item["identity"] = Value::Object(ident),
                _ => {}
            }
            out.push(Imported { folder: vault["attrs"]["name"].as_str().map(String::from), item, files });
        }
    }
    let mut remarks = Vec::new();
    if archived > 0 {
        remarks.push(format!("{archived} archived items are not imported"));
    }
    if missing > 0 {
        remarks.push(format!("{missing} attachments are missing in the file"));
    }
    if out.is_empty() && archived == 0 { Err("No items found in this 1Password export".into()) } else { Ok((out, remarks)) }
}

/// `YYYY-MM-DD` of a Unix time.
pub(crate) fn date(secs: i64) -> String {
    let z = secs.div_euclid(86400) + 719468;
    let (era, doe) = (z.div_euclid(146097), z.rem_euclid(146097));
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{m:02}-{:02}", yoe + era * 400 + (m <= 2) as i64, doy - (153 * mp + 2) / 5 + 1)
}

/// Reads an export of any supported format. `name` helps with formats that cannot be told from their content.
pub fn read(bytes: &[u8], name: &str, password: Option<&str>) -> Result<Outcome> {
    if bytes.len() > MAX_BYTES {
        return Err("The file is too large (256 MB at most)".into());
    }
    let need = |kind| Ok(Outcome::NeedPassword(kind));
    if bytes.starts_with(&[0x03, 0xd9, 0xa2, 0x9a]) {
        let Some(p) = password else { return need("KeePass database") };
        let (items, remarks) = kdbx::import(bytes, p)?;
        return Ok(Outcome::Items("KeePass database", items, remarks));
    }
    if bytes.starts_with(b"PK\x03\x04") {
        let mut z = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|e| format!("Unreadable archive: {e}"))?;
        if z.index_for_name("export.data").is_some() {
            let (items, remarks) = import_1pux(&mut z)?;
            return Ok(Outcome::Items("1Password", items, remarks));
        }
        let data = z.file_names().flatten().find(|n| n == "data.json" || n.ends_with("/data.json")).map(|n| n.into_owned()).ok_or("No known export in this archive (export.data or data.json)")?;
        let others = z.file_names().flatten().filter(|n| *n != data && !n.ends_with('/')).count();
        let inner = zip_read(&mut z, &data, MAX_TEXT)?;
        return Ok(match read(&inner, "data.json", password)? {
            Outcome::Items(k, i, mut r) => {
                if others > 0 {
                    r.push(format!("{others} other files in the archive are not imported"));
                }
                Outcome::Items(k, i, r)
            }
            o => o,
        });
    }
    let lower = name.to_lowercase();
    if bytes.trim_ascii_start().starts_with(b"-----BEGIN PGP") || lower.ends_with(".pgp") || lower.ends_with(".gpg") {
        let Some(p) = password else { return need("PGP-encrypted export") };
        let inner = Zeroizing::new(crate::passbolt::decrypt_with_passphrase(bytes, p)?);
        return read(&inner, "inner", Some(p));
    }
    let t = std::str::from_utf8(bytes).map_err(|_| "Unknown file format".to_string())?;
    let t = Zeroizing::new(t.trim_start_matches('\u{feff}').trim_start().to_string());
    if t.starts_with('{') {
        let doc: Value = serde_json::from_str(&t).map_err(|_| "Not a valid JSON file".to_string())?;
        if doc["encrypted"].as_bool() == Some(true) {
            if doc["passwordProtected"].as_bool() != Some(true) {
                return Ok(Outcome::AccountRestricted(doc));
            }
            let Some(p) = password else { return need("Bitwarden export") };
            return Ok(Outcome::Items("Bitwarden", import_bitwarden(&open_protected(&doc, p)?)?, vec![]));
        }
        if doc["vaults"].is_object() {
            return Ok(Outcome::Items("Proton Pass", import_proton(&doc)?, vec![]));
        }
        return Ok(Outcome::Items("Bitwarden", import_bitwarden(&doc)?, vec![]));
    }
    if t.starts_with("<?xml") || t.starts_with("<KeePassFile") {
        return Ok(Outcome::Items("KeePass XML", kdbx::import_xml(&t)?, vec![]));
    }
    Ok(Outcome::Items("CSV", import_csv(&t)?, vec![]))
}

// ----- export -----

/// Items (`Vault::full` shape, `folderId` set) as an unencrypted Bitwarden JSON export.
pub fn bitwarden_json(items: &[Value], folders: &[(String, String)]) -> String {
    let empty = |v: &str| if v.is_empty() { Value::Null } else { json!(v) };
    let list: Vec<Value> = items.iter().map(|v| {
        let kind = v["type"].as_u64().unwrap_or(1);
        let mut o = json!({
            "id": v["id"], "organizationId": null, "folderId": v["folderId"], "type": kind, "reprompt": v["reprompt"].as_bool().unwrap_or(false) as u8,
            "name": v["name"], "notes": empty(text(v, "notes")), "favorite": v["favorite"].as_bool().unwrap_or(false), "collectionIds": null,
            "fields": v["fields"].as_array().into_iter().flatten().map(|f| json!({ "name": f["name"], "value": f["value"], "type": f["type"], "linkedId": f["linkedId"] })).collect::<Vec<_>>(),
            "passwordHistory": v["history"].as_array().filter(|h| !h.is_empty()),
        });
        match kind {
            1 => {
                o["login"] = json!({ "uris": uris(v).iter().map(|u| json!({ "match": null, "uri": u })).collect::<Vec<_>>(), "username": empty(login(v, "username")), "password": empty(login(v, "password")), "totp": empty(login(v, "totp")) });
                if v["login"]["fido2"].is_array() {
                    o["login"]["fido2Credentials"] = v["login"]["fido2"].clone();
                }
            }
            2 => o["secureNote"] = json!({ "type": 0 }),
            3 => o["card"] = v["card"].clone(),
            4 => o["identity"] = v["identity"].clone(),
            5 => o["sshKey"] = v["sshKey"].clone(),
            _ => {}
        }
        o
    }).collect();
    let fl: Vec<Value> = folders.iter().map(|f| json!({ "id": f.0, "name": f.1 })).collect();
    serde_json::to_string_pretty(&json!({ "encrypted": false, "folders": fl, "items": list })).unwrap_or_default()
}

/// Bitwarden's password-protected export (Argon2id, 64 MiB, 3 passes, 4 lanes) around an unencrypted one.
pub fn protect(plain: &str, password: &str) -> Result<String> {
    let mut salt = [0u8; 16];
    let mut id = [0u8; 16];
    getrandom::getrandom(&mut salt).and_then(|_| getrandom::getrandom(&mut id)).map_err(|e| e.to_string())?;
    let salt = B64.encode(salt);
    let key = export_key(password, &salt, &KdfConfig::Argon2id { iterations: 3, memory_mib: 64, parallelism: 4 })?;
    let enc = |s: &str| crypto::encrypt_sym(s.as_bytes(), &key).map_err(|e| e.to_string());
    let id: String = id.iter().map(|b| format!("{b:02x}")).collect();
    let id = format!("{}-{}-4{}-a{}-{}", &id[..8], &id[8..12], &id[13..16], &id[17..20], &id[20..]);
    serde_json::to_string_pretty(&json!({
        "encrypted": true, "passwordProtected": true, "salt": salt, "kdfType": 1, "kdfIterations": 3, "kdfMemory": 64, "kdfParallelism": 4,
        "encKeyValidation_DO_NOT_EDIT": enc(&id)?, "data": enc(plain)?,
    })).map_err(|e| e.to_string())
}

/// Bitwarden CSV: logins and notes only.
pub fn csv(items: &[Value], folders: &[(String, String)]) -> String {
    let q = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
    let mut out = String::from("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n");
    for v in items.iter().filter(|v| matches!(v["type"].as_u64(), Some(1 | 2))) {
        let folder = folders.iter().find(|f| Some(f.0.as_str()) == v["folderId"].as_str()).map_or("", |f| f.1.as_str());
        let fields: Vec<String> = v["fields"].as_array().into_iter().flatten().map(|f| format!("{}: {}", text(f, "name"), text(f, "value"))).collect();
        let row = [folder, if v["favorite"].as_bool() == Some(true) { "1" } else { "" }, if v["type"] == 1 { "login" } else { "note" }, text(v, "name"), text(v, "notes"), &fields.join("\n"),
            if v["reprompt"].as_bool() == Some(true) { "1" } else { "0" }, &uris(v).join(","), login(v, "username"), login(v, "password"), login(v, "totp")].map(q);
        out.push_str(&row.join(","));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn items(o: Outcome) -> Vec<Imported> {
        match o { Outcome::Items(_, i, _) => i, _ => panic!("no items") }
    }

    #[test]
    fn csv_formats() {
        let r = parse_csv("a,b\n\"x, \"\"y\"\"\",\"l1\nl2\"\n");
        assert_eq!(r[1], vec!["x, \"y\"".to_string(), "l1\nl2".to_string()]);
        let c = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork,1,login,GH,,k: v,0,https://gh,a,b,\n,,note,N,hi,,0,,,,\n";
        let i = items(read(c.as_bytes(), "x.csv", None).unwrap());
        assert_eq!((i[0].folder.as_deref(), i[0].item["login"]["password"].as_str(), i[0].item["fields"][0]["name"].as_str(), i[1].item["type"].as_u64()), (Some("Work"), Some("b"), Some("k"), Some(2)));
        // Chrome, and a LastPass column that has no place of its own
        let i = items(read(b"name,url,username,password,note\nS,https://s,u,p,n\n", "", None).unwrap());
        assert_eq!(i[0].item["notes"], "n");
        let i = items(read(b"url,username,password,extra,name,grouping,fav,site id\nhttp://sn,,,secret,N,G,0,7\n", "", None).unwrap());
        assert_eq!((i[0].item["type"].as_u64(), i[0].item["notes"].as_str(), i[0].folder.as_deref()), (Some(2), Some("secret\nsite id: 7"), Some("G")));
        assert!(read(b"foo,bar\n1,2\n", "", None).is_err());
    }

    #[test]
    fn bitwarden_json_round_trip_with_password() {
        let v = json!({ "id": "1", "type": 1, "name": "GH", "notes": "", "favorite": true, "reprompt": true, "folderId": "f", "login": { "username": "a", "password": "b", "totp": "", "uris": ["https://gh"], "fido2": [{ "credentialId": "c", "keyValue": "k" }] }, "fields": [{ "name": "x", "value": "y", "type": 1 }], "history": [] });
        let plain = bitwarden_json(&[v], &[("f".into(), "Work".into())]);
        let enc = protect(&plain, "correct horse battery").unwrap();
        assert!(!enc.contains("https://gh") && !enc.contains("\"items\""));
        assert!(matches!(read(enc.as_bytes(), "", None).unwrap(), Outcome::NeedPassword(_)));
        assert_eq!(read(enc.as_bytes(), "", Some("nope")).err().as_deref(), Some("Wrong password for this file"));
        let i = items(read(enc.as_bytes(), "", Some("correct horse battery")).unwrap());
        assert_eq!((i[0].folder.as_deref(), i[0].item["login"]["fido2"][0]["keyValue"].as_str(), i[0].item["fields"][0]["type"].as_u64(), i[0].item["reprompt"].as_bool()), (Some("Work"), Some("k"), Some(1), Some(true)));
        assert!(matches!(read(br#"{"encrypted":true,"items":[]}"#, "", None).unwrap(), Outcome::AccountRestricted(_)));
    }

    #[test]
    fn onepux_and_proton_archives() {
        let zipped = |files: &[(&str, &str)]| {
            let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
            for (n, t) in files {
                w.start_file(*n, zip::write::SimpleFileOptions::default()).unwrap();
                w.write_all(t.as_bytes()).unwrap();
            }
            w.finish().unwrap().into_inner()
        };
        let data = json!({ "accounts": [{ "vaults": [{ "attrs": { "name": "Private" }, "items": [
            { "categoryUuid": "001", "favIndex": 1, "overview": { "title": "L", "urls": [{ "url": "https://l" }], "url": "https://l", "tags": ["t"] }, "details": { "loginFields": [{ "designation": "username", "value": "u" }, { "designation": "password", "value": "p" }],
              "sections": [{ "fields": [{ "id": "o", "title": "code", "value": { "totp": "SEED" } }, { "title": "pin", "value": { "concealed": "1" } }, { "value": { "file": { "documentId": "d1", "fileName": "a.txt" } } }] }] } },
            { "categoryUuid": "002", "overview": { "title": "C" }, "details": { "sections": [{ "fields": [{ "id": "ccnum", "value": { "creditCardNumber": "4111" } }, { "id": "expiry", "value": { "monthYear": 203004 } }] }] } },
            { "categoryUuid": "001", "state": "archived" }] }] }] }).to_string();
        let z = zipped(&[("export.data", &data), ("files/d1___a.txt", "hello")]);
        let Outcome::Items(kind, i, remarks) = read(&z, "x.1pux", None).unwrap() else { panic!() };
        assert_eq!((kind, i.len(), remarks.len()), ("1Password", 2, 1));
        assert_eq!((login(&i[0].item, "totp"), i[0].item["fields"][0]["type"].as_u64(), &i[0].files[0].1[..], uris(&i[0].item).len()), ("SEED", Some(1), &b"hello"[..], 1));
        assert_eq!((i[1].item["card"]["expMonth"].as_str(), i[1].item["card"]["expYear"].as_str()), (Some("4"), Some("2030")));
        let p = json!({ "vaults": { "v": { "name": "P", "items": [{ "data": { "type": "login", "metadata": { "name": "X", "note": "" }, "content": { "itemEmail": "e@x", "password": "p", "urls": ["https://x"] } } }] } } }).to_string();
        let i = items(read(&zipped(&[("Proton Pass/data.json", &p)]), "x.zip", None).unwrap());
        assert_eq!((login(&i[0].item, "username"), i[0].folder.as_deref()), ("e@x", Some("P")));
    }
}
