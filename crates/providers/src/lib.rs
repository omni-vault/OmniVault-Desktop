//! Password sources other than Bitwarden, and the tools that work across all of them.
//!
//! Every source presents its items in one JSON shape, the one `omnivault_bitwarden::Vault::view` returns:
//! `{id, type, name, notes, favorite, folderId, deleted, reprompt, login: {username, password, totp, uris}, card, identity,
//! sshKey, fields: [{name, value, type}], history, attachments}` with `type` 1 login, 2 note, 3 card, 4 identity, 5 SSH key
//! and field `type` 0 text, 1 hidden, 2 yes/no.

pub mod cli;
pub mod hcvault;
pub mod hibp;
pub mod io;
pub mod kdbx;
pub mod pass;
pub mod passbolt;
pub mod program;
pub mod psono;
pub mod tools;
pub mod trust;

pub use omnivault_bitwarden::Summary;
use serde_json::{json, Value};

pub type Result<T> = std::result::Result<T, String>;

/// What an account can store and do. The UI hides what is missing.
#[derive(Clone, Debug)]
pub struct Caps {
    pub write: bool,
    /// Item types that can be created.
    pub types: &'static [u64],
    /// Folders can be created here.
    pub folders: bool,
    /// Items can be moved to another folder.
    pub moves: bool,
    /// The source stores favorites itself; otherwise the app remembers them.
    pub favorites: bool,
    /// Deleted items go to a trash that can be shown, restored and emptied.
    pub trash: bool,
    pub fields: bool,
    pub totp: bool,
    pub notes: bool,
    /// More than one address per login.
    pub multi_uri: bool,
    pub attachments: bool,
    pub passkeys: bool,
    pub history: bool,
    /// Items and folders can be shared with other users and groups.
    pub share: bool,
}

impl Caps {
    pub const ALL: Caps = Caps { write: true, types: &[1, 2, 3, 4, 5], folders: true, moves: true, favorites: true, trash: true, fields: true, totp: true, notes: true, multi_uri: true, attachments: true, passkeys: true, history: true, share: false };

    pub fn json(&self) -> Value {
        json!({ "write": self.write, "types": self.types, "folders": self.folders, "moves": self.moves, "favorites": self.favorites, "trash": self.trash,
            "fields": self.fields, "totp": self.totp, "notes": self.notes, "attachments": self.attachments, "passkeys": self.passkeys, "history": self.history, "share": self.share })
    }
}

/// An unlocked account of any source except Bitwarden.
pub trait Provider: Send {
    fn caps(&self) -> Caps;
    /// Reads everything again.
    fn sync(&mut self) -> Result<()>;
    fn items(&self) -> &[Summary];
    /// `(id, name)`; nested folders use `/` in the name.
    fn folders(&self) -> &[(String, String)];
    /// The whole item with its secrets.
    fn view(&self, id: &str) -> Result<Value>;
    fn create(&mut self, plain: &Value) -> Result<String>;
    /// Creates many items, for imports; sources that rewrite a whole file do it once.
    fn create_many(&mut self, items: &[Value]) -> Vec<Result<String>> {
        items.iter().map(|i| self.create(i)).collect()
    }
    /// Returns the item's id, which may change when a name or folder is part of it.
    fn update(&mut self, id: &str, plain: &Value) -> Result<String>;
    /// To the trash if there is one, otherwise for good.
    fn delete(&mut self, id: &str) -> Result<()>;
    fn restore(&mut self, _id: &str) -> Result<()> {
        Err("This account has no trash".into())
    }
    fn purge(&mut self, _id: &str) -> Result<()> {
        Err("This account has no trash".into())
    }
    fn create_folder(&mut self, _name: &str) -> Result<String> {
        Err("Folders cannot be created in this account".into())
    }
    fn rename_folder(&mut self, _id: &str, _name: &str) -> Result<()> {
        Err("Folders cannot be renamed in this account".into())
    }
    fn delete_folder(&mut self, _id: &str) -> Result<()> {
        Err("Folders cannot be deleted in this account".into())
    }
    fn attachment(&self, _id: &str, _attachment: &str) -> Result<(String, Vec<u8>)> {
        Err("This account has no attachments".into())
    }
    fn add_attachment(&mut self, _id: &str, _name: &str, _data: &[u8]) -> Result<()> {
        Err("Files cannot be added in this account".into())
    }
    fn delete_attachment(&mut self, _id: &str, _attachment: &str) -> Result<()> {
        Err("Files cannot be removed in this account".into())
    }
    /// Who has access to an item, or to a folder: `[{id, kind: "User"|"Group", target, name, detail, right}]` with
    /// `right` 1 = read, 7 = change, 15 = own.
    fn permissions(&self, _id: &str, _folder: bool) -> Result<Value> {
        Err("Sharing is not possible in this account".into())
    }
    /// Users and groups matching `query`: `[{kind, target, name, detail}]`.
    fn share_targets(&self, _query: &str) -> Result<Value> {
        Err("Sharing is not possible in this account".into())
    }
    /// Applies `[{id, right}]` (change), `[{id, delete: true}]` or `[{kind, target, right}]` (add). For a folder the same goes
    /// for everything inside; returns what could not be shared.
    fn share(&mut self, _id: &str, _folder: bool, _changes: &Value) -> Result<Vec<String>> {
        Err("Sharing is not possible in this account".into())
    }
    /// Settings learned while signing in that must be kept, such as the server's key. Not secret.
    fn learned(&self) -> Value {
        json!({})
    }
    /// Secrets needed to open the account again after a PIN unlock (kept sealed in memory only).
    fn resume(&self) -> Value;
}

/// Kinds of accounts `connect` opens, besides Bitwarden.
pub const KINDS: &[&str] = &["kdbx", "pass", "vault", "onepassword", "lastpass", "dashlane", "psono", "passbolt"];

/// Opens an account. `c` holds its settings and secrets by name (see the match arms).
pub fn connect(kind: &str, c: &Value) -> Result<Box<dyn Provider>> {
    Ok(match kind {
        "kdbx" if c["create"].as_bool() == Some(true) => Box::new(kdbx::Kdbx::create(text(c, "path"), text(c, "password"))?),
        "kdbx" => Box::new(kdbx::Kdbx::open(text(c, "path"), text(c, "password"), c["keyfile"].as_str())?),
        "pass" => Box::new(pass::Pass::open(c)?),
        "vault" => Box::new(hcvault::HcVault::open(c)?),
        "onepassword" => Box::new(cli::OnePassword::open(c)?),
        "lastpass" => Box::new(cli::LastPass::open(c)?),
        "dashlane" => Box::new(cli::Dashlane::open(c)?),
        "psono" => Box::new(psono::Psono::open(c)?),
        "passbolt" => Box::new(passbolt::Passbolt::open(c)?),
        _ => return Err(format!("unknown account type {kind}")),
    })
}

pub fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

/// A login field of an item, empty if not set.
pub fn login<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get("login").map_or("", |l| text(l, k))
}

pub fn uris(v: &Value) -> Vec<String> {
    v.pointer("/login/uris").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).filter(|u| !u.is_empty()).map(String::from).collect()
}

/// The list entry of an item.
pub fn summarize(v: &Value) -> Summary {
    let kind = v["type"].as_u64().unwrap_or(1);
    let has = |k: &str| !login(v, k).is_empty();
    let subtitle = match kind {
        1 => login(v, "username").to_string(),
        3 => {
            let n: String = text(&v["card"], "number").chars().filter(|c| !c.is_whitespace()).collect();
            let last = if n.is_empty() { String::new() } else { format!("*{}", n.chars().skip(n.chars().count().saturating_sub(4)).collect::<String>()) };
            [text(&v["card"], "brand").to_string(), last].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" ")
        }
        4 => [text(&v["identity"], "firstName"), text(&v["identity"], "lastName")].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" "),
        _ => String::new(),
    };
    Summary {
        id: text(v, "id").into(),
        kind,
        title: text(v, "name").into(),
        subtitle,
        folder_id: v["folderId"].as_str().map(String::from),
        uris: uris(v),
        uri_rules: Vec::new(),
        deleted: v["deleted"].as_bool().unwrap_or(false),
        organization: v["organization"].as_bool().unwrap_or(false),
        favorite: v["favorite"].as_bool().unwrap_or(false),
        has_password: has("password"),
        has_totp: has("totp"),
        has_attachments: v["attachments"].as_array().map_or(false, |a| !a.is_empty()),
        reprompt: v["reprompt"].as_bool().unwrap_or(false),
    }
}

/// One secret of an item by path, as `omnivault_bitwarden::Vault::secret` addresses them.
pub fn secret(v: &Value, path: &str) -> Option<String> {
    let found = if let Some(i) = path.strip_prefix("field.") {
        v["fields"].as_array().and_then(|a| a.get(i.parse::<usize>().ok()?)).map(|f| &f["value"])
    } else {
        v.pointer(&format!("/{}", path.replace('.', "/")))
    };
    found.and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from)
}

const CARD_LABELS: &[(&str, &str)] = &[("cardholderName", "Cardholder name"), ("brand", "Brand"), ("number", "Number"), ("expMonth", "Expiry month"), ("expYear", "Expiry year"), ("code", "Security code")];
const IDENTITY_LABELS: &[(&str, &str)] = &[
    ("title", "Title"), ("firstName", "First name"), ("middleName", "Middle name"), ("lastName", "Last name"), ("username", "User name"), ("company", "Company"),
    ("email", "E-mail"), ("phone", "Phone"), ("address1", "Address 1"), ("address2", "Address 2"), ("address3", "Address 3"), ("city", "City"), ("state", "State"),
    ("postalCode", "Postal code"), ("country", "Country"), ("ssn", "Social security number"), ("passportNumber", "Passport number"), ("licenseNumber", "License number"),
];
const SSH_LABELS: &[(&str, &str)] = &[("privateKey", "Private key"), ("publicKey", "Public key"), ("keyFingerprint", "Fingerprint")];

/// Reshapes an item for an account with fewer abilities: what it cannot store goes into the notes in readable form.
/// Returns the item and what is lost (passkeys, history) as short words.
pub fn adapt(item: &Value, caps: &Caps) -> (Value, Vec<&'static str>) {
    let mut v = item.clone();
    let mut lines: Vec<String> = Vec::new();
    let mut lost = Vec::new();
    let mut kind = v["type"].as_u64().unwrap_or(1);
    if !caps.types.contains(&kind) {
        let (sec, labels) = match kind {
            3 => ("card", CARD_LABELS),
            4 => ("identity", IDENTITY_LABELS),
            5 => ("sshKey", SSH_LABELS),
            _ => ("", &[][..]),
        };
        for (k, label) in labels {
            let t = text(&v[sec], k);
            if !t.is_empty() {
                lines.push(format!("{label}: {t}"));
            }
        }
        if let Some(o) = v.as_object_mut() {
            o.remove(sec);
        }
        kind = if caps.types.contains(&2) { 2 } else { 1 };
        v["type"] = json!(kind);
        if kind == 1 {
            v["login"] = json!({ "username": "", "password": "", "totp": "", "uris": [] });
        }
    }
    if kind == 1 {
        if !caps.totp && !login(&v, "totp").is_empty() {
            lines.push(format!("Authenticator key: {}", login(&v, "totp")));
            v["login"]["totp"] = json!("");
        }
        if !caps.multi_uri {
            let u = uris(&v);
            for x in u.iter().skip(1) {
                lines.push(format!("Website: {x}"));
            }
            v["login"]["uris"] = json!(u.first().into_iter().collect::<Vec<_>>());
        }
        if !caps.passkeys && v.pointer("/login/fido2").and_then(Value::as_array).map_or(false, |a| !a.is_empty()) {
            lost.push("passkeys");
            v["login"].as_object_mut().map(|o| o.remove("fido2"));
        }
    }
    if !caps.fields {
        for f in v["fields"].as_array().cloned().unwrap_or_default() {
            lines.push(format!("{}: {}", text(&f, "name"), text(&f, "value")));
        }
        v["fields"] = json!([]);
    }
    if !lines.is_empty() {
        let mut n = text(&v, "notes").to_string();
        if !n.is_empty() {
            n.push_str("\n\n");
        }
        n.push_str(&lines.join("\n"));
        v["notes"] = json!(n);
    }
    if v["history"].as_array().map_or(false, |a| !a.is_empty()) {
        lost.push("history");
    }
    (v, lost)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapt_moves_what_does_not_fit_into_the_notes() {
        let caps = Caps { types: &[1, 2], fields: false, totp: false, multi_uri: false, passkeys: false, ..Caps::ALL };
        let (v, lost) = adapt(&json!({ "type": 1, "name": "x", "notes": "n", "login": { "username": "u", "password": "p", "totp": "ABC", "uris": ["https://a", "https://b"], "fido2": [{}] }, "fields": [{ "name": "pin", "value": "1", "type": 1 }] }), &caps);
        assert_eq!(v["notes"], "n\n\nAuthenticator key: ABC\nWebsite: https://b\npin: 1");
        assert_eq!(lost, vec!["passkeys"]);
        let (v, _) = adapt(&json!({ "type": 3, "name": "c", "card": { "number": "4111", "code": "" } }), &caps);
        assert_eq!((v["type"].as_u64(), v["notes"].as_str()), (Some(2), Some("Number: 4111")));
    }

    #[test]
    fn secrets_by_path() {
        let v = json!({ "login": { "password": "p" }, "fields": [{ "value": "f" }] });
        assert_eq!((secret(&v, "login.password").as_deref(), secret(&v, "field.0").as_deref(), secret(&v, "login.totp")), (Some("p"), Some("f"), None));
    }
}
