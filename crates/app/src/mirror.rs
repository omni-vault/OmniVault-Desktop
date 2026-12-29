//! One-way mirror rules: items of one account (or folder) are kept as copies in another account.
//!
//! The source always wins: a changed source item overwrites its copy; edits of the copy stay until the source changes
//! again. Copies made by any rule are never used as a source, so two opposite rules do not feed each other.
//! The rules are stored encrypted (see `protected`): ids and which item belongs to which copy, never contents.

use std::collections::HashSet;
use std::sync::Mutex;

use serde_json::{json, Value};

use crate::items::{work, Act, Shared};
use crate::protected;
use crate::state::*;

const SECTION: &str = "mirrors";
/// Changes of the file and runs exclude each other.
static ONE: Mutex<()> = Mutex::new(());

fn rules() -> Vec<Value> {
    protected::get(SECTION).as_array().cloned().unwrap_or_default()
}

fn may_write() -> Result<(), String> {
    if protected::writable() { Ok(()) } else { Err(protected::WAITING.into()) }
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

fn account(g: &mut Vault, key: &str) -> Result<(), String> {
    unlocked(g, &Target::Account(Some(key.into()))).map(|_| ()).map_err(|_| "An account of this rule is locked".into())
}

/// The parts of an item a rule keeps equal.
fn content(v: &Value) -> Value {
    json!([v["type"], v["name"], v["notes"], v["login"]["username"], v["login"]["password"], v["login"]["totp"], v["login"]["uris"], v["card"], v["identity"], v["sshKey"], v["fields"]])
}

fn run_rule(shared: &SharedVault, rule: &mut Value, copies: &HashSet<String>) -> Result<Value, String> {
    let (from, to) = (s(rule, "source").to_string(), s(rule, "target").to_string());
    let (source, target) = (Target::Account(Some(from)), Target::Account(Some(to)));
    let (ids, caps) = {
        let mut g = shared.lock().unwrap();
        account(&mut g, s(rule, "source"))?;
        account(&mut g, s(rule, "target"))?;
        let caps = unlocked(&mut g, &target)?.caps();
        if !caps.write {
            return Err("The target account cannot be changed".into());
        }
        let folder = s(rule, "sourceFolder");
        let u = unlocked(&mut g, &source)?;
        let ids: Vec<(String, String, bool)> = u.summaries().filter(|i| !i.deleted && (folder.is_empty() || u.public_folder(i).as_deref() == Some(folder)))
            .map(|i| (u.public_id(i), i.title.clone(), i.reprompt)).filter(|i| !copies.contains(&i.0)).collect();
        (ids, caps)
    };
    let (mut created, mut updated, mut deleted, mut skipped, mut errors) = (0, 0, 0, 0, Vec::new());
    let mut map = rule["map"].as_object().cloned().unwrap_or_default();
    let mut seen = HashSet::new();
    let mut fresh: Vec<(String, String, Value, Value)> = Vec::new(); // new copies are written together: files are saved once
    for (id, title, reprompt) in &ids {
        seen.insert(id.clone());
        if *reprompt {
            skipped += 1; // asks for the master password: never copied unattended
            continue;
        }
        let known = map.get(id).cloned().unwrap_or(Value::Null);
        // the lock is taken per item, so the window stays usable
        let mut g = shared.lock().unwrap();
        let r = (|| -> Result<Option<(String, Value, bool)>, String> {
            let full = unlocked(&mut g, &source)?.full(id)?;
            let rev = full["revisionDate"].clone();
            let (mut item, _) = omnivault_providers::adapt(&full, &caps);
            let u = unlocked(&mut g, &target)?;
            let copy = known["id"].as_str().filter(|c| u.summary(c).map_or(false, |x| !x.deleted));
            match copy {
                Some(c) => {
                    if !rev.is_null() && rev == known["rev"] {
                        return Ok(None);
                    }
                    let old = u.view(c)?;
                    if content(&old) == content(&item) {
                        return Ok(Some((c.into(), rev, false)));
                    }
                    item["folderId"] = old["folderId"].clone();
                    item["favorite"] = old["favorite"].clone();
                    Ok(Some((u.save(Some(c), &item)?, rev, true)))
                }
                None => {
                    item["folderId"] = json!(Some(s(rule, "targetFolder")).filter(|f| !f.is_empty()));
                    fresh.push((id.clone(), title.clone(), rev, item));
                    Ok(None)
                }
            }
        })();
        match r {
            Ok(Some((copy, rev, changed))) => {
                if changed {
                    updated += 1;
                }
                map.insert(id.clone(), json!({ "id": copy, "rev": rev }));
            }
            Ok(None) => {}
            Err(x) => errors.push(format!("{title}: {x}")),
        }
    }
    for part in fresh.chunks(50) {
        let mut g = shared.lock().unwrap();
        let items: Vec<Value> = part.iter().map(|f| f.3.clone()).collect();
        // no early return from here on: what was created must be recorded, or the next run creates it again
        let Ok(u) = unlocked(&mut g, &target) else {
            errors.push("An account of this rule is locked".into());
            break;
        };
        for ((id, title, rev, _), r) in part.iter().zip(u.create_many(&items)) {
            match r {
                Ok(copy) => {
                    created += 1;
                    map.insert(id.clone(), json!({ "id": copy, "rev": rev }));
                }
                Err(x) => errors.push(format!("{title}: {x}")),
            }
        }
    }
    let gone: Vec<String> = map.keys().filter(|k| !seen.contains(*k)).cloned().collect();
    if !gone.is_empty() && ids.is_empty() && rule["deleteMissing"] == true {
        // an empty source is far more likely a mistake than a wish
        errors.push("The source is empty now; the copies were not deleted".into());
    } else {
        for id in gone {
            if rule["deleteMissing"] == true {
                let copy = s(&map[&id], "id").to_string();
                let mut g = shared.lock().unwrap();
                let Ok(u) = unlocked(&mut g, &target) else { break };
                if u.summary(&copy).map_or(false, |x| !x.deleted) {
                    if let Err(x) = u.trash(&copy) {
                        errors.push(x);
                        continue;
                    }
                    deleted += 1;
                }
            }
            map.remove(&id);
        }
    }
    rule["map"] = Value::Object(map);
    Ok(json!({ "created": created, "updated": updated, "deleted": deleted, "skipped": skipped, "errors": errors }))
}

/// Runs the enabled rules (or one rule, by id). Returns whether anything was changed.
pub fn run(shared: &SharedVault, only: Option<&str>) -> bool {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let mut list = rules();
    let mut any = false;
    if !protected::writable() {
        return false; // which copies exist could not be kept
    }
    for i in 0..list.len() {
        if !match only { Some(id) => s(&list[i], "id") == id, None => list[i]["enabled"] == true } {
            continue;
        }
        let copies: HashSet<String> = list.iter().flat_map(|r| r["map"].as_object().into_iter().flatten().filter_map(|(_, m)| m["id"].as_str().map(String::from))).collect();
        let mut last = run_rule(shared, &mut list[i], &copies).unwrap_or_else(|x| json!({ "error": x }));
        any |= ["created", "updated", "deleted"].iter().any(|k| last[*k].as_u64().unwrap_or(0) > 0);
        last["at"] = json!(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64));
        list[i]["last"] = last;
        // after each rule: a stop in between must not create copies twice
        if let Err(x) = protected::put(&[SECTION], json!(list)) {
            eprintln!("[ov] mirror: {x}");
            break;
        }
    }
    any
}

#[tauri::command(async)]
pub fn mirror_list() -> Vec<Value> {
    rules().into_iter().map(|mut r| {
        r["copies"] = json!(r["map"].as_object().map_or(0, |m| m.len()));
        r.as_object_mut().map(|o| o.remove("map"));
        r
    }).collect()
}

/// Creates a rule, or changes `enabled` and `deleteMissing` of an existing one.
#[tauri::command(async)]
pub fn mirror_save(rule: Value) -> Result<(), String> {
    may_write()?;
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let mut list = rules();
    match list.iter_mut().find(|r| !s(&rule, "id").is_empty() && r["id"] == rule["id"]) {
        Some(r) => {
            for k in ["enabled", "deleteMissing"] {
                if rule[k].is_boolean() {
                    r[k] = rule[k].clone();
                }
            }
        }
        None => {
            if s(&rule, "source").is_empty() || s(&rule, "target").is_empty() {
                return Err("Choose source and target".into());
            }
            if s(&rule, "source") == s(&rule, "target") {
                return Err("Source and target must be different accounts".into());
            }
            let mut id = [0u8; 8];
            getrandom::fill(&mut id).map_err(e)?;
            list.push(json!({ "id": id.iter().map(|b| format!("{b:02x}")).collect::<String>(), "source": rule["source"], "sourceFolder": rule["sourceFolder"], "target": rule["target"], "targetFolder": rule["targetFolder"],
                "deleteMissing": rule["deleteMissing"] == true, "enabled": true, "map": {} }));
        }
    }
    protected::put(&[SECTION], json!(list))
}

/// Removes a rule; the copies stay.
#[tauri::command(async)]
pub fn mirror_delete(id: String) -> Result<(), String> {
    may_write()?;
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let mut list = rules();
    list.retain(|r| r["id"] != id.as_str());
    protected::put(&[SECTION], json!(list))
}

#[tauri::command]
pub async fn mirror_run(id: Option<String>, vault: Shared<'_>, activity: Act<'_>) -> Result<(), String> {
    activity.touch();
    may_write()?;
    let shared = vault.inner().clone();
    work(move || {
        run(&shared, id.as_deref());
        Ok(())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::items::tests::{config, kdbx};
    use std::sync::{Arc, Mutex};

    #[test]
    fn copies_follow_the_source() {
        let _g = config();
        let (mut a, b) = (kdbx("ma"), kdbx("mb"));
        let (ka, kb) = (a.key.clone(), b.key.clone());
        let f = a.save_folder(None, "Shared").unwrap();
        let login = |n: &str, p: &str, f: &Value| json!({ "type": 1, "name": n, "notes": "", "folderId": f, "login": { "username": "u", "password": p, "uris": ["https://x.example"] }, "fields": [] });
        let id = a.save(None, &login("one", "p1", &json!(f))).unwrap();
        let two = a.save(None, &login("two", "p2", &json!(f))).unwrap();
        a.save(None, &login("private", "p", &Value::Null)).unwrap();
        let shared: SharedVault = Arc::new(Mutex::new(Vault::Open(vec![a, b])));
        assert!(mirror_save(json!({ "source": ka, "target": ka })).is_err());
        mirror_save(json!({ "source": ka, "sourceFolder": f, "target": kb, "deleteMissing": true })).unwrap();
        mirror_save(json!({ "source": kb, "target": ka })).unwrap(); // the opposite direction must not feed back
        let names = |k: &str| {
            let mut g = shared.lock().unwrap();
            let u = unlocked(&mut g, &Target::Account(Some(k.into()))).unwrap();
            let mut l: Vec<(String, String)> = u.summaries().filter(|i| !i.deleted).map(|i| (i.title.clone(), u.secret(&u.public_id(i), "login.password").unwrap().to_string())).collect();
            l.sort();
            l
        };
        let own = |l: &[(&str, &str)]| l.iter().map(|x| (x.0.to_string(), x.1.to_string())).collect::<Vec<_>>();
        assert!(run(&shared, None));
        assert_eq!(names(&kb), own(&[("one", "p1"), ("two", "p2")]));
        assert_eq!(names(&ka).len(), 3);
        assert!(!run(&shared, None), "nothing changed");
        // a change of the source arrives, a removed item goes
        std::thread::sleep(std::time::Duration::from_millis(1100));
        {
            let mut g = shared.lock().unwrap();
            let u = unlocked(&mut g, &Target::Account(Some(ka.clone()))).unwrap();
            u.save(Some(&id), &login("one", "new", &json!(f))).unwrap();
            u.trash(&two).unwrap();
        }
        assert!(run(&shared, None));
        assert_eq!(names(&kb), own(&[("one", "new")]));
        // an emptied source does not empty the target
        unlocked(&mut shared.lock().unwrap(), &Target::Item(id.clone())).unwrap().trash(&id).unwrap();
        assert!(!run(&shared, None));
        assert_eq!(names(&kb).len(), 1);
        assert!(mirror_list()[0]["last"]["errors"][0].as_str().unwrap().contains("empty"));
        // no contents in the file
        assert!(!protected::get(SECTION).to_string().contains("new\"") && !protected::get(SECTION).to_string().contains("one"));
        for r in mirror_list() {
            mirror_delete(s(&r, "id").into()).unwrap();
        }
        assert!(mirror_list().is_empty());
    }
}
