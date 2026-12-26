//! Performance benchmark against a real Vaultwarden. It fills an account with a mixed vault (logins with TOTP,
//! cards, identities, notes, SSH keys, folders, custom fields, favorites, attachments) and measures, at several
//! vault sizes: sign-in, sync, decrypting, offline unlock, search, item detail, report, export, writes and attachments.
//!
//!   cargo run --release -p omnivault-bitwarden --example bench -- seed.json [pbkdf2|argon2id] [100,1000,5000]
//!
//! The account must be a throw-away account on a local test server (see the README); the benchmark adds items to it.

use omnivault_bitwarden::{cache::Snapshot, crypto, totp, Client, Session, Vault};
use serde_json::{json, Value};
use std::time::Instant;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

fn status(key: &str) -> f64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with(key)).and_then(|l| l.split_whitespace().nth(1).and_then(|n| n.parse::<f64>().ok())))
        .unwrap_or(0.0)
        / 1024.0
}

fn cpu_secs() -> f64 {
    // utime + stime of this process, in clock ticks (100/s on Linux)
    std::fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|s| {
            let rest = s.rsplit(')').next()?.to_string();
            let f: Vec<&str> = rest.split_whitespace().collect();
            Some((f.get(11)?.parse::<f64>().ok()? + f.get(12)?.parse::<f64>().ok()?) / 100.0)
        })
        .unwrap_or(0.0)
}

fn median(v: &mut Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}
fn pct(v: &mut Vec<f64>, p: f64) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[((v.len() as f64 - 1.0) * p).round() as usize]
}

const WORDS: &[&str] = &["alpha", "bank", "cloud", "delta", "echo", "forum", "github", "hotel", "index", "jira", "kilo", "lima", "mail", "nova", "office", "portal", "quartz", "radar", "shop", "tango", "union", "vault", "wiki", "xenon", "yard", "zone"];

fn make_item(i: usize, r: &mut Rng, folders: &[String]) -> Value {
    let w1 = WORDS[r.below(WORDS.len() as u64) as usize];
    let w2 = WORDS[r.below(WORDS.len() as u64) as usize];
    let folder = if !folders.is_empty() && r.below(10) < 8 { json!(folders[r.below(folders.len() as u64) as usize]) } else { Value::Null };
    let favorite = r.below(20) == 0;
    let roll = r.below(100);
    let mut item = if roll < 62 {
        let n_uris = 1 + r.below(3) as usize;
        let uris: Vec<String> = (0..n_uris).map(|k| format!("{}://{}-{}{}.example.com/login{}", if r.below(15) == 0 { "http" } else { "https" }, w1, w2, i % 97, k)).collect();
        let totp = if r.below(5) == 0 { "JBSWY3DPEHPK3PXP" } else { "" };
        // some passwords repeat so that the report has something to find
        let pw = if r.below(8) == 0 { "Reused-Password-1".to_string() } else if r.below(10) == 0 { "abc123".to_string() } else { format!("Pw-{:x}-{:x}!Zq", r.next() >> 20, i) };
        let mut it = json!({ "type": 1, "name": format!("{w1} {w2} {i}"), "notes": if r.below(4) == 0 { format!("note for {w1} {i}") } else { String::new() },
            "login": { "username": format!("user{}@{}.example", i % 500, w1), "password": pw, "totp": totp, "uris": uris } });
        if r.below(10) == 0 {
            it["fields"] = json!([{ "name": "Security question", "value": format!("answer {i}"), "type": 0 }, { "name": "PIN", "value": "1234", "type": 1 }]);
        }
        it
    } else if roll < 72 {
        json!({ "type": 3, "name": format!("{w1} card {i}"), "card": { "cardholderName": "Test Holder", "brand": "Visa", "number": format!("4111{:012}", i), "expMonth": "12", "expYear": "2030", "code": "123" } })
    } else if roll < 80 {
        json!({ "type": 4, "name": format!("Identity {w1} {i}"), "identity": { "firstName": "Erika", "lastName": format!("Muster{i}"), "address1": "Hauptstrasse 1", "city": "Berlin", "country": "DE", "email": format!("erika{i}@example.com"), "phone": "+49 30 1234567" } })
    } else if roll < 92 {
        let long = if r.below(10) == 0 { "Lorem ipsum dolor sit amet. ".repeat(150) } else { format!("secure note {i}: {w1} {w2}") };
        json!({ "type": 2, "name": format!("Note {w1} {i}"), "notes": long })
    } else {
        json!({ "type": 5, "name": format!("ssh {w1} {i}"), "sshKey": { "privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----", "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample", "keyFingerprint": "SHA256:Example" } })
    };
    item["favorite"] = json!(favorite);
    item["folderId"] = folder;
    item
}

struct Rows(Vec<(String, String)>);
impl Rows {
    fn add(&mut self, k: &str, v: String) {
        println!("  {k:<46} {v}");
        self.0.push((k.into(), v));
    }
}

fn reload(c: &Client, s: &Session) -> (Vault, f64, f64, usize) {
    let t = Instant::now();
    let sync = c.sync(s).unwrap();
    let t_sync = ms(t);
    let bytes = sync.to_string().len();
    let t = Instant::now();
    let v = Vault::from_sync(&sync, &s.user_key).unwrap();
    (v, t_sync, ms(t), bytes)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let seed: Value = serde_json::from_str(&std::fs::read_to_string(args.get(1).expect("seed.json")).unwrap()).unwrap();
    let acct = args.get(2).map(String::as_str).unwrap_or("pbkdf2").to_string();
    if args.get(3).map(String::as_str) == Some("oneshot") {
        // One-shot tasks for comparing with command-line clients: sign-in, unlock from the offline snapshot, sync.
        let (email, pw) = (seed[&acct]["email"].as_str().unwrap(), seed[&acct]["password"].as_str().unwrap());
        let c = Client::new(seed["origin"].as_str().unwrap());
        let cache = std::env::temp_dir().join("ov-oneshot-cache.json");
        let n = match args.get(4).map(String::as_str) {
            Some("login") => {
                let sess = c.login(email, pw).unwrap();
                let sync = c.sync(&sess).unwrap();
                let v = Vault::from_sync(&sync, &sess.user_key).unwrap();
                std::fs::write(&cache, Snapshot::new("127.0.0.1", &sess, sync).to_json().to_string()).unwrap();
                v.list("", false).len()
            }
            Some("unlock") => {
                let snap = Snapshot::from_json(&serde_json::from_str(&std::fs::read_to_string(&cache).unwrap()).unwrap()).unwrap();
                snap.unlock(pw).unwrap().list("", false).len()
            }
            Some("sync") => {
                // a session is needed first; its cost is not part of what this task measures, so it is excluded by the caller
                let sess = c.login(email, pw).unwrap();
                let t = Instant::now();
                let sync = c.sync(&sess).unwrap();
                let v = Vault::from_sync(&sync, &sess.user_key).unwrap();
                eprintln!("sync+decrypt {:.0} ms", ms(t));
                v.list("", false).len()
            }
            other => panic!("unknown oneshot task {other:?}"),
        };
        println!("{n} items");
        return;
    }
    let sizes: Vec<usize> = args.get(3).map(String::as_str).unwrap_or("100,1000,5000").split(',').map(|x| x.parse().unwrap()).collect();
    let (email, pw) = (seed[&acct]["email"].as_str().unwrap().to_string(), seed[&acct]["password"].as_str().unwrap().to_string());
    let c = Client::new(seed["origin"].as_str().unwrap());
    let mut out = Rows(Vec::new());

    println!("== sign-in ({acct})");
    let kdf = c.prelogin(&email).unwrap();
    out.add("KDF", format!("{kdf:?}"));
    let mut kdf_t = Vec::new();
    let mut login_t = Vec::new();
    for _ in 0..5 {
        let t = Instant::now();
        let _ = crypto::derive_master_key(&pw, &email, &kdf).unwrap();
        kdf_t.push(ms(t));
        let t = Instant::now();
        let _ = c.login(&email, &pw).unwrap();
        login_t.push(ms(t));
    }
    out.add("master key derivation (median of 5)", format!("{:.0} ms", median(&mut kdf_t)));
    out.add("full sign-in incl. server (median of 5)", format!("{:.0} ms", median(&mut login_t)));
    let sess = c.login(&email, &pw).unwrap();

    // folders
    let (v0, ..) = reload(&c, &sess);
    let mut folder_ids: Vec<String> = Vec::new();
    for k in 0..24 {
        let name = match k % 4 { 0 => format!("Work/Team {k}"), 1 => format!("Private/{k}"), 2 => format!("Finance {k}"), _ => format!("Misc {k}") };
        folder_ids.push(c.create_folder(&sess, &v0.encrypt_folder_name(&name).unwrap()).unwrap());
    }

    let mut rng = Rng(0x9E3779B97F4A7C15);
    let mut have = v0.list("", false).len();
    let mut create_ms: Vec<f64> = Vec::new();
    let cpu0 = cpu_secs();
    let started = Instant::now();

    for &target in &sizes {
        println!("\n== vault with about {target} items");
        let (mut v, ..) = reload(&c, &sess);
        let t = Instant::now();
        let mut created = 0;
        while have < target {
            let it = make_item(have, &mut rng, &folder_ids);
            let t1 = Instant::now();
            let body = v.build_new(&it).unwrap();
            if let Err(e) = c.create_cipher(&sess, body) {
                panic!("create failed for item {have} ({}): {e}  name={}", it["type"], it["name"]);
            }
            create_ms.push(ms(t1));
            have += 1;
            created += 1;
        }
        if created > 0 {
            out.add(&format!("filling +{created} items ({:.1} s)", t.elapsed().as_secs_f64()), format!("{:.1} ms per item (encrypt + POST)", ms(t) / created as f64));
        }
        // attachments: one per ~100 items, three big ones
        let (v1, ..) = reload(&c, &sess);
        let all = v1.list("", false);
        let logins: Vec<_> = all.iter().filter(|i| i.kind == 1 && !i.has_attachments).collect();
        let want = (target / 100).max(2);
        let have_att = all.iter().filter(|i| i.has_attachments).count();
        for (k, it) in logins.iter().take(want.saturating_sub(have_att)).enumerate() {
            let size = if k < 3 { 2_000_000 } else { 100_000 };
            let data: Vec<u8> = (0..size).map(|n| (n * 7 % 251) as u8).collect();
            let (n, key, bytes) = v1.encrypt_attachment(&it.id, "file.bin", &data).unwrap();
            c.upload_attachment(&sess, &it.id, &n, &key, &bytes).unwrap();
        }

        // --- measurements
        let (_, _, _, _) = reload(&c, &sess); // warm the server cache
        let mut sync_t = Vec::new();
        let mut dec_t = Vec::new();
        let mut bytes = 0;
        let mut vault = None;
        for _ in 0..5 {
            let (v, a, b, n) = reload(&c, &sess);
            sync_t.push(a);
            dec_t.push(b);
            bytes = n;
            vault = Some(v);
        }
        let vault = vault.unwrap();
        let items = vault.list("", false);
        out.add("items in the vault (all types)", format!("{}  ({} folders)", items.len(), vault.folders().len()));
        out.add("sync response", format!("{:.1} MB", bytes as f64 / 1e6));
        out.add("sync download (median of 5)", format!("{:.0} ms", median(&mut sync_t)));
        out.add("decrypt all titles/lists (median of 5)", format!("{:.0} ms  ({:.3} ms per item)", median(&mut dec_t), median(&mut dec_t) / items.len() as f64));

        // offline snapshot: write, read, unlock with password
        let sync = c.sync(&sess).unwrap();
        let t = Instant::now();
        let text = Snapshot::new("127.0.0.1", &sess, sync).to_json().to_string();
        let t_ser = ms(t);
        let path = std::env::temp_dir().join("ov-bench-cache.json");
        std::fs::write(&path, &text).unwrap();
        let t = Instant::now();
        let back = Snapshot::from_json(&serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()).unwrap();
        let t_load = ms(t);
        let t = Instant::now();
        let _ = back.unlock(&pw).unwrap();
        out.add("offline cache: write / parse / unlock", format!("{t_ser:.0} ms / {t_load:.0} ms / {:.0} ms  ({:.1} MB file)", ms(t), text.len() as f64 / 1e6));

        // search
        let queries = ["", "bank", "github example", "user42", "zzzzz", "https://", "note"];
        let mut qt = Vec::new();
        for _ in 0..20 {
            for q in &queries {
                let t = Instant::now();
                let r = vault.list(q, false);
                std::hint::black_box(r.len());
                qt.push(ms(t));
            }
        }
        out.add("search/list (median / p95 over 7 queries)", format!("{:.2} ms / {:.2} ms", median(&mut qt.clone()), pct(&mut qt, 0.95)));

        // item detail
        let mut vt = Vec::new();
        let mut st = Vec::new();
        for _ in 0..300 {
            let it = &items[rng.below(items.len() as u64) as usize];
            let t = Instant::now();
            std::hint::black_box(vault.view(&it.id).unwrap());
            vt.push(ms(t));
            if it.has_password {
                let t = Instant::now();
                std::hint::black_box(vault.secret(&it.id, "login.password").unwrap());
                st.push(ms(t));
            }
        }
        out.add("open item detail: median / p95", format!("{:.3} ms / {:.3} ms", median(&mut vt.clone()), pct(&mut vt, 0.95)));
        if !st.is_empty() {
            out.add("reveal/copy one password: median", format!("{:.3} ms", median(&mut st)));
        }

        // totp
        let n_totp = items.iter().filter(|i| i.has_totp).count();
        let t = Instant::now();
        let mut done = 0;
        for it in items.iter().filter(|i| i.has_totp).take(200) {
            let secret = vault.secret(&it.id, "login.totp").unwrap();
            std::hint::black_box(totp::current(&secret, 1_800_000_000).unwrap());
            done += 1;
        }
        if done > 0 {
            out.add(&format!("TOTP codes ({n_totp} items with TOTP)"), format!("{:.3} ms per code", ms(t) / done as f64));
        }

        // report
        let t = Instant::now();
        let rep = vault.report().unwrap();
        out.add("security report (all logins)", format!("{:.0} ms  (weak {}, reused groups {}, http {})", ms(t), rep["weak"].as_array().unwrap().len(), rep["reused"].as_array().unwrap().len(), rep["unsecured"].as_array().unwrap().len()));

        // export (all items fully decrypted and serialized, as the JSON export does)
        let t = Instant::now();
        let mut total = 0usize;
        for it in vault.list("", false) {
            total += vault.view(&it.id).unwrap().to_string().len();
        }
        out.add("export: decrypt + serialize everything", format!("{:.0} ms  ({:.1} MB plain text)", ms(t), total as f64 / 1e6));

        // writes, each followed by a full sync like the app does
        let mut wr = Vec::new();
        for k in 0..10 {
            let t = Instant::now();
            let (mut v, ..) = reload(&c, &sess);
            let it = make_item(1_000_000 + k, &mut rng, &folder_ids);
            let r = c.create_cipher(&sess, v.build_new(&it).unwrap()).unwrap();
            let id = r["id"].as_str().unwrap().to_string();
            let (v2, ..) = reload(&c, &sess);
            wr.push(ms(t));
            // edit then trash
            let mut view = v2.view(&id).unwrap();
            view["name"] = json!("edited");
            c.update_cipher(&sess, &id, v2.build_update(&id, &view).unwrap()).unwrap();
            c.trash_cipher(&sess, &id).unwrap();
            c.delete_cipher(&sess, &id).unwrap();
            v = v2;
            let _ = &v;
        }
        out.add("add one item with full reload (old way)", format!("{:.0} ms  (median of 10)", median(&mut wr)));
        // the app now takes the server's reply for the one item and rewrites the offline snapshot
        let mut inc = Vec::new();
        let mut persist = Vec::new();
        let (mut vm, ..) = reload(&c, &sess);
        for k in 0..10 {
            let it = make_item(2_000_000 + k, &mut rng, &folder_ids);
            let t = Instant::now();
            let reply = c.create_cipher(&sess, vm.build_new(&it).unwrap()).unwrap();
            vm.upsert_cipher(&reply).unwrap();
            inc.push(ms(t));
            let t = Instant::now();
            let text = Snapshot::new("127.0.0.1", &sess, vm.to_sync()).to_json().to_string();
            std::fs::write(std::env::temp_dir().join("ov-bench-cache2.json"), text).unwrap();
            persist.push(ms(t));
            let id = reply["id"].as_str().unwrap().to_string();
            c.trash_cipher(&sess, &id).unwrap();
            c.delete_cipher(&sess, &id).unwrap();
            vm.remove_cipher(&id);
        }
        out.add("add one item, only that item updated (new way)", format!("{:.0} ms + {:.0} ms to rewrite the offline snapshot", median(&mut inc), median(&mut persist)));

        // attachment round trips
        let atts: Vec<_> = vault.list("", false).into_iter().filter(|i| i.has_attachments).collect();
        if let Some(it) = atts.first() {
            let view = vault.view(&it.id).unwrap();
            let aid = view["attachments"][0]["id"].as_str().unwrap().to_string();
            let t = Instant::now();
            let enc = c.download_attachment(&sess, &it.id, &aid).unwrap();
            let t_dl = ms(t);
            let t = Instant::now();
            let plain = vault.decrypt_attachment(&it.id, &aid, &enc).unwrap();
            out.add(&format!("attachment {:.1} MB: download / decrypt", plain.len() as f64 / 1e6), format!("{t_dl:.0} ms / {:.0} ms", ms(t)));
        }

        out.add("process memory now / peak", format!("{:.0} MB / {:.0} MB resident", status("VmRSS"), status("VmHWM")));
    }

    out.add("total CPU time of the benchmark process", format!("{:.1} s of {:.1} s wall clock", cpu_secs() - cpu0, started.elapsed().as_secs_f64()));
    if !create_ms.is_empty() {
        out.add("creating one item: median / p95", format!("{:.1} ms / {:.1} ms", median(&mut create_ms.clone()), pct(&mut create_ms, 0.95)));
    }
    println!("\n== done");
}
