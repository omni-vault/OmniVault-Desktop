//! `testdata` holds a release signed with a key that was made for these tests and thrown away.

use super::*;

const KEY: &str = "RWRQMxWaKXg6tr+ygzRlT3CWJbVuH/MKHYeLmctdAu10CGaLTZBsxfp6";
const OTHER: &str = "RWSHJVS3KVTxV1f4ps7bbH2onpL/vnXEMKg7s03jwZ7QV+UbuC2iCbxJ";
const MANIFEST: &[u8] = include_bytes!("../testdata/update.json");
const SIGNATURE: &str = include_str!("../testdata/update.json.minisig");
const PACKAGE: &[u8] = include_bytes!("../testdata/OmniVault-windows-x86_64-linux-x86_64.zip");

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Folder {
        let p = std::env::temp_dir().join(format!("ov-update-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        for (f, _) in FILES {
            fs::write(p.join(f), "old").unwrap();
        }
        Folder(p)
    }

    fn is(&self, text: &str) -> bool {
        FILES.iter().all(|(f, _)| fs::read_to_string(self.0.join(f)).unwrap() == if text == "new" { format!("new {f}") } else { text.into() })
    }

    fn count(&self) -> usize {
        fs::read_dir(&self.0).unwrap().count()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn versions_are_compared_as_numbers() {
    let v = |s| Version::parse(s).unwrap();
    assert!(v("0.10.0") > v("0.9.9") && v("1.0.0") > v("0.99.99") && v("1.2.3") == v("1.2.3"));
    for s in ["", "1", "1.2", "1.2.3.4", "1.2.3-beta", "v1.2.3", "01.2.3", "1.+2.3", "1.2.99999999999"] {
        assert!(Version::parse(s).is_none(), "{s}");
    }
}

#[test]
fn only_the_signed_file_is_believed() {
    let r = read_manifest(MANIFEST, SIGNATURE, &keys(KEY), "windows-x86_64").unwrap();
    assert_eq!(r.version.to_string(), "9.1.0");
    // the spare key does not disturb the first one
    assert!(read_manifest(MANIFEST, SIGNATURE, &keys(&format!("# note\n{OTHER}\n\n{KEY}\n")), "windows-x86_64").is_ok());
    assert!(read_manifest(MANIFEST, SIGNATURE, &keys(OTHER), "windows-x86_64").is_err());
    assert!(read_manifest(MANIFEST, SIGNATURE, &[], "windows-x86_64").is_err());
    assert!(read_manifest(MANIFEST, "", &keys(KEY), "windows-x86_64").is_err());
    // another version number under the same signature
    let raised = String::from_utf8(MANIFEST.to_vec()).unwrap().replace("9.1.0", "9.9.0");
    assert!(read_manifest(raised.as_bytes(), SIGNATURE, &keys(KEY), "windows-x86_64").is_err());
    assert!(read_manifest(MANIFEST, SIGNATURE, &keys(KEY), "plan9").is_err());
}

#[test]
fn the_keys_in_the_app_are_readable() {
    let text = include_str!("../../app/update-keys.txt");
    let lines = text.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')).count();
    assert_eq!(keys(text).len(), lines);
    assert!(!text.contains(KEY) && !text.contains(OTHER));
}

#[test]
fn a_changed_package_is_refused() {
    let r = read_manifest(MANIFEST, SIGNATURE, &keys(KEY), "windows-x86_64").unwrap();
    assert!(check_package(&r, PACKAGE).is_ok());
    let mut other = PACKAGE.to_vec();
    other[40] ^= 1;
    assert!(check_package(&r, &other).is_err() && check_package(&r, &PACKAGE[1..]).is_err() && check_package(&r, &[]).is_err());
}

const NEW: Version = Version(9, 1, 0);
const OLD: Version = Version(9, 0, 0);

fn put(d: &Folder) -> Result<(), String> {
    install(PACKAGE, &d.0, NEW, &|_| Ok(()))
}

#[test]
fn all_program_files_are_replaced_and_nothing_else() {
    let d = Folder::new("install");
    fs::write(d.0.join("mine.kdbx"), "mine").unwrap();
    assert_eq!(access(&d.0), Access::Yes);
    put(&d).unwrap();
    assert!(d.is("new"));
    // the replaced files stay until the next start, because they may still run
    assert_eq!(d.count(), FILES.len() * 2 + 1);
    put(&d).unwrap();
    clean_up(&d.0);
    assert!(d.is("new") && d.count() == FILES.len() + 1);
    assert_eq!(fs::read_to_string(d.0.join("mine.kdbx")).unwrap(), "mine");
}

#[test]
fn a_file_that_was_missing_is_added_and_removed_again() {
    let first = FILES[0].0;
    let d = Folder::new("missing");
    fs::remove_file(d.0.join(first)).unwrap();
    let mut left = FILES.len() * 2 + 3; // cut off after the first file was replaced
    assert!(install_until(unpack(PACKAGE).unwrap(), &d.0, NEW, &|_| Ok(()), &mut || { left -= 1; left == 0 }).is_err());
    assert!(d.0.join(first).exists());
    recover(&d.0, Some(OLD)).unwrap();
    assert!(!d.0.join(first).exists());
}

/// A power failure before every single change: the app must be there and complete, and after its next start all files belong
/// to the same version.
#[test]
fn cut_off_anywhere_the_app_starts_and_all_files_match() {
    let (mut old, mut new) = (0, 0);
    for at in 1.. {
        let d = Folder::new(&format!("cut{at}"));
        let mut n = 0;
        let done = install_until(unpack(PACKAGE).unwrap(), &d.0, NEW, &|_| Ok(()), &mut || { n += 1; n == at }).is_ok();
        let app = FILES.last().unwrap().0;
        let own = match fs::read_to_string(d.0.join(app)).unwrap() {
            t if t == "old" => OLD,
            t => { assert_eq!(t, format!("new {app}")); NEW }
        };
        if done {
            assert_eq!(at, n + 1);
            break;
        }
        recover(&d.0, Some(own)).unwrap();
        clean_up(&d.0);
        assert!(d.is(if own == OLD { "old" } else { "new" }), "cut off at {at}");
        assert_eq!(d.count(), FILES.len(), "left over at {at}");
        if own == OLD { old += 1 } else { new += 1 }
        // and the update can be repeated
        put(&d).unwrap();
        assert!(d.is("new"));
    }
    assert_eq!((old, new), (FILES.len() * 3 + 1, 1));
}

/// The same, but the next one to come is another update, as for an administrator who installs again.
#[test]
fn an_unfinished_update_is_ended_by_the_next_one() {
    for at in 1..=FILES.len() * 3 + 2 {
        let d = Folder::new(&format!("again{at}"));
        let mut n = 0;
        assert!(install_until(unpack(PACKAGE).unwrap(), &d.0, NEW, &|_| Ok(()), &mut || { n += 1; n == at }).is_err());
        put(&d).unwrap();
        clean_up(&d.0);
        assert!(d.is("new") && d.count() == FILES.len(), "cut off at {at}");
    }
}

#[test]
fn a_failure_leaves_the_old_files() {
    let d = Folder::new("failure");
    // the new version does not start here
    assert!(install(PACKAGE, &d.0, NEW, &|p| { assert!(p.exists()); Err("no".into()) }).is_err());
    assert!(d.is("old") && d.count() == FILES.len());
    assert!(install(b"not a zip", &d.0, NEW, &|_| Ok(())).is_err() && d.is("old"));
    // a file cannot be written, as on a full disk
    let blocked = d.0.join(FRESH);
    fs::write(&blocked, "").unwrap();
    assert!(put(&d).is_err());
    fs::remove_file(&blocked).unwrap();
    assert!(d.is("old") && d.count() == FILES.len());
    // no name is left for a second copy
    for n in 0..OLD_NAMES {
        fs::create_dir(d.0.join(format!("{}.old{n}", FILES[1].0))).unwrap();
    }
    assert!(put(&d).is_err() && d.is("old"));
    assert_eq!(d.count(), FILES.len() + OLD_NAMES as usize);
}

#[test]
fn an_installer_fills_an_empty_folder_and_replaces_files() {
    let (from, to) = (Folder::new("from"), Folder::new("to"));
    let empty = to.0.join("Programs");
    fs::create_dir(&empty).unwrap();
    for dir in [&empty, &empty] {
        install_from(&from.0, dir, NEW, &|p| {
            // the new app finds its library beside it
            assert!(FILES.iter().all(|(f, _)| p.with_file_name(f).exists()));
            Ok(())
        }).unwrap();
        clean_up(dir);
        assert_eq!(fs::read_dir(dir).unwrap().count(), FILES.len());
    }
    fs::remove_file(from.0.join(FILES.last().unwrap().0)).unwrap();
    assert!(install_from(&from.0, &empty, NEW, &|_| Ok(())).is_err());
}

#[test]
fn a_journal_from_elsewhere_names_no_other_files() {
    let d = Folder::new("journal");
    let other = d.0.join("mine.kdbx");
    fs::write(&other, "mine").unwrap();
    let host = FILES[FILES.len() - 2].0;
    for text in ["", "{}", &format!(r#"{{"version":"9.1.0","old":{{"{host}":"mine.kdbx","mine.kdbx":null}}}}"#), &format!(r#"{{"old":{{"{host}":"{host}.old0/../mine.kdbx"}}}}"#)] {
        fs::write(d.0.join(JOURNAL), text).unwrap();
        recover(&d.0, Some(OLD)).unwrap();
        assert!(d.is("old") && other.exists() && !d.0.join(JOURNAL).exists());
    }
}

/// Answers the given files over http, each once.
fn serve(answers: Vec<(&'static str, Vec<u8>)>) -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    std::thread::spawn(move || {
        for (path, body) in answers {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 2048];
            let n = s.read(&mut b).unwrap();
            assert!(String::from_utf8_lossy(&b[..n]).starts_with(&format!("GET {path} ")));
            write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
            let _ = s.write_all(&body);
        }
    });
    base
}

#[test]
fn a_release_is_found_and_loaded() {
    let file = "/download/v9.1.0/OmniVault-windows-x86_64-linux-x86_64.zip";
    let base = serve(vec![("/latest/download/update.json", MANIFEST.to_vec()), ("/latest/download/update.json.minisig", SIGNATURE.into()), (file, PACKAGE.to_vec()), (file, vec![0; PACKAGE.len() + 5])]);
    let s = latest(&base, &keys(KEY)).unwrap();
    let r = s.release.clone();
    let package = download(&base, &r).unwrap();
    assert_eq!(package, PACKAGE);
    let d = Folder::new("staged");
    let kept = d.0.join("update");
    assert!(staged(&kept, &keys(KEY)).is_none());
    stage(&kept, &s, &package).unwrap();
    assert_eq!(staged(&kept, &keys(KEY)).unwrap(), (r.clone(), package));
    assert!(staged(&kept, &keys(OTHER)).is_none());
    fs::write(kept.join("package.zip"), "changed").unwrap();
    assert!(staged(&kept, &keys(KEY)).is_none());
    unstage(&kept);
    assert_eq!(fs::read_dir(&kept).unwrap().count(), 0);
    assert!(download(&base, &r).is_err()); // more than announced
}

/// Started by the next test as the running app.
#[test]
#[ignore = "only waits"]
fn waits() {
    std::thread::sleep(Duration::from_secs(20));
}

#[test]
fn a_running_program_can_be_replaced() {
    let d = Folder::new("running");
    let app = d.0.join(FILES.last().unwrap().0);
    fs::copy(std::env::current_exe().unwrap(), &app).unwrap();
    let mut running = std::process::Command::new(&app).args(["--ignored", "waits"]).stdout(std::process::Stdio::null()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(500));
    put(&d).unwrap();
    assert!(d.is("new"));
    assert!(running.try_wait().unwrap().is_none());
    // its old file cannot always be deleted yet, and the next update has to cope with that
    clean_up(&d.0);
    put(&d).unwrap();
    running.kill().unwrap();
    running.wait().unwrap();
    std::thread::sleep(Duration::from_millis(200));
    clean_up(&d.0);
    assert!(d.is("new") && d.count() == FILES.len());
}

#[test]
fn a_running_app_leaves_an_installation_at_work_alone() {
    let d = Folder::new("busy");
    let file = fresh(&d.0, FILES[0].0);
    fs::create_dir_all(d.0.join(FRESH)).unwrap();
    fs::write(&file, "new").unwrap();
    clean_up_old(&d.0);
    assert!(file.exists());
    #[cfg(unix)]
    {
        fs::File::open(d.0.join(FRESH)).unwrap().set_modified(std::time::SystemTime::now() - Duration::from_secs(7200)).unwrap();
        clean_up_old(&d.0);
        assert!(!file.exists());
    }
}
