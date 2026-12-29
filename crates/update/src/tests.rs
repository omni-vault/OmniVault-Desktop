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

#[test]
fn all_program_files_are_replaced_and_nothing_else() {
    let d = Folder::new("install");
    fs::write(d.0.join("mine.kdbx"), "mine").unwrap();
    assert!(can_replace(&d.0));
    install(PACKAGE, &d.0).unwrap();
    assert!(d.is("new"));
    // the replaced files stay until the next start, because they may still run
    assert_eq!(d.count(), FILES.len() * 2 + 1);
    install(PACKAGE, &d.0).unwrap();
    clean_up(&d.0);
    assert!(d.is("new") && d.count() == FILES.len() + 1);
    assert_eq!(fs::read_to_string(d.0.join("mine.kdbx")).unwrap(), "mine");
}

#[test]
fn a_failure_brings_the_old_files_back() {
    let d = Folder::new("rollback");
    // the last file cannot be replaced: all names for its old copy are taken by folders
    let last = FILES.last().unwrap().0;
    for n in 0..20 {
        fs::create_dir(d.0.join(format!("{last}.old{n}"))).unwrap();
    }
    assert!(install(PACKAGE, &d.0).is_err());
    assert!(d.is("old"));
    assert_eq!(d.count(), FILES.len() + 20);
    assert!(install(b"not a zip", &d.0).is_err() && d.is("old"));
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
    let r = latest(&base, &keys(KEY)).unwrap();
    assert_eq!(download(&base, &r).unwrap(), PACKAGE);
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
    install(PACKAGE, &d.0).unwrap();
    assert!(d.is("new"));
    assert!(running.try_wait().unwrap().is_none());
    // its old file cannot always be deleted yet, and the next update has to cope with that
    clean_up(&d.0);
    install(PACKAGE, &d.0).unwrap();
    running.kill().unwrap();
    running.wait().unwrap();
    std::thread::sleep(Duration::from_millis(200));
    clean_up(&d.0);
    assert!(d.is("new") && d.count() == FILES.len());
}
