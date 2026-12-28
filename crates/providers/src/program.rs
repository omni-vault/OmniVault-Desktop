//! Running other programs: never through a shell, without inherited input, with a time limit.

use crate::Result;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub struct Output {
    pub ok: bool,
    pub out: Zeroizing<Vec<u8>>,
    pub err: String,
}

impl Output {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.out).to_string()
    }

    /// The first line of the error output, for messages.
    pub fn message(&self) -> String {
        self.err.lines().map(str::trim).find(|l| !l.is_empty()).map(String::from).or_else(|| self.text().lines().map(str::trim).find(|l| !l.is_empty()).map(String::from)).unwrap_or_else(|| "the program failed without a message".into())
    }

    pub fn check(self) -> Result<Output> {
        if self.ok { Ok(self) } else { Err(self.message()) }
    }
}

/// Finds a program: an explicit path from the settings, otherwise on the PATH and in a few usual places.
pub fn find(name: &str, explicit: &str) -> Result<PathBuf> {
    let explicit = explicit.trim();
    if !explicit.is_empty() {
        let p = PathBuf::from(explicit);
        return if p.is_file() { Ok(p) } else { Err(format!("{explicit} does not exist")) };
    }
    let exe = |d: &Path| {
        let names = if cfg!(windows) { vec![format!("{name}.exe"), format!("{name}.cmd")] } else { vec![name.to_string()] };
        names.into_iter().map(|n| d.join(n)).find(|p| p.is_file())
    };
    let path = std::env::var_os("PATH").unwrap_or_default();
    let extra: &[&str] = if cfg!(windows) { &[r"C:\Program Files (x86)\GnuPG\bin", r"C:\Program Files\GnuPG\bin", r"C:\Program Files\Git\usr\bin"] } else { &["/usr/local/bin", "/opt/homebrew/bin", "/usr/bin"] };
    std::env::split_paths(&path).chain(extra.iter().map(PathBuf::from)).find_map(|d| exe(&d)).ok_or_else(|| format!("The program {name} was not found"))
}

pub fn run<S: AsRef<std::ffi::OsStr>>(program: &Path, args: &[S], input: Option<&[u8]>, limit: Duration) -> Result<Output> {
    crate::trust::program(program)?;
    let mut c = Command::new(program);
    c.args(args).env("NO_COLOR", "1").stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // no console window
    }
    let mut child = c.spawn().map_err(|e| format!("{}: {e}", program.display()))?;
    let (mut so, mut se) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    std::thread::scope(|s| {
        // both pipes are drained while the program runs, otherwise it could block on a full one
        let out = s.spawn(move || { let mut b = Zeroizing::new(Vec::new()); let _ = so.read_to_end(&mut b); b });
        let err = s.spawn(move || { let mut b = Vec::new(); let _ = se.read_to_end(&mut b); b });
        if let (Some(mut i), Some(data)) = (child.stdin.take(), input) {
            s.spawn(move || { let _ = i.write_all(data); });
        }
        let start = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Ok(st),
                Ok(None) if start.elapsed() > limit => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err("The program does not answer (time limit)".to_string());
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                Err(e) => break Err(e.to_string()),
            }
        };
        let (out, err) = (out.join().unwrap_or_default(), err.join().unwrap_or_default());
        status.map(|st| Output { ok: st.success(), out, err: String::from_utf8_lossy(&err).to_string() })
    })
}
