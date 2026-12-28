//! Native-messaging relay between a browser extension and the OmniVault core.
//!
//! The browser starts this process and talks to it over stdio. It forwards requests to the core's local socket and
//! holds no secrets. What a request may do is decided by the core, because other programs reach it without this relay.

use std::io;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use omnivault_ipc::{connect, read_frame, write_frame, Stream};
use serde_json::Value;

fn error(code: &str) -> Vec<u8> {
    format!(r#"{{"ok":false,"error":"{code}"}}"#).into_bytes()
}

/// Starts the app beside this program, independent of the browser that started the relay.
fn start_app() -> io::Result<()> {
    let app = std::env::current_exe()?.with_file_name(if cfg!(windows) { "omnivault-app.exe" } else { "omnivault-app" });
    let command = || {
        let mut c = Command::new(&app);
        c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        c
    };
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        // browsers end everything in the relay's job together with the relay; not every job allows leaving it
        command().creation_flags(CREATE_BREAKAWAY_FROM_JOB).spawn().or_else(|_| command().spawn())?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command().process_group(0).spawn()?;
    }
    Ok(())
}

/// Connects for `show`, starting the app when it is not running.
fn connect_or_start() -> io::Result<Stream> {
    let first = match connect() {
        Err(e) if e.kind() != io::ErrorKind::PermissionDenied => e,
        r => return r,
    };
    start_app().map_err(|_| first)?;
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        std::thread::sleep(Duration::from_millis(100));
        match connect() {
            Err(e) if e.kind() != io::ErrorKind::PermissionDenied && Instant::now() < until => {}
            r => return r,
        }
    }
}

fn relay(conn: &mut Option<Stream>, req: &[u8]) -> Vec<u8> {
    let Some(op) = serde_json::from_slice::<Value>(req).ok().and_then(|v| Some(v.get("op")?.as_str()?.to_string())) else {
        return error("bad-request");
    };
    // One retry covers a core that restarted while the browser kept this relay alive. Steps of a pairing and encrypted
    // messages belong to one connection and are not sent again.
    let tries = if matches!(op.as_str(), "ping" | "show" | "open") { 2 } else { 1 };
    for _ in 0..tries {
        if conn.is_none() {
            match if op == "show" { connect_or_start() } else { connect() } {
                Ok(s) => *conn = Some(s),
                Err(_) => return error("core-not-running"),
            }
        }
        let stream = conn.as_mut().expect("connected above");
        if op == "show" {
            // Windows gives the right to a window in front only to a program that the active one has just started:
            // that is this relay, if the extension opened a new connection after a click.
            omnivault_ipc::let_core_come_to_front(stream);
        }
        if write_frame(stream, req).is_ok() {
            if let Ok(Some(resp)) = read_frame(stream) {
                return resp;
            }
        }
        *conn = None;
    }
    error("core-unreachable")
}

fn main() -> io::Result<()> {
    let trace = std::env::var_os("OMNIVAULT_HOST_TRACE").is_some();
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut conn: Option<Stream> = None;
    while let Some(req) = read_frame(&mut stdin)? {
        let t = Instant::now();
        let resp = relay(&mut conn, &req);
        write_frame(&mut stdout, &resp)?;
        if trace {
            eprintln!("[host] relayed {} bytes in {}us", req.len(), t.elapsed().as_micros());
        }
    }
    Ok(())
}
