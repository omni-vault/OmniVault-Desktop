//! Native-messaging relay between a browser extension and the OmniVault core.
//!
//! The browser starts this process and talks to it over stdio. It forwards requests to the core's local socket and
//! holds no secrets. What a request may do is decided by the core, because other programs reach it without this relay.

use std::io;
use std::process::{Command, Stdio};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use omnivault_ipc::{connect, is_idle, read_frame, read_frame_within, write_frame, Stream};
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

/// Connects, starting the app when it is not running.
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

/// How often a waiting relay looks whether the browser has something new.
const LOOK: Duration = Duration::from_millis(100);

/// The core answers in the order of the requests, but it may take its time: a request can wait for a change such as
/// unlocking. The browser can still send the next one, which ends the waiting.
struct Relay {
    requests: Receiver<Vec<u8>>,
    conn: Option<Stream>,
    /// Requests without an answer when the browser went away.
    left: usize,
}

impl Relay {
    /// Forwards one request and those that arrive while it is answered. Returns the answers through `out`.
    fn relay(&mut self, req: &[u8], out: &mut dyn FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
        let Some(op) = op(req) else { return out(&error("bad-request")) };
        // `show` and a question that needs the user (`front`) start the app and let it come to the front.
        let front = op == "show" || (op == "open" && serde_json::from_slice::<Value>(req).is_ok_and(|v| v["front"] == true));
        // One retry covers a core that restarted while the browser kept this relay alive. Steps of a pairing and encrypted
        // messages belong to one connection and are not sent again.
        let tries = if matches!(op.as_str(), "ping" | "show" | "open") { 2 } else { 1 };
        for _ in 0..tries {
            if self.conn.is_none() {
                match if front { connect_or_start() } else { connect() } {
                    Ok(s) => self.conn = Some(s),
                    Err(_) => return out(&error("core-not-running")),
                }
            }
            let stream = self.conn.as_mut().expect("connected above");
            if front {
                // Windows gives the right to a window in front only to a program that the active one has just started:
                // that is this relay, if the extension opened a new connection after a click.
                omnivault_ipc::let_core_come_to_front(stream);
            }
            let mut open = 0; // requests without an answer
            if write_frame(stream, req).is_ok() {
                open = 1;
                while open > 0 {
                    match read_frame_within(stream, LOOK) {
                        Ok(Some(answer)) => {
                            open -= 1;
                            out(&answer)?;
                        }
                        Err(e) if is_idle(&e) => match self.requests.try_recv() {
                            Ok(next) if write_frame(stream, &next).is_ok() => open += 1,
                            Ok(_) => {
                                open += 1;
                                break;
                            }
                            Err(TryRecvError::Empty) => {}
                            Err(TryRecvError::Disconnected) => {
                            self.left = open;
                            return Ok(()); // `main` tells the core
                        }
                        },
                        _ => break,
                    }
                }
                if open == 0 {
                    return Ok(());
                }
            }
            self.conn = None;
            if open > 1 {
                (1..open).try_for_each(|_| out(&error("core-unreachable")))?;
                break;
            }
        }
        out(&error("core-unreachable"))
    }

    /// The browser is gone. The core frees the connection at once and does not take the next one for a second user.
    fn end(mut self) {
        if let Some(s) = &mut self.conn {
            if write_frame(s, br#"{"op":"close"}"#).is_ok() {
                for _ in 0..=self.left {
                    if !matches!(read_frame_within(s, Duration::from_millis(500)), Ok(Some(_))) {
                        break;
                    }
                }
            }
        }
    }
}

fn op(req: &[u8]) -> Option<String> {
    Some(serde_json::from_slice::<Value>(req).ok()?.get("op")?.as_str()?.to_string())
}

fn main() -> io::Result<()> {
    let trace = std::env::var_os("OMNIVAULT_HOST_TRACE").is_some();
    let (send, requests) = channel();
    std::thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        while let Ok(Some(req)) = read_frame(&mut stdin) {
            if send.send(req).is_err() {
                return;
            }
        }
    });
    let mut stdout = io::stdout().lock();
    let mut relay = Relay { requests, conn: None, left: 0 };
    while let Ok(req) = relay.requests.recv() {
        let t = Instant::now();
        if relay.relay(&req, &mut |a| write_frame(&mut stdout, a)).is_err() {
            break;
        }
        if trace {
            eprintln!("[host] relayed {} bytes in {}us", req.len(), t.elapsed().as_micros());
        }
    }
    relay.end();
    Ok(())
}
