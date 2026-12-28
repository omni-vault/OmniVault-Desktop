//! Native-messaging relay between a browser extension and the OmniVault core.
//!
//! The browser starts this process and talks to it over stdio. It forwards
//! allow-listed requests to the core's local socket and holds no secrets.

use std::io;
use std::time::Instant;

use omnivault_ipc::{connect, read_frame, write_frame, UnixStream};
use serde_json::Value;

/// Operations the browser side may request. `quit` and anything unknown are refused here. The core answers `list` and
/// `hide` only for the demo vault.
const ALLOWED_OPS: &[&str] = &["ping", "list", "show", "hide"];

fn error(code: &str) -> Vec<u8> {
    format!(r#"{{"ok":false,"error":"{code}"}}"#).into_bytes()
}

fn relay(conn: &mut Option<UnixStream>, req: &[u8]) -> Vec<u8> {
    let op_ok = serde_json::from_slice::<Value>(req)
        .ok()
        .and_then(|v| v.get("op").and_then(Value::as_str).map(|s| ALLOWED_OPS.contains(&s)))
        .unwrap_or(false);
    if !op_ok {
        return error("op-not-allowed");
    }
    // One retry covers a core that restarted while the browser kept this relay alive.
    for _ in 0..2 {
        if conn.is_none() {
            match connect() {
                Ok(s) => *conn = Some(s),
                Err(_) => return error("core-not-running"),
            }
        }
        let stream = conn.as_mut().expect("connected above");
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
    let mut conn: Option<UnixStream> = None;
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
