//! Limits on the key derivation settings a server may ask for. A small HTTP server on localhost plays the attacker.

use omnivault_bitwarden::{crypto::KdfConfig, Client, Error};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{atomic::{AtomicUsize, Ordering}, Arc};

/// Answers every request with `body`; returns the address and the number of requests so far.
fn server(body: &'static str) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            seen.fetch_add(1, Ordering::SeqCst);
            // the whole request has to be read, otherwise closing resets the connection
            let mut data = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = stream.read(&mut buf).unwrap();
                data.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&data).to_lowercase();
                if let Some((head, rest)) = text.split_once("\r\n\r\n") {
                    let length = head.lines().find_map(|l| l.strip_prefix("content-length:")).map_or(0, |v| v.trim().parse().unwrap());
                    if n == 0 || rest.len() >= length {
                        break;
                    }
                } else if n == 0 {
                    break;
                }
            }
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        }
    });
    (address, count)
}

fn prelogin(body: &'static str) -> Result<KdfConfig, Error> {
    Client::new(&server(body).0).prelogin("a@example.com")
}

#[test]
fn weak_settings_stop_every_sign_in_before_the_password_is_used() {
    let (address, count) = server(r#"{"kdf":0,"kdfIterations":1}"#);
    let c = Client::new(&address);
    assert!(matches!(c.login("a@example.com", "pw"), Err(Error::WeakKdf)));
    assert!(matches!(c.login_api_key("a@example.com", "pw", "user.x", "y"), Err(Error::WeakKdf)));
    assert!(matches!(c.request_email_code("a@example.com", "pw"), Err(Error::WeakKdf)));
    assert_eq!(count.load(Ordering::SeqCst), 3, "one prelogin per attempt and nothing after it");
}

#[test]
fn minimum() {
    assert_eq!(prelogin(r#"{"kdf":0,"kdfIterations":5000}"#).unwrap(), KdfConfig::Pbkdf2 { iterations: 5000 });
    assert_eq!(prelogin(r#"{"kdf":1,"kdfIterations":2,"kdfMemory":16,"kdfParallelism":1}"#).unwrap(), KdfConfig::Argon2id { iterations: 2, memory_mib: 16, parallelism: 1 });
    for weak in [
        r#"{"kdf":0,"kdfIterations":0}"#,
        r#"{"kdf":0,"kdfIterations":4999}"#,
        r#"{"kdfIterations":4999}"#,
        r#"{"kdf":1,"kdfIterations":1,"kdfMemory":64,"kdfParallelism":4}"#,
        r#"{"kdf":1,"kdfIterations":3,"kdfMemory":15,"kdfParallelism":4}"#,
        r#"{"kdf":1,"kdfIterations":3,"kdfMemory":64,"kdfParallelism":0}"#,
    ] {
        assert!(matches!(prelogin(weak), Err(Error::WeakKdf)), "{weak}");
    }
}

#[test]
fn maximum() {
    assert!(prelogin(r#"{"kdf":0,"kdfIterations":2000000}"#).is_ok());
    assert!(prelogin(r#"{"kdf":1,"kdfIterations":10,"kdfMemory":1024,"kdfParallelism":16}"#).is_ok());
    for excessive in [
        r#"{"kdf":0,"kdfIterations":2000001}"#,
        // 2^32 + 5000: must not be cut down to a value inside the limits
        r#"{"kdf":0,"kdfIterations":4294972296}"#,
        // 2^22 + 1 MiB: would wrap around to 1 MiB when converted to KiB
        r#"{"kdf":1,"kdfIterations":3,"kdfMemory":4194305,"kdfParallelism":1}"#,
        r#"{"kdf":1,"kdfIterations":11,"kdfMemory":64,"kdfParallelism":4}"#,
        r#"{"kdf":1,"kdfIterations":3,"kdfMemory":64,"kdfParallelism":17}"#,
    ] {
        assert!(matches!(prelogin(excessive), Err(Error::Unsupported(_))), "{excessive}");
    }
}

#[test]
fn missing_values_fall_back_to_strong_defaults() {
    assert_eq!(prelogin("{}").unwrap(), KdfConfig::Pbkdf2 { iterations: 600_000 });
    assert_eq!(prelogin(r#"{"kdf":1}"#).unwrap(), KdfConfig::Argon2id { iterations: 3, memory_mib: 64, parallelism: 4 });
}

#[test]
fn weaker_settings_than_before_stop_the_sign_in() {
    let (address, count) = server(r#"{"kdf":0,"kdfIterations":100000}"#);
    let mut c = Client::new(&address);
    c.known_kdf = Some(KdfConfig::Pbkdf2 { iterations: 600_000 });
    assert!(matches!(c.login("a@example.com", "pw"), Err(Error::LoweredKdf { .. })));
    assert_eq!(count.load(Ordering::SeqCst), 1, "nothing after the prelogin");
    // the same or stronger settings are fine
    for before in [100_000, 5_000] {
        c.known_kdf = Some(KdfConfig::Pbkdf2 { iterations: before });
        assert!(c.prelogin("a@example.com").is_ok());
    }
    c.known_kdf = Some(KdfConfig::Argon2id { iterations: 3, memory_mib: 64, parallelism: 4 });
    assert!(matches!(c.prelogin("a@example.com"), Err(Error::LoweredKdf { .. })), "PBKDF2 instead of Argon2id");
}
