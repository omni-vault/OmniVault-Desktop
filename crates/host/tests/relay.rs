//! The real relay between a made-up browser and a made-up core.

use std::io::Write;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::Duration;

use omnivault_ipc::{is_idle, read_frame, read_frame_within, write_frame, write_frame_within, Listener};

const SOON: Duration = Duration::from_secs(5);

struct Browser {
    relay: Child,
    stdin: Option<ChildStdin>,
    answers: Receiver<String>,
}

impl Browser {
    fn start() -> Browser {
        let mut relay = Command::new(env!("CARGO_BIN_EXE_omnivault-host"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = relay.stdout.take().unwrap();
        let (send, answers) = channel();
        std::thread::spawn(move || {
            while let Ok(Some(a)) = read_frame(&mut out) {
                let _ = send.send(String::from_utf8(a).unwrap());
            }
        });
        Browser {
            stdin: relay.stdin.take(),
            relay,
            answers,
        }
    }

    fn say(&mut self, op: &str) {
        let s = self.stdin.as_mut().unwrap();
        write_frame(s, format!(r#"{{"op":"{op}"}}"#).as_bytes()).unwrap();
        s.flush().unwrap();
    }

    fn hears(&self, answer: &str) {
        assert_eq!(self.answers.recv_timeout(SOON).expect(answer), answer);
    }
}

/// Answers `wait` only when the next request arrives, like the app, and everything else at once.
fn core(mut l: Listener, seen: Sender<String>) {
    while let Ok(mut s) = l.accept() {
        let seen = seen.clone();
        std::thread::spawn(move || {
            let mut waiting = false;
            loop {
                let req = match read_frame_within(&mut s, Duration::from_millis(200)) {
                    Ok(Some(r)) => String::from_utf8(r).unwrap(),
                    Err(e) if is_idle(&e) => continue,
                    _ => break,
                };
                let _ = seen.send(req.clone());
                if std::mem::take(&mut waiting) {
                    write_frame_within(&mut s, b"late").unwrap();
                }
                if req.contains("wait") {
                    waiting = true;
                } else {
                    write_frame_within(&mut s, req.as_bytes()).unwrap();
                }
            }
            let _ = seen.send("gone".into());
        });
    }
}

#[test]
fn a_waiting_question_can_be_ended() {
    let name = format!("ov-relay-{}", std::process::id());
    std::env::set_var(
        "OMNIVAULT_SOCKET",
        if cfg!(windows) {
            format!(r"\\.\pipe\{name}")
        } else {
            std::env::temp_dir().join(name).join("s").display().to_string()
        },
    );
    let (send, seen) = channel();
    let l = Listener::bind().unwrap();
    std::thread::spawn(move || core(l, send));
    let core_hears = |r: &str| assert_eq!(seen.recv_timeout(SOON).expect(r), r);

    let mut a = Browser::start();
    a.say("open");
    a.hears(r#"{"op":"open"}"#);
    core_hears(r#"{"op":"open"}"#);
    a.say("wait");
    core_hears(r#"{"op":"wait"}"#);
    std::thread::sleep(Duration::from_millis(500));
    assert!(a.answers.try_recv().is_err());
    a.say("close");
    a.hears("late");
    a.hears(r#"{"op":"close"}"#);
    core_hears(r#"{"op":"close"}"#);

    // the next relay is served although the first one still runs, and the end of a browser ends its question
    let mut b = Browser::start();
    b.say("wait");
    core_hears(r#"{"op":"wait"}"#);
    a.stdin = None;
    core_hears(r#"{"op":"close"}"#);
    core_hears("gone");
    assert!(a.relay.wait().unwrap().success());
    b.stdin = None;
    core_hears(r#"{"op":"close"}"#);
    core_hears("gone");
    assert!(b.relay.wait().unwrap().success());
}
