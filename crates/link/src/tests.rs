use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::channel::accept_with;
use crate::*;

fn hex(s: &Value) -> Vec<u8> {
    let s = s.as_str().unwrap();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn fixed<const N: usize>(s: &Value) -> [u8; N] {
    hex(s).try_into().unwrap()
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../testvectors/link.json")).unwrap()
}

/// The other side, only for these tests.
fn initiator(pattern: &str, prologue: &[u8], psk: Option<&[u8; 32]>) -> (snow::HandshakeState, Vec<u8>) {
    let mut b = snow::Builder::new(pattern.parse().unwrap()).prologue(prologue).unwrap();
    if let Some(k) = psk {
        b = b.psk(0, k).unwrap();
    }
    let mut hs = b.build_initiator().unwrap();
    let mut out = vec![0; 64];
    let n = hs.write_message(&[], &mut out).unwrap();
    out.truncate(n);
    (hs, out)
}

fn finish(mut hs: snow::HandshakeState, second: &[u8]) -> Result<Channel, Error> {
    hs.read_message(second, &mut [0; 64])?;
    Ok(Channel::new(hs.into_transport_mode()?))
}

fn linked() -> (Channel, Channel) {
    let (id, key) = ([7; 16], [9; 32]);
    let (hs, first) = initiator("Noise_NNpsk0_25519_AESGCM_SHA256", &[&b"OmniVault link v1"[..], &id].concat(), Some(&key));
    let (second, app) = accept(&id, &key, &first).unwrap();
    (finish(hs, &second).unwrap(), app)
}

#[test]
fn gives_the_same_bytes_as_the_extension() {
    let v = vectors();
    let (p, seed) = (&v["pairing"], fixed::<32>(&v["seeds"]["app"]));
    let (mut pairing, second) = Pairing::start_with(&hex(&p["first"]), fixed(&v["numbers"]["app"]), Some(&seed)).unwrap();
    assert_eq!(second, hex(&p["second"]));
    assert_eq!(pairing.commit(&hex(&p["commit"])).unwrap(), hex(&p["number"]));
    assert_eq!(pairing.reveal(&hex(&p["reveal"])).unwrap(), p["code"].as_str().unwrap());
    let paired = Paired { id: fixed(&v["paired"]["id"]), key: fixed(&v["paired"]["key"]) };
    let (paired, keys) = pairing.confirm_with(paired).unwrap();
    assert_eq!(keys, hex(&p["keys"]));

    let l = &v["link"];
    let (second, mut app) = accept_with(&paired.id, &paired.key, &hex(&l["first"]), Some(&seed)).unwrap();
    assert_eq!(second, hex(&l["second"]));
    assert_eq!(*app.open(&hex(&l["ask"])).unwrap(), hex(&l["question"]));
    let long: Vec<u8> = (0..150_000u32).map(|i| i as u8).collect();
    let sum: String = Sha256::digest(app.seal(&long).unwrap()).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(sum, l["longAnswerSha256"].as_str().unwrap());
}

#[test]
fn messages_of_every_length_arrive() {
    let (mut ext, mut app) = linked();
    for n in [0, 1, 65517, 65518, 65519, 131_036, 131_037, MAX_MESSAGE] {
        let m = vec![5; n];
        assert_eq!(*app.open(&ext.seal(&m).unwrap()).unwrap(), m, "{n}");
        assert_eq!(*ext.open(&app.seal(&m).unwrap()).unwrap(), m, "{n}");
    }
    assert_eq!(ext.seal(&vec![0; MAX_MESSAGE + 1]).unwrap_err(), Error::TooLong);
}

#[test]
fn refuses_altered_repeated_reordered_and_shortened_messages() {
    type Change = fn(Vec<Vec<u8>>) -> Vec<Vec<u8>>;
    let changes: [(&str, Change); 7] = [
        ("altered", |mut m| { m[0][3] ^= 1; m }),
        ("repeated", |m| vec![m[0].clone(), m[0].clone()]),
        ("swapped", |mut m| { m.swap(0, 1); m }),
        ("first one missing", |mut m| { m.remove(0); m }),
        ("end of a long message missing", |mut m| { m[0].truncate(65535); m }),
        ("two messages as one", |m| vec![m.concat()]),
        ("empty", |_| vec![vec![]]),
    ];
    for (name, change) in changes {
        let (mut ext, mut app) = linked();
        let sent = vec![ext.seal(&vec![1; 70_000]).unwrap(), ext.seal(b"second").unwrap()];
        let refused = change(sent).iter().map(|m| app.open(m)).any(|r| r.is_err());
        assert!(refused, "{name}");
        assert_eq!(app.open(&ext.seal(b"later").unwrap()).unwrap_err(), Error::Refused, "{name}: channel stays closed");
        assert!(app.seal(b"x").is_err());
    }
}

#[test]
fn refuses_a_wrong_key_or_pairing() {
    let (id, key) = ([7; 16], [9; 32]);
    let prologue = [&b"OmniVault link v1"[..], &id].concat();
    let (hs, first) = initiator("Noise_NNpsk0_25519_AESGCM_SHA256", &prologue, Some(&key));
    assert!(accept(&id, &[8; 32], &first).is_err());
    assert!(accept(&[6; 16], &key, &first).is_err());
    for bad in [&first[..0], &first[..31], &first[..first.len() - 1], &[0u8; 200][..]] {
        assert!(accept(&id, &key, bad).is_err());
    }
    // an answer recorded from another connection
    let (_, other) = initiator("Noise_NNpsk0_25519_AESGCM_SHA256", &prologue, Some(&key));
    let (second, _) = accept(&id, &key, &other).unwrap();
    assert!(finish(hs, &second).is_err());
}

/// The extension's part of a pairing up to the code. `commit_to` is the number it commits to, `show` the one it reveals.
fn extension(commit_to: [u8; 32], show: [u8; 32]) -> (Pairing, Channel, Result<String, Error>, String) {
    let (hs, first) = initiator("Noise_NN_25519_AESGCM_SHA256", b"OmniVault pair v1", None);
    let (mut app, second) = Pairing::start(&first).unwrap();
    let mut hs = hs;
    hs.read_message(&second, &mut [0; 64]).unwrap();
    let h = hs.get_handshake_hash().to_vec();
    let mut ch = Channel::new(hs.into_transport_mode().unwrap());
    let sum = |label: &[u8], rest: &[&[u8]]| -> Vec<u8> { Sha256::digest([label, &h, &rest.concat()].concat()).to_vec() };
    let number = app.commit(&ch.seal(&sum(b"OmniVault pair commit v1", &[&commit_to])).unwrap()).unwrap();
    let theirs = ch.open(&number).unwrap();
    let d = sum(b"OmniVault pair code v1", &[&theirs, &show]);
    let own = format!("{:06}", u64::from_be_bytes(d[..8].try_into().unwrap()) % 1_000_000);
    let code = app.reveal(&ch.seal(&show).unwrap());
    (app, ch, code, own)
}

#[test]
fn pairing_shows_the_same_code_and_hands_over_the_key() {
    let (app, mut ch, code, own) = extension([1; 32], [1; 32]);
    assert_eq!(code.unwrap(), own);
    let (paired, keys) = app.confirm().unwrap();
    assert_eq!(*ch.open(&keys).unwrap(), [&paired.id[..], &paired.key].concat());
}

#[test]
fn pairing_refuses_a_number_that_was_changed_afterwards() {
    let (app, _, code, _) = extension([1; 32], [2; 32]);
    assert_eq!(code.unwrap_err(), Error::Refused);
    assert!(app.confirm().is_err());
}

#[test]
fn pairing_cannot_skip_a_step() {
    let (_, first) = initiator("Noise_NN_25519_AESGCM_SHA256", b"OmniVault pair v1", None);
    let (app, _) = Pairing::start(&first).unwrap();
    assert!(app.confirm().is_err());
    let (mut app, _) = Pairing::start(&first).unwrap();
    assert!(app.reveal(&[0; 48]).is_err());
    assert!(app.commit(&[0; 48]).is_err());
}

#[test]
fn window_closes_by_itself() {
    let (now, mut w) = (Instant::now(), Window::default());
    assert_eq!(w.attempt(now).unwrap_err(), Error::Closed);
    w.open(now);
    assert!(w.is_open(now + Duration::from_secs(119)) && !w.is_open(now + Duration::from_secs(120)));
    assert!((0..3).all(|_| w.attempt(now).is_ok()));
    assert_eq!(w.attempt(now).unwrap_err(), Error::Closed);
    w.open(now);
    w.close();
    assert!(!w.is_open(now));
}
