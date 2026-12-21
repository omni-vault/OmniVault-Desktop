//! Checks the Rust implementation against testvectors/passkeys.json (generated from the extension's JS code).
use omnivault_passkey::*;
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use serde_json::Value;

fn vectors() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testvectors/passkeys.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn s<'a>(v: &'a Value, k: &str) -> &'a str { v[k].as_str().unwrap() }
fn hx(v: &Value, k: &str) -> Vec<u8> { hex::decode(s(v, k)).unwrap() }

#[test]
fn credential_ids() {
    for v in vectors()["ids"].as_array().unwrap() {
        if v["valid"] == Value::Bool(false) {
            assert!(credential_id_bytes(s(v, "string")).is_none());
            continue;
        }
        let bytes = hx(v, "bytes");
        assert_eq!(credential_id_string(&bytes), s(v, "string"));
        assert_eq!(credential_id_bytes(s(v, "string")).unwrap(), bytes);
    }
}

#[test]
fn cose_and_authenticator_data() {
    let v = vectors();
    let (x, y) = (from_b64(s(&v["jwk"], "x")).unwrap(), from_b64(s(&v["jwk"], "y")).unwrap());
    assert_eq!(hex::encode(cose_key(&x, &y)), s(&v, "cose"));
    for a in v["authData"].as_array().unwrap() {
        let got = authenticator_data(s(a, "rpId"), a["userVerified"].as_bool().unwrap(), a["counter"].as_u64().unwrap() as u32, None);
        assert_eq!(hex::encode(got), s(a, "hex"));
    }
    let a = &v["attestation"][0];
    let (obj, auth) = attestation_object(s(a, "rpId"), a["userVerified"].as_bool().unwrap(), &hx(a, "credentialIdHex"), &x, &y);
    assert_eq!(hex::encode(auth), s(a, "authDataHex"));
    assert_eq!(hex::encode(obj), s(a, "attestationObjectHex"));
}

#[test]
fn client_data_and_der() {
    let v = vectors();
    for c in v["clientData"].as_array().unwrap() {
        let cd = ClientData {
            kind: s(c, "type"), challenge: s(c, "challenge"), origin: s(c, "origin"),
            cross_origin: c.get("crossOrigin").and_then(Value::as_bool).unwrap_or(false),
            top_origin: c.get("topOrigin").and_then(Value::as_str),
        };
        assert_eq!(String::from_utf8(client_data_json(&cd)).unwrap(), s(c, "json"));
    }
    for d in v["der"].as_array().unwrap() {
        assert_eq!(hex::encode(p1363_to_der(&hx(d, "p1363"))), s(d, "der"));
    }
}

fn record(r: &Value) -> Record {
    Record {
        credential_id: s(r, "credentialId").into(), key_algorithm: s(r, "keyAlgorithm").into(), key_curve: s(r, "keyCurve").into(),
        key_value: s(r, "keyValue").into(), rp_id: s(r, "rpId").into(), user_handle: s(r, "userHandle").into(),
    }
}

fn verify(spki: &str, a: &Assertion) {
    let vk = VerifyingKey::from_public_key_der(&from_b64(spki).unwrap()).unwrap();
    let mut signed = from_b64(&a.authenticator_data).unwrap();
    signed.extend(sha256(&from_b64(&a.client_data_json).unwrap()));
    let sig = Signature::from_der(&from_b64(&a.signature).unwrap()).expect("valid DER");
    vk.verify(&signed, &sig).expect("signature verifies");
}

#[test]
fn verifies_assertions_made_by_the_extension() {
    let v = vectors();
    for a in v["assertion"].as_array().unwrap() {
        let r = &a["response"];
        let got = Assertion {
            id: s(r, "id").into(), client_data_json: s(r, "clientDataJSON").into(), authenticator_data: s(r, "authenticatorData").into(),
            signature: s(r, "signature").into(), user_handle: None,
        };
        verify(s(&v, "spki"), &got);
    }
}

#[test]
fn rust_assertions_match_extension_fields_and_verify() {
    let v = vectors();
    let mut out = Vec::new();
    for a in v["assertion"].as_array().unwrap() {
        let rec = record(&a["record"]);
        let cd = hx(a, "clientDataHex");
        let got = sign_assertion(&rec, &cd, a["userVerified"].as_bool().unwrap(), a["counter"].as_u64().unwrap() as u32).unwrap();
        let r = &a["response"];
        // Everything except the (randomized) signature must be byte-identical to the extension's output.
        assert_eq!(got.id, s(r, "id"));
        assert_eq!(got.client_data_json, s(r, "clientDataJSON"));
        assert_eq!(got.authenticator_data, s(r, "authenticatorData"));
        assert_eq!(got.user_handle.as_deref(), r["userHandle"].as_str());
        verify(s(&v, "spki"), &got);
        out.push(serde_json::json!({"authenticatorData": got.authenticator_data, "clientDataJSON": got.client_data_json, "signature": got.signature}));
    }
    // For the reverse check (WebCrypto verifies Rust's signatures): testvectors/rust-assertions.json
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testvectors/rust-assertions.json");
    std::fs::write(p, serde_json::to_string_pretty(&out).unwrap()).unwrap();
}

#[test]
fn rejects_unsupported_keys() {
    let v = vectors();
    let mut rec = record(&v["assertion"][0]["record"]);
    rec.key_curve = "P-384".into();
    assert!(matches!(sign_assertion(&rec, b"{}", false, 0), Err(Error::Unsupported(_))));
}

#[test]
fn created_passkey_is_consistent_and_usable() {
    let n = NewPasskey { rp_id: "example.com", rp_name: Some("Example"), user_id: b"user-1", user_name: "ada", user_display_name: "Ada", discoverable: true, user_verified: true };
    let (st, reg) = create_passkey(&n).unwrap();
    // id: a UUID string that maps to the 16 bytes the site sees
    let id = credential_id_bytes(&st.credential_id).unwrap();
    assert_eq!(id.len(), 16);
    assert_eq!(b64url(&id), reg.id);
    assert_eq!(id[6] >> 4, 4, "UUID version 4");
    // authData: rpIdHash, flags UP|UV|BE|BS|AT, counter 0, zero AAGUID, id, COSE key of the stored key
    let auth = from_b64(&reg.authenticator_data).unwrap();
    assert_eq!(auth[..32], sha256(b"example.com"));
    assert_eq!(auth[32], UP | UV | BE | BS | AT);
    assert_eq!(auth[33..37], [0, 0, 0, 0]);
    assert_eq!(auth[37..53], AAGUID);
    assert_eq!(auth[53..55], [0, 16]);
    assert_eq!(auth[55..71], id[..]);
    // the attestation object holds exactly this authData
    let obj = from_b64(&reg.attestation_object).unwrap();
    assert!(obj.starts_with(&[0xa3, 0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e', 0x67, b'a', b't', b't', b'S', b't', b'm', b't', 0xa0]));
    assert!(obj.ends_with(&auth));
    // a fresh passkey signs assertions that verify against the SPKI handed to the site
    let rec = Record { credential_id: st.credential_id.clone(), key_algorithm: st.key_algorithm.clone(), key_curve: st.key_curve.clone(), key_value: st.key_value.clone(), rp_id: st.rp_id.clone(), user_handle: st.user_handle.clone() };
    let cd = client_data_json(&ClientData { kind: "webauthn.get", challenge: "YWJj", origin: "https://example.com", cross_origin: false, top_origin: None });
    let a = sign_assertion(&rec, &cd, true, 0).unwrap();
    verify(&reg.public_key, &a);
    assert_eq!(a.user_handle.as_deref(), Some(b64url(b"user-1").as_str()));
    // two passkeys never share an id or a key
    let (st2, _) = create_passkey(&n).unwrap();
    assert_ne!(st.credential_id, st2.credential_id);
    assert_ne!(st.key_value, st2.key_value);
    // for the cross-check with the extension's own code
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testvectors/rust-created.json");
    std::fs::write(p, serde_json::json!({"record": {
        "credentialId": st.credential_id, "keyType": st.key_type, "keyAlgorithm": st.key_algorithm, "keyCurve": st.key_curve,
        "keyValue": st.key_value, "rpId": st.rp_id, "userHandle": st.user_handle, "counter": st.counter}, "spki": reg.public_key,
        "authenticatorData": reg.authenticator_data}).to_string()).unwrap();
}
