//! Security key and SSO against a real Vaultwarden (see README): `OV_VW_SEED` and `OV_VW_SSO`. Without them the tests
//! are skipped.

use omnivault_bitwarden::signin::{KeyAnswer, KeyRequest, Sso};
use omnivault_bitwarden::{Client, Error, Extra, Vault};
use omnivault_passkey as passkey;
use serde_json::{json, Value};
use std::time::Duration;

fn read(var: &str) -> Option<Value> {
    Some(serde_json::from_str(&std::fs::read_to_string(std::env::var(var).ok()?).unwrap()).unwrap())
}

#[test]
fn security_key_as_second_factor() {
    let Some(s) = read("OV_VW_SEED") else { return };
    // the relying party is the host of the server's DOMAIN setting
    let c = Client::new(&s["origin"].as_str().unwrap().replace("127.0.0.1", "localhost"));
    let (email, pw) = (s["securitykey"]["email"].as_str().unwrap(), s["securitykey"]["password"].as_str().unwrap());

    // register a key as the web vault would; the key itself is played by the passkey core
    let sess = c.login(email, pw).unwrap();
    let auth = format!("Bearer {}", c.token_for_tests(&sess));
    let post = |path: &str, body: Value| -> Value {
        match ureq::post(&format!("{}{path}", c.endpoints.api)).set("Authorization", &auth).send_json(body) {
            Ok(r) => r.into_json().unwrap(),
            Err(ureq::Error::Status(n, r)) => panic!("{path}: {n} {}", r.into_string().unwrap()),
            Err(e) => panic!("{e}"),
        }
    };
    let kdf = c.prelogin(email).unwrap();
    let hash = omnivault_bitwarden::crypto::master_password_hash(&omnivault_bitwarden::crypto::derive_master_key(pw, email, &kdf).unwrap(), pw);
    let token = post("/two-factor/get-webauthn", json!({ "masterPasswordHash": hash }))["userVerificationToken"].clone();
    let options = post("/two-factor/get-webauthn-challenge", json!({ "userVerificationToken": token }))["options"].clone();
    let (key, reg) = passkey::create_passkey(&passkey::NewPasskey { rp_id: "localhost", rp_name: None, user_id: b"u", user_name: "u", user_display_name: "u", discoverable: false, user_verified: false }).unwrap();
    let client_data = passkey::client_data_json(&passkey::ClientData { kind: "webauthn.create", challenge: options["challenge"].as_str().unwrap(), origin: &c.endpoints.vault, cross_origin: false, top_origin: None });
    let response = json!({ "id": reg.id, "rawId": reg.id, "type": "public-key", "extensions": {}, "response": { "attestationObject": reg.attestation_object, "clientDataJson": passkey::b64url(&client_data) } });
    post("/two-factor/webauthn", json!({ "id": 1, "name": "key", "deviceResponse": response, "userVerificationToken": token }));

    let creds = c.credentials(email, pw).unwrap();
    let request = || match c.sign_in(&creds, None) {
        Err(Error::TwoFactor(f)) => {
            assert!(f.providers.iter().any(|p| p == "7"), "{:?}", f.providers);
            KeyRequest::new(&c, &f.data["7"]).unwrap()
        }
        other => panic!("expected a second factor, got {:?}", other.err()),
    };
    let sign = |r: &KeyRequest, client_data: &[u8], counter| {
        assert_eq!(r.allowed, [passkey::from_b64(&reg.id).unwrap()]);
        let rec = passkey::Record { credential_id: key.credential_id.clone(), key_value: key.key_value.clone(), rp_id: r.rp_id.clone(), ..Default::default() };
        let a = passkey::sign_assertion(&rec, client_data, false, counter).unwrap();
        let b = |s: &str| passkey::from_b64(s).unwrap();
        r.token(&KeyAnswer { credential_id: b(&a.id), authenticator_data: b(&a.authenticator_data), signature: b(&a.signature), user_handle: None, app_id_used: false })
    };

    // a signature over something else is refused, the right one signs in
    let r = request();
    assert!(c.sign_in(&creds, Some(Extra::TwoFactor(7, &sign(&r, b"other data", 1)))).is_err());
    let r = request();
    let sess = c.sign_in(&creds, Some(Extra::TwoFactor(7, &sign(&r, &r.client_data, 2)))).expect("sign-in with the security key");
    assert!(Vault::from_sync(&c.sync(&sess).unwrap(), &sess.user_key).unwrap().summaries().count() > 0);
}

/// The browser: follows redirects with cookies until the page is shown.
fn browse(start: &str) -> String {
    let agent = ureq::AgentBuilder::new().redirects(0).build();
    let (mut at, mut jar) = (url::Url::parse(start).unwrap(), std::collections::HashMap::<String, Vec<String>>::new());
    for _ in 0..15 {
        let host = format!("{}:{:?}", at.host_str().unwrap(), at.port());
        let r = agent.get(at.as_str()).set("Cookie", &jar.get(&host).map(|c| c.join("; ")).unwrap_or_default()).call().unwrap_or_else(|e| match e {
            ureq::Error::Status(n, r) => panic!("{at}: {n} {}", r.into_string().unwrap()),
            e => panic!("{at}: {e}"),
        });
        jar.entry(host).or_default().extend(r.all("set-cookie").iter().map(|c| c.split(';').next().unwrap().to_string()));
        match r.header("location") {
            Some(l) => at = at.join(l).unwrap(),
            None => return r.into_string().unwrap(),
        }
    }
    panic!("too many redirects")
}

#[test]
fn organization_sign_in() {
    let Some(s) = read("OV_VW_SSO") else { return };
    let c = Client::new(s["origin"].as_str().unwrap());
    let (email, pw) = (s["email"].as_str().unwrap(), s["password"].as_str().unwrap());
    let creds = c.credentials(email, pw).unwrap();

    let sso = Sso::start(&c, "omnivault").unwrap();
    let (address, port) = (sso.url.clone(), url::Url::parse(&sso.url).unwrap().query_pairs().find(|p| p.0 == "redirect_uri").unwrap().1.into_owned());
    let browser = std::thread::spawn(move || {
        // answers that do not belong to this sign-in are ignored
        assert!(matches!(ureq::get(&format!("{port}/?code=x&state=wrong")).call(), Err(ureq::Error::Status(404, _))));
        assert!(matches!(ureq::get(&format!("{port}/favicon.ico")).call(), Err(ureq::Error::Status(404, _))));
        browse(&address)
    });
    let code = sso.wait("You can <close> this page.", Duration::from_secs(30), || false).unwrap();
    assert!(browser.join().unwrap().contains("You can &lt;close&gt; this page."));
    let tokens = c.sso_grant(&code, None).expect("code exchange");
    assert!(matches!(c.sso_session(&tokens, &c.credentials(email, "wrong").unwrap()), Err(Error::BadPassword)));
    let sess = c.sso_session(&tokens, &creds).expect("the right password after a wrong one");
    let v = Vault::from_sync(&c.sync(&sess).unwrap(), &sess.user_key).unwrap();
    assert!(v.summaries().any(|i| i.title == "GitHub"));
    c.expire_token(&sess);
    c.sync(&sess).expect("the refresh token works as after any sign-in");

    // stopping frees the port again
    for _ in 0..8 {
        let sso = Sso::start(&c, "omnivault").unwrap();
        assert!(matches!(sso.wait("", Duration::from_secs(5), || true), Err(Error::Cancelled)));
    }
}
