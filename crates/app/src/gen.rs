//! Generators for passwords, passphrases, user names and sample identities. Generated values are remembered until the
//! app locks or quits.

use std::sync::{Mutex, OnceLock};

use serde_json::{json, Value};
use tauri::State;

use crate::state::e;

/// The last generated passwords that were copied or used, newest first. Memory only.
#[derive(Default)]
pub struct Generated(Mutex<Vec<String>>);

impl Generated {
    pub fn clear(&self) {
        self.0.lock().unwrap().clear();
    }
}

#[tauri::command(async)]
pub fn generated_add(text: String, list: State<'_, Generated>) {
    let mut l = list.0.lock().unwrap();
    l.retain(|x| x != &text);
    l.insert(0, text);
    l.truncate(20);
}

#[tauri::command(async)]
pub fn generated_list(clear: Option<bool>, list: State<'_, Generated>) -> Vec<String> {
    let mut l = list.0.lock().unwrap();
    if clear == Some(true) {
        l.clear();
    }
    l.clone()
}

fn rand_below(n: usize) -> Result<usize, String> {
    // rejection sampling on 32 bits: no modulo bias
    let limit = (u32::MAX as u64 + 1) / n as u64 * n as u64;
    loop {
        let mut b = [0u8; 4];
        getrandom::getrandom(&mut b).map_err(e)?;
        let x = u32::from_le_bytes(b) as u64;
        if x < limit {
            return Ok((x % n as u64) as usize);
        }
    }
}

fn pick(set: &[u8]) -> Result<char, String> {
    Ok(set[rand_below(set.len())?] as char)
}

/// Random password. Options: length, lower, upper, digits, symbols, ambiguous (allow 0O1lI), minDigits, minSymbols.
#[tauri::command]
pub fn generate_password(options: Option<Value>) -> Result<String, String> {
    let o = options.unwrap_or(json!({}));
    let flag = |k: &str, d: bool| o.get(k).and_then(Value::as_bool).unwrap_or(d);
    let num = |k: &str, d: u64| o.get(k).and_then(Value::as_u64).unwrap_or(d);
    let len = num("length", 20).clamp(4, 128) as usize;
    let ambiguous = flag("ambiguous", false);
    let strip = |s: &str| -> Vec<u8> { s.bytes().filter(|c| ambiguous || !b"0O1lIo".contains(c)).collect() };
    let mut classes: Vec<(Vec<u8>, usize)> = Vec::new();
    if flag("lower", true) {
        classes.push((strip("abcdefghijklmnopqrstuvwxyz"), 1));
    }
    if flag("upper", true) {
        classes.push((strip("ABCDEFGHIJKLMNOPQRSTUVWXYZ"), 1));
    }
    if flag("digits", true) {
        classes.push((strip("0123456789"), num("minDigits", 1) as usize));
    }
    if flag("symbols", true) {
        classes.push((b"!@#$%^&*-_=+?".to_vec(), num("minSymbols", 1) as usize));
    }
    if classes.is_empty() {
        return Err("Select at least one character type".into());
    }
    let required: usize = classes.iter().map(|c| c.1).sum();
    if required > len {
        return Err("The minimums are longer than the password".into());
    }
    let all: Vec<u8> = classes.iter().flat_map(|c| c.0.clone()).collect();
    let mut chars: Vec<char> = Vec::with_capacity(len);
    for (set, min) in &classes {
        for _ in 0..*min {
            chars.push(pick(set)?);
        }
    }
    while chars.len() < len {
        chars.push(pick(&all)?);
    }
    for i in (1..chars.len()).rev() {
        chars.swap(i, rand_below(i + 1)?); // Fisher-Yates
    }
    Ok(chars.into_iter().collect())
}

/// Random passphrase from the EFF large word list (7776 words, CC BY 3.0 US). Options: words (3–20), separator, capitalize, number.
#[tauri::command]
pub fn generate_passphrase(options: Option<Value>) -> Result<String, String> {
    let words = words();
    let o = options.unwrap_or(json!({}));
    let n = o.get("words").and_then(Value::as_u64).unwrap_or(5).clamp(3, 20) as usize;
    let sep = o.get("separator").and_then(Value::as_str).unwrap_or("-").chars().take(3).collect::<String>();
    let cap = o.get("capitalize").and_then(Value::as_bool).unwrap_or(true);
    let number = o.get("number").and_then(Value::as_bool).unwrap_or(false);
    let mut out: Vec<String> = Vec::new();
    for _ in 0..n {
        let w = words[rand_below(words.len())?];
        out.push(if cap { w[..1].to_uppercase() + &w[1..] } else { w.to_string() });
    }
    if number {
        let i = rand_below(n)?;
        out[i].push_str(&rand_below(10)?.to_string());
    }
    Ok(out.join(&sep))
}


fn words() -> &'static Vec<&'static str> {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| include_str!("wordlist.txt").lines().filter(|l| !l.is_empty()).collect())
}

fn random_chars(n: usize) -> Result<String, String> {
    (0..n).map(|_| pick(b"abcdefghijkmnpqrstuvwxyz23456789")).collect()
}

/// A user name. `mode`: `word` (random word, with `number`), `plus` (`name+random@domain` from `address`) or `catchall`
/// (`random@domain`, `address` is the domain). Generated here, without an alias service.
#[tauri::command]
pub fn generate_username(options: Value) -> Result<String, String> {
    let t = |k: &str| options[k].as_str().unwrap_or("").trim().to_string();
    match t("mode").as_str() {
        "plus" => {
            let a = t("address");
            let (name, domain) = a.split_once('@').filter(|(n, d)| !n.is_empty() && d.contains('.')).ok_or("Enter your e-mail address")?;
            Ok(format!("{}+{}@{domain}", name.split('+').next().unwrap_or(name), random_chars(8)?))
        }
        "catchall" => {
            let d = t("address");
            let d = d.trim_start_matches('@');
            if !d.contains('.') || d.contains(char::is_whitespace) {
                return Err("Enter your domain".into());
            }
            Ok(format!("{}@{d}", random_chars(8)?))
        }
        _ => {
            let w = words();
            let mut out = w[rand_below(w.len())?].to_string();
            if options["number"].as_bool() != Some(false) {
                out.push_str(&format!("{:04}", rand_below(10_000)?));
            }
            Ok(out)
        }
    }
}

/// Strength of a password (0–4), for the meter.
#[tauri::command]
pub fn password_strength(text: String) -> u8 {
    omnivault_bitwarden::strength(&text)
}

/// Made-up identity for sign-up forms: an address under example.com, no document numbers.
#[tauri::command]
pub fn sample_identity() -> Result<Value, String> {
    fn one<'a>(l: &[&'a str]) -> Result<&'a str, String> {
        Ok(l[rand_below(l.len())?])
    }
    let first = one(&["Alex", "Robin", "Kim", "Sam", "Jamie", "Taylor", "Noa", "Lou", "Mika", "Charlie", "Toni", "Jo"])?;
    let last = one(&["Miller", "Berger", "Costa", "Novak", "Larsen", "Weber", "Moreau", "Silva", "Kovacs", "Jensen", "Rossi", "Baker"])?;
    let (city, zip, country) = [("Springfield", "12345", "US"), ("Musterstadt", "12345", "DE"), ("Exampleville", "00000", "US"), ("Sampleton", "AB1 2CD", "GB")][rand_below(4)?];
    Ok(json!({
        "firstName": first, "lastName": last, "username": format!("{}{}", first.to_lowercase(), rand_below(9000)? + 1000),
        "email": format!("{}.{}{}@example.com", first.to_lowercase(), last.to_lowercase(), rand_below(90)? + 10),
        "phone": format!("+1 555 01{:02}", rand_below(100)?), "address1": format!("{} {}", rand_below(200)? + 1, one(&["Main Street", "Oak Avenue", "Mill Lane", "Station Road", "Park Way"])?),
        "city": city, "postalCode": zip, "country": country,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames() {
        let u = generate_username(json!({ "mode": "plus", "address": "me+old@mail.example.org" })).unwrap();
        assert!(u.starts_with("me+") && u.ends_with("@mail.example.org") && !u.contains("old"));
        assert!(generate_username(json!({ "mode": "catchall", "address": "@example.org" })).unwrap().ends_with("@example.org"));
        assert!(generate_username(json!({ "mode": "catchall", "address": "nope" })).is_err());
        assert!(generate_username(json!({ "mode": "word" })).unwrap().chars().rev().take(4).all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn passwords_follow_the_options() {
        for _ in 0..200 {
            let p = generate_password(Some(json!({ "length": 12, "upper": false, "minDigits": 3 }))).unwrap();
            assert!(p.len() == 12 && !p.chars().any(|c| c.is_ascii_uppercase()) && p.chars().filter(|c| c.is_ascii_digit()).count() >= 3 && !p.contains(['0', 'O', 'l', '1', 'I']));
        }
        let pin = generate_password(Some(json!({ "length": 6, "lower": false, "upper": false, "symbols": false, "ambiguous": true }))).unwrap();
        assert!(pin.len() == 6 && pin.chars().all(|c| c.is_ascii_digit()));
    }
}
