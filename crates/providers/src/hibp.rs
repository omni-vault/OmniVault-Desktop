//! "Pwned Passwords" range API (Have I Been Pwned): only the first five hex digits of a password's SHA-1 leave the
//! computer; the answer lists all suffixes with that prefix, padded with fake entries, and the match happens here.

use std::collections::HashMap;
use std::time::Duration;

pub const SERVICE: &str = "https://api.pwnedpasswords.com";

/// Suffix → count of one range answer; padding lines (count 0) are ignored.
fn parse_range(text: &str) -> HashMap<String, u64> {
    text.lines().filter_map(|l| l.trim().split_once(':')).filter_map(|(s, n)| Some((s.to_uppercase(), n.trim().parse::<u64>().ok().filter(|n| *n > 0)?))).collect()
}

/// `hashes` are `(key, upper-case SHA-1 hex)`; returns `(key, count)` for the ones found in known breaches. Each prefix is
/// asked for once. `progress` gets the finished share of requests.
pub fn check(base: &str, hashes: &[(String, String)], progress: impl Fn(usize, usize)) -> Result<Vec<(String, u64)>, String> {
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(20)).build();
    let mut by_prefix: HashMap<&str, Vec<&(String, String)>> = HashMap::new();
    for h in hashes.iter().filter(|h| h.1.len() == 40) {
        by_prefix.entry(&h.1[..5]).or_default().push(h);
    }
    let total = by_prefix.len();
    let mut found = Vec::new();
    for (n, (prefix, list)) in by_prefix.into_iter().enumerate() {
        let r = agent.get(&format!("{base}/range/{prefix}")).set("Add-Padding", "true").set("User-Agent", "OmniVault-Desktop").call().map_err(|e| match e {
            ureq::Error::Status(429, _) => "The breach service is busy, try again in a minute".to_string(),
            ureq::Error::Status(c, _) => format!("The breach service answered with HTTP {c}"),
            ureq::Error::Transport(t) => format!("The breach service is not reachable: {t}"),
        })?;
        let counts = parse_range(&r.into_string().map_err(|e| e.to_string())?);
        found.extend(list.iter().filter_map(|h| Some((h.0.clone(), *counts.get(&h.1[5..])?))));
        progress(n + 1, total);
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn only_the_prefix_is_sent_and_padding_is_ignored() {
        // "password" → 5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let t = std::thread::spawn(move || {
            let mut reqs = Vec::new();
            for body in ["1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\r\n00000000000000000000000000000000000:0", ""] {
                let (mut s, _) = l.accept().unwrap();
                let mut b = [0u8; 2048];
                let n = s.read(&mut b).unwrap();
                reqs.push(String::from_utf8_lossy(&b[..n]).to_string());
                write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
            reqs
        });
        let h = |k: &str, s: &str| (k.to_string(), s.to_string());
        let first = check(&base, &[h("a", "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"), h("b", "5BAA600000000000000000000000000000000000")], |_, _| {}).unwrap();
        assert_eq!(first, vec![("a".to_string(), 42)]);
        assert!(check(&base, &[h("c", "ABCDE00000000000000000000000000000000000")], |_, _| {}).unwrap().is_empty());
        let reqs = t.join().unwrap();
        assert!(reqs[0].starts_with("GET /range/5BAA6 ") && !reqs[0].contains("1E4C9"));
        assert!(reqs[0].to_lowercase().contains("add-padding: true"));
    }
}
