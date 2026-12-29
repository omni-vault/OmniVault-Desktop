//! Whether an item belongs to a website: the same rules as in the browser extension (`src/lib/match.js`), by registrable
//! domain (Public Suffix List) or as Bitwarden's match rules say.

use omnivault_providers::Summary;
use url::{Host, Url};

/// How well an item fits the address that wants a login.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fit {
    /// One of its addresses belongs to the page.
    Fits,
    /// It has no address, so nothing can be checked.
    Unknown,
    /// It belongs to other addresses, or the page is not encrypted although the item is stored for https.
    Other,
}

/// A web page, as the extension reports it.
pub struct Page {
    pub url: Url,
}

impl Page {
    pub fn parse(address: &str) -> Option<Page> {
        let url = Url::parse(address).ok().filter(|u| matches!(u.scheme(), "http" | "https") && u.host().is_some() && address.len() <= 8192)?;
        Some(Page { url })
    }

    pub fn origin(&self) -> String {
        self.url.origin().ascii_serialization()
    }

    pub fn host(&self) -> &str {
        self.url.host_str().unwrap_or_default()
    }

    /// The part of the host that tells whose site it is.
    pub fn domain(&self) -> &str {
        base(self.host())
    }

    fn is_encrypted_or_local(&self) -> bool {
        self.url.scheme() == "https"
            || match self.url.host() {
                Some(Host::Domain(d)) => d == "localhost" || d.ends_with(".localhost"),
                Some(Host::Ipv4(a)) => a.is_loopback(),
                Some(Host::Ipv6(a)) => a.is_loopback(),
                None => false,
            }
    }

    /// Whether both belong to the same site.
    pub fn same_site(&self, other: &Page) -> bool {
        self.domain() == other.domain()
    }

    pub fn fit(&self, s: &Summary) -> Fit {
        if s.uris.iter().all(|u| u.trim().is_empty()) {
            return Fit::Unknown;
        }
        let fits = s.uris.iter().enumerate().any(|(n, u)| self.belongs(u, s.uri_rules.get(n).copied().flatten()));
        if fits && !self.downgrades(s) { Fit::Fits } else { Fit::Other }
    }

    fn belongs(&self, uri: &str, rule: Option<u64>) -> bool {
        let page = self.url.as_str();
        match rule.unwrap_or(0) {
            0 => self.same_domain(uri),
            1 => address(uri).is_some_and(|u| u.host_str() == self.url.host_str() && u.port_or_known_default() == self.url.port_or_known_default()),
            2 => page.starts_with(uri),
            3 => page == uri,
            4 => regex::RegexBuilder::new(uri).case_insensitive(true).size_limit(1 << 20).build().is_ok_and(|r| r.is_match(page)),
            _ => false, // 5 is "never"
        }
    }

    fn same_domain(&self, uri: &str) -> bool {
        let Some(u) = address(uri) else { return false };
        let host = u.host_str().unwrap_or_default();
        if base(host) != self.domain() {
            return false;
        }
        // hosts without a registrable domain (localhost, IP addresses) serve unrelated things on other ports; an
        // address stored as a bare name says nothing about the port
        registrable(self.host()).is_some() || (u.port().is_none() && !has_scheme(uri)) || u.port_or_known_default() == self.url.port_or_known_default()
    }

    /// The password would go over plain http although the item is stored for https.
    pub fn downgrades(&self, s: &Summary) -> bool {
        let starts = |u: &str, scheme: &str| u.get(..scheme.len()).is_some_and(|p| p.eq_ignore_ascii_case(scheme));
        !self.is_encrypted_or_local()
            && s.uris.iter().any(|u| starts(u, "https:"))
            && !s.uris.iter().any(|u| starts(u, "http:") && address(u).is_some_and(|x| base(x.host_str().unwrap_or_default()) == self.domain()))
    }
}

fn has_scheme(uri: &str) -> bool {
    uri.split_once("://").is_some_and(|(s, _)| s.starts_with(|c: char| c.is_ascii_alphabetic()) && s.chars().all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c)))
}

fn address(uri: &str) -> Option<Url> {
    let uri = uri.trim();
    Url::parse(&if has_scheme(uri) { uri.to_string() } else { format!("https://{uri}") }).ok()
}

/// `example.co.uk` for `www.example.co.uk`; none for IP addresses and for names that are public suffixes.
fn registrable(host: &str) -> Option<&str> {
    let is_ip = host.starts_with('[') || host.chars().all(|c| c.is_ascii_digit() || c == '.');
    if is_ip { None } else { psl::domain_str(host.strip_suffix('.').unwrap_or(host)) }
}

fn base(host: &str) -> &str {
    registrable(host).unwrap_or(host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn item(uris: &[&str], rules: &[Option<u64>]) -> Summary {
        let mut s = omnivault_providers::summarize(&json!({ "type": 1, "name": "n", "login": { "username": "u", "uris": uris } }));
        s.uri_rules = rules.to_vec();
        s
    }

    fn fit(page: &str, uris: &[&str]) -> Fit {
        Page::parse(page).unwrap().fit(&item(uris, &[]))
    }

    fn by_rule(page: &str, uri: &str, rule: u64) -> bool {
        Page::parse(page).unwrap().fit(&item(&[uri], &[Some(rule)])) == Fit::Fits
    }

    #[test]
    fn by_registrable_domain() {
        assert_eq!(fit("https://login.example.co.uk/a?b", &["example.co.uk"]), Fit::Fits);
        assert_eq!(fit("https://other.co.uk/", &["https://example.co.uk"]), Fit::Other);
        assert_eq!(fit("https://a.github.io/", &["https://b.github.io"]), Fit::Other);
        assert_eq!(fit("https://example.com.evil.example/", &["https://example.com"]), Fit::Other);
        assert_eq!(fit("https://example.com@evil.example/", &["https://example.com"]), Fit::Other);
        assert_eq!(fit("https://exаmple.com/", &["https://example.com"]), Fit::Other, "a Cyrillic letter");
        assert_eq!(fit("https://bücher.example/", &["https://xn--bcher-kva.example"]), Fit::Fits);
        assert_eq!(fit("https://example.com/", &[]), Fit::Unknown);
        assert_eq!(fit("https://example.com/", &["", " "]), Fit::Unknown);
        assert_eq!(fit("https://example.com/", &["not an address", "androidapp://com.example"]), Fit::Other);
        for no in ["", "example.com", "file:///x", "javascript:alert(1)", "about:blank", "moz-extension://x/"] {
            assert!(Page::parse(no).is_none(), "{no}");
        }
    }

    #[test]
    fn ports_count_without_a_domain() {
        assert_eq!(fit("http://localhost:8080/", &["localhost"]), Fit::Fits);
        assert_eq!(fit("http://localhost:8080/", &["http://localhost:9090"]), Fit::Other);
        assert_eq!(fit("https://192.168.1.1/", &["https://192.168.1.1:443/x"]), Fit::Fits);
        assert_eq!(fit("https://192.168.1.1/", &["https://192.168.1.2"]), Fit::Other);
        assert_eq!(fit("https://[::1]:1/", &["https://[::1]:2"]), Fit::Other);
        assert_eq!(fit("https://example.com:8443/", &["https://example.com"]), Fit::Fits);
    }

    #[test]
    fn plain_http_does_not_fit_an_item_for_https() {
        assert_eq!(fit("http://example.com/", &["https://example.com"]), Fit::Other);
        assert_eq!(fit("http://example.com/", &["https://example.com", "http://www.example.com"]), Fit::Fits);
        assert_eq!(fit("http://example.com/", &["example.com"]), Fit::Fits);
        assert_eq!(fit("http://localhost/", &["https://localhost:80"]), Fit::Fits);
    }

    #[test]
    fn bitwarden_rules() {
        let page = "https://sub.example.com/login?x=1";
        assert!(by_rule(page, "https://sub.example.com", 1) && !by_rule(page, "https://example.com", 1) && !by_rule(page, "https://sub.example.com:8443", 1));
        assert!(by_rule(page, "https://sub.example.com/log", 2) && !by_rule(page, "https://sub.example.com/out", 2));
        assert!(by_rule(page, page, 3) && !by_rule(page, "https://sub.example.com/login", 3));
        assert!(by_rule(page, r"^https://[a-z]+\.EXAMPLE\.com/", 4) && !by_rule(page, "(", 4));
        assert!(!by_rule(page, page, 5) && !by_rule(page, page, 6) && !by_rule(page, page, u64::MAX));
    }
}
