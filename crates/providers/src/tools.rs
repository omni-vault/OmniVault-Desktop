//! Tools that look at summaries only.

use crate::Summary;
use std::collections::HashMap;

/// Host of a stored address without `www.`; `None` for app links and other schemes.
pub fn host_of(uri: &str) -> Option<String> {
    let s = uri.trim();
    let rest = match s.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") => rest,
        Some(_) => return None,
        None => s,
    };
    let authority = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    let host = if authority.starts_with('[') { authority.split(']').next()?.to_string() + "]" } else { authority.split(':').next()?.to_string() };
    let host = host.to_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).trim_end_matches('.').to_string();
    if host.is_empty() || host.contains(char::is_whitespace) { None } else { Some(host) }
}

/// Groups of logins with the same website and user name (`(account, summary)` in, indices out). Logins with several
/// addresses join groups.
pub fn duplicates(items: &[(&str, &Summary)]) -> Vec<Vec<usize>> {
    let mut parent: Vec<usize> = (0..items.len()).collect();
    fn find(p: &mut Vec<usize>, n: usize) -> usize {
        if p[n] != n {
            let r = find(p, p[n]);
            p[n] = r;
        }
        p[n]
    }
    let mut first: HashMap<(String, String), usize> = HashMap::new();
    let mut usable = vec![false; items.len()];
    for (n, (_, s)) in items.iter().enumerate() {
        if s.kind != 1 || s.deleted {
            continue;
        }
        let user = s.subtitle.trim().to_lowercase();
        for h in s.uris.iter().filter_map(|u| host_of(u)) {
            usable[n] = true;
            match first.get(&(h.clone(), user.clone())) {
                Some(&m) => {
                    let (a, b) = (find(&mut parent, n), find(&mut parent, m));
                    parent[a] = b;
                }
                None => {
                    first.insert((h, user.clone()), n);
                }
            }
        }
    }
    let mut groups: HashMap<usize, Vec<usize>> = HashMap::new();
    for n in (0..items.len()).filter(|n| usable[*n]) {
        let r = find(&mut parent, n);
        groups.entry(r).or_default().push(n);
    }
    let mut out: Vec<Vec<usize>> = groups.into_values().filter(|g| g.len() > 1).collect();
    out.sort_by_key(|g| g[0]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn hosts() {
        assert_eq!(host_of("https://www.GitHub.com:443/login").as_deref(), Some("github.com"));
        assert_eq!(host_of("github.com/x").as_deref(), Some("github.com"));
        assert_eq!(host_of("androidapp://x"), None);
        assert_eq!(host_of("https://u@h.example?x").as_deref(), Some("h.example"));
    }

    #[test]
    fn duplicates_join_over_several_addresses() {
        let s = |u: &str, uris: &[&str]| crate::summarize(&json!({ "type": 1, "name": "n", "login": { "username": u, "uris": uris } }));
        let l = [s("a", &["https://x.com"]), s("A ", &["https://www.x.com", "https://y.com"]), s("a", &["y.com"]), s("b", &["x.com"]), s("a", &[])];
        let refs: Vec<(&str, &Summary)> = l.iter().map(|x| ("k", x)).collect();
        assert_eq!(duplicates(&refs), vec![vec![0, 1, 2]]);
    }
}
