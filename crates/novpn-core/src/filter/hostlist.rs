//! Domain lists. One domain per line, `#` comments. Subdomains match
//! automatically; `^domain` disables subdomain matching; `!domain` is a local
//! exemption (e.g. `com` + `!vk.com`).

use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    exact_only: bool,
    exempt: bool,
}

#[derive(Debug, Clone, Default)]
pub struct HostList {
    map: HashMap<String, Entry>,
}

/// Normalise a line into (domain, exact_only, exempt).
fn parse_line(line: &str) -> Option<(String, bool, bool)> {
    let mut s = line.trim();
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    let mut exact = false;
    let mut exempt = false;
    loop {
        if let Some(r) = s.strip_prefix('^') {
            exact = true;
            s = r;
        } else if let Some(r) = s.strip_prefix('!') {
            exempt = true;
            s = r;
        } else {
            break;
        }
    }
    let d = s.trim_end_matches('.').to_ascii_lowercase();
    (!d.is_empty()).then_some((d, exact, exempt))
}

impl HostList {
    pub fn new() -> HostList {
        HostList::default()
    }

    /// Add entries from file content (newline separated).
    pub fn add_text(&mut self, text: &str) {
        for line in text.lines() {
            self.add_line(line);
        }
    }

    /// Add comma separated domains (`--hostlist-domains`).
    pub fn add_csv(&mut self, csv: &str) {
        for d in csv.split(',') {
            self.add_line(d);
        }
    }

    pub fn add_line(&mut self, line: &str) -> bool {
        match parse_line(line) {
            Some((d, exact_only, exempt)) => {
                self.map.entry(d).or_insert(Entry { exact_only, exempt });
                true
            }
            None => false,
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    pub fn contains_exact(&self, d: &str) -> bool {
        self.map.contains_key(d)
    }

    /// Some(true) = listed, Some(false) = exempted, None = not mentioned.
    pub fn check(&self, host: &str) -> Option<bool> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let mut cur: &str = &host;
        let mut first = true;
        loop {
            if let Some(e) = self.map.get(cur) {
                if first || !e.exact_only {
                    return Some(!e.exempt);
                }
            }
            first = false;
            cur = &cur[cur.find('.')? + 1..];
        }
    }

    pub fn matches(&self, host: &str) -> bool {
        self.check(host) == Some(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_rules() {
        let mut h = HostList::new();
        h.add_text("# comment\nyoutube.com\n^exact.org\ncom.ru\n\n!no.com.ru\nGoogleVideo.COM\n");
        assert!(h.matches("youtube.com"));
        assert!(h.matches("www.youtube.com"));
        assert!(h.matches("rr1.googlevideo.com"));
        assert!(!h.matches("notyoutube.com"));
        assert!(h.matches("exact.org"));
        assert!(!h.matches("www.exact.org"));
        assert!(h.matches("a.com.ru"));
        assert!(!h.matches("no.com.ru"));
        assert!(!h.matches("x.no.com.ru"));
        assert_eq!(h.check("x.no.com.ru"), Some(false));
        assert_eq!(h.check("unrelated.net"), None);
        assert_eq!(h.len(), 5);
    }

    #[test]
    fn csv_and_dup() {
        let mut h = HostList::new();
        h.add_csv("a.com,^a.com,b.com");
        assert_eq!(h.len(), 2);
        assert!(h.matches("sub.a.com"));
    }
}
