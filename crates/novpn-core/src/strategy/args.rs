//! Action argument list: `func:key=value:flag:key2=value2` (zapret2 `--lua-desync` syntax).

use crate::blob::BlobStore;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Args {
    items: Vec<(String, String)>,
}

fn split_escaped(s: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\\' if it.peek() == Some(&':') => {
                it.next();
                out.last_mut().unwrap().push(':');
            }
            ':' => out.push(String::new()),
            c => out.last_mut().unwrap().push(c),
        }
    }
    out
}

impl Args {
    /// Parse the part after the function name (without the leading ':').
    /// `\:` inside a value stands for a literal ':' (as in winws2).
    pub fn parse(s: &str) -> Result<Args, String> {
        let mut items: Vec<(String, String)> = Vec::new();
        for part in split_escaped(s).iter().filter(|p| !p.is_empty()) {
            let part = part.as_str();
            let (k, v) = part.split_once('=').map_or((part, ""), |(k, v)| (k, v));
            if k.is_empty() {
                return Err(format!("empty argument name in '{s}'"));
            }
            if items.iter().any(|(x, _)| x == k) {
                return Err(format!("duplicate argument '{k}'"));
            }
            items.push((k.to_string(), v.to_string()));
        }
        Ok(Args { items })
    }

    pub fn get(&self, k: &str) -> Option<&str> {
        self.items.iter().find(|(x, _)| x == k).map(|(_, v)| v.as_str())
    }

    pub fn has(&self, k: &str) -> bool {
        self.get(k).is_some()
    }

    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.items.iter().map(|(k, _)| k.as_str())
    }

    /// Integer argument; `#blob` resolves to the blob length.
    pub fn int(&self, k: &str, blobs: &BlobStore) -> Result<Option<i64>, String> {
        match self.get(k) {
            None => Ok(None),
            Some(v) => blobs.resolve_number(v).map(Some).map_err(|e| format!("argument '{k}': {e}")),
        }
    }

    pub fn int_range(&self, k: &str, blobs: &BlobStore, lo: i64, hi: i64) -> Result<Option<i64>, String> {
        match self.int(k, blobs)? {
            Some(v) if v < lo || v > hi => Err(format!("argument '{k}' must be in {lo}..{hi}")),
            x => Ok(x),
        }
    }

    /// Reject unknown arguments to catch typos early.
    pub fn check_known(&self, func: &str, groups: &[&[&str]]) -> Result<(), String> {
        for k in self.keys() {
            if !groups.iter().any(|g| g.contains(&k)) {
                return Err(format!("{func}: unknown argument '{k}'"));
            }
        }
        Ok(())
    }
}

pub const DIR: &[&str] = &["dir"];
pub const PAYLOAD: &[&str] = &["payload"];
pub const FOOLING: &[&str] = &[
    "ip_ttl",
    "ip6_ttl",
    "ip_autottl",
    "ip6_autottl",
    "ip6_hopbyhop",
    "ip6_hopbyhop2",
    "ip6_destopt",
    "ip6_destopt2",
    "ip6_routing",
    "ip6_ah",
    "tcp_seq",
    "tcp_ack",
    "tcp_ts",
    "tcp_md5",
    "tcp_flags_set",
    "tcp_flags_unset",
    "tcp_ts_up",
    "tcp_nop_del",
];
pub const IPID: &[&str] = &["ip_id", "ip_id_conn"];
pub const IPFRAG: &[&str] = &["ipfrag", "ipfrag_disorder", "ipfrag_pos_udp", "ipfrag_pos_tcp", "ipfrag_pos", "ipfrag_next"];
pub const RECONSTRUCT: &[&str] = &["badsum", "keepsum"];
pub const RAWSEND: &[&str] = &["repeats", "ifout", "fwmark"];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args() {
        let a = Args::parse("blob=fake_default_tls:badsum:repeats=6").unwrap();
        assert_eq!(a.get("blob"), Some("fake_default_tls"));
        assert_eq!(a.get("badsum"), Some(""));
        assert!(a.has("repeats"));
        let b = BlobStore::default();
        assert_eq!(a.int("repeats", &b).unwrap(), Some(6));
        assert!(Args::parse("a=1:a=2").is_err());
        assert_eq!(Args::parse(r"host=a\:b:x").unwrap().get("host"), Some("a:b"));
        assert!(a.check_known("fake", &[&["blob", "badsum"]]).is_err());
        assert!(a.check_known("fake", &[&["blob", "badsum"], RAWSEND]).is_ok());
        assert_eq!(Args::parse("seqovl=#fake_default_tls").unwrap().int("seqovl", &b).unwrap(), Some(680));
    }
}
