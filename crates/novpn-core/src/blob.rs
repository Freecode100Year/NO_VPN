//! Named binary blobs: `--blob=name:0xHEX`, `--blob=name:[+ofs]@file`.
//! Standard blobs from zapret2 are preloaded: `fake_default_tls`,
//! `fake_default_http`, `fake_default_quic`.
//!
//! NO_VPN extension usable in action arguments: `%name` (the blob itself) and
//! `#name` (the blob length, e.g. `seqovl=#fake_default_tls`).

use std::collections::HashMap;

pub const FAKE_DEFAULT_TLS: &[u8] = include_bytes!("../blobs/fake_default_tls.bin");
pub const FAKE_DEFAULT_HTTP: &[u8] = b"GET / HTTP/1.1\r\nHost: www.iana.org\r\n\
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/109.0\r\n\
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8\r\n\
Accept-Encoding: gzip, deflate, br\r\n\r\n";

pub fn fake_default_quic() -> Vec<u8> {
    let mut v = vec![0u8; 620];
    v[0] = 0x40;
    v
}

#[derive(Debug, Clone)]
pub struct BlobStore {
    map: HashMap<String, Vec<u8>>,
}

impl Default for BlobStore {
    fn default() -> Self {
        let mut map = HashMap::new();
        map.insert("fake_default_tls".to_string(), FAKE_DEFAULT_TLS.to_vec());
        map.insert("fake_default_http".to_string(), FAKE_DEFAULT_HTTP.to_vec());
        map.insert("fake_default_quic".to_string(), fake_default_quic());
        BlobStore { map }
    }
}

/// Where the content of a `--blob` definition comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlobSource {
    Hex(Vec<u8>),
    File { path: String, offset: u64 },
}

pub fn valid_name(n: &str) -> bool {
    let mut c = n.chars();
    matches!(c.next(), Some(x) if x.is_ascii_alphabetic() || x == '_') && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
}

pub fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if s.len() % 2 != 0 {
        return Err(format!("odd length hex string '{s}'"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| format!("bad hex string '{s}'")))
        .collect()
}

/// Parse the value of `--blob=` into (name, source). File reading is done by the caller.
pub fn parse_blob_arg(arg: &str) -> Result<(String, BlobSource), String> {
    let (name, spec) = arg.split_once(':').ok_or_else(|| format!("--blob: expected name:value, got '{arg}'"))?;
    if !valid_name(name) {
        return Err(format!("--blob: invalid blob name '{name}'"));
    }
    if spec.starts_with("0x") || spec.starts_with("0X") {
        return Ok((name.to_string(), BlobSource::Hex(parse_hex(spec)?)));
    }
    let mut s = spec;
    let mut offset = 0;
    if let Some(r) = s.strip_prefix('+') {
        let (o, rest) = r.split_once('@').ok_or_else(|| format!("--blob: expected +ofs@file in '{arg}'"))?;
        offset = o.parse().map_err(|_| format!("--blob: bad offset in '{arg}'"))?;
        s = rest;
    } else if let Some(r) = s.strip_prefix('@') {
        s = r;
    }
    if s.is_empty() {
        return Err(format!("--blob: missing file name in '{arg}'"));
    }
    Ok((name.to_string(), BlobSource::File { path: s.to_string(), offset }))
}

impl BlobStore {
    pub fn insert(&mut self, name: &str, data: Vec<u8>) {
        self.map.insert(name.to_string(), data);
    }

    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.map.get(name.strip_prefix('%').unwrap_or(name)).map(Vec::as_slice)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// Resolve a blob argument: a blob name, `%name`, or inline `0xHEX`.
    pub fn resolve(&self, v: &str) -> Option<Vec<u8>> {
        if v.starts_with("0x") || v.starts_with("0X") {
            return parse_hex(v).ok();
        }
        self.get(v).map(<[u8]>::to_vec)
    }

    /// Numeric argument that may be `#name` (blob length).
    pub fn resolve_number(&self, v: &str) -> Result<i64, String> {
        if let Some(n) = v.strip_prefix('#') {
            return self.get(n).map(|b| b.len() as i64).ok_or_else(|| format!("blob '{n}' not found"));
        }
        v.parse::<i64>().map_err(|_| format!("bad number '{v}'"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_present() {
        let b = BlobStore::default();
        assert_eq!(b.get("fake_default_tls").unwrap().len(), 680);
        assert_eq!(b.get("fake_default_quic").unwrap().len(), 620);
        assert!(b.get("%fake_default_http").unwrap().starts_with(b"GET / HTTP/1.1"));
        assert_eq!(b.resolve_number("#fake_default_tls").unwrap(), 680);
        assert_eq!(b.resolve_number("12").unwrap(), 12);
        assert!(b.resolve_number("#nope").is_err());
        assert_eq!(b.resolve("0x0102").unwrap(), vec![1, 2]);
    }

    #[test]
    fn parse_args() {
        assert_eq!(parse_blob_arg("a:0xdeadBEEF").unwrap(), ("a".into(), BlobSource::Hex(vec![0xde, 0xad, 0xbe, 0xef])));
        assert_eq!(parse_blob_arg("b:@x.bin").unwrap(), ("b".into(), BlobSource::File { path: "x.bin".into(), offset: 0 }));
        assert_eq!(parse_blob_arg("b:+10@x.bin").unwrap(), ("b".into(), BlobSource::File { path: "x.bin".into(), offset: 10 }));
        assert_eq!(parse_blob_arg("c:C:\\f.bin").unwrap().1, BlobSource::File { path: "C:\\f.bin".into(), offset: 0 });
        assert!(parse_blob_arg("1bad:0x00").is_err());
        assert!(parse_blob_arg("x:0x0").is_err());
        assert!(parse_blob_arg("nocolon").is_err());
    }
}
