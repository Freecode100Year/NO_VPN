//! Position markers (zapret2 "markers"): `100`, `-10`, `midsld`, `host+1`,
//! `endhost-2`, `sniext+1`, `method+2`, `extlen` ...
//!
//! NO_VPN extension: `N%` = N percent of the payload length (0..=100).
//! All positions are 0-based offsets into the payload.

use crate::proto::{self, L7Payload, http, tls};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Marker {
    Abs,
    Host,
    EndHost,
    Sld,
    MidSld,
    EndSld,
    Method,
    ExtLen,
    SniExt,
    Percent,
}

const NAMES: [(&str, Marker); 9] = [
    ("abs", Marker::Abs),
    ("host", Marker::Host),
    ("endhost", Marker::EndHost),
    ("sld", Marker::Sld),
    ("midsld", Marker::MidSld),
    ("endsld", Marker::EndSld),
    ("method", Marker::Method),
    ("extlen", Marker::ExtLen),
    ("sniext", Marker::SniExt),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PosMarker {
    pub marker: Marker,
    pub pos: i32,
}

impl PosMarker {
    pub const fn abs(pos: i32) -> PosMarker {
        PosMarker { marker: Marker::Abs, pos }
    }

    pub fn parse(s: &str) -> Result<PosMarker, String> {
        let s = s.trim();
        if let Ok(v) = s.parse::<i16>() {
            return Ok(PosMarker::abs(i32::from(v)));
        }
        if let Some(p) = s.strip_suffix('%') {
            let v: i32 = p.parse().map_err(|_| format!("bad percent marker '{s}'"))?;
            if !(0..=100).contains(&v) {
                return Err(format!("percent marker out of range '{s}'"));
            }
            return Ok(PosMarker { marker: Marker::Percent, pos: v });
        }
        let split = s.find(['+', '-']).unwrap_or(s.len());
        let (name, off) = s.split_at(split);
        let marker = NAMES.iter().find(|(n, _)| *n == name).map(|(_, m)| *m).ok_or_else(|| format!("unknown marker '{s}'"))?;
        let pos = if off.is_empty() {
            0
        } else {
            i32::from(off.parse::<i16>().map_err(|_| format!("bad marker offset '{s}'"))?)
        };
        Ok(PosMarker { marker, pos })
    }

    pub fn parse_list(s: &str) -> Result<Vec<PosMarker>, String> {
        if s.is_empty() {
            return Ok(Vec::new());
        }
        s.split(',').map(PosMarker::parse).collect()
    }
}

fn check(sz: usize, off: i64) -> Option<usize> {
    (off >= 0 && (off as usize) < sz).then_some(off as usize)
}

fn any_pos(m: &PosMarker, sz: usize) -> Option<usize> {
    match m.marker {
        Marker::Abs => check(sz, if m.pos < 0 { sz as i64 + i64::from(m.pos) } else { i64::from(m.pos) }),
        Marker::Percent => check(sz, (sz as i64 * i64::from(m.pos)) / 100),
        _ => None,
    }
}

fn host_pos(m: &PosMarker, data: &[u8], host_off: usize, host_len: usize) -> Option<usize> {
    let sz = data.len();
    let off = match m.marker {
        Marker::Host => host_off as i64,
        Marker::EndHost => (host_off + host_len) as i64,
        Marker::Sld | Marker::MidSld | Marker::EndSld => {
            if host_off + host_len > sz {
                return None;
            }
            let (p, slen) = proto::find_nld(&data[host_off..host_off + host_len], 2)?;
            let p = host_off + p;
            (match m.marker {
                Marker::Sld => p,
                Marker::EndSld => p + slen,
                _ if slen == 1 => p + 1,
                _ => p + slen / 2,
            }) as i64
        }
        _ => return None,
    };
    check(sz, off + i64::from(m.pos))
}

fn http_pos(m: &PosMarker, data: &[u8]) -> Option<usize> {
    match m.marker {
        Marker::Method => check(data.len(), http::method_location(data)? as i64 + i64::from(m.pos)),
        Marker::Host | Marker::EndHost | Marker::Sld | Marker::MidSld | Marker::EndSld => {
            let (o, l) = http::host_location(data)?;
            host_pos(m, data, o, if m.marker == Marker::Host { 0 } else { l })
        }
        _ => any_pos(m, data.len()),
    }
}

fn tls_pos(m: &PosMarker, data: &[u8]) -> Option<usize> {
    match m.marker {
        Marker::Host | Marker::EndHost | Marker::Sld | Marker::MidSld | Marker::EndSld | Marker::SniExt => {
            let (ext, elen) = tls::find_ext(data, tls::EXT_SNI, true)?;
            if m.marker == Marker::SniExt {
                return check(data.len(), ext as i64 + i64::from(m.pos));
            }
            let (o, l) = tls::sni_host(data, ext, elen)?;
            host_pos(m, data, o, l)
        }
        Marker::ExtLen => check(data.len(), tls::ext_len_offset(data)? as i64 + i64::from(m.pos)),
        _ => any_pos(m, data.len()),
    }
}

/// Resolve one marker against `data` interpreted as payload type `l7`.
pub fn resolve(data: &[u8], l7: L7Payload, m: &PosMarker) -> Option<usize> {
    match l7 {
        L7Payload::HttpReq => http_pos(m, data),
        L7Payload::TlsClientHello => tls_pos(m, data),
        _ => any_pos(m, data.len()),
    }
}

/// Resolve a list, drop unresolved, sort and dedupe.
pub fn resolve_multi(data: &[u8], l7: L7Payload, ms: &[PosMarker]) -> Vec<usize> {
    let mut v: Vec<usize> = ms.iter().filter_map(|m| resolve(data, l7, m)).collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// zapret2 resolve_range (non strict): two markers, missing one expands to
/// the start / end. Returns inclusive range.
pub fn resolve_range(data: &[u8], l7: L7Payload, ms: &[PosMarker; 2]) -> Option<(usize, usize)> {
    let a = resolve(data, l7, &ms[0]);
    let b = resolve(data, l7, &ms[1]);
    if a.is_none() && b.is_none() || data.is_empty() {
        return None;
    }
    let a = a.unwrap_or(0);
    let b = b.unwrap_or(data.len() - 1);
    (a <= b).then_some((a, b))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOGLE: &[u8] = include_bytes!("../../testdata/tls_clienthello_www_google_com.bin");
    const HTTP: &[u8] = b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n";

    fn r(data: &[u8], l7: L7Payload, s: &str) -> Option<usize> {
        resolve(data, l7, &PosMarker::parse(s).unwrap())
    }

    #[test]
    fn parse_forms() {
        assert_eq!(PosMarker::parse("2").unwrap(), PosMarker::abs(2));
        assert_eq!(PosMarker::parse("-1").unwrap(), PosMarker::abs(-1));
        assert_eq!(PosMarker::parse("midsld").unwrap(), PosMarker { marker: Marker::MidSld, pos: 0 });
        assert_eq!(PosMarker::parse("endhost-1").unwrap(), PosMarker { marker: Marker::EndHost, pos: -1 });
        assert_eq!(PosMarker::parse("method+2").unwrap(), PosMarker { marker: Marker::Method, pos: 2 });
        assert_eq!(PosMarker::parse("50%").unwrap(), PosMarker { marker: Marker::Percent, pos: 50 });
        assert!(PosMarker::parse("bogus").is_err());
        assert!(PosMarker::parse("host+x").is_err());
        assert!(PosMarker::parse("150%").is_err());
        assert_eq!(PosMarker::parse_list("1,host,midsld+1,-10").unwrap().len(), 4);
    }

    #[test]
    fn http_markers() {
        let host = HTTP.windows(15).position(|w| w == b"www.example.com").unwrap();
        assert_eq!(r(HTTP, L7Payload::HttpReq, "host"), Some(host));
        assert_eq!(r(HTTP, L7Payload::HttpReq, "endhost"), Some(host + 15));
        assert_eq!(r(HTTP, L7Payload::HttpReq, "sld"), Some(host + 4));
        assert_eq!(r(HTTP, L7Payload::HttpReq, "midsld"), Some(host + 4 + 3));
        assert_eq!(r(HTTP, L7Payload::HttpReq, "endsld"), Some(host + 4 + 7));
        assert_eq!(r(HTTP, L7Payload::HttpReq, "method+2"), Some(2));
        // markers are protocol specific
        assert_eq!(r(HTTP, L7Payload::Unknown, "host"), None);
    }

    #[test]
    fn tls_markers() {
        let host = GOOGLE.windows(14).position(|w| w == b"www.google.com").unwrap();
        assert_eq!(r(GOOGLE, L7Payload::TlsClientHello, "host"), Some(host));
        assert_eq!(r(GOOGLE, L7Payload::TlsClientHello, "endhost-1"), Some(host + 13));
        assert_eq!(r(GOOGLE, L7Payload::TlsClientHello, "midsld"), Some(host + 4 + 3));
        assert_eq!(r(GOOGLE, L7Payload::TlsClientHello, "sniext"), Some(host - 5));
        assert!(r(GOOGLE, L7Payload::TlsClientHello, "extlen").is_some());
    }

    #[test]
    fn abs_and_percent() {
        let d = [0u8; 100];
        assert_eq!(r(&d, L7Payload::Unknown, "-1"), Some(99));
        assert_eq!(r(&d, L7Payload::Unknown, "100"), None);
        assert_eq!(r(&d, L7Payload::Unknown, "50%"), Some(50));
        assert_eq!(r(&d, L7Payload::Unknown, "100%"), None);
    }

    #[test]
    fn multi_sorted_unique() {
        let ms = PosMarker::parse_list("10,2,10,999,host").unwrap();
        assert_eq!(resolve_multi(&[0u8; 50], L7Payload::Unknown, &ms), vec![2, 10]);
    }

    #[test]
    fn range() {
        let d = [0u8; 20];
        let ms = [PosMarker::abs(0), PosMarker::abs(-1)];
        assert_eq!(resolve_range(&d, L7Payload::Unknown, &ms), Some((0, 19)));
        let ms = [PosMarker::abs(5), PosMarker::parse("host").unwrap()];
        assert_eq!(resolve_range(&d, L7Payload::Unknown, &ms), Some((5, 19)));
        let ms = [PosMarker::abs(10), PosMarker::abs(5)];
        assert_eq!(resolve_range(&d, L7Payload::Unknown, &ms), None);
    }
}
