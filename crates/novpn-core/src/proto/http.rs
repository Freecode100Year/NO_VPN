//! HTTP/1.x request line and Host header location (zapret2 protocol.c port).

const METHODS: [&[u8]; 9] = [b"GET ", b"POST ", b"HEAD ", b"OPTIONS ", b"PUT ", b"DELETE ", b"CONNECT ", b"TRACE ", b"PATCH "];

fn method(data: &[u8]) -> Option<&'static [u8]> {
    if data.len() < 4 {
        return None;
    }
    METHODS.iter().copied().find(|m| m.len() <= data.len() && data.starts_with(m))
}

fn is_ws(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

/// "METHOD URI HTTP/1.x" request detection.
pub fn is_http_request(data: &[u8]) -> bool {
    if method(data).is_none() {
        return false;
    }
    let mut i = 0;
    let n = data.len();
    while i < n && !matches!(data[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    if i >= n || !is_ws(data[i]) {
        return false;
    }
    while i < n && is_ws(data[i]) {
        i += 1;
    }
    while i < n && !matches!(data[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    if i >= n || !is_ws(data[i]) {
        return false;
    }
    while i < n && is_ws(data[i]) {
        i += 1;
    }
    if n - i < 10 || data[i] == b'\r' || data[i] == b'\n' {
        return false;
    }
    data[i..].starts_with(b"HTTP/1.")
}

pub fn is_http_reply(data: &[u8]) -> bool {
    data.len() > 14
        && data.starts_with(b"HTTP/1.")
        && (data[7] == b'0' || data[7] == b'1')
        && data[8] == b' '
        && data[9..12].iter().all(u8::is_ascii_digit)
}

pub fn reply_code(data: &[u8]) -> u16 {
    data[9..12].iter().fold(0u16, |a, c| a * 10 + u16::from(c - b'0'))
}

/// Offset of the "Host:" header line start ('H'), searching "\nHost:" case-insensitively.
fn find_host_header(data: &[u8]) -> Option<usize> {
    if data.len() < 6 {
        return None;
    }
    (0..=data.len() - 6).find(|&p| data[p] == b'\n' && data[p + 1..p + 6].eq_ignore_ascii_case(b"host:")).map(|p| p + 1)
}

/// Location (offset, length) of the host value in the Host header.
pub fn host_location(data: &[u8]) -> Option<(usize, usize)> {
    let h = find_host_header(data)?;
    if h + 7 >= data.len() {
        return None;
    }
    let mut off = h + 5;
    if is_ws(data[off]) {
        off += 1;
    }
    let mut len = 0;
    while off + len < data.len() && data[off + len] != b'\r' && data[off + len] != b'\n' {
        len += 1;
    }
    Some((off, len))
}

/// Offset of the HTTP method (skipping up to two leading CR/LF, as zapret2 does).
pub fn method_location(data: &[u8]) -> Option<usize> {
    if data.len() < 12 {
        return None;
    }
    let mut m = 0;
    for _ in 0..2 {
        if data[m] == b'\n' || data[m] == b'\r' {
            m += 1;
        }
    }
    let mut i = 0;
    while i < 9 && data[m + i].is_ascii_uppercase() {
        i += 1;
    }
    if i < 3 || data[m + i] != b' ' {
        return None;
    }
    Some(m)
}

/// Extract a header value (first token, lower-cased). `header` like "\nHost:".
pub fn extract_header(data: &[u8], header: &[u8]) -> Option<String> {
    let hl = header.len();
    if data.len() < hl {
        return None;
    }
    let p = (0..=data.len() - hl).find(|&p| data[p..p + hl].eq_ignore_ascii_case(header))? + hl;
    let mut s = p;
    while s < data.len() && is_ws(data[s]) {
        s += 1;
    }
    let mut e = s;
    while e < data.len() && !matches!(data[e], b'\r' | b'\n' | b' ' | b'\t') {
        e += 1;
    }
    (e > s).then(|| data[s..e].iter().map(|c| c.to_ascii_lowercase() as char).collect())
}

pub fn extract_host(data: &[u8]) -> Option<String> {
    extract_header(data, b"\nHost:")
}

/// Second level domain with everything after it ("example.com" from "a.b.example.com").
pub fn sld(host: &str) -> Option<&str> {
    crate::proto::find_nld(host.as_bytes(), 2).map(|(o, _)| &host[o..])
}

/// zapret2 HttpReplyLooksLikeDPIRedirect: 302/307 to a different SLD.
pub fn reply_looks_like_dpi_redirect(data: &[u8], host: &str) -> bool {
    if host.is_empty() || !is_http_reply(data) {
        return false;
    }
    let code = reply_code(data);
    if code != 302 && code != 307 {
        return false;
    }
    let Some(loc) = extract_header(data, b"\nLocation:") else { return false };
    let rest = if let Some(r) = loc.strip_prefix("http://") {
        r
    } else if let Some(r) = loc.strip_prefix("https://") {
        r
    } else {
        return false;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let rhost = &rest[..end];
    if rhost.is_empty() {
        return false;
    }
    let strip_ip = |h: &str| -> Option<String> {
        let h2 = if let Some(x) = h.strip_prefix('[') {
            x.split(']').next().unwrap_or("").to_string()
        } else {
            h.rsplit_once(':').filter(|(a, _)| !a.contains(':')).map_or(h, |(a, _)| a).to_string()
        };
        h2.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_string())
    };
    let r_ip = strip_ip(rhost);
    let h_ip = strip_ip(host);
    if r_ip.is_some() != h_ip.is_some() {
        return true;
    }
    if let (Some(a), Some(b)) = (r_ip, h_ip) {
        return a != b;
    }
    let rh = rhost.split(':').next().unwrap_or(rhost);
    let Some(dr) = sld(rh) else { return false };
    let Some(dh) = sld(host) else { return true };
    !dr.eq_ignore_ascii_case(dh)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQ: &[u8] = include_bytes!("../../testdata/http_iana_org.bin");

    #[test]
    fn request_detection() {
        assert!(is_http_request(REQ));
        assert!(is_http_request(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"));
        assert!(!is_http_request(b"GET /\r\n"));
        assert!(!is_http_request(b"HELLO / HTTP/1.1\r\n"));
    }

    #[test]
    fn host_header() {
        let r = b"GET / HTTP/1.1\r\nhOsT: Example.COM\r\nX: y\r\n\r\n";
        let (o, l) = host_location(r).unwrap();
        assert_eq!(&r[o..o + l], b"Example.COM");
        assert_eq!(extract_host(r).as_deref(), Some("example.com"));
        assert_eq!(extract_host(REQ).as_deref(), Some("www.iana.org"));
    }

    #[test]
    fn method_pos() {
        assert_eq!(method_location(b"GET / HTTP/1.1\r\n"), Some(0));
        assert_eq!(method_location(b"\r\nGET / HTTP/1.1\r\n"), Some(2));
        assert_eq!(method_location(b"get / http/1.1\r\n"), None);
    }

    #[test]
    fn dpi_redirect() {
        let r = b"HTTP/1.1 302 Found\r\nLocation: http://warning.rt.ru/?id=1\r\n\r\n";
        assert!(reply_looks_like_dpi_redirect(r, "rutracker.org"));
        let ok = b"HTTP/1.1 302 Found\r\nLocation: https://www.rutracker.org/forum\r\n\r\n";
        assert!(!reply_looks_like_dpi_redirect(ok, "rutracker.org"));
        let ip = b"HTTP/1.1 307 X\r\nLocation: http://1.2.3.4:8080/x\r\n\r\n";
        assert!(reply_looks_like_dpi_redirect(ip, "site.com"));
        assert!(!reply_looks_like_dpi_redirect(b"HTTP/1.1 200 OK\r\n\r\n", "a.com"));
    }
}
