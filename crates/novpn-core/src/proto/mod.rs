//! Application layer protocol recognition.

pub mod http;
pub mod quic;
pub mod tls;

use std::fmt;

/// Payload types. Names and order follow zapret2 so `--payload` lists are
/// compatible. Not every type is detected yet; unknown-but-valid names are
/// accepted in filters and simply never match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum L7Payload {
    Unknown = 1,
    Empty = 2,
    Ipv4 = 4,
    Ipv6 = 5,
    Icmp = 6,
    HttpReq = 7,
    HttpReply = 8,
    TlsClientHello = 9,
    TlsServerHello = 10,
    DtlsClientHello = 11,
    DtlsServerHello = 12,
    QuicInitial = 13,
}

/// zapret2 l7payload_name[] in index order (0 = all, 3 = known).
pub const PAYLOAD_NAMES: [&str; 32] = [
    "all",
    "unknown",
    "empty",
    "known",
    "ipv4",
    "ipv6",
    "icmp",
    "http_req",
    "http_reply",
    "tls_client_hello",
    "tls_server_hello",
    "dtls_client_hello",
    "dtls_server_hello",
    "quic_initial",
    "wireguard_initiation",
    "wireguard_response",
    "wireguard_cookie",
    "wireguard_keepalive",
    "wireguard_data",
    "dht",
    "discord_ip_discovery",
    "stun",
    "xmpp_stream",
    "xmpp_starttls",
    "xmpp_proceed",
    "xmpp_features",
    "dns_query",
    "dns_response",
    "mtproto_initial",
    "bt_handshake",
    "utp_bt_handshake",
    "",
];

impl L7Payload {
    pub fn name(self) -> &'static str {
        PAYLOAD_NAMES[self as usize]
    }
    pub fn index(self) -> u8 {
        self as u8
    }
    pub fn is_known(self) -> bool {
        !matches!(self, L7Payload::Unknown | L7Payload::Empty)
    }
}

impl fmt::Display for L7Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Flow protocols (zapret2 l7proto_name[]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum L7Proto {
    #[default]
    Unknown = 1,
    Http = 3,
    Tls = 4,
    Dtls = 5,
    Quic = 6,
}

pub const PROTO_NAMES: [&str; 16] =
    ["all", "unknown", "known", "http", "tls", "dtls", "quic", "wireguard", "dht", "discord", "stun", "xmpp", "dns", "mtproto", "bt", "utp_bt"];

impl L7Proto {
    pub fn name(self) -> &'static str {
        PROTO_NAMES[self as usize]
    }
    pub fn index(self) -> u8 {
        self as u8
    }
}

/// Detect the payload type of a single TCP segment / UDP datagram.
/// `partial_ok` allows TLS ClientHello split across segments.
pub fn detect_tcp(payload: &[u8]) -> L7Payload {
    if payload.is_empty() {
        L7Payload::Empty
    } else if tls::is_client_hello(payload, true) {
        L7Payload::TlsClientHello
    } else if tls::is_server_hello(payload, true) {
        L7Payload::TlsServerHello
    } else if http::is_http_request(payload) {
        L7Payload::HttpReq
    } else if http::is_http_reply(payload) {
        L7Payload::HttpReply
    } else {
        L7Payload::Unknown
    }
}

pub fn detect_udp(payload: &[u8]) -> L7Payload {
    if payload.is_empty() {
        L7Payload::Empty
    } else if quic::is_initial(payload) {
        L7Payload::QuicInitial
    } else {
        L7Payload::Unknown
    }
}

pub fn proto_of(p: L7Payload) -> Option<L7Proto> {
    match p {
        L7Payload::HttpReq | L7Payload::HttpReply => Some(L7Proto::Http),
        L7Payload::TlsClientHello | L7Payload::TlsServerHello => Some(L7Proto::Tls),
        L7Payload::DtlsClientHello | L7Payload::DtlsServerHello => Some(L7Proto::Dtls),
        L7Payload::QuicInitial => Some(L7Proto::Quic),
        _ => None,
    }
}

/// Hostname carried by a payload (TLS SNI / HTTP Host).
pub fn extract_host(p: L7Payload, payload: &[u8]) -> Option<String> {
    match p {
        L7Payload::TlsClientHello => tls::extract_host(payload, true),
        L7Payload::HttpReq => http::extract_host(payload),
        L7Payload::QuicInitial => quic::extract_host(payload),
        _ => None,
    }
    .filter(|h| !h.is_empty())
}

/// Find the N-level domain inside `dom` (zapret2 FindNLD). Returns (offset, len).
pub fn find_nld(dom: &[u8], level: usize) -> Option<(usize, usize)> {
    if level < 1 {
        return None;
    }
    let mut p2 = dom.len();
    for _ in 1..level {
        // move p2 to the previous '.'
        if p2 == 0 {
            return None;
        }
        p2 -= 1;
        while p2 > 0 && dom[p2] != b'.' {
            p2 -= 1;
        }
        if p2 == 0 {
            return None;
        }
    }
    if p2 == 0 {
        return None;
    }
    let mut p1 = p2 - 1;
    while p1 > 0 && dom[p1] != b'.' {
        p1 -= 1;
    }
    if dom[p1] == b'.' {
        p1 += 1;
    }
    Some((p1, p2 - p1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nld() {
        assert_eq!(find_nld(b"www.example.com", 2), Some((4, 7)));
        assert_eq!(find_nld(b"example.com", 2), Some((0, 7)));
        assert_eq!(find_nld(b"com", 2), None);
        assert_eq!(find_nld(b"a.b", 1), Some((2, 1)));
    }

    #[test]
    fn payload_names_align() {
        assert_eq!(L7Payload::TlsClientHello.name(), "tls_client_hello");
        assert_eq!(L7Payload::QuicInitial.name(), "quic_initial");
        assert_eq!(L7Payload::HttpReq.name(), "http_req");
        assert_eq!(L7Proto::Tls.name(), "tls");
    }
}
