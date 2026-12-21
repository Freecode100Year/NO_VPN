//! Profile and instance filters: ports, payload types, ranges, hostlists, ipsets.

pub mod hostlist;
pub mod ipset;
pub mod range;

use crate::proto::{L7Payload, L7Proto, PAYLOAD_NAMES, PROTO_NAMES};

/// One port filter item: `[~]from[-to]` or `*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortItem {
    pub from: u16,
    pub to: u16,
    pub neg: bool,
}

impl PortItem {
    pub fn parse(s: &str) -> Result<PortItem, String> {
        if s == "*" {
            return Ok(PortItem { from: 1, to: 0xffff, neg: false });
        }
        let (neg, body) = s.strip_prefix('~').map_or((false, s), |b| (true, b));
        let bad = || format!("bad port filter '{s}'");
        let (from, to) = match body.split_once('-') {
            Some((a, b)) => (a.parse::<u16>().map_err(|_| bad())?, b.parse::<u16>().map_err(|_| bad())?),
            None => {
                let v = body.parse::<u16>().map_err(|_| bad())?;
                (v, v)
            }
        };
        if from > to {
            return Err(bad());
        }
        // zapret2: port 0 means "deny all"
        let neg = neg || (from == 0 && to == 0);
        Ok(PortItem { from, to, neg })
    }

    pub fn matches(&self, port: u16) -> bool {
        port != 0 && (((self.from == 0 && self.to == 0) || (port >= self.from && port <= self.to)) ^ self.neg)
    }
}

/// OR-combined list of port items. Empty list = match everything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PortFilter {
    pub items: Vec<PortItem>,
}

impl PortFilter {
    pub fn parse_add(&mut self, s: &str) -> Result<(), String> {
        for it in s.split(',') {
            self.items.push(PortItem::parse(it)?);
        }
        Ok(())
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    pub fn matches(&self, port: u16) -> bool {
        self.items.is_empty() || self.items.iter().any(|i| i.matches(port))
    }
    /// zapret2 port_filters_deny_if_empty: an empty list becomes "deny all".
    pub fn deny_if_empty(&mut self) {
        if self.items.is_empty() {
            self.items.push(PortItem { from: 0, to: 0, neg: true });
        }
    }
}

/// Bit set over payload type indexes (bit 0 = all, bit 3 = known).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadSet {
    bits: u64,
    neg: bool,
}

impl PayloadSet {
    pub const ALL: PayloadSet = PayloadSet { bits: 1, neg: false };
    pub const KNOWN: PayloadSet = PayloadSet { bits: 1 << 3, neg: false };

    /// Parse `type1,type2`, `all`, `known`, with optional leading `~` (negation).
    pub fn parse(s: &str) -> Result<PayloadSet, String> {
        let (neg, body) = s.strip_prefix('~').map_or((false, s), |b| (true, b));
        let mut bits = 0u64;
        for name in body.split(',').filter(|x| !x.is_empty()) {
            let idx = PAYLOAD_NAMES.iter().position(|n| !n.is_empty() && *n == name).ok_or_else(|| format!("unknown payload type '{name}'"))?;
            bits |= 1 << idx;
        }
        if bits == 0 {
            return Err(format!("empty payload list '{s}'"));
        }
        Ok(PayloadSet { bits, neg })
    }

    /// Lenient variant used by `forced_cutoff` (unknown names never match).
    pub fn parse_lenient(s: &str) -> PayloadSet {
        let (neg, body) = s.strip_prefix('~').map_or((false, s), |b| (true, b));
        let mut bits = 0u64;
        for name in body.split(',') {
            if let Some(idx) = PAYLOAD_NAMES.iter().position(|n| !n.is_empty() && *n == name) {
                bits |= 1 << idx;
            }
        }
        PayloadSet { bits, neg }
    }

    pub fn matches(&self, p: L7Payload) -> bool {
        let m = self.bits & 1 != 0 || self.bits & (1 << p.index()) != 0 || (self.bits & (1 << 3) != 0 && p.is_known());
        m != self.neg
    }
}

/// `--filter-l7` protocol list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtoSet {
    bits: u32,
}

impl ProtoSet {
    pub const ALL: ProtoSet = ProtoSet { bits: 1 };

    pub fn parse(s: &str) -> Result<ProtoSet, String> {
        let mut bits = 0u32;
        for name in s.split(',').filter(|x| !x.is_empty()) {
            let idx = PROTO_NAMES.iter().position(|n| *n == name).ok_or_else(|| format!("unknown l7 protocol '{name}'"))?;
            bits |= 1 << idx;
        }
        if bits == 0 {
            return Err(format!("empty protocol list '{s}'"));
        }
        Ok(ProtoSet { bits })
    }

    pub fn is_all(&self) -> bool {
        self.bits & 1 != 0
    }

    pub fn matches(&self, p: L7Proto) -> bool {
        self.bits & 1 != 0 || self.bits & (1 << p.index()) != 0 || (self.bits & (1 << 2) != 0 && p != L7Proto::Unknown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports() {
        let mut f = PortFilter::default();
        assert!(f.matches(1));
        f.parse_add("80,443,1000-2000").unwrap();
        assert!(f.matches(443) && f.matches(1500) && !f.matches(8080));
        let mut n = PortFilter::default();
        n.parse_add("~443").unwrap();
        assert!(n.matches(80) && !n.matches(443));
        let mut d = PortFilter::default();
        d.deny_if_empty();
        assert!(!d.matches(80));
        assert!(PortItem::parse("2000-1000").is_err());
        assert!(PortItem::parse("70000").is_err());
        assert!(PortItem::parse("*").unwrap().matches(65535));
        assert!(!PortItem::parse("0").unwrap().matches(80));
    }

    #[test]
    fn payloads() {
        let s = PayloadSet::parse("tls_client_hello,http_req").unwrap();
        assert!(s.matches(L7Payload::HttpReq));
        assert!(!s.matches(L7Payload::Unknown));
        assert!(PayloadSet::KNOWN.matches(L7Payload::QuicInitial));
        assert!(!PayloadSet::KNOWN.matches(L7Payload::Empty));
        assert!(PayloadSet::ALL.matches(L7Payload::Empty));
        let n = PayloadSet::parse("~tls_client_hello").unwrap();
        assert!(!n.matches(L7Payload::TlsClientHello) && n.matches(L7Payload::Unknown));
        assert!(PayloadSet::parse("wireguard_initiation").is_ok());
        assert!(PayloadSet::parse("nope").is_err());
        assert!(!PayloadSet::parse_lenient("no").matches(L7Payload::HttpReq));
    }

    #[test]
    fn protos() {
        let p = ProtoSet::parse("tls,quic").unwrap();
        assert!(p.matches(L7Proto::Tls) && !p.matches(L7Proto::Http) && !p.matches(L7Proto::Unknown));
        assert!(ProtoSet::parse("known").unwrap().matches(L7Proto::Http));
    }
}
