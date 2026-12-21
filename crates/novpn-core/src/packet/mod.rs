//! IPv4 / IPv6 / TCP / UDP dissection and reconstruction.
//!
//! The model follows the zapret2 "dissect" idea: a packet is decomposed into
//! owned header structures plus payload, can be freely modified, and is then
//! reconstructed with lengths and checksums recalculated.

pub mod checksum;

use std::fmt;

pub const IPPROTO_HOPOPTS: u8 = 0;
pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_ROUTING: u8 = 43;
pub const IPPROTO_FRAGMENT: u8 = 44;
pub const IPPROTO_AH: u8 = 51;
pub const IPPROTO_ICMPV6: u8 = 58;
pub const IPPROTO_NONE: u8 = 59;
pub const IPPROTO_DSTOPTS: u8 = 60;

pub const TH_FIN: u8 = 0x01;
pub const TH_SYN: u8 = 0x02;
pub const TH_RST: u8 = 0x04;
pub const TH_PUSH: u8 = 0x08;
pub const TH_ACK: u8 = 0x10;
pub const TH_URG: u8 = 0x20;
pub const TH_ECE: u8 = 0x40;
pub const TH_CWR: u8 = 0x80;

pub const TCP_KIND_END: u8 = 0;
pub const TCP_KIND_NOOP: u8 = 1;
pub const TCP_KIND_MSS: u8 = 2;
pub const TCP_KIND_SCALE: u8 = 3;
pub const TCP_KIND_SACK_PERM: u8 = 4;
pub const TCP_KIND_TS: u8 = 8;
pub const TCP_KIND_MD5: u8 = 19;

pub const IP_MF: u16 = 0x2000;
pub const IP_DF: u16 = 0x4000;
pub const IP_OFFMASK: u16 = 0x1fff;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub &'static str);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Hdr {
    pub tos: u8,
    pub id: u16,
    /// Flags + fragment offset, host order (DF = 0x4000, MF = 0x2000).
    pub frag: u16,
    pub ttl: u8,
    pub proto: u8,
    pub src: [u8; 4],
    pub dst: [u8; 4],
    /// Raw IPv4 options (padded to 4 bytes on build).
    pub options: Vec<u8>,
}

impl Ipv4Hdr {
    pub fn is_fragment(&self) -> bool {
        self.frag & (IP_MF | IP_OFFMASK) != 0
    }
    pub fn options_len(&self) -> usize {
        (self.options.len() + 3) & !3
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6ExtHdr {
    /// Header type (protocol number of this header: 0, 43, 44, 51, 60 ...).
    pub kind: u8,
    /// Header data excluding the leading "next header" and "length" bytes.
    pub data: Vec<u8>,
}

impl Ipv6ExtHdr {
    /// Encoded size of this extension header.
    pub fn wire_len(&self) -> usize {
        if self.kind == IPPROTO_AH {
            (2 + self.data.len() + 3) & !3
        } else {
            (2 + self.data.len() + 7) & !7
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Hdr {
    /// Traffic class + flow label (lower 28 bits of the first word).
    pub flow: u32,
    pub hlim: u8,
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub exthdrs: Vec<Ipv6ExtHdr>,
    /// Next header value following the last extension header (L4 protocol).
    pub proto: u8,
}

impl Ipv6Hdr {
    pub fn exthdrs_len(&self) -> usize {
        self.exthdrs.iter().map(Ipv6ExtHdr::wire_len).sum()
    }
    pub fn is_fragment(&self) -> bool {
        self.exthdrs.iter().any(|e| e.kind == IPPROTO_FRAGMENT)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L3 {
    V4(Ipv4Hdr),
    V6(Ipv6Hdr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpOpt {
    pub kind: u8,
    pub data: Vec<u8>,
}

impl TcpOpt {
    pub fn wire_len(&self) -> usize {
        if self.kind == TCP_KIND_NOOP || self.kind == TCP_KIND_END { 1 } else { 2 + self.data.len() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpHdr {
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    /// The 4 reserved bits of byte 12 (includes the historic NS bit).
    pub x2: u8,
    pub win: u16,
    pub urp: u16,
    pub checksum: u16,
    pub options: Vec<TcpOpt>,
}

impl TcpHdr {
    pub fn options_len(&self) -> usize {
        (self.options.iter().map(TcpOpt::wire_len).sum::<usize>() + 3) & !3
    }
    pub fn find_option(&self, kind: u8) -> Option<usize> {
        self.options.iter().position(|o| o.kind == kind)
    }
    pub fn mss(&self) -> Option<u16> {
        self.find_option(TCP_KIND_MSS)
            .map(|i| &self.options[i].data)
            .filter(|d| d.len() == 2)
            .map(|d| u16::from_be_bytes([d[0], d[1]]))
    }
    pub fn scale(&self) -> Option<u8> {
        self.find_option(TCP_KIND_SCALE)
            .map(|i| &self.options[i].data)
            .filter(|d| d.len() == 1)
            .map(|d| d[0])
    }
    pub fn has(&self, f: u8) -> bool {
        self.flags & f == f
    }
    pub fn is_syn(&self) -> bool {
        self.flags & (TH_SYN | TH_ACK) == TH_SYN
    }
    pub fn is_synack(&self) -> bool {
        self.flags & (TH_SYN | TH_ACK) == (TH_SYN | TH_ACK)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpHdr {
    pub sport: u16,
    pub dport: u16,
    pub checksum: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L4 {
    Tcp(TcpHdr),
    Udp(UdpHdr),
    /// Unparsed transport (ICMP, fragments, unknown protocols). `payload` holds
    /// every byte after the IP header(s).
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub l3: L3,
    pub l4: L4,
    pub payload: Vec<u8>,
}

/// Options for reconstruction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BuildOpts {
    /// XOR the computed L4 checksum with this non-zero value (zapret2 "badsum").
    pub badsum_xor: Option<u16>,
    /// Keep the L4 checksum stored in the header instead of computing it.
    pub keepsum: bool,
}

fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}
fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn parse_tcp(b: &[u8]) -> Option<(TcpHdr, usize)> {
    if b.len() < 20 {
        return None;
    }
    let off = usize::from(b[12] >> 4) * 4;
    if off < 20 || off > b.len() {
        return None;
    }
    let mut options = Vec::new();
    let mut i = 20;
    while i < off {
        let kind = b[i];
        match kind {
            TCP_KIND_END => break,
            TCP_KIND_NOOP => {
                options.push(TcpOpt { kind, data: Vec::new() });
                i += 1;
            }
            _ => {
                if i + 1 >= off {
                    return None;
                }
                let l = usize::from(b[i + 1]);
                if l < 2 || i + l > off {
                    return None;
                }
                options.push(TcpOpt { kind, data: b[i + 2..i + l].to_vec() });
                i += l;
            }
        }
    }
    Some((
        TcpHdr {
            sport: be16(b, 0),
            dport: be16(b, 2),
            seq: be32(b, 4),
            ack: be32(b, 8),
            x2: b[12] & 0x0f,
            flags: b[13],
            win: be16(b, 14),
            checksum: be16(b, 16),
            urp: be16(b, 18),
            options,
        },
        off,
    ))
}

fn parse_l4(proto: u8, fragment: bool, b: &[u8]) -> (L4, Vec<u8>) {
    if !fragment {
        match proto {
            IPPROTO_TCP => {
                if let Some((h, off)) = parse_tcp(b) {
                    return (L4::Tcp(h), b[off..].to_vec());
                }
            }
            IPPROTO_UDP if b.len() >= 8 => {
                let ulen = usize::from(be16(b, 4));
                let end = if ulen >= 8 && ulen <= b.len() { ulen } else { b.len() };
                return (
                    L4::Udp(UdpHdr { sport: be16(b, 0), dport: be16(b, 2), checksum: be16(b, 6) }),
                    b[8..end].to_vec(),
                );
            }
            _ => {}
        }
    }
    (L4::Other, b.to_vec())
}

impl Packet {
    /// Parse a raw IP packet (no link layer).
    pub fn parse(buf: &[u8]) -> Result<Packet, Error> {
        if buf.is_empty() {
            return Err(Error("empty packet"));
        }
        match buf[0] >> 4 {
            4 => Self::parse_v4(buf),
            6 => Self::parse_v6(buf),
            _ => Err(Error("not an IP packet")),
        }
    }

    fn parse_v4(buf: &[u8]) -> Result<Packet, Error> {
        if buf.len() < 20 {
            return Err(Error("ipv4 header truncated"));
        }
        let ihl = usize::from(buf[0] & 0x0f) * 4;
        let total = usize::from(be16(buf, 2));
        if ihl < 20 || total < ihl || total > buf.len() {
            return Err(Error("ipv4 bad length"));
        }
        let h = Ipv4Hdr {
            tos: buf[1],
            id: be16(buf, 4),
            frag: be16(buf, 6),
            ttl: buf[8],
            proto: buf[9],
            src: buf[12..16].try_into().unwrap(),
            dst: buf[16..20].try_into().unwrap(),
            options: buf[20..ihl].to_vec(),
        };
        let (l4, payload) = parse_l4(h.proto, h.is_fragment(), &buf[ihl..total]);
        Ok(Packet { l3: L3::V4(h), l4, payload })
    }

    fn parse_v6(buf: &[u8]) -> Result<Packet, Error> {
        if buf.len() < 40 {
            return Err(Error("ipv6 header truncated"));
        }
        let plen = usize::from(be16(buf, 4));
        if plen == 0 || 40 + plen > buf.len() {
            return Err(Error("ipv6 bad length"));
        }
        let end = 40 + plen;
        let mut next = buf[6];
        let mut off = 40;
        let mut exthdrs = Vec::new();
        let mut fragment = false;
        while matches!(next, IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_DSTOPTS | IPPROTO_FRAGMENT | IPPROTO_AH) {
            if off + 8 > end {
                return Err(Error("ipv6 ext header truncated"));
            }
            let l = match next {
                IPPROTO_FRAGMENT => 8,
                IPPROTO_AH => (usize::from(buf[off + 1]) + 2) * 4,
                _ => (usize::from(buf[off + 1]) + 1) * 8,
            };
            if off + l > end {
                return Err(Error("ipv6 ext header truncated"));
            }
            if next == IPPROTO_FRAGMENT {
                fragment = true;
            }
            exthdrs.push(Ipv6ExtHdr { kind: next, data: buf[off + 2..off + l].to_vec() });
            next = buf[off];
            off += l;
        }
        let h = Ipv6Hdr {
            flow: be32(buf, 0) & 0x0fff_ffff,
            hlim: buf[7],
            src: buf[8..24].try_into().unwrap(),
            dst: buf[24..40].try_into().unwrap(),
            exthdrs,
            proto: next,
        };
        let (l4, payload) = parse_l4(h.proto, fragment, &buf[off..end]);
        Ok(Packet { l3: L3::V6(h), l4, payload })
    }

    pub fn tcp(&self) -> Option<&TcpHdr> {
        match &self.l4 {
            L4::Tcp(t) => Some(t),
            _ => None,
        }
    }
    pub fn tcp_mut(&mut self) -> Option<&mut TcpHdr> {
        match &mut self.l4 {
            L4::Tcp(t) => Some(t),
            _ => None,
        }
    }
    pub fn udp(&self) -> Option<&UdpHdr> {
        match &self.l4 {
            L4::Udp(u) => Some(u),
            _ => None,
        }
    }
    pub fn is_v6(&self) -> bool {
        matches!(self.l3, L3::V6(_))
    }
    pub fn ttl(&self) -> u8 {
        match &self.l3 {
            L3::V4(h) => h.ttl,
            L3::V6(h) => h.hlim,
        }
    }
    pub fn ports(&self) -> Option<(u16, u16)> {
        match &self.l4 {
            L4::Tcp(t) => Some((t.sport, t.dport)),
            L4::Udp(u) => Some((u.sport, u.dport)),
            L4::Other => None,
        }
    }
    /// L4 protocol number.
    pub fn proto(&self) -> u8 {
        match (&self.l4, &self.l3) {
            (L4::Tcp(_), _) => IPPROTO_TCP,
            (L4::Udp(_), _) => IPPROTO_UDP,
            (L4::Other, L3::V4(h)) => h.proto,
            (L4::Other, L3::V6(h)) => h.proto,
        }
    }
    /// Source and destination addresses as std IpAddr.
    pub fn addrs(&self) -> (std::net::IpAddr, std::net::IpAddr) {
        match &self.l3 {
            L3::V4(h) => (h.src.into(), h.dst.into()),
            L3::V6(h) => (h.src.into(), h.dst.into()),
        }
    }
    pub fn l3_len(&self) -> usize {
        match &self.l3 {
            L3::V4(h) => 20 + h.options_len(),
            L3::V6(h) => 40 + h.exthdrs_len(),
        }
    }
    pub fn l4_len(&self) -> usize {
        match &self.l4 {
            L4::Tcp(t) => 20 + t.options_len(),
            L4::Udp(_) => 8,
            L4::Other => 0,
        }
    }
    /// Length of IP options / IPv6 extension headers + TCP options.
    pub fn extra_len(&self) -> usize {
        let l3 = match &self.l3 {
            L3::V4(h) => h.options_len(),
            L3::V6(h) => h.exthdrs_len(),
        };
        let l4 = match &self.l4 {
            L4::Tcp(t) => t.options_len(),
            _ => 0,
        };
        l3 + l4
    }
    pub fn len(&self) -> usize {
        self.l3_len() + self.l4_len() + self.payload.len()
    }
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Serialise the transport header + payload with checksum computed.
    fn build_l4(&self, opts: &BuildOpts) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(self.l4_len() + self.payload.len());
        match &self.l4 {
            L4::Tcp(t) => {
                let ol = t.options_len();
                if ol > 40 {
                    return Err(Error("tcp options exceed 40 bytes"));
                }
                out.extend_from_slice(&t.sport.to_be_bytes());
                out.extend_from_slice(&t.dport.to_be_bytes());
                out.extend_from_slice(&t.seq.to_be_bytes());
                out.extend_from_slice(&t.ack.to_be_bytes());
                out.push(((((20 + ol) / 4) as u8) << 4) | (t.x2 & 0x0f));
                out.push(t.flags);
                out.extend_from_slice(&t.win.to_be_bytes());
                out.extend_from_slice(&[0, 0]);
                out.extend_from_slice(&t.urp.to_be_bytes());
                for o in &t.options {
                    out.push(o.kind);
                    if o.kind != TCP_KIND_NOOP && o.kind != TCP_KIND_END {
                        out.push((2 + o.data.len()) as u8);
                        out.extend_from_slice(&o.data);
                    }
                }
                out.resize(20 + ol, 0);
                out.extend_from_slice(&self.payload);
            }
            L4::Udp(u) => {
                let l = 8 + self.payload.len();
                if l > 0xffff {
                    return Err(Error("udp datagram too large"));
                }
                out.extend_from_slice(&u.sport.to_be_bytes());
                out.extend_from_slice(&u.dport.to_be_bytes());
                out.extend_from_slice(&(l as u16).to_be_bytes());
                out.extend_from_slice(&[0, 0]);
                out.extend_from_slice(&self.payload);
            }
            L4::Other => {
                out.extend_from_slice(&self.payload);
                return Ok(out);
            }
        }
        let (proto, csum_off) = match &self.l4 {
            L4::Tcp(_) => (IPPROTO_TCP, 16),
            _ => (IPPROTO_UDP, 6),
        };
        let mut sum = if opts.keepsum {
            match &self.l4 {
                L4::Tcp(t) => t.checksum,
                L4::Udp(u) => u.checksum,
                L4::Other => 0,
            }
        } else {
            let acc = match &self.l3 {
                L3::V4(h) => checksum::pseudo_v4(&h.src, &h.dst, proto, out.len()),
                L3::V6(h) => checksum::pseudo_v6(&h.src, &h.dst, proto, out.len()),
            };
            let mut s = checksum::finish(checksum::accumulate(&out, acc));
            if proto == IPPROTO_UDP && s == 0 {
                s = 0xffff;
            }
            s
        };
        if let Some(x) = opts.badsum_xor {
            sum ^= if x == 0 { 1 } else { x };
        }
        out[csum_off..csum_off + 2].copy_from_slice(&sum.to_be_bytes());
        Ok(out)
    }

    fn ipv4_header(h: &Ipv4Hdr, proto: u8, total: usize, frag: u16) -> Vec<u8> {
        let ihl = 20 + h.options_len();
        let mut out = Vec::with_capacity(ihl);
        out.push(0x40 | (ihl / 4) as u8);
        out.push(h.tos);
        out.extend_from_slice(&(total as u16).to_be_bytes());
        out.extend_from_slice(&h.id.to_be_bytes());
        out.extend_from_slice(&frag.to_be_bytes());
        out.push(h.ttl);
        out.push(proto);
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&h.src);
        out.extend_from_slice(&h.dst);
        out.extend_from_slice(&h.options);
        out.resize(ihl, 0);
        let c = checksum::checksum(&out);
        out[10..12].copy_from_slice(&c.to_be_bytes());
        out
    }

    fn ipv6_base(h: &Ipv6Hdr, first_next: u8, plen: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(40);
        out.extend_from_slice(&((6u32 << 28) | (h.flow & 0x0fff_ffff)).to_be_bytes());
        out.extend_from_slice(&(plen as u16).to_be_bytes());
        out.push(first_next);
        out.push(h.hlim);
        out.extend_from_slice(&h.src);
        out.extend_from_slice(&h.dst);
        out
    }

    fn push_exthdr(out: &mut Vec<u8>, e: &Ipv6ExtHdr, next: u8) {
        let wl = e.wire_len();
        let start = out.len();
        out.push(next);
        out.push(if e.kind == IPPROTO_AH { (wl / 4 - 2) as u8 } else if e.kind == IPPROTO_FRAGMENT { 0 } else { (wl / 8 - 1) as u8 });
        out.extend_from_slice(&e.data);
        out.resize(start + wl, 0);
    }

    /// Protocol written into the "next header" chain after the ext headers.
    fn l4_proto_v6(&self, h: &Ipv6Hdr) -> u8 {
        match self.l4 {
            L4::Tcp(_) => IPPROTO_TCP,
            L4::Udp(_) => IPPROTO_UDP,
            L4::Other => h.proto,
        }
    }

    /// Reconstruct the raw packet.
    pub fn build(&self, opts: &BuildOpts) -> Result<Vec<u8>, Error> {
        let l4 = self.build_l4(opts)?;
        match &self.l3 {
            L3::V4(h) => {
                let total = 20 + h.options_len() + l4.len();
                if total > 0xffff {
                    return Err(Error("ipv4 packet too large"));
                }
                let proto = match self.l4 {
                    L4::Tcp(_) => IPPROTO_TCP,
                    L4::Udp(_) => IPPROTO_UDP,
                    L4::Other => h.proto,
                };
                let mut out = Self::ipv4_header(h, proto, total, h.frag);
                out.extend_from_slice(&l4);
                Ok(out)
            }
            L3::V6(h) => {
                let plen = h.exthdrs_len() + l4.len();
                if plen > 0xffff {
                    return Err(Error("ipv6 packet too large"));
                }
                let last = self.l4_proto_v6(h);
                let first_next = h.exthdrs.first().map_or(last, |e| e.kind);
                let mut out = Self::ipv6_base(h, first_next, plen);
                for (i, e) in h.exthdrs.iter().enumerate() {
                    let next = h.exthdrs.get(i + 1).map_or(last, |n| n.kind);
                    Self::push_exthdr(&mut out, e, next);
                }
                out.extend_from_slice(&l4);
                Ok(out)
            }
        }
    }

    /// Build two IP fragments with the split at `pos` bytes of the
    /// fragmentable part (multiple of 8). This is the zapret2 `ipfrag2`
    /// fragmenter. `next2` overrides the IPv6 fragment header "next" of the
    /// second fragment. Returns `None` if the packet is too short.
    pub fn build_ipfrag2(&self, opts: &BuildOpts, pos: usize, ident: u32, next2: Option<u8>) -> Result<Option<[Vec<u8>; 2]>, Error> {
        if pos % 8 != 0 || pos == 0 {
            return Err(Error("ipfrag position must be a positive multiple of 8"));
        }
        let l4 = self.build_l4(opts)?;
        match &self.l3 {
            L3::V4(h) => {
                if pos >= l4.len() {
                    return Ok(None);
                }
                let proto = match self.l4 {
                    L4::Tcp(_) => IPPROTO_TCP,
                    L4::Udp(_) => IPPROTO_UDP,
                    L4::Other => h.proto,
                };
                let mut hh = h.clone();
                if hh.id == 0 {
                    hh.id = (ident as u16).max(1);
                }
                let l3 = 20 + h.options_len();
                let keep = h.frag & IP_DF;
                let mut f1 = Self::ipv4_header(&hh, proto, l3 + pos, keep | IP_MF);
                f1.extend_from_slice(&l4[..pos]);
                let mut f2 = Self::ipv4_header(&hh, proto, l3 + l4.len() - pos, keep | (pos / 8) as u16);
                f2.extend_from_slice(&l4[pos..]);
                Ok(Some([f1, f2]))
            }
            L3::V6(h) => {
                // unfragmentable part: up to the last hop-by-hop / routing / first destopts
                let first_dst = h.exthdrs.iter().position(|e| e.kind == IPPROTO_DSTOPTS);
                let mut split = 0;
                for (i, e) in h.exthdrs.iter().enumerate().rev() {
                    if e.kind == IPPROTO_HOPOPTS || e.kind == IPPROTO_ROUTING || (e.kind == IPPROTO_DSTOPTS && Some(i) == first_dst) {
                        split = i + 1;
                        break;
                    }
                }
                let last = self.l4_proto_v6(h);
                let unfrag = &h.exthdrs[..split];
                let fragable = &h.exthdrs[split..];
                let mut fpart = Vec::new();
                for (i, e) in fragable.iter().enumerate() {
                    let next = fragable.get(i + 1).map_or(last, |n| n.kind);
                    Self::push_exthdr(&mut fpart, e, next);
                }
                fpart.extend_from_slice(&l4);
                if pos >= fpart.len() {
                    return Ok(None);
                }
                let frag_next = fragable.first().map_or(last, |e| e.kind);
                let unfrag_len: usize = unfrag.iter().map(Ipv6ExtHdr::wire_len).sum();
                let make = |off: usize, more: bool, data: &[u8], next: u8| -> Vec<u8> {
                    let plen = unfrag_len + 8 + data.len();
                    let first_next = unfrag.first().map_or(IPPROTO_FRAGMENT, |e| e.kind);
                    let mut out = Self::ipv6_base(h, first_next, plen);
                    for (i, e) in unfrag.iter().enumerate() {
                        let n = unfrag.get(i + 1).map_or(IPPROTO_FRAGMENT, |x| x.kind);
                        Self::push_exthdr(&mut out, e, n);
                    }
                    out.push(next);
                    out.push(0);
                    let fo = ((off as u16) & 0xfff8) | u16::from(more);
                    out.extend_from_slice(&fo.to_be_bytes());
                    out.extend_from_slice(&ident.to_be_bytes());
                    out.extend_from_slice(data);
                    out
                };
                let f1 = make(0, true, &fpart[..pos], frag_next);
                let f2 = make(pos, false, &fpart[pos..], next2.unwrap_or(frag_next));
                Ok(Some([f1, f2]))
            }
        }
    }

    /// Recompute checksums of an already serialised packet in place
    /// (used when a parsed packet is re-emitted unchanged).
    pub fn rebuild_raw(buf: &[u8]) -> Result<Vec<u8>, Error> {
        Packet::parse(buf)?.build(&BuildOpts::default())
    }
}

/// Swap source/destination addresses and ports, plus seq/ack (zapret2 dis_reverse).
pub fn reverse(p: &mut Packet) {
    match &mut p.l3 {
        L3::V4(h) => std::mem::swap(&mut h.src, &mut h.dst),
        L3::V6(h) => std::mem::swap(&mut h.src, &mut h.dst),
    }
    match &mut p.l4 {
        L4::Tcp(t) => {
            std::mem::swap(&mut t.sport, &mut t.dport);
            std::mem::swap(&mut t.seq, &mut t.ack);
        }
        L4::Udp(u) => std::mem::swap(&mut u.sport, &mut u.dport),
        L4::Other => {}
    }
}

/// Verify L4 checksum of a raw packet (test helper and diagnostics).
pub fn l4_checksum_ok(buf: &[u8]) -> bool {
    let Ok(p) = Packet::parse(buf) else { return false };
    let Ok(rebuilt) = p.build(&BuildOpts::default()) else { return false };
    let off = p.l3_len();
    match p.l4 {
        L4::Tcp(_) => buf.get(off + 16..off + 18) == rebuilt.get(off + 16..off + 18),
        L4::Udp(_) => buf.get(off + 6..off + 8) == rebuilt.get(off + 6..off + 8),
        L4::Other => true,
    }
}

#[cfg(test)]
pub(crate) mod testpkt {
    use super::*;

    pub fn tcp4(payload: &[u8], flags: u8, seq: u32, ack: u32) -> Packet {
        Packet {
            l3: L3::V4(Ipv4Hdr {
                tos: 0,
                id: 0x1234,
                frag: IP_DF,
                ttl: 128,
                proto: IPPROTO_TCP,
                src: [192, 168, 1, 10],
                dst: [93, 184, 216, 34],
                options: vec![],
            }),
            l4: L4::Tcp(TcpHdr {
                sport: 50000,
                dport: 443,
                seq,
                ack,
                flags,
                x2: 0,
                win: 64240,
                urp: 0,
                checksum: 0,
                options: vec![],
            }),
            payload: payload.to_vec(),
        }
    }

    pub fn tcp6(payload: &[u8], flags: u8, seq: u32, ack: u32) -> Packet {
        let mut p = tcp4(payload, flags, seq, ack);
        let mut src = [0u8; 16];
        src[0] = 0x20;
        src[1] = 0x01;
        src[15] = 1;
        let mut dst = [0u8; 16];
        dst[0] = 0x2a;
        dst[1] = 0x00;
        dst[15] = 2;
        p.l3 = L3::V6(Ipv6Hdr { flow: 0x12345, hlim: 64, src, dst, exthdrs: vec![], proto: IPPROTO_TCP });
        p
    }

    pub fn udp4(payload: &[u8]) -> Packet {
        let mut p = tcp4(payload, 0, 0, 0);
        if let L3::V4(h) = &mut p.l3 {
            h.proto = IPPROTO_UDP;
        }
        p.l4 = L4::Udp(UdpHdr { sport: 50001, dport: 443, checksum: 0 });
        p
    }
}

#[cfg(test)]
mod tests {
    use super::testpkt::*;
    use super::*;

    #[test]
    fn v4_tcp_roundtrip() {
        let mut p = tcp4(b"hello", TH_ACK | TH_PUSH, 1000, 2000);
        p.tcp_mut().unwrap().options = vec![
            TcpOpt { kind: TCP_KIND_NOOP, data: vec![] },
            TcpOpt { kind: TCP_KIND_NOOP, data: vec![] },
            TcpOpt { kind: TCP_KIND_TS, data: vec![1, 2, 3, 4, 5, 6, 7, 8] },
        ];
        let raw = p.build(&BuildOpts::default()).unwrap();
        assert_eq!(raw.len(), 20 + 32 + 5);
        assert!(l4_checksum_ok(&raw));
        assert_eq!(checksum::checksum(&raw[..20]), 0);
        let mut q = Packet::parse(&raw).unwrap();
        // parsed checksum is the computed one; clear it to compare structurally
        q.tcp_mut().unwrap().checksum = 0;
        assert_eq!(p, q);
        assert_eq!(Packet::rebuild_raw(&raw).unwrap(), raw);
    }

    #[test]
    fn v6_with_ext_roundtrip() {
        let mut p = tcp6(b"abc", TH_ACK, 5, 6);
        if let L3::V6(h) = &mut p.l3 {
            h.exthdrs.push(Ipv6ExtHdr { kind: IPPROTO_HOPOPTS, data: vec![0; 6] });
            h.exthdrs.push(Ipv6ExtHdr { kind: IPPROTO_DSTOPTS, data: vec![0; 6] });
        }
        let raw = p.build(&BuildOpts::default()).unwrap();
        assert_eq!(raw[6], IPPROTO_HOPOPTS);
        assert_eq!(raw[40], IPPROTO_DSTOPTS);
        assert_eq!(raw[48], IPPROTO_TCP);
        assert!(l4_checksum_ok(&raw));
        let q = Packet::parse(&raw).unwrap();
        assert_eq!(q.payload, b"abc");
        assert_eq!(q.tcp().unwrap().seq, 5);
    }

    #[test]
    fn badsum_breaks_checksum() {
        let p = tcp4(b"x", TH_ACK, 1, 1);
        let raw = p.build(&BuildOpts { badsum_xor: Some(0x55), keepsum: false }).unwrap();
        assert!(!l4_checksum_ok(&raw));
    }

    #[test]
    fn udp_roundtrip() {
        let p = udp4(b"quic!");
        let raw = p.build(&BuildOpts::default()).unwrap();
        assert!(l4_checksum_ok(&raw));
        assert_eq!(Packet::parse(&raw).unwrap().payload, b"quic!");
    }

    #[test]
    fn ipv4_fragment_is_not_parsed_as_tcp() {
        let p = tcp4(&[7u8; 100], TH_ACK, 1, 1);
        let [f1, f2] = p.build_ipfrag2(&BuildOpts::default(), 32, 99, None).unwrap().unwrap();
        let a = Packet::parse(&f1).unwrap();
        let b = Packet::parse(&f2).unwrap();
        assert!(matches!(a.l4, L4::Other));
        assert!(matches!(b.l4, L4::Other));
        assert_eq!(a.payload.len(), 32);
        assert_eq!(b.payload.len(), 20 + 100 - 32);
        if let L3::V4(h) = &b.l3 {
            assert_eq!(h.frag & IP_OFFMASK, 4);
            assert_eq!(h.frag & IP_MF, 0);
        }
        // reassemble and compare to unfragmented L4 bytes
        let whole = p.build(&BuildOpts::default()).unwrap();
        let mut l4 = a.payload.clone();
        l4.extend_from_slice(&b.payload);
        assert_eq!(&whole[20..], &l4[..]);
    }

    #[test]
    fn ipv6_fragment() {
        let p = tcp6(&[1u8; 64], TH_ACK, 1, 1);
        let [f1, f2] = p.build_ipfrag2(&BuildOpts::default(), 24, 0xabcdef, Some(255)).unwrap().unwrap();
        assert_eq!(f1[6], IPPROTO_FRAGMENT);
        assert_eq!(f1[40], IPPROTO_TCP);
        assert_eq!(f2[40], 255);
        assert_eq!(u16::from_be_bytes([f2[42], f2[43]]), 24);
        assert_eq!(f1.len(), 40 + 8 + 24);
        assert_eq!(f2.len(), 40 + 8 + 20 + 64 - 24);
    }

    #[test]
    fn reject_garbage() {
        assert!(Packet::parse(&[0x45, 0, 0]).is_err());
        assert!(Packet::parse(&[0x10; 40]).is_err());
    }
}
