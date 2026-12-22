//! TLS record / ClientHello parsing. Offsets follow zapret2 protocol.c so
//! that position markers resolve identically.

use crate::rng::Rng;

fn be16(d: &[u8], o: usize) -> usize {
    usize::from(u16::from_be_bytes([d[o], d[o + 1]]))
}
fn be24(d: &[u8], o: usize) -> usize {
    (usize::from(d[o]) << 16) | (usize::from(d[o + 1]) << 8) | usize::from(d[o + 2])
}
fn put16(d: &mut [u8], o: usize, v: usize) {
    d[o..o + 2].copy_from_slice(&(v as u16).to_be_bytes());
}
fn put24(d: &mut [u8], o: usize, v: usize) {
    d[o] = (v >> 16) as u8;
    d[o + 1] = (v >> 8) as u8;
    d[o + 2] = v as u8;
}

pub const HANDSHAKE_CLIENT_HELLO: u8 = 1;
pub const HANDSHAKE_SERVER_HELLO: u8 = 2;
pub const EXT_SNI: u16 = 0;
pub const EXT_PADDING: u16 = 21;

pub fn record_len(data: &[u8]) -> usize {
    be16(data, 3) + 5
}
pub fn handshake_len(hs: &[u8]) -> usize {
    be24(hs, 1) + 4
}

fn handshake_hello(hs: &[u8], ty: u8, partial: bool) -> bool {
    hs.len() >= 6
        && (ty != 0 && hs[0] == ty || ty == 0 && (hs[0] == 1 || hs[0] == 2))
        && hs[4] == 3
        && hs[5] <= 3
        && (partial || handshake_len(hs) <= hs.len())
}

/// TLS record carrying a Hello handshake of type `ty` (0 = client or server).
pub fn is_hello(data: &[u8], ty: u8, partial: bool) -> bool {
    data.len() >= 6
        && data[0] == 0x16
        && data[1] == 3
        && data[2] <= 3
        && (partial || record_len(data) <= data.len())
        && handshake_hello(&data[5..], ty, partial)
}
/// Put a bare handshake message (as QUIC carries it) into a TLS handshake record.
pub fn wrap_handshake(hs: &[u8]) -> Vec<u8> {
    let mut r = Vec::with_capacity(hs.len() + 5);
    r.extend_from_slice(&[0x16, 0x03, 0x01]);
    r.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    r.extend_from_slice(hs);
    r
}
pub fn is_client_hello(data: &[u8], partial: bool) -> bool {
    is_hello(data, HANDSHAKE_CLIENT_HELLO, partial)
}
pub fn is_server_hello(data: &[u8], partial: bool) -> bool {
    is_hello(data, HANDSHAKE_SERVER_HELLO, partial)
}
pub fn is_handshake_client_hello(hs: &[u8], partial: bool) -> bool {
    handshake_hello(hs, HANDSHAKE_CLIENT_HELLO, partial)
}

/// Offset of the 2-byte "extensions length" field inside a handshake message.
pub fn ext_len_offset_in_handshake(hs: &[u8]) -> Option<usize> {
    let mut l = 1 + 3 + 2 + 32;
    if hs.len() < l + 1 {
        return None;
    }
    l += usize::from(hs[l]) + 1;
    if hs.len() < l + 2 {
        return None;
    }
    if hs[0] == HANDSHAKE_CLIENT_HELLO {
        l += be16(hs, l);
    }
    l += 2;
    if hs.len() < l + 1 {
        return None;
    }
    if hs[0] == HANDSHAKE_CLIENT_HELLO {
        l += usize::from(hs[l]);
    }
    l += 1;
    if hs.len() < l + 2 {
        return None;
    }
    Some(l)
}

/// Offset of "extensions length" inside a full TLS record.
pub fn ext_len_offset(data: &[u8]) -> Option<usize> {
    if data.len() < 5 {
        return None;
    }
    ext_len_offset_in_handshake(&data[5..]).map(|o| o + 5)
}

/// Find extension `ty` in a handshake message. Returns (offset of ext data, ext data length).
pub fn find_ext_in_handshake(hs: &[u8], ty: u16, partial: bool) -> Option<(usize, usize)> {
    if !partial && handshake_len(hs) > hs.len() {
        return None;
    }
    let mut off = ext_len_offset_in_handshake(hs)?;
    let mut l = be16(hs, off);
    off += 2;
    let avail = hs.len() - off;
    if avail < l {
        if partial {
            l = avail;
        } else {
            return None;
        }
    }
    while l >= 4 {
        let etype = be16(hs, off) as u16;
        let elen = be16(hs, off + 2);
        off += 4;
        l -= 4;
        if l < elen {
            break;
        }
        if etype == ty {
            return Some((off, elen));
        }
        off += elen;
        l -= elen;
    }
    None
}

/// Find extension `ty` in a TLS record (client or server hello).
pub fn find_ext(data: &[u8], ty: u16, partial: bool) -> Option<(usize, usize)> {
    if !is_hello(data, 0, partial) {
        return None;
    }
    let len = record_len(data).min(data.len());
    find_ext_in_handshake(&data[5..len], ty, partial).map(|(o, l)| (o + 5, l))
}

/// Given SNI extension data at `ext` of `elen` bytes, return (host offset, host length).
pub fn sni_host(data: &[u8], ext: usize, elen: usize) -> Option<(usize, usize)> {
    if elen < 5 || data[ext + 2] != 0 {
        return None;
    }
    let nll = be16(data, ext);
    let slen = be16(data, ext + 3);
    if nll < slen + 3 || nll > elen - 2 {
        return None;
    }
    Some((ext + 5, slen))
}

/// Locate the host name inside a ClientHello record: (offset, length).
pub fn host_location(data: &[u8], partial: bool) -> Option<(usize, usize)> {
    let (ext, elen) = find_ext(data, EXT_SNI, partial)?;
    sni_host(data, ext, elen)
}

/// Same for a bare handshake (QUIC CRYPTO data has no record layer).
pub fn host_location_in_handshake(hs: &[u8], partial: bool) -> Option<(usize, usize)> {
    let (ext, elen) = find_ext_in_handshake(hs, EXT_SNI, partial)?;
    sni_host(hs, ext, elen)
}

fn lower_host(b: &[u8]) -> String {
    b.iter().map(|c| c.to_ascii_lowercase() as char).collect()
}

pub fn extract_host(data: &[u8], partial: bool) -> Option<String> {
    host_location(data, partial).map(|(o, l)| lower_host(&data[o..o + l]))
}

pub fn extract_host_from_handshake(hs: &[u8], partial: bool) -> Option<String> {
    host_location_in_handshake(hs, partial).map(|(o, l)| lower_host(&hs[o..o + l]))
}

/// Parsed `tls_mod` list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsMod {
    pub rnd: bool,
    pub rndsni: bool,
    pub dupsid: bool,
    pub padencap: bool,
    pub sni: Option<String>,
}

impl TlsMod {
    pub fn parse(s: &str) -> Result<TlsMod, String> {
        let mut m = TlsMod::default();
        for item in s.split(',').filter(|x| !x.is_empty()) {
            let (k, v) = item.split_once('=').map_or((item, None), |(a, b)| (a, Some(b)));
            match k {
                "rnd" => m.rnd = true,
                "rndsni" => m.rndsni = true,
                "dupsid" => m.dupsid = true,
                "padencap" => m.padencap = true,
                "none" => {}
                "sni" => match v {
                    Some(x) if !x.is_empty() && x.len() < 256 => m.sni = Some(x.to_string()),
                    _ => return Err(format!("tls_mod：'sni' 需要一个值：{item}")),
                },
                _ => return Err(format!("tls_mod：未知的修改项 '{k}'")),
            }
        }
        Ok(m)
    }
    pub fn is_empty(&self) -> bool {
        *self == TlsMod::default()
    }
}

const TLDS: [&[u8; 3]; 6] = [b"com", b"org", b"net", b"edu", b"gov", b"biz"];

/// Apply tls_mod to a fake ClientHello. `payload` is the real ClientHello
/// (reassembled) if available. Errors are fatal problems with the fake itself.
pub fn apply_mod(m: &TlsMod, fake: &[u8], payload: Option<&[u8]>, rng: &mut Rng) -> Result<Vec<u8>, &'static str> {
    let mut t = fake.to_vec();
    if !is_client_hello(&t, false) || t.len() < 44 || t.len() < 44 + usize::from(t[43]) {
        return Err("TLS 结构无效");
    }
    let mut extlen_off = 0;
    if m.rndsni || m.sni.is_some() || m.padencap {
        extlen_off = ext_len_offset(&t).ok_or("TLS 结构无效")?;
    }
    if m.rndsni || m.sni.is_some() {
        let (ext, elen) = find_ext(&t, EXT_SNI, false).ok_or("指定了 sni 修改，但该 TLS 没有 SNI")?;
        let (sni, mut slen) = sni_host(&t, ext, elen).ok_or("TLS 的 SNI 结构无效")?;
        if let Some(new) = &m.sni {
            let nb = new.as_bytes();
            let delta = nb.len() as isize - slen as isize;
            if delta != 0 {
                let tail = t[sni + slen..].to_vec();
                t.truncate(sni);
                t.extend_from_slice(nb);
                t.extend_from_slice(&tail);
                let adj = |v: usize| (v as isize + delta) as usize;
                let v = adj(be16(&t, 3));
                put16(&mut t, 3, v);
                let v = adj(be24(&t, 6));
                put24(&mut t, 6, v);
                let v = adj(be16(&t, extlen_off));
                put16(&mut t, extlen_off, v);
                let v = adj(be16(&t, ext - 2));
                put16(&mut t, ext - 2, v);
                let v = adj(be16(&t, ext));
                put16(&mut t, ext, v);
                let v = adj(be16(&t, sni - 2));
                put16(&mut t, sni - 2, v);
            } else {
                t[sni..sni + slen].copy_from_slice(nb);
            }
            slen = nb.len();
        }
        if m.rndsni {
            if slen == 0 {
                return Err("无法应用 rndsni：SNI 长度为 0");
            }
            t[sni] = rng.az();
            if slen >= 7 {
                for i in 1..slen - 4 {
                    t[sni + i] = rng.az09();
                }
                t[sni + slen - 4] = b'.';
                let tld = TLDS[rng.below(TLDS.len() as u32) as usize];
                t[sni + slen - 3..sni + slen].copy_from_slice(tld);
            } else {
                for i in 1..slen {
                    t[sni + i] = rng.az09();
                }
            }
        }
    }
    if m.rnd {
        rng.fill(&mut t[11..43]);
        let sl = usize::from(t[43]);
        rng.fill(&mut t[44..44 + sl]);
    }
    if let Some(p) = payload {
        if m.dupsid && is_client_hello(p, true) && p.len() >= 44 && t[43] == p[43] && p.len() >= 44 + usize::from(p[43]) {
            let sl = usize::from(t[43]);
            t[44..44 + sl].copy_from_slice(&p[44..44 + sl]);
        }
        if m.padencap {
            let padlen_off;
            if let Some((ext, elen)) = find_ext(&t, EXT_PADDING, false) {
                if ext + elen != t.len() {
                    return Err("padencap：padding 扩展不在末尾");
                }
                padlen_off = ext - 2;
            } else {
                t.extend_from_slice(&EXT_PADDING.to_be_bytes());
                padlen_off = t.len();
                t.extend_from_slice(&[0, 0]);
                let v = be16(&t, extlen_off) + 4;
                put16(&mut t, extlen_off, v);
                let v = be16(&t, 3) + 4;
                put16(&mut t, 3, v);
                let v = be24(&t, 6) + 4;
                put24(&mut t, 6, v);
            }
            let pl = p.len();
            let rec = be16(&t, 3) + pl;
            let hs = be24(&t, 6) + pl;
            let ext = be16(&t, extlen_off) + pl;
            let pad = be16(&t, padlen_off) + pl;
            if rec <= 0xffff && hs <= 0xff_ffff && ext <= 0xffff && pad <= 0xffff {
                put16(&mut t, 3, rec);
                put24(&mut t, 6, hs);
                put16(&mut t, extlen_off, ext);
                put16(&mut t, padlen_off, pad);
            }
        }
    }
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOGLE: &[u8] = include_bytes!("../../testdata/tls_clienthello_www_google_com.bin");
    const KYBER: &[u8] = include_bytes!("../../testdata/tls_clienthello_vk_com_kyber.bin");
    const FAKE: &[u8] = include_bytes!("../../blobs/fake_default_tls.bin");

    #[test]
    fn detects_client_hello() {
        assert!(is_client_hello(GOOGLE, false));
        assert!(is_client_hello(KYBER, false));
        assert!(is_client_hello(&KYBER[..600], true));
        assert!(!is_client_hello(&KYBER[..600], false));
        assert!(!is_server_hello(GOOGLE, true));
    }

    #[test]
    fn extracts_sni() {
        assert_eq!(extract_host(GOOGLE, false).as_deref(), Some("www.google.com"));
        assert_eq!(extract_host(KYBER, false).as_deref(), Some("vk.com"));
        assert_eq!(extract_host(FAKE, false).as_deref(), Some("www.microsoft.com"));
        // partial: SNI is near the beginning so still found in the first segment
        assert_eq!(extract_host(&KYBER[..400], true).as_deref(), Some("vk.com"));
    }

    #[test]
    fn tls_mod_sni_change_keeps_structure() {
        let mut rng = Rng::new(1);
        let m = TlsMod::parse("sni=example.org").unwrap();
        let t = apply_mod(&m, FAKE, None, &mut rng).unwrap();
        assert!(is_client_hello(&t, false));
        assert_eq!(record_len(&t), t.len());
        assert_eq!(extract_host(&t, false).as_deref(), Some("example.org"));
        assert_eq!(t.len(), FAKE.len() - "www.microsoft.com".len() + "example.org".len());
    }

    #[test]
    fn tls_mod_rnd_rndsni_dupsid() {
        let mut rng = Rng::new(7);
        let m = TlsMod::parse("rnd,rndsni,dupsid").unwrap();
        let t = apply_mod(&m, FAKE, Some(GOOGLE), &mut rng).unwrap();
        assert_eq!(t.len(), FAKE.len());
        let host = extract_host(&t, false).unwrap();
        assert_eq!(host.len(), "www.microsoft.com".len());
        assert_ne!(host, "www.microsoft.com");
        assert_eq!(&host.as_bytes()[host.len() - 4..host.len() - 3], b".");
        if FAKE[43] == GOOGLE[43] {
            let sl = usize::from(FAKE[43]);
            assert_eq!(&t[44..44 + sl], &GOOGLE[44..44 + sl]);
        }
    }

    #[test]
    fn tls_mod_padencap() {
        let mut rng = Rng::new(7);
        let m = TlsMod::parse("padencap").unwrap();
        let t = apply_mod(&m, FAKE, Some(GOOGLE), &mut rng).unwrap();
        assert_eq!(record_len(&t), t.len() + GOOGLE.len());
    }

    #[test]
    fn tls_mod_parse_errors() {
        assert!(TlsMod::parse("bogus").is_err());
        assert!(TlsMod::parse("sni=").is_err());
        assert!(TlsMod::parse("none").unwrap().is_empty());
    }
}
