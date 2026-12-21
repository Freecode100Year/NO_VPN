//! QUIC long header / Initial packet recognition (zapret2 IsQUICInitial port).
//!
//! Decryption of the Initial (to read the SNI) is planned for phase 3; until
//! then the hostname of QUIC flows is unknown and hostlist profiles do not
//! match them.

pub const MAX_CID_LEN: u8 = 20;

fn varint_size(b: u8) -> usize {
    1 << (b >> 6)
}

/// Decode a QUIC varint; returns (value, size).
pub fn varint(d: &[u8]) -> Option<(u64, usize)> {
    let first = *d.first()?;
    let n = varint_size(first);
    if d.len() < n {
        return None;
    }
    let mut v = u64::from(first & 0x3f);
    for b in &d[1..n] {
        v = (v << 8) | u64::from(*b);
    }
    Some((v, n))
}

pub fn is_v2(ver: u32) -> bool {
    ver == 0x709A_50C4 || ver == 0x6b33_43cf
}

pub fn draft_version(ver: u32) -> u8 {
    if ver >> 8 == 0x00ff_0000 {
        return ver as u8;
    }
    match ver {
        0xfaceb001 => 22,
        0xfaceb002 | 0xfaceb00e => 27,
        0x5130_3530 | 0x5430_3530 | 0x5430_3531 => 27,
        0x0000_0001 => 34,
        _ if ver & 0x0F0F_0F0F == 0x0a0a_0a0a => 29,
        _ if is_v2(ver) => 100,
        _ => 0,
    }
}

pub fn version(d: &[u8]) -> u32 {
    if d.len() >= 9 && d[0] & 0x80 != 0 { u32::from_be_bytes([d[1], d[2], d[3], d[4]]) } else { 0 }
}

/// Destination connection id of a long header packet.
pub fn dcid(d: &[u8]) -> Option<&[u8]> {
    if d.len() < 9 || d[0] & 0x80 == 0 {
        return None;
    }
    let l = usize::from(d[5]);
    if l == 0 || l > usize::from(MAX_CID_LEN) || 6 + l > d.len() {
        return None;
    }
    Some(&d[6..6 + l])
}

pub fn is_initial(d: &[u8]) -> bool {
    let len = d.len();
    if len < 128 {
        return false;
    }
    let ver = version(d);
    if draft_version(ver) < 11 {
        return false;
    }
    if d[0] & 0xF0 != if is_v2(ver) { 0xD0 } else { 0xC0 } {
        return false;
    }
    let mut off = 5usize;
    if d[off] > MAX_CID_LEN {
        return false;
    }
    off += 1 + usize::from(d[off]);
    if off >= len || d[off] > MAX_CID_LEN {
        return false;
    }
    off += 1 + usize::from(d[off]);
    if off >= len {
        return false;
    }
    let Some((tlen, n)) = varint(&d[off..]) else { return false };
    off += n;
    let Some(o) = off.checked_add(tlen as usize) else { return false };
    off = o;
    if off >= len {
        return false;
    }
    let Some((plen, n)) = varint(&d[off..]) else { return false };
    off += n;
    off.checked_add(plen as usize).is_some_and(|e| e <= len)
}

#[cfg(test)]
mod tests {
    use super::*;
    const INIT: &[u8] = include_bytes!("../../testdata/quic_initial_www_google_com.bin");

    #[test]
    fn recognizes_initial() {
        assert!(is_initial(INIT));
        assert!(dcid(INIT).is_some());
        assert!(!is_initial(&INIT[..100]));
        let mut short = INIT.to_vec();
        short[0] &= 0x7f;
        assert!(!is_initial(&short));
    }

    #[test]
    fn varints() {
        assert_eq!(varint(&[0x25]), Some((0x25, 1)));
        assert_eq!(varint(&[0x7b, 0xbd]), Some((15293, 2)));
        assert_eq!(varint(&[0x9d, 0x7f, 0x3e, 0x7d]), Some((494878333, 4)));
        assert_eq!(varint(&[0x40]), None);
    }
}
