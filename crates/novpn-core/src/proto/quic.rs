//! QUIC long header / Initial packet recognition (zapret2 IsQUICInitial port)
//! and Initial decryption (RFC 9001 section 5, RFC 9369 for v2) to read the
//! TLS ClientHello carried in CRYPTO frames.

use std::collections::BTreeMap;

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{Aead, Payload};
use hkdf::Hkdf;
use sha2::Sha256;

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

const SALT_V1: [u8; 20] = [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a];
const SALT_V2: [u8; 20] = [0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9];
const SALT_D29: [u8; 20] = [0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99];
const SALT_D23: [u8; 20] = [0xc3, 0xee, 0xf7, 0x12, 0xc7, 0x2e, 0xbb, 0x5a, 0x11, 0xa7, 0xd2, 0x43, 0x2b, 0xb4, 0x63, 0x65, 0xbe, 0xf9, 0xf5, 0x02];

/// Client Initial packet protection keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialKeys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

fn expand_label(prk: &Hkdf<Sha256>, label: &str, out: &mut [u8]) -> Option<()> {
    let full = format!("tls13 {label}");
    let mut info = Vec::with_capacity(4 + full.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(0);
    prk.expand(&info, out).ok()
}

/// Derive the client Initial keys for a QUIC version and destination connection id.
pub fn client_initial_keys(ver: u32, dcid: &[u8]) -> Option<InitialKeys> {
    let v2 = is_v2(ver);
    let salt: &[u8] = if v2 {
        &SALT_V2
    } else {
        match draft_version(ver) {
            34 => &SALT_V1,
            29..=33 => &SALT_D29,
            23..=28 => &SALT_D23,
            _ => return None,
        }
    };
    let (_, initial) = Hkdf::<Sha256>::extract(Some(salt), dcid);
    let mut cis = [0u8; 32];
    expand_label(&initial, "client in", &mut cis)?;
    let client = Hkdf::<Sha256>::from_prk(&cis).ok()?;
    let (lk, li, lh) = if v2 { ("quicv2 key", "quicv2 iv", "quicv2 hp") } else { ("quic key", "quic iv", "quic hp") };
    let mut k = InitialKeys { key: [0; 16], iv: [0; 12], hp: [0; 16] };
    expand_label(&client, lk, &mut k.key)?;
    expand_label(&client, li, &mut k.iv)?;
    expand_label(&client, lh, &mut k.hp)?;
    Some(k)
}

/// Decrypt the Initial packet at the start of `d`.
/// Returns (plaintext frames, total length of this packet within the datagram).
pub fn decrypt_initial(d: &[u8]) -> Option<(Vec<u8>, usize)> {
    if d.len() < 7 || d[0] & 0x80 == 0 {
        return None;
    }
    let ver = version(d);
    let ty = (d[0] >> 4) & 3;
    if ty != if is_v2(ver) { 1 } else { 0 } {
        return None;
    }
    let dcid = dcid(d)?;
    let mut off = 6 + dcid.len();
    let scid_len = usize::from(*d.get(off)?);
    if scid_len > usize::from(MAX_CID_LEN) {
        return None;
    }
    off += 1 + scid_len;
    let (tlen, n) = varint(d.get(off..)?)?;
    off = off.checked_add(n)?.checked_add(usize::try_from(tlen).ok()?)?;
    let (plen, n) = varint(d.get(off..)?)?;
    off += n;
    let pn_off = off;
    let end = pn_off.checked_add(usize::try_from(plen).ok()?)?;
    if end > d.len() || pn_off + 4 + 16 > end {
        return None;
    }
    let keys = client_initial_keys(ver, dcid)?;
    let hp = Aes128::new_from_slice(&keys.hp).ok()?;
    let mut mask = aes::Block::default();
    mask.copy_from_slice(&d[pn_off + 4..pn_off + 20]);
    hp.encrypt_block(&mut mask);
    let mut header = d[..pn_off + 4].to_vec();
    header[0] ^= mask[0] & 0x0f;
    let pn_len = usize::from(header[0] & 3) + 1;
    header.truncate(pn_off + pn_len);
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        header[pn_off + i] ^= mask[1 + i];
        pn = (pn << 8) | u64::from(header[pn_off + i]);
    }
    let mut nonce = keys.iv;
    for (i, b) in pn.to_be_bytes().iter().enumerate() {
        nonce[4 + i] ^= b;
    }
    let aead = Aes128Gcm::new_from_slice(&keys.key).ok()?;
    let plain = aead.decrypt(&nonce.into(), Payload { msg: &d[pn_off + pn_len..end], aad: &header }).ok()?;
    Some((plain, end))
}

/// CRYPTO frames (offset, data) of decrypted Initial payload.
pub fn crypto_frames(p: &[u8]) -> Vec<(u64, &[u8])> {
    let mut out = Vec::new();
    let mut o = 0usize;
    let v = |o: &mut usize| -> Option<u64> {
        let (x, n) = varint(p.get(*o..)?)?;
        *o += n;
        Some(x)
    };
    while o < p.len() {
        let Some(ty) = v(&mut o) else { break };
        match ty {
            0x00 | 0x01 => {}
            0x02 | 0x03 => {
                let (Some(_), Some(_), Some(cnt), Some(_)) = (v(&mut o), v(&mut o), v(&mut o), v(&mut o)) else { break };
                let mut ok = true;
                for _ in 0..cnt.min(256) * 2 {
                    ok &= v(&mut o).is_some();
                }
                if ty == 0x03 {
                    for _ in 0..3 {
                        ok &= v(&mut o).is_some();
                    }
                }
                if !ok {
                    break;
                }
            }
            0x06 => {
                let (Some(off), Some(len)) = (v(&mut o), v(&mut o)) else { break };
                let Some(e) = usize::try_from(len).ok().and_then(|l| o.checked_add(l)).filter(|&e| e <= p.len()) else { break };
                out.push((off, &p[o..e]));
                o = e;
            }
            0x1c | 0x1d => {
                let Some(_) = v(&mut o) else { break };
                if ty == 0x1c && v(&mut o).is_none() {
                    break;
                }
                let Some(l) = v(&mut o) else { break };
                o = o.saturating_add(l as usize);
            }
            _ => break,
        }
    }
    out
}

/// Reassembles the client CRYPTO stream of Initial packets (possibly spread
/// over several datagrams and out of order, as Chrome does).
#[derive(Debug, Clone, Default)]
pub struct CryptoAsm {
    chunks: BTreeMap<u64, Vec<u8>>,
}

impl CryptoAsm {
    /// Add all Initial packets of a datagram. Returns false if nothing could be decrypted.
    pub fn add_datagram(&mut self, d: &[u8]) -> bool {
        let mut any = false;
        let mut rest = d;
        while !rest.is_empty() {
            let Some((plain, used)) = decrypt_initial(rest) else { break };
            any = true;
            for (off, data) in crypto_frames(&plain) {
                if off < 65536 && !data.is_empty() {
                    let e = self.chunks.entry(off).or_default();
                    if data.len() > e.len() {
                        *e = data.to_vec();
                    }
                }
            }
            rest = &rest[used..];
        }
        any
    }

    /// Contiguous stream bytes from offset 0.
    pub fn contiguous(&self) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        for (&off, data) in &self.chunks {
            let off = off as usize;
            if off > out.len() {
                break;
            }
            let skip = out.len() - off;
            if skip < data.len() {
                out.extend_from_slice(&data[skip..]);
            }
        }
        out
    }

    /// The complete ClientHello handshake message, if available.
    pub fn client_hello(&self) -> Option<Vec<u8>> {
        let c = self.contiguous();
        if c.len() < 4 || c[0] != 0x01 {
            return None;
        }
        let need = 4 + (usize::from(c[1]) << 16 | usize::from(c[2]) << 8 | usize::from(c[3]));
        (c.len() >= need).then(|| c[..need].to_vec())
    }

    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }
}

/// Hostname (SNI) from a single Initial datagram, if its ClientHello is complete.
pub fn extract_host(d: &[u8]) -> Option<String> {
    let mut a = CryptoAsm::default();
    a.add_datagram(d);
    crate::proto::tls::extract_host_from_handshake(&a.client_hello()?, false)
}

/// Build a protected client Initial (QUIC v1) carrying `frames`, padded to 1200 bytes. Test helper.
#[cfg(test)]
pub(crate) fn encrypt_initial(dcid: &[u8], pn: u8, frames: &[u8]) -> Vec<u8> {
    let k = client_initial_keys(1, dcid).unwrap();
    let mut plain = frames.to_vec();
    let mut hdr = vec![0xc0u8, 0, 0, 0, 1, dcid.len() as u8];
    hdr.extend_from_slice(dcid);
    hdr.extend_from_slice(&[0, 0]); // scid len, token len
    let fixed = hdr.len() + 2 + 1 + 16;
    if fixed + plain.len() < 1200 {
        plain.resize(1200 - fixed, 0);
    }
    let len = 1 + plain.len() + 16;
    hdr.extend_from_slice(&((len as u16) | 0x4000).to_be_bytes());
    let pn_off = hdr.len();
    hdr.push(pn);
    let mut nonce = k.iv;
    nonce[11] ^= pn;
    let aead = Aes128Gcm::new_from_slice(&k.key).unwrap();
    let ct = aead.encrypt(&nonce.into(), Payload { msg: &plain, aad: &hdr }).unwrap();
    let mut pkt = hdr;
    pkt.extend_from_slice(&ct);
    let hp = Aes128::new_from_slice(&k.hp).unwrap();
    let mut mask = aes::Block::default();
    mask.copy_from_slice(&pkt[pn_off + 4..pn_off + 20]);
    hp.encrypt_block(&mut mask);
    pkt[0] ^= mask[0] & 0x0f;
    pkt[pn_off] ^= mask[1];
    pkt
}

/// CRYPTO frame bytes. Test helper.
#[cfg(test)]
pub(crate) fn crypto_frame(off: u64, data: &[u8]) -> Vec<u8> {
    let v = |x: u64| -> Vec<u8> { ((x as u32) | 0x8000_0000).to_be_bytes().to_vec() };
    let mut f = vec![0x06];
    f.extend(v(off));
    f.extend(v(data.len() as u64));
    f.extend_from_slice(data);
    f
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

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// RFC 9001 appendix A.1 and RFC 9369 appendix A.1.
    #[test]
    fn initial_key_vectors() {
        let dcid = hex("8394c8f03e515708");
        let k = client_initial_keys(1, &dcid).unwrap();
        assert_eq!(k.key.to_vec(), hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(k.iv.to_vec(), hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(k.hp.to_vec(), hex("9f50449e04a0e810283a1e9933adedd2"));
        let k2 = client_initial_keys(0x6b33_43cf, &dcid).unwrap();
        assert_eq!(k2.key.to_vec(), hex("8b1a0bc121284290a29e0971b5cd045d"));
        assert_eq!(k2.iv.to_vec(), hex("91f73e2351d8fa91660e909f"));
        assert_eq!(k2.hp.to_vec(), hex("45b95e15235d6f45a6b19cbcb0294ba9"));
    }

    #[test]
    fn decrypt_real_initial() {
        let (plain, used) = decrypt_initial(INIT).unwrap();
        assert!(used <= INIT.len());
        assert!(!crypto_frames(&plain).is_empty());
        assert_eq!(extract_host(INIT).as_deref(), Some("www.google.com"));
        let mut bad = INIT.to_vec();
        let l = bad.len();
        bad[l - 1] ^= 1;
        assert!(decrypt_initial(&bad[..]).is_none() || extract_host(&bad).is_none());
    }

    #[test]
    fn crypto_reassembly_out_of_order() {
        let mut a = CryptoAsm::default();
        a.chunks.insert(6, b"world".to_vec());
        assert!(a.contiguous().is_empty());
        a.chunks.insert(0, vec![1, 0, 0, 7, b'h', b'e']);
        assert_eq!(a.contiguous(), vec![1, 0, 0, 7, b'h', b'e', b'w', b'o', b'r', b'l', b'd']);
        assert_eq!(a.client_hello().unwrap().len(), 11);
    }

    #[test]
    fn split_client_hello_two_datagrams() {
        let rec = include_bytes!("../../testdata/tls_clienthello_vk_com_kyber.bin");
        let hs = &rec[5..];
        let dcid = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let d1 = encrypt_initial(&dcid, 0, &crypto_frame(0, &hs[..1000]));
        let d2 = encrypt_initial(&dcid, 1, &crypto_frame(1000, &hs[1000..]));
        assert!(is_initial(&d1) && is_initial(&d2));
        assert_eq!(extract_host(&d1), None);
        let mut a = CryptoAsm::default();
        assert!(a.add_datagram(&d2));
        assert!(a.client_hello().is_none());
        assert!(a.add_datagram(&d1));
        assert_eq!(a.client_hello().unwrap(), hs);
    }

    #[test]
    fn varints() {
        assert_eq!(varint(&[0x25]), Some((0x25, 1)));
        assert_eq!(varint(&[0x7b, 0xbd]), Some((15293, 2)));
        assert_eq!(varint(&[0x9d, 0x7f, 0x3e, 0x7d]), Some((494878333, 4)));
        assert_eq!(varint(&[0x40]), None);
    }
}
