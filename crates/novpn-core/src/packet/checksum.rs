//! Internet checksum (RFC 1071) helpers.

/// Add `data` to a running 16-bit one's complement accumulator.
pub fn accumulate(data: &[u8], mut acc: u64) -> u64 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        acc += u64::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let [b] = chunks.remainder() {
        acc += u64::from(*b) << 8;
    }
    acc
}

/// Fold the accumulator and return the one's complement checksum.
pub fn finish(mut acc: u64) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// Checksum of a standalone buffer (IPv4 header).
pub fn checksum(data: &[u8]) -> u16 {
    finish(accumulate(data, 0))
}

/// Pseudo header sum for IPv4.
pub fn pseudo_v4(src: &[u8; 4], dst: &[u8; 4], proto: u8, l4_len: usize) -> u64 {
    let mut acc = accumulate(src, 0);
    acc = accumulate(dst, acc);
    acc += u64::from(proto);
    acc += l4_len as u64;
    acc
}

/// Pseudo header sum for IPv6.
pub fn pseudo_v6(src: &[u8; 16], dst: &[u8; 16], next: u8, l4_len: usize) -> u64 {
    let mut acc = accumulate(src, 0);
    acc = accumulate(dst, acc);
    acc += (l4_len as u64) & 0xffff_ffff;
    acc += u64::from(next);
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1071_example() {
        // Example from RFC 1071 section 3: 00 01 f2 03 f4 f5 f6 f7 -> sum ddf2, checksum 220d
        let d = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&d), 0x220d);
    }

    #[test]
    fn odd_length() {
        assert_eq!(checksum(&[0xff]), !0xff00u16);
    }
}
