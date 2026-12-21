//! `WINDIVERT_ADDRESS` (WinDivert 2.x), 80 bytes.
//!
//! ```c
//! typedef struct {
//!     INT64  Timestamp;
//!     UINT32 Layer:8, Event:8, Sniffed:1, Outbound:1, Loopback:1, Impostor:1,
//!            IPv6:1, IPChecksum:1, TCPChecksum:1, UDPChecksum:1, Reserved1:8;
//!     UINT32 Reserved2;
//!     union { WINDIVERT_DATA_NETWORK Network; ...; UINT8 Reserved3[64]; };
//! } WINDIVERT_ADDRESS;
//! ```
//! Bit fields are allocated from the least significant bit by MSVC.

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct WinDivertAddress {
    pub timestamp: i64,
    bits: u32,
    reserved2: u32,
    data: [u64; 8],
}

const _: () = assert!(std::mem::size_of::<WinDivertAddress>() == 80);

const B_SNIFFED: u32 = 16;
const B_OUTBOUND: u32 = 17;
const B_LOOPBACK: u32 = 18;
const B_IMPOSTOR: u32 = 19;
const B_IPV6: u32 = 20;
const B_IPCSUM: u32 = 21;
const B_TCPCSUM: u32 = 22;
const B_UDPCSUM: u32 = 23;

impl std::fmt::Debug for WinDivertAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Addr{{{} if={}.{} v6={} loop={} imp={} csum={}{}{}}}",
            if self.outbound() { "out" } else { "in" },
            self.if_idx(),
            self.sub_if_idx(),
            u8::from(self.ipv6()),
            u8::from(self.loopback()),
            u8::from(self.impostor()),
            u8::from(self.bit(B_IPCSUM)),
            u8::from(self.bit(B_TCPCSUM)),
            u8::from(self.bit(B_UDPCSUM)),
        )
    }
}

impl WinDivertAddress {
    fn bit(&self, b: u32) -> bool {
        self.bits >> b & 1 != 0
    }
    fn set_bit(&mut self, b: u32, v: bool) {
        if v {
            self.bits |= 1 << b;
        } else {
            self.bits &= !(1 << b);
        }
    }
    pub fn layer(&self) -> u8 {
        self.bits as u8
    }
    pub fn sniffed(&self) -> bool {
        self.bit(B_SNIFFED)
    }
    pub fn outbound(&self) -> bool {
        self.bit(B_OUTBOUND)
    }
    pub fn set_outbound(&mut self, v: bool) {
        self.set_bit(B_OUTBOUND, v)
    }
    pub fn loopback(&self) -> bool {
        self.bit(B_LOOPBACK)
    }
    pub fn impostor(&self) -> bool {
        self.bit(B_IMPOSTOR)
    }
    pub fn set_impostor(&mut self, v: bool) {
        self.set_bit(B_IMPOSTOR, v)
    }
    pub fn ipv6(&self) -> bool {
        self.bit(B_IPV6)
    }
    pub fn set_ipv6(&mut self, v: bool) {
        self.set_bit(B_IPV6, v)
    }
    /// Mark all checksums as valid: WinDivert then sends the bytes as they are
    /// (required for intentionally broken checksums like `badsum`).
    pub fn set_checksums_valid(&mut self) {
        self.set_bit(B_IPCSUM, true);
        self.set_bit(B_TCPCSUM, true);
        self.set_bit(B_UDPCSUM, true);
    }
    pub fn if_idx(&self) -> u32 {
        self.data[0] as u32
    }
    pub fn sub_if_idx(&self) -> u32 {
        (self.data[0] >> 32) as u32
    }
    pub fn set_if(&mut self, idx: u32, sub: u32) {
        self.data[0] = u64::from(idx) | u64::from(sub) << 32;
    }

    /// Address for a generated packet, derived from the captured packet's address.
    pub fn for_generated(&self, data: &[u8], outbound: bool, if_idx: u32, sub_if_idx: u32) -> WinDivertAddress {
        let mut a = *self;
        a.set_outbound(outbound);
        a.set_impostor(false);
        a.set_ipv6(data.first().is_some_and(|b| b >> 4 == 6));
        a.set_checksums_valid();
        a.set_if(if_idx, sub_if_idx);
        a
    }
}

/// Split a WinDivertRecvEx batch buffer into packets using IP total lengths.
pub fn split_batch<'a>(buf: &'a [u8], addrs: &'a [WinDivertAddress]) -> Vec<(&'a [u8], &'a WinDivertAddress)> {
    let mut out = Vec::with_capacity(addrs.len());
    let mut off = 0usize;
    for a in addrs {
        let left = &buf[off.min(buf.len())..];
        let len = if a.ipv6() {
            if left.len() < 40 {
                break;
            }
            40 + usize::from(u16::from_be_bytes([left[4], left[5]]))
        } else {
            if left.len() < 20 {
                break;
            }
            usize::from(u16::from_be_bytes([left[2], left[3]]))
        };
        if len == 0 || len > left.len() {
            break;
        }
        out.push((&left[..len], a));
        off += len;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bits_and_layout() {
        let mut a = WinDivertAddress::default();
        a.set_outbound(true);
        a.set_if(12, 3);
        assert_eq!(a.bits, 1 << 17);
        assert!(a.outbound() && !a.ipv6());
        assert_eq!((a.if_idx(), a.sub_if_idx()), (12, 3));
        // IfIdx at byte offset 16, SubIfIdx at 20 (little endian)
        let raw: [u8; 80] = unsafe { std::mem::transmute(a) };
        assert_eq!(&raw[16..24], &[12, 0, 0, 0, 3, 0, 0, 0]);
        assert_eq!(raw[10], 0b10);
        let g = a.for_generated(&[0x60, 0], false, 4, 0);
        assert!(!g.outbound() && g.ipv6() && g.bit(B_IPCSUM) && g.bit(B_TCPCSUM) && g.bit(B_UDPCSUM));
        assert_eq!(g.if_idx(), 4);
    }

    #[test]
    fn batch_split() {
        let mut v4 = vec![0x45u8, 0, 0, 24];
        v4.resize(24, 0);
        let mut v6 = vec![0x60u8, 0, 0, 0, 0, 2];
        v6.resize(42, 0);
        let mut buf = v4.clone();
        buf.extend_from_slice(&v6);
        let mut a6 = WinDivertAddress::default();
        a6.set_ipv6(true);
        let addrs = [WinDivertAddress::default(), a6];
        let p = split_batch(&buf, &addrs);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].0.len(), 24);
        assert_eq!(p[1].0.len(), 42);
        assert_eq!(split_batch(&buf[..30], &addrs).len(), 1);
    }
}
