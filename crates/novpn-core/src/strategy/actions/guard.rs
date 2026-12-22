//! NO_VPN extension: drop TCP resets that a middlebox injected.

use crate::blob::BlobStore;
use crate::packet::TH_RST;
use crate::strategy::DesyncAction;
use crate::strategy::args::*;
use crate::strategy::dissect::{Dissect, Verdict};

/// `rstguard[:ttl_delta=N]`: drop an incoming RST whose TTL (hop limit) differs
/// from the server's SYN,ACK by more than N (default 2). A DPI box that resets a
/// connection forges the RST from a different distance than the real server, so
/// the browser keeps the connection instead of failing at once.
///
/// Only flows with a recorded SYN,ACK are judged; a reset that arrives first is
/// always let through. A real reset that is dropped by mistake makes the
/// connection wait for its timeout instead of failing at once, so this is off
/// unless asked for.
#[derive(Debug)]
pub struct RstGuard {
    delta: u8,
}

impl RstGuard {
    pub fn new(a: &Args, blobs: &BlobStore) -> Result<RstGuard, String> {
        a.check_known("rstguard", &[&["ttl_delta"]])?;
        let delta = a.int_range("ttl_delta", blobs, 0, 64)?.unwrap_or(2) as u8;
        Ok(RstGuard { delta })
    }
}

impl DesyncAction for RstGuard {
    fn name(&self) -> &'static str {
        "rstguard"
    }
    fn apply(&self, d: &mut Dissect) -> Verdict {
        if d.outgoing {
            d.cutoff.outgoing = true;
            return Verdict::Pass;
        }
        let Some(t) = d.pkt.tcp() else {
            d.cutoff_self();
            return Verdict::Pass;
        };
        if t.flags & TH_RST == 0 {
            return Verdict::Pass;
        }
        let ttl = d.pkt.ttl();
        let Some(base) = d.track.as_deref().and_then(|t| t.incoming_ttl) else {
            d.dlog(|| format!("rstguard：RST（TTL {ttl}）之前没有收到服务器的报文，放行"));
            return Verdict::Pass;
        };
        if ttl.abs_diff(base) > self.delta {
            d.dlog(|| format!("rstguard：丢弃 RST，TTL {ttl} 与服务器的 {base} 相差超过 {}，判定为中间设备注入", self.delta));
            Verdict::Drop
        } else {
            d.dlog(|| format!("rstguard：RST 的 TTL {ttl} 与服务器的 {base} 相符，放行"));
            Verdict::Pass
        }
    }
}
