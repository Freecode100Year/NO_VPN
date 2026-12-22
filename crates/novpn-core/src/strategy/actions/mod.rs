//! Built-in desync actions. Names and arguments follow zapret2's
//! zapret-antidpi.lua so that `--lua-desync=` strings are interchangeable.

mod basic;
mod fake;
mod guard;
mod http;
mod split;
mod window;

use super::DesyncAction;
use super::args::Args;
use super::dissect::Dissect;
use super::opts::Dir;
use crate::blob::BlobStore;

/// Names of all supported actions.
pub const ACTIONS: &[&str] = &[
    "pass",
    "drop",
    "send",
    "pktmod",
    "rst",
    "fake",
    "syndata",
    "multisplit",
    "multidisorder",
    "fakedsplit",
    "fakeddisorder",
    "hostfakesplit",
    "tcpseg",
    "wsize",
    "wssize",
    "http_hostcase",
    "http_domcase",
    "http_methodeol",
    "http_unixeol",
    "rstguard",
];

/// Build an action instance from its name and arguments.
pub fn build(func: &str, a: &Args, blobs: &BlobStore) -> Result<Box<dyn DesyncAction>, String> {
    let r: Box<dyn DesyncAction> = match func {
        "pass" => Box::new(basic::Pass::new(a)?),
        "drop" => Box::new(basic::DropAct::new(a)?),
        "send" => Box::new(basic::Send::new(a, blobs)?),
        "pktmod" => Box::new(basic::PktMod::new(a, blobs)?),
        "rst" => Box::new(basic::Rst::new(a, blobs)?),
        "fake" => Box::new(fake::Fake::new(a, blobs)?),
        "syndata" => Box::new(fake::SynData::new(a, blobs)?),
        "multisplit" => Box::new(split::MultiSplit::new(a, blobs, false)?),
        "multidisorder" => Box::new(split::MultiSplit::new(a, blobs, true)?),
        "fakedsplit" => Box::new(split::FakedSplit::new(a, blobs, false)?),
        "fakeddisorder" => Box::new(split::FakedSplit::new(a, blobs, true)?),
        "hostfakesplit" => Box::new(split::HostFakeSplit::new(a, blobs)?),
        "tcpseg" => Box::new(split::TcpSeg::new(a, blobs)?),
        "wsize" => Box::new(window::WSize::new(a, blobs)?),
        "wssize" => Box::new(window::WsSize::new(a, blobs)?),
        "http_hostcase" => Box::new(http::HostCase::new(a)?),
        "http_domcase" => Box::new(http::DomCase::new(a)?),
        "http_methodeol" => Box::new(http::MethodEol::new(a)?),
        "http_unixeol" => Box::new(http::UnixEol::new(a)?),
        "rstguard" => Box::new(guard::RstGuard::new(a, blobs)?),
        "luaexec" | "multidisorder_legacy" | "oob" | "udplen" | "dht_dn" | "synack" | "synack_split"
        | "wssize_fixer" | "circular" | "repeater" | "condition" | "stopif" | "udp2icmp" => {
            return Err(format!("NO_VPN 没有实现动作 '{func}'（它需要 zapret2 的 Lua 运行时，或者不是客户端技术）"));
        }
        "tls_client_hello_clone" => {
            return Err("NO_VPN 把 tls_client_hello_clone 做进了 fake：写成 fake:clone:tls_mod=sni=域名（或 rndsni）".into());
        }
        _ => return Err(format!("未知的动作 '{func}'。可用：{}", ACTIONS.join(", "))),
    };
    Ok(r)
}

/// zapret2 direction_cutoff_opposite.
pub(crate) fn cutoff_opposite(d: &mut Dissect, dir: Dir) {
    match dir {
        Dir::Out => d.cutoff.incoming = true,
        Dir::In => d.cutoff.outgoing = true,
        Dir::Any => {}
    }
}

/// Non-TCP packets end the instance (except ICMP which we never see here).
pub(crate) fn require_tcp(d: &mut Dissect) -> bool {
    if d.pkt.tcp().is_none() {
        d.cutoff_self();
        return false;
    }
    true
}

/// Resolve `blob=` at build time. Ok(None) = not given; Err if missing and not optional.
pub(crate) fn blob_arg(a: &Args, k: &str, blobs: &BlobStore) -> Result<Option<Option<Vec<u8>>>, String> {
    match a.get(k) {
        None => Ok(None),
        Some(name) => match blobs.resolve(name) {
            Some(b) => Ok(Some(Some(b))),
            None if a.has("optional") => Ok(Some(None)),
            None => Err(format!("找不到数据块 '{name}'（用 --blob={name}:... 定义）")),
        },
    }
}

#[cfg(test)]
mod tests;
