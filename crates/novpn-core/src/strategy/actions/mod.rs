//! Built-in desync actions. Names and arguments follow zapret2's
//! zapret-antidpi.lua so that `--lua-desync=` strings are interchangeable.

mod basic;
mod fake;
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
        "luaexec" | "multidisorder_legacy" | "oob" | "udplen" | "dht_dn" | "synack" | "synack_split" | "tls_client_hello_clone"
        | "wssize_fixer" | "circular" | "repeater" | "condition" | "stopif" | "udp2icmp" => {
            return Err(format!("action '{func}' is not implemented in NO_VPN (it requires the zapret2 Lua runtime or is not a client-side technique)"));
        }
        _ => return Err(format!("unknown action '{func}'. available: {}", ACTIONS.join(", "))),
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
            None => Err(format!("blob '{name}' not found (define it with --blob={name}:...)")),
        },
    }
}

#[cfg(test)]
mod tests;
