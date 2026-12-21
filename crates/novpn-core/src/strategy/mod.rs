//! Strategy model: profiles made of filters and an ordered list of action
//! instances. Every action returns a verdict; verdicts aggregate as
//! DROP > MODIFY > PASS and later actions see the packet as modified by
//! earlier ones.

pub mod actions;
pub mod args;
pub mod dissect;
pub mod markers;
pub mod opts;
pub mod send;

use std::fmt;

pub use dissect::{Dissect, Emit, ReplayInfo, TrackState, Verdict};

use crate::blob::BlobStore;
use crate::filter::hostlist::HostList;
use crate::filter::ipset::IpSet;
use crate::filter::range::Range;
use crate::filter::{PayloadSet, PortFilter, ProtoSet};

/// A desync action. Implementations must be pure: all effects go through `Dissect`.
pub trait DesyncAction: Send + Sync + fmt::Debug {
    fn name(&self) -> &'static str;
    fn apply(&self, d: &mut Dissect) -> Verdict;
}

/// An action plus the in-profile filters active when it was declared.
#[derive(Debug)]
pub struct Instance {
    pub action: Box<dyn DesyncAction>,
    /// Original `--lua-desync` text (for logs).
    pub spec: String,
    pub payload: PayloadSet,
    pub in_range: Range,
    pub out_range: Range,
}

/// Parse `func[:args]` and build the action.
pub fn parse_desync(spec: &str, blobs: &BlobStore) -> Result<Box<dyn DesyncAction>, String> {
    let (func, rest) = spec.split_once(':').unwrap_or((spec, ""));
    let a = args::Args::parse(rest)?;
    actions::build(func, &a, blobs).map_err(|e| format!("--lua-desync={spec}: {e}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum L3Filter {
    #[default]
    Both,
    V4,
    V6,
}

/// Auto hostlist settings of a profile.
#[derive(Debug, Clone)]
pub struct AutoHostlist {
    pub file: String,
    pub fail_threshold: u32,
    pub fail_time: u64,
    pub retrans_threshold: u32,
    pub retrans_reset: bool,
    pub retrans_maxseq: u32,
    pub incoming_maxseq: u32,
    pub udp_out: u32,
    pub udp_in: u32,
}

impl Default for AutoHostlist {
    fn default() -> Self {
        AutoHostlist {
            file: String::new(),
            fail_threshold: 3,
            fail_time: 60,
            retrans_threshold: 3,
            retrans_reset: true,
            retrans_maxseq: 32768,
            incoming_maxseq: 4096,
            udp_out: 4,
            udp_in: 1,
        }
    }
}

/// One profile (`--new` separates profiles).
#[derive(Debug, Default)]
pub struct Profile {
    pub index: usize,
    pub name: Option<String>,
    pub skip: bool,
    pub l3: L3Filter,
    pub tcp: PortFilter,
    pub udp: PortFilter,
    pub l7: Option<ProtoSet>,
    pub ipset: IpSet,
    pub ipset_exclude: IpSet,
    pub hostlist: HostList,
    pub hostlist_exclude: HostList,
    pub autohostlist: Option<AutoHostlist>,
    /// Hosts added by the auto hostlist (preloaded from its file).
    pub auto_hosts: HostList,
    pub instances: Vec<Instance>,
}

impl Profile {
    pub fn display_name(&self) -> String {
        match &self.name {
            Some(n) => format!("{} ({n})", self.index),
            None => self.index.to_string(),
        }
    }

    /// Hostlist filters present (auto hostlist counts).
    pub fn has_hostlists(&self) -> bool {
        self.autohostlist.is_some() || !self.hostlist.is_empty() || !self.hostlist_exclude.is_empty()
    }
}

/// Whole configuration: profiles in order.
#[derive(Debug, Default)]
pub struct Strategy {
    pub profiles: Vec<Profile>,
    pub blobs: BlobStore,
}
