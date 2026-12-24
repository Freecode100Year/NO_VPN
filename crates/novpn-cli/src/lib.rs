//! Option parsing (winws2 compatible) and offline replay, shared by the
//! command line and the GUI.

pub mod auto;
pub mod config;
#[cfg(windows)]
pub mod live;
pub mod pcap;
