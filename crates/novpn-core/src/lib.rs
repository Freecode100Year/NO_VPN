//! NO_VPN core: pure packet computation.
//!
//! No I/O, no OS calls, no Win32. Everything that decides what to send lives
//! here so it can be unit tested on any platform without admin rights.

pub mod blob;
pub mod conntrack;
pub mod filter;
pub mod packet;
pub mod proto;
pub mod replay;
pub mod rng;
pub mod strategy;
