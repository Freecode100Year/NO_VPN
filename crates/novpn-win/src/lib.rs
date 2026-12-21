//! NO_VPN Windows layer: WinDivert capture / injection around the pure
//! `novpn-core` engine.
//!
//! The filter builder, address layout and capture loop are platform
//! independent (and unit tested on any OS); only the FFI and the real
//! WinDivert handle are Windows specific.

pub mod addr;
pub mod cmdline;
pub mod errors;
pub mod filter;
pub mod run;

#[cfg(windows)]
pub mod divert;
#[cfg(windows)]
pub mod ffi;
#[cfg(windows)]
pub mod service;
