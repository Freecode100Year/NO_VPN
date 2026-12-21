//! Embed the manifest: requireAdministrator (WinDivert loads a kernel driver),
//! common controls 6 (modern look), per-monitor DPI awareness, UTF-8.

fn main() {
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        use embed_manifest::manifest::{DpiAwareness, ExecutionLevel};
        use embed_manifest::{embed_manifest, new_manifest};
        embed_manifest(new_manifest("NO_VPN.no_vpn_gui").requested_execution_level(ExecutionLevel::RequireAdministrator).dpi_awareness(DpiAwareness::PerMonitorV2)).expect("unable to embed manifest");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
