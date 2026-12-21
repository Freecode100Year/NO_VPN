//! Embed a Windows application manifest: requireAdministrator (WinDivert
//! loads a kernel driver), UTF-8 code page, long paths, Windows 10/11.

fn main() {
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        use embed_manifest::manifest::ExecutionLevel;
        use embed_manifest::{embed_manifest, new_manifest};
        embed_manifest(new_manifest("NO_VPN.no_vpn").requested_execution_level(ExecutionLevel::RequireAdministrator)).expect("unable to embed manifest");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
