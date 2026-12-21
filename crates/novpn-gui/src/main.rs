//! no_vpn_gui: a small native window around the NO_VPN engine.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg_attr(not(windows), allow(dead_code))]
mod presets;
#[cfg_attr(not(windows), allow(dead_code))]
mod update;

#[cfg(windows)]
mod app;
#[cfg(windows)]
mod updater;
#[cfg(windows)]
mod win32;

#[cfg(windows)]
fn main() {
    app::main();
}

#[cfg(not(windows))]
fn main() {
    eprintln!("no_vpn_gui 只能在 Windows 上运行。");
    std::process::exit(1);
}
