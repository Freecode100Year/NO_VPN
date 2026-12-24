//! Test helper: a naive DPI box on this machine. Drops every outgoing TCP
//! packet to port 443 that contains one of the given names in a single packet.
//! It sits below NO_VPN (lower WinDivert priority), so it sees what NO_VPN sends.
//!
//! fakedpi <directory of WinDivert.dll> <name> [name...]

#[cfg(windows)]
fn main() {
    use novpn_win::addr::split_batch;
    use novpn_win::divert::{Divert, QueueParams, install_ctrl_handler};
    use novpn_win::run::{PacketIo, Recv};
    use std::sync::atomic::Ordering;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let (dir, names) = args.split_first().expect("usage: fakedpi <dll dir> <name>...");
    let quit = install_ctrl_handler();
    let filter = "outbound and !loopback and tcp.DstPort == 443 and tcp.PayloadLength > 0";
    let q = QueueParams { length: None, time_ms: None, size: None };
    let mut d = Divert::open(std::path::Path::new(dir), filter, -1000, q, quit).unwrap_or_else(|e| panic!("{e}"));
    let t0 = std::time::Instant::now();
    println!("ready");
    while !quit.load(Ordering::Relaxed) {
        if !matches!(d.recv().unwrap_or_else(|e| panic!("{e}")), Recv::Batch) {
            continue;
        }
        let (buf, addrs) = d.batch();
        for (raw, addr) in split_batch(buf, addrs) {
            match names.iter().find(|n| raw.windows(n.len()).any(|w| w == n.as_bytes())) {
                Some(n) => println!("{:.3} drop {n} ({} bytes)", t0.elapsed().as_secs_f32(), raw.len()),
                None => {
                    let _ = d.send(raw, addr);
                }
            }
        }
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Windows only");
}
