# Third party notices

## zapret2 — MIT License

Copyright (c) 2016-2026 bol-van — <https://github.com/bol-van/zapret2>

NO_VPN ports algorithms and data from zapret2 / nfqws2 / winws2:
strategy semantics of the zapret-antidpi actions, conntrack and auto
hostlist rules, position markers, `tls_mod`, autottl, the WinDivert
filter construction, and the default fake TLS ClientHello blob
(`crates/novpn-core/blobs/fake_default_tls.bin`).

Full license text: [licenses/zapret2-MIT.txt](licenses/zapret2-MIT.txt).

## WinDivert — LGPLv3 or GPLv2

Copyright (C) basil00 — <https://github.com/basil00/WinDivert>

WinDivert is **not** included in this repository and is **not** linked.
`no_vpn.exe` loads `WinDivert.dll` at run time from its own directory with
`LoadLibraryExW`; the DLL can be replaced by any compatible build
(WinDivert 2.2.x). Only the public API of `windivert.h` is re-declared.

If you redistribute WinDivert together with NO_VPN you must ship its
license and offer its source code (the official release page is enough).

Full license text: [licenses/WinDivert-LGPLv3-GPLv2.txt](licenses/WinDivert-LGPLv3-GPLv2.txt).

## RustCrypto — MIT OR Apache-2.0

`aes`, `aes-gcm`, `hkdf`, `sha2` and their dependencies (<https://github.com/RustCrypto>), used to decrypt QUIC Initial packets.

## flate2, miniz_oxide — MIT OR Apache-2.0 (miniz_oxide also Zlib)

`flate2` (<https://github.com/rust-lang/flate2-rs>), `miniz_oxide` and their dependencies, used to read gzip compressed list files.

## Build time only

- `embed-manifest` (MIT OR Apache-2.0) — embeds the Windows application
  manifest; not part of the program at run time.
