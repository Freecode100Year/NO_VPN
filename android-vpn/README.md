# NO_VPN（免 root 安卓版）

免 root 的 DPI 去同步工具。点一下开关授权即可，不需要 root，受众最广。

和真正的 VPN / 代理不同：你的连接始终是直连，不经过任何服务器、不花流量钱。
它只是把你发出的头几个数据包做"套接字层整形"（拆分、低 TTL 假包、乱序等），
骗过中间做深度包检测（DPI）的审查设备，让它认不出你要访问哪个网站、不去阻断。

这是 NO_VPN 面向普通用户的版本。能对付按 SNI/域名/关键词识别的封锁；对付不了
IP 级封锁、DNS 污染（需另配干净 DNS）、以及网站服务端自己的地区限制。

## 原理

```
各 App 流量 → VpnService 虚拟网卡(tun)
            → hev-socks5-tunnel (把 IP 包转成 SOCKS5，本进程内)
            → ByeDPI/ciadpi (本地 SOCKS5 代理，做 DPI 去同步)
            → 直连真实服务器
```

关键点：App 用 `addDisallowedApplication(自己)` 把自身排除出 VPN，于是 ciadpi 的
出站套接字绕开 tun、直接出网（否则会无限回环）。这就是免 root 能成立的原因 ——
全部在应用自己的进程里完成，不碰系统网络栈。

## 使用

装上 APK，打开，点"连接"，系统弹出 VPN 授权框点确定即可。顶部可填去同步策略
（高级，留空用默认）。默认策略：`-Kt,h -s1+s -f-1 -t 8`（仅对 TLS/HTTP、按 SNI
拆分 + 低 TTL 假包，对正常连接无破坏）。不同地区/运营商可能要调参数。

常用策略选项（ByeDPI/ciadpi）：
- `-s<pos>` 拆分，`-s1+s` 在 SNI 处拆
- `-d<pos>` 拆分并乱序发送
- `-f<pos> -t <ttl>` 发低 TTL 假包
- `-Kt,h` 只对 tls、http 生效（更安全，别的流量不动）
- `-An` 自动模式，`-x1`/`-x2` 打印日志

## 架构（三种 ABI）

APK 内置：
- `libciadpi.so` —— ByeDPI/ciadpi，SOCKS5 代理 + 去同步（作为子进程运行）
- `libhev-socks5-tunnel.so` —— tun2socks（含其自带 JNI，进程内加载）

二进制由 `build-native.sh` 用 Android NDK 从 `.src/` 的源码交叉编译，可复现。

## 已验证

在 Android 15 x86_64 模拟器（免 root）实测端到端跑通：VpnService 建 tun0 →
hev 转发 → ciadpi 去同步 → 直连出网。HTTP（含 DNS 域名解析）返回 200/301，
TLS 双向通，默认去同步策略不破坏正常连接。连接/断开/重连稳定。

## 来源与许可

本项目 MIT。内置第三方组件（均为宽松许可）：
- ByeDPI / ciadpi — MIT, Copyright (c) 2024 hufrea — https://github.com/hufrea/byedpi
- hev-socks5-tunnel — MIT, Copyright (c) 2022 hev — https://github.com/heiher/hev-socks5-tunnel
- hev-task-system — MIT, Copyright (c) 2022 hev
- lwIP — BSD, Copyright (c) 2001-2002 Swedish Institute of Computer Science
- yaml (hev) — MIT, Copyright (c) 2022 hev
