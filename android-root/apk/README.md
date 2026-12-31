# NO_VPN·Root（root 安卓版 GUI）

已 root 手机用的 DPI 去同步工具，带图形界面。核心是 zapret2 的 nfqws2
（NFQUEUE + 原始套接字），还原度最高。

和 VPN / 代理不同：连接始终直连，不经过任何服务器、不花流量钱。只是把出站的
头几个数据包改写（拆分 ClientHello、发假包等）骗过 DPI。

## 必备条件

- 手机已 root（Magisk 等），能授予本应用 root 权限。
- 内核带 NFQUEUE target。较新的 Android 12+ / GKI 基本都带（实测 Android 15
  内核 6.6.66 可用）。不带的机型用不了 —— 请改用免 root 版（../android-vpn）。

## 使用

打开，点"启动"，在弹出的 Magisk 授权框里允许 root 即可。App 会：
1. 自动探测当前网络的 netId（换 wifi/数据后点"停止"再"启动"重新探测）；
2. 以 root 启动 nfqws2，并加上 iptables NFQUEUE 规则；
3. 停止时自动删除规则、结束进程。

## 原理与安卓专属的坑（已解决）

见 `../dist/README.md`。要点：nfqws2 重发的原始包必须带"当前网络 netId"的 fwmark，
否则被安卓 eBPF 出站过滤 EPERM 丢弃。判别位固定用 0x40000000（iptables 据此排除
自己重发避免回环），再把 netId 注入每个 desync，最终 mark 如 0x40010065。

## 架构

APK 内置 `libnfqws2.so`（三种 ABI，放在 jniLibs，解包到 nativeLibraryDir 后以
root 执行）+ assets 里的 zapret2 lua 脚本 + 控制脚本 `novpn-run.sh`。
nfqws2 由 `../build-nfqws.sh` 从 zapret2 源码交叉编译，可复现。

## 已验证

native 引擎在 Android 15 模拟器实测跑通完整 fake+multisplit（见 `../dist/README.md`）。
APK 打包的二进制从 nativeLibraryDir 正常执行、控制脚本完整启动引擎、绑定 NFQUEUE、
停止时清理规则。注意：App 内取 su 的流程需在真实已 root 手机上确认（模拟器的 su
不授权给普通 App）。

## 来源与许可

本项目 MIT。内置 zapret2（MIT, bol-van）的 nfqws2 与 lua 脚本。
https://github.com/bol-van/zapret2
