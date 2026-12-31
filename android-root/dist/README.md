# NO_VPN root 版（安卓）

基于 [zapret2](https://github.com/bol-van/zapret2) 的 `nfqws2`，在已 root 的安卓手机上做 DPI
去同步（拆分 TLS ClientHello、发假包等），突破关键词/SNI 阻断。

和 VPN / 代理完全不同：连接始终是直连，不经过任何服务器，没有中转、没有限速、
没有流量成本。只是把本机发出的头几个数据包“整形”一下，骗过中间的审查设备。

这是 Windows 版 NO_VPN（WinDivert）在安卓上的对应实现，核心引擎、策略、Lua 脚本
全部复用 zapret2，只是把 Windows 的 WinDivert 换成 Linux 内核的 NFQUEUE。

## 必备条件

- 手机已 root（Magisk 等），能拿到 `su`。
- 内核带 NFQUEUE target（`iptables ... -j NFQUEUE`）。绝大多数现代安卓 GKI 内核
  （Android 12 及以后，内核 5.10+）都带。实测 Android 15 模拟器内核 6.6.66 可用。
  不带的话本工具无法工作（这时只能用 VPN 类方案）。

## 目录结构

```
novpn-root.sh          启动器（在手机上以 root 运行）
bin/arm64-v8a/nfqws2   64 位 ARM（绝大多数手机）
bin/armeabi-v7a/nfqws2 32 位 ARM（老手机）
bin/x86_64/nfqws2      x86_64（模拟器/平板）
lua/zapret-lib.lua     zapret2 Lua 库
lua/zapret-antidpi.lua zapret2 基础策略
lua/zapret-auto.lua    自动策略（可选）
```

## 使用（Termux 或 adb shell）

把整个目录推到手机，然后用 root 运行启动器：

```sh
# 例：放到 /data/local/tmp/novpn
su
cd /data/local/tmp/novpn
sh novpn-root.sh start      # 启动
sh novpn-root.sh status     # 查看状态
sh novpn-root.sh stop       # 停止并清理
sh novpn-root.sh restart    # 重启
```

启动后，本机出站的 tcp 80/443 和 udp 443(QUIC) 的头几个包会被送进 nfqws2 处理，
其余照常直连。日志在同目录 `nfqws2.log`。

## 工作原理（给好奇的人）

1. `iptables -t mangle -A OUTPUT ... -j NFQUEUE --queue-num 200` 把出站的头几个包
   （用 connbytes 限制，省 CPU）丢进内核队列 200。
2. `nfqws2` 从队列读包，解析 TLS/HTTP，命中策略后：拆分 ClientHello、发假包、
   做 seqovl 覆盖等，用原始套接字（rawsend）把改写后的分片发出去，原包 drop。
3. 中间的 DPI 设备看到的是被打散/混淆的流量，无法按 SNI/关键词阻断，但服务器端
   能正常重组，连接成功。

### 安卓专属的坑（已解决）

安卓用 eBPF + fwmark 策略路由管控出站流量。`nfqws2` 重发的原始包如果不带“当前网络
的 netId”，会被内核的出站 eBPF 过滤直接 EPERM 丢弃（表现为 `rawsend: sendto ...
Operation not permitted`）。

解决办法（启动器已自动处理）：

- 判别位固定用 `0x40000000`（`--fwmark`）：iptables 规则用 `-m mark ! --mark
  0x40000000/0x40000000` 排除 nfqws2 自己重发的包，避免回环。
- 同时给每个 `--lua-desync` 加 `:fwmark=<netId>`，把当前默认网络的显式 netId
  （如 wifi 常见 `0x10065`）或到重发套接字上。启动器用 `ip route get` + `ip rule`
  自动探测当前网络的 netId，换 wifi/数据/热点后 `restart` 即可重新探测。

最终重发包的 mark = `0x40000000 | netId`（如 `0x40010065`）：既能通过安卓 eBPF 和
策略路由，又能被 iptables 规则按高位 `0x40000000` 认出并排除。

## 策略调整

默认策略在 `novpn-root.sh` 的 `strategy()` 里，是通用的 TLS/HTTP + QUIC 去同步：
fake(tls_mod) + multisplit(midsld, seqovl)。不同地区、不同运营商可能需要不同参数。
zapret2 自带 `blockcheck2.sh` 可以自动探测对你有效的策略，再把对应的 `--lua-desync`
填进本脚本。

## 来源与许可

- `nfqws2` 二进制由本仓库 `android-root/build-nfqws.sh` 从 zapret2 源码交叉编译（NDK），
  可复现。zapret2 为 MIT 许可。
- Lua 脚本直接取自 zapret2。

## 已验证

在 Android 15 x86_64 模拟器（内核 6.6.66-android15）实测：nfqws2 成功绑定 NFQUEUE
（IPv4+IPv6），拦截真实 tcp/443 的 TLS ClientHello，提取 SNI，命中策略，发出假包并把
真实 ClientHello 按 SNI 中点拆分重发（`rawsend ... fwmark=40010065`，无 EPERM），
原包 drop。完整的 fake + multisplit 策略链路跑通。
