# NO_VPN Android 版技术架构设计（可评审草案）

状态：设计草案，未写一行实现代码。本文只产出架构设计。
基于对以下源码的实际阅读（非凭项目名推测）：

- NO_VPN：本仓库 `/crates`（已核验，版本 0.5.1，MIT）。
- zapret2：`https://github.com/bol-van/zapret2`（已克隆核验，`nfq2/`，MIT，见 `docs/LICENSE.txt`）。

标注约定：
- 【事实】= 已在源码中核验，附文件路径。
- 【推断】= 基于源码与 Android 平台能力的合理推断，需实测确认。
- 【待核验】= 现在没有足够材料下结论，必须后续用源码或官方文档确认。

---

## 0. 一页结论摘要

NO_VPN 的核心价值在 `novpn-core`：一套纯计算、无 I/O 的报文级 DPI 对抗引擎（解析 TLS/QUIC/HTTP、连接跟踪、切分/乱序/伪造/头部欺骗），平台相关部分只在 `novpn-win`（WinDivert）。【事实：`crates/novpn-core/src/lib.rs` 注释“No I/O, no OS calls, no Win32”】

把它搬到 Android，最大的技术边界只有一句话：

> Windows 的 WinDivert 和 Linux 的 NFQUEUE 都能在“原始连接”上就地截获并重新注入裸报文；Android 未 root 的 VpnService 不能。【事实 + 推断】

因此：

- Android 未 root（第一阶段）：VpnService 只能拿到 app 的 IP 报文，且无法用原始套接字把伪造的裸 TCP/IP 报文发到公网（无 `SOCK_RAW`/`CAP_NET_RAW`）。对 TCP 必须“终止并代理”（用户态 TCP 栈 + protected socket 重新建连），内核重新生成出站报文。这样 zapret2/NO_VPN“直接改原连接裸报文”的语义大部分无法复现。
- 能做（流/数据报级，与 ByeDPI、PowerTunnel 同类）：ClientHello 分片（multisplit）、乱序/伪造前导（disorder/fake，靠 per-write 的 `setsockopt(IP_TTL)` 投放诱饵）、HTTP host 大小写等 payload 级改写、QUIC Initial 数据报级切分/伪造。
- 不能做（未 root）：精确的 TCP seq/ack 欺骗、TCP 选项（MD5/timestamp）操纵、IP 分片注入、坏校验和（badsum）、同一真实连接上逐段 TTL、ip_id 操纵——因为出站报文由内核构建。
- Root + NFQUEUE（可选后续）：等价于 Linux `nfqws2`，可近乎原样复用 `novpn-core` 的裸报文引擎。

推荐：
1. 第一阶段只做未 root 的 VpnService + 用户态网络栈 + 流级 desync 执行器；复用 `novpn-core` 的解析器、hostlist/ipset、策略解析与“切分位置/伪造内容”决策逻辑，不复用其裸报文发射（`send.rs`/`packet`）。
2. 用 Rust 把 `novpn-core` 编成 Android `.so`（cargo-ndk），经 JNI 调用；数据面全部在 native 线程，不在 UI 线程。
3. Root/NFQUEUE 作为独立后续路线，那条线才真正整体复用 `novpn-core`。
4. 明确对外声明：这是 DPI 混淆工具，不是加密隧道、不是代理、不保证绕过所有封锁。

必须先做、先于任何完整 UI 的技术验证见 §6 阶段 0 / §7。

---

## 1. 可行性结论与关键技术边界

### 1.1 VpnService 能提供什么 / 不提供什么

【事实，Android 官方 API】
- 提供：一个 `VpnService.Builder.establish()` 返回的 TUN `ParcelFileDescriptor`；可设 `addAddress / addRoute / addDnsServer / setMtu / addAllowed|DisallowedApplication / protect(fd)`；前台服务 + 通知；系统的“允许建立 VPN”授权弹窗。
- TUN 上读到的是 L3 IP 报文（IPv4/IPv6，含 IP + TCP/UDP），没有链路层帧头。
- 不提供：访问真实网卡的原始帧；未 root 时不提供 `SOCK_RAW`（`CAP_NET_RAW` 不授予普通应用）；不提供内核 conntrack 的 verdict 注入（那是 NFQUEUE 的能力）。

### 1.2 应用层 VPN 报文 vs 底层网卡原始报文

- WinDivert（NO_VPN 现状，【事实：`crates/novpn-win/src/divert.rs`、README“用 WinDivert 截获自己发出的少量关键报文……再发出，流量仍直连目标服务器”】）：在网络层旁路截获 + 重新注入，操作系统 TCP 栈仍然拥有这条连接。可以就地改原包、也可以 `rawsend` 额外的伪造裸报文。
- NFQUEUE（zapret2 Linux，【事实：`nfq2/nfqws.c` 用 `libnetfilter_queue`，`nfq2/darkmagic.c` 用 `SOCK_RAW`/`IP_HDRINCL` 的 `rawsend`】）：内核把包交给用户态，用户态给 NF_ACCEPT/NF_DROP/改写后的 verdict，并可另开原始套接字发伪造裸包。连接同样由内核栈拥有。
- VpnService（Android）：你拿到的是“本该发出去的 IP 包”，但你不能把它或它的变体当裸包再发到公网。要让数据真的出去，只能由你的进程开 protected 的普通 socket 连到目标，内核替你的 socket 生成 TCP/IP 头。于是“原连接的裸报文”在公网上不复存在。

一句话对照：WinDivert / NFQUEUE = 在原连接上做手术；VpnService = 把原连接截断，另起一条由内核托管的新连接代转。

### 1.3 对各协议/机制的影响

| 方面 | 未 root VpnService 的影响 |
|---|---|
| TCP | 【推断】必须终止 + 代理（用户态 TCP 栈）。你控制“发给服务器的字节流”，不控制分段边界、seq/ack、TCP 选项、逐包 TTL（只能靠 socket 级 `IP_TTL` 粗粒度）。|
| UDP/QUIC | 【推断】按数据报转发，可逐数据报改 payload（QUIC Initial 切分/伪造），`IP_TTL` 为 socket 级。保真度高于 TCP。|
| IPv4/IPv6 | 【事实】TUN 两者都能承载；需各配地址/路由。IPv6 必须一等公民对待。|
| DNS | 【推断】可拦截 UDP/53、TCP/53、DoT/DoH 走向；域名解析可本地做，用于 hostlist 匹配与 SNI 决策。|
| MTU / 分片 | 【推断】用户态栈需自己处理 MSS/MTU；无法像 zapret 那样注入 IP 分片做 desync。|
| 校验和 | 【事实/推断】出站由内核算，无法做 badsum 欺骗。|
| 连接跟踪 | 【推断】用户态 TCP 栈自带连接状态；`novpn-core` 的 conntrack（`crates/novpn-core/src/conntrack.rs`，对齐 zapret2 `conntrack.c`）在流级可部分复用于 `--in-range/--out-range` 计数。|

### 1.4 哪些 DPI 动作可行 / 不可行（对照 `novpn-core` 动作表）

动作清单【事实：`crates/novpn-core/src/strategy/actions/mod.rs`】：
`pass drop send pktmod rst fake syndata multisplit multidisorder fakedsplit fakeddisorder hostfakesplit tcpseg wsize wssize http_hostcase http_domcase http_methodeol http_unixeol rstguard`；
已明确不支持占位：`wssize_fixer circular repeater condition stopif udp2icmp`。

| 动作 | 未 root VpnService | 说明 |
|---|---|---|
| multisplit（切分 ClientHello/HTTP） | 可行（近似）【推断】 | 多次 `write()` + `TCP_NODELAY`；但分段边界由内核决定，非精确字节。|
| multidisorder / fakedsplit / fakeddisorder | 部分可行【推断】 | 乱序与“伪造前导段”可用低 `IP_TTL` 诱饵 + 真实数据实现（ByeDPI 思路），非逐段精确控制。|
| fake / syndata / hostfakesplit | 部分可行【推断】 | 伪造内容可发，但无法伪造任意 seq/标志的裸 TCP 段；syndata（SYN 带数据）在代理模型下无原始 SYN 可用。|
| http_hostcase/domcase/methodeol/unixeol | 可行【事实-推断】 | 纯 payload 改写，流级可做。|
| wsize/wssize（TCP 窗口欺骗） | 多半不可行【推断】 | 窗口由内核 TCP 栈控制，用户态难精确设定每段 window。|
| pktmod / 头部 fooling（TTL/badseq/badsum/md5/ts/ip_id/ipfrag） | 不可行（未 root）【事实-推断】 | 这些在 `crates/novpn-core/src/strategy/send.rs apply_fooling` 里直接改裸包字段，依赖裸报文发射。|
| rst / rstguard | 受限【推断】 | 向本地 app 方向可注入 RST；向公网注入伪造 RST 需裸发。|
| QUIC Initial 伪造/切分 | 可行（数据报级）【推断】 | `crates/novpn-core/src/proto/quic.rs` 解析可复用；逐数据报改。|

结论：未 root 版是 zapret2 能力的真子集，且主要落在“流/数据报级”，不包含“裸报文级头部欺骗”。不得宣称与 zapret2/winws2 完全兼容。

---

## 2. 分层架构

### 2.1 模块与边界

| 层 | 职责 | 线程/进程 | 复用来源 |
|---|---|---|---|
| Android UI 与配置 | 策略编辑、hostlist 管理、授权引导、诊断导出 | 主线程（UI） | 新增（Java/Kotlin） |
| VpnService 生命周期 | 授权、前台通知、`establish()`、`protect()`、断线恢复 | 主线程 + service | 新增；可借鉴本仓 XiaoQinLi-VPN 的 VpnService 封装经验 |
| TUN 读写 | 从 fd 读 IP 包、向 fd 写回 app | 专用 native 读/写线程 | 新增 |
| 用户态网络栈 | TCP 终止/重组、UDP 会话、分流、MSS/MTU | native 线程池 | 第三方（smoltcp / lwIP / gVisor netstack，§3 比较） |
| DNS / 域名解析 | 嗅探 SNI、解析域名、hostlist 匹配 | native | `novpn-core` proto/filter 复用 |
| 核心引擎适配层 | 把“策略决策”映射为“socket 级操作” | native | 新增（关键新代码） |
| `novpn-core`（经 JNI） | 解析、conntrack 计数、策略解析、切分位置/伪造内容 | native | 【事实】本仓 `crates/novpn-core` 原样复用（非发射部分）|
| TCP/UDP 转发 | protected socket 连目标、relay、应用 desync | native | 新增 |
| 日志/统计/诊断/崩溃恢复 | 脱敏日志、吞吐统计、看门狗重连 | 各线程 + 后台 | 新增 |
| JNI/NDK 边界 | Rust `.so` ↔ Java | — | cargo-ndk |

关键原则：数据面（TUN 读写、netstack、desync、relay）全部在 native 线程；UI/配置永不触碰数据面；Lua（若最终需要）绝不放在数据面同步路径上（§3.4）。

### 2.2 组件图（Mermaid）

```mermaid
flowchart TB
  subgraph UI[Android 应用层 Java/Kotlin]
    A1[配置/策略界面]
    A2[VpnService 生命周期+授权+前台通知]
    A3[诊断导出 用户触发/脱敏]
  end
  subgraph JNI[JNI/NDK 边界]
    J1[控制面: 启动/停止/下发配置]
    J2[数据面 fd 移交]
  end
  subgraph NATIVE[Native 数据面 Rust/.so]
    N1[TUN 读写线程]
    N2[用户态网络栈 TCP终止/UDP会话]
    N3[分流+DNS/SNI嗅探]
    N4[novpn-core: 解析/conntrack/策略决策]
    N5[desync 适配层: 决策→socket操作]
    N6[protected socket 转发 relay]
    N7[日志/统计/看门狗]
  end
  TUN[(VpnService TUN fd)]
  NET[(目标服务器 直连)]

  A2 --> J1 --> N1
  A2 -->|establish| TUN
  J2 --> TUN
  TUN <--> N1 <--> N2 --> N3 --> N4 --> N5 --> N6 --> NET
  N6 -. protect() .-> A2
  N1 --> N7
  A1 --> J1
  N7 --> A3
```

### 2.3 一次报文处理时序（路线 A：未 root，TCP）（Mermaid）

```mermaid
sequenceDiagram
  participant App as 手机上的 App
  participant TUN as TUN fd
  participant NS as 用户态TCP栈
  participant Core as novpn-core(决策)
  participant Fwd as 转发器(protected socket)
  participant Srv as 目标服务器

  App->>TUN: SYN (IP包)
  TUN->>NS: 读到SYN
  NS-->>App: 本地完成握手(SYN-ACK)
  App->>TUN: TLS ClientHello
  TUN->>NS: 重组出ClientHello字节流
  NS->>Core: 交付payload+flowkey
  Core->>Core: 解析SNI/匹配hostlist/算切分位置+伪造内容
  Core-->>NS: 决策: 在pos处切分 / 先发低TTL诱饵
  NS->>Fwd: 请求连目标并按决策发送
  Fwd->>Srv: connect() (protected)
  Fwd->>Srv: [诱饵: setsockopt(IP_TTL=低)+假数据]
  Fwd->>Srv: [恢复TTL] 真ClientHello片段1
  Fwd->>Srv: 真ClientHello片段2
  Srv-->>Fwd: ServerHello...
  Fwd-->>NS: 回程字节流
  NS-->>App: 经TUN写回
```

---

## 3. 核心复用与适配方案

### 3.1 候选复用模块（附路径，均【事实】）

可原样复用（纯逻辑，无 I/O）：
- 协议解析：`crates/novpn-core/src/proto/tls.rs`、`proto/quic.rs`、`proto/http.rs`（找 SNI、QUIC Initial、HTTP 字段 → 决定切分位置）。
- 过滤：`crates/novpn-core/src/filter/hostlist.rs`、`filter/ipset.rs`、`filter/range.rs`。
- 策略解析与动作模型：`crates/novpn-core/src/strategy/args.rs`、`strategy/opts.rs`、`strategy/mod.rs`、`strategy/actions/*`（解析 `--lua-desync=` 写法、算切分/伪造）。
- 伪造内容与随机：`crates/novpn-core/src/blob.rs`、`rng.rs`；QUIC crypto 依赖 aes/aes-gcm/hkdf/sha2（可移植）。
- 连接计数：`crates/novpn-core/src/conntrack.rs`（流级计数，用于 `--in-range/--out-range`）。
- 离线回放测试：`crates/novpn-core/src/replay.rs`（pcap 回放，Android 单测可直接用）。

不可直接复用（依赖裸报文发射，未 root 无意义）：
- `crates/novpn-core/src/strategy/send.rs`（`apply_fooling` 改 TTL/seq/选项、`rawsend_dissect_*` 构造裸段）。
- `crates/novpn-core/src/packet/*`（构造完整 L3/L4 裸包与校验和）——在路线 A 只用于“解析读入的包”，不用于“发射”。
- 整个 `crates/novpn-win/*`（WinDivert），由 Android I/O 层替换。

适配层新代码（关键）：把 `novpn-core` 的 `Verdict` + `emitted: Vec<Emit{data,outgoing}>`（【事实：`crates/novpn-core/src/strategy/dissect.rs`】）从“裸包发射语义”翻译成“socket 级操作语义”（哪段字节、是否诱饵、`IP_TTL`、写序）。对无法翻译的 `Emit`（如改了 seq/TTL 的裸 TCP 段）→ 明确降级或跳过，并记日志，不伪装执行。

### 3.2 集成语言比较（Rust / C / Lua / NDK）

| 方案 | 说明 | 优点 | 缺点 | 推荐 |
|---|---|---|---|---|
| Rust：`novpn-core` → `.so` + JNI（cargo-ndk） | 复用本项目自有代码 | 同一套逻辑、内存安全、MIT、已有单测/回放 | 需写 JNI 与 netstack 绑定 | 首选 |
| C：移植 zapret2 `nfq2/` 经 NDK | 直接用 zapret2 | 功能最全 | 深度绑定 NFQUEUE/WinDivert + Lua；未 root 大半用不上；维护成本高 | 仅 root/NFQUEUE 线参考 |
| Lua：嵌 zapret-antidpi.lua | 策略可热更 | 灵活 | 数据面跑 Lua 风险高、体积/功耗、与 §5 安全冲突 | 不用于数据面 |
| 纯 Java/Kotlin 网络栈 | 全 JVM | 无 JNI | 性能/GC 抖动差，解析要重写 | 否 |

推荐【首选方案】：Rust `novpn-core` 编 `.so`，JNI 暴露“控制面（下发配置/启停）+ 数据面（决策函数）”；用户态 TCP 栈优先评估 Rust 的 smoltcp（与 Rust 栈同语言，无跨语言缓冲区问题），lwIP（C，成熟但需 FFI）与 gVisor netstack（Go，体积大）作对比。【待核验：smoltcp 对“被动终止来自 TUN 的连接 + 大并发”的适配成本】

### 3.3 数据所有权与资源策略

- 缓冲区：TUN 读入的包缓冲归读线程所有；交给 `novpn-core` 用借用/切片（core 已是借用式 `Dissect<'a>`，【事实：`dissect.rs`】），不跨线程转移所有权。
- 线程安全：每条 flow 绑定单一 worker，避免对同一连接并发；`novpn-core` 动作声明 `Send + Sync`（【事实：`strategy/mod.rs` `trait DesyncAction: Send + Sync`】）。
- 背压：TUN 读 → 处理 → relay 用有界队列；目标 socket 写阻塞时对该 flow 施加背压，不无限缓存。
- 超时/回滚/释放：每 flow 设连接/空闲超时；失败连接显式关闭 socket、从 conntrack 删除；service 停止时统一回收 fd、socket、线程。
- 错误回滚：desync 执行中途失败 → 回退为直连该 flow（透明代理但不混淆），记录一次失败而非整体崩溃。

### 3.4 Lua 的处置

zapret2 数据面用嵌入式 Lua（【事实：`nfq2/lua.c`、`lua/zapret-antidpi.lua`】）。NO_VPN 已用 Rust 内置常用动作、不跑 Lua（【事实：README“NO_VPN 不运行 Lua”】）。Android 版沿用“不在数据面跑 Lua”；若将来要热更策略，限制为“解析期加载受限 DSL（即现有 `--lua-desync=` 子集）”，在控制面解析成动作实例，数据面只跑编译好的 Rust 动作。绝不在 UI 线程或每包路径启动 Lua 解释器。

---

## 4. Android 流量接入方案比较

### 路线 A：VpnService + 用户态网络栈 + 透明 TCP/UDP 转发（第一阶段）

- 机制：`establish()` 拿 TUN；native 栈终止 app 的 TCP、代理到目标（protected socket）；UDP 按会话转发。desync 在出站字节流/数据报上做。
- TCP 语义变化（必须明说）：zapret2 的“直接修改原连接报文”在此失效——原连接被本地终止，公网上是你新建的连接。只能做流级 split/disorder/fake 与 payload 改写，不能做裸报文头部欺骗。
- QUIC：可按数据报转发并改 Initial，保真度较好。
- 兼容性：几乎所有未 root Android 8+。
- 性能：用户态栈 + 两段拷贝，吞吐/功耗差于内核路径；需实测。
- 原始报文保真度：低（这是方案本质限制）。
- 开发成本：中高（netstack + 适配层）。
- Play 分发风险：VPN 类需声明、前台服务与隐私政策合规；【待核验：当前 Play 政策细则需单独核对】。

### 路线 B：Root + NFQUEUE（可选后续）

- 机制：等价 Linux `nfqws2`：iptables/nftables 把包送 NFQUEUE，用户态给 verdict 并 `rawsend` 伪造裸包（【事实：zapret2 `nfq2/nfqws.c`、`darkmagic.c`】）。可近乎原样复用 `novpn-core` 全部（含 `send.rs`/`packet`）。
- 兼容性：仅 root 设备；需内核含 NFQUEUE/iptables（Android 内核常缺省未编，需【待核验】逐机型）。
- 性能/保真度：高、保真（真正改原连接）。
- QUIC：与 Linux 版同等。
- 成本：中（复用多），但依赖 root 环境与内核能力，受众小。
- Play 分发：需 root，基本不走 Play。

对比小结：A 覆盖面广但能力受限且保真度低；B 能力强保真高但依赖 root + 内核。建议 A 为主线、B 为独立插件式后续，二者共用 `novpn-core` 的解析/策略/conntrack，差异集中在“发射/接入层”。

警示（按 spec 要求）：不得把“用了 VpnService”错写成“等于无需服务器的普通 socket 转发天然等价于原始报文注入”。VpnService 的 socket 转发恰恰做不到原始报文注入。

---

## 5. 安全、隐私与许可

- 数据面默认全部本机完成，不连任何第三方 VPN/代理服务器（流量直连目标）。
- 禁止收集/上传用户流量、域名、密钥、抓包内容。诊断导出必须用户主动触发并脱敏（去除 SNI/IP 明文、仅留计数与动作轨迹）。
- 最小权限：仅 VPN + 前台服务 + 通知；hostlist/配置存应用私有目录；日志默认不含敏感 payload。
- 许可核验（【事实】）：
  - NO_VPN：MIT（本仓 `LICENSE`）。
  - zapret2：MIT（`docs/LICENSE.txt`）；本仓已附 `licenses/zapret2-MIT.txt`。
  - WinDivert：LGPLv3/GPLv2（本仓 `licenses/WinDivert-LGPLv3-GPLv2.txt`）——Android 版不含 WinDivert，故此依赖在 Android 版应移除，`THIRD_PARTY_NOTICES.md` 需相应更新。【待核验：Android 新增依赖（netstack 如 smoltcp=MIT/Apache、lwIP=BSD）的 NOTICE 要求逐项登记】
- Android VPN 权限提示、前台服务类型、应用商店政策均需按“当前官方文档”单独核对，不在本文凭记忆下结论【待核验】。

---

## 6. 分阶段交付

- 阶段 0（源码与许可审计 + 原型）：产出本文 + JNI/`.so` 最小可用（cargo-ndk 编出 `novpn-core`，JNI 跑通一个解析调用）。验收：`.so` 在真机加载、调用 `novpn-core` 解析一个 ClientHello 返回 SNI。退出条件：确认 smoltcp/lwIP 选型。
- 阶段 1（VpnService + TUN + 基础转发）：建 TUN、读写、用户态 TCP 终止 + 直连转发（先不 desync）、UDP 转发、`protect()`、前台通知、断线恢复。验收：开 VPN 后正常上网（透明代理），IPv4+IPv6 通。
- 阶段 2（受限协议识别 + 策略引擎适配）：接 `novpn-core` 决策，落地 multisplit / disorder / fake（流级）、http_* 改写、QUIC Initial 切分；适配层把 Verdict/Emit 翻译成 socket 操作，不可翻译项显式降级。验收：对模拟 DPI 封锁的测试站，开策略后可打开、关策略打不开（复用本仓回放/`--auto` 思路）。
- 阶段 3（IPv6/QUIC/DNS/恢复/兼容）：完善 IPv6、QUIC、DNS 嗅探与分流、网络切换恢复。验收：移动/WiFi 切换不中断、QUIC 站点可用。
- 阶段 4（设备/运营商矩阵 + 性能 + 发布）：多机型/多运营商实测、吞吐与功耗调优、发布准备（签名、商店政策核对）。验收：目标机型矩阵通过，吞吐/功耗达标。

每阶段交付物、验收、依赖、退出条件如上；阶段间以“退出条件”为门槛，未过不进下一阶段。

## 7. 测试与风险

测试：
- 单元测试 + 离线 pcap 回放：直接复用 `crates/novpn-core/src/replay.rs` 与现有动作测试（`strategy/actions/tests.rs`）。
- 设备端集成：真机 VpnService 起停、授权、前台存活。
- 网络切换 / IPv6 / QUIC 专项；耗电与吞吐基准。
- 效果验证只在“受控实验环境”用自建被封测试站（如本仓用模拟 DPI 封 `www.wikipedia.org` 的自动测试思路），绝不采集第三方用户流量。

最大风险与验证顺序：
1. VpnService 代理语义 vs 原始报文语义的落差（最高）——先在阶段 0/2 用一两个策略验证“流级 desync 是否真能过某类 DPI”，不行则重估整条路线。
2. 用户态 netstack 的性能/稳定性（smoltcp 大并发）——阶段 1 压测。
3. QUIC/UDP 保真度与 `IP_TTL` 粒度——阶段 2/3。
4. 机型/内核差异（尤其 root/NFQUEUE 线）——阶段 4。

## 8. 最终建议

- 推荐架构：VpnService（未 root）+ Rust 用户态栈 + JNI 复用 `novpn-core`（解析/策略/conntrack/回放），新增“决策→socket 操作”适配层；root/NFQUEUE 作为独立后续插件，那条线整体复用含 `send.rs` 的裸报文引擎。
- 明确不支持（未 root）：裸报文级头部欺骗（TTL/badseq/badsum/md5/ts/ip_id/ipfrag）、精确 TCP 分段与窗口欺骗、syndata。对外文档如实标注“zapret2 子集”。
- 最小可行版本（MVP）：VpnService 透明代理 + multisplit + fake(低TTL诱饵) + http_hostcase + QUIC Initial 切分，针对若干目标站可用。
- 必须先做的技术验证（先于完整 UI）：阶段 0 的 JNI/`.so` 跑通 + 阶段 2 的“单策略流级 desync 能否过 DPI”验证。先投 UI 风险最高。

关键假设与未决问题：
- 【待核验】smoltcp/lwIP 作为“被动终止 TUN 连接”的并发与成本。
- 【待核验】目标 DPI 对“流级（非裸包级）”desync 的敏感度——决定路线 A 的实际有效性。
- 【待核验】Android 各机型对 `IP_TTL`/`IPV6_UNICAST_HOPS` 的 per-socket 行为一致性。
- 【待核验】root 机型 NFQUEUE/iptables 内核支持面。
- 【待核验】Play 商店 VPN 政策与前台服务类型当前要求。

引用（均已核验路径）：
- NO_VPN：`crates/novpn-core/src/lib.rs`、`strategy/dissect.rs`、`strategy/mod.rs`、`strategy/send.rs`、`strategy/actions/mod.rs`、`conntrack.rs`、`proto/{tls,quic,http}.rs`、`filter/*`、`replay.rs`、`crates/novpn-win/src/divert.rs`、`README.md`、`LICENSE`、`THIRD_PARTY_NOTICES.md`、`licenses/*`。
- zapret2：`nfq2/nfqws.c`、`nfq2/darkmagic.c`、`nfq2/lua.c`、`lua/`、`docs/LICENSE.txt`。
- Android VpnService / Play 政策：官方文档【待核验，需按发布时最新版核对】。
