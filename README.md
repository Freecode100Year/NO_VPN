# NO_VPN

## 📱 安卓版下载（免直连突破 DPI 封锁，不走代理）

- 免 root 版（推荐大多数人，点一下授权即可）：[NoVpn-android-universal.apk](https://github.com/Freecode100Year/NO_VPN/releases/download/android-v0.1.0/NoVpn-0.1.0-android-universal.apk)
- root 版（已 root 手机，还原度最高）：[NoVpnRoot-android-universal.apk](https://github.com/Freecode100Year/NO_VPN/releases/download/android-v0.1.0/NoVpnRoot-0.1.0-android-universal.apk)
- 全部版本与更新：[Releases 页面](https://github.com/Freecode100Year/NO_VPN/releases) · 说明见 [android-vpn/](android-vpn/)（免 root）和 [android-root/apk/](android-root/apk/)（root）

![NO_VPN 图形界面：自动优选完成，正在用选出的策略运行](docs/images/gui-running.png)

<p>
<img src="docs/images/gui-service.png" width="49%" alt="安装为服务后的界面">
<img src="docs/images/gui-check.png" width="49%" alt="检查参数：显示 profile 与 WinDivert 过滤器">
</p>

<p>
<img src="docs/images/gui-auto.png" width="400" alt="自动优选找到有效策略后的询问">
<img src="docs/images/gui-update.png" width="420" alt="点“更新”发现新版本后的提示">
</p>

<sub>首图与自动优选的截图来自 0.5.0 的自动测试（用模拟 DPI 封锁 www.wikipedia.org），其余摄于 Windows 11 Pro 25H2 虚拟机（0.3.x，还没有“自动优选”一行）。</sub>

Windows 上的报文级 DPI 对抗工具。它不是 VPN，也不是代理：程序只在本机用 WinDivert 截获自己发出的少量关键报文（TCP 握手、TLS ClientHello、HTTP 请求、QUIC Initial），按策略切分、乱序或插入伪造报文后再发出，让中间的 DPI 设备识别失败。流量仍然直连目标服务器。

参数与 zapret2 的 `winws2` 兼容：常见的 `--wf-*`、`--filter-*`、`--hostlist*`、`--payload`、`--in-range/--out-range`、`--lua-desync=动作:参数` 写法可以直接沿用。区别是 NO_VPN 不运行 Lua，zapret-antidpi.lua 中常用的动作都已用 Rust 内置实现。

- 项目地址：<https://github.com/Freecode100Year/NO_VPN>
- 下载：<https://github.com/Freecode100Year/NO_VPN/releases>（每次更新的内容见文末的[更新记录](#更新记录)）

> **状态**：0.5.1，开发早期。核心逻辑有单元测试和离线回放覆盖，命令行版本、服务和图形界面都已在 Windows 11 Pro 25H2 上实际运行测试（见 [docs/windows-test.md](docs/windows-test.md)）。欢迎在更多 Windows 10/11 x64 环境中试用并反馈。

## 下载与准备

1. 只支持 **Windows 10/11 x64**（不支持 ARM64，WinDivert 没有 ARM64 驱动）。
2. 从[发布页](https://github.com/Freecode100Year/NO_VPN/releases)下载最新的 `NO_VPN-版本-windows-x64.zip`，解压到一个单独的目录。压缩包里已附带 WinDivert 2.2.2 官方的 `WinDivert.dll` 和 `WinDivert64.sys`。
   如果是自己编译，请从 WinDivert 官方发布页 <https://github.com/basil00/WinDivert/releases> 下载 **WinDivert 2.2.2**，把压缩包 `x64` 目录里的这两个文件放到 `no_vpn.exe` 所在目录。
3. 以管理员身份运行（程序内嵌了 UAC 清单，双击会弹出提权确认）。

目录结构：

```
no_vpn_gui.exe    图形界面
no_vpn.exe        命令行版本（服务也运行它）
WinDivert.dll
WinDivert64.sys
examples\default.conf
```

## 快速开始

不知道该用什么参数时，先用[自动优选](#自动优选)：打开 `no_vpn_gui.exe`，填入打不开的网站，点“自动优选”。命令行写法：

```bat
no_vpn.exe --auto=www.youtube.com,www.microsoft.com
no_vpn.exe @no_vpn_auto.conf
```

自己写参数的例子：

```bat
no_vpn.exe --wf-tcp-out=80,443 --wf-udp-out=443 ^
  --filter-tcp=80,443 --payload=tls_client_hello,http_req ^
    --lua-desync=fake:blob=fake_default_tls:tcp_md5 ^
    --lua-desync=multisplit:pos=1,midsld ^
  --new ^
  --filter-udp=443 --filter-l7=quic --payload=quic_initial ^
    --lua-desync=fake:blob=fake_default_quic:repeats=6
```

也可以把参数写进文件，用 `no_vpn.exe @配置文件` 启动。示例见 [`examples/default.conf`](examples/default.conf)。

不同地区、不同运营商有效的策略不一样。手动调整时，建议先用单一动作试验（例如只用 `multisplit:pos=1`），再逐步叠加 `fake`、`fooling` 等选项。

## 自动优选

程序在你的网络上逐个实测 12 种内置策略，选出能打开目标网站的一种：

1. 先不使用策略访问每个网站。如果都能打开，会告诉你不需要 NO_VPN。
2. 依次启用每种策略再访问，从改动最小的开始。会让原本正常的网站打不开的策略直接淘汰；已有 3 种能打开全部网站时提前结束。
3. 对结果最好的几种再测 3 轮，稳定的才会被选中；效果相同时选改动较小的。

使用建议和限制：

- 测试网站里既要有打不开的，也要有一个平时正常的（默认列表中的 `www.microsoft.com` 就是这个作用）。最多 16 个，用逗号分隔。
- 每次测试都新建连接、验证证书，并读取最多 64 KB 内容，可以发现“握手成功但下载卡住”的情况。显示的耗时仅供参考，不参与选择。
- 只测试 HTTPS（TCP 443）。生成的配置也包含 HTTP 和 QUIC（HTTP/3）的通用设置，但这两项没有经过测试。
- 通常需要几分钟，可以随时停止。期间本机其它新建的 HTTPS 连接也会经过正在测试的策略，可能短暂打不开。
- IP 被封锁、DNS 被篡改时，改变报文没有作用，程序会报告没有有效策略；域名完全无法解析的网站会被跳过并提示。
- 测试不经过系统代理。开着 VPN 或 TUN 模式的软件时请先关闭，否则结果没有意义。NO_VPN 服务正在运行时需要先卸载或停止。

命令行选项：`--auto[=网站,网站...]`、`--auto-out=文件`（默认 `no_vpn_auto.conf`，已存在则覆盖）、`--auto-rounds=N`（每种策略测几轮，默认 2）。

## 图形界面

双击 `no_vpn_gui.exe`：

- 在“测试网站”里填入网站，点“自动优选”；找到有效策略后会询问是否载入并启动；
- 从“预设”里选一个起点，点“载入预设”，参数框里的写法与配置文件完全相同，可以直接修改；
- “检查参数”只解析参数、显示 profile 与生成的 WinDivert 过滤器；“启动 / 停止”在界面里运行，下方实时显示统计和日志，勾选“详细日志”可看到每个报文的处理过程；
- “安装为服务”把当前参数保存为程序目录下的 `no_vpn.conf`，并注册为开机自启的 Windows 服务（需要同目录有 `no_vpn.exe`）；“卸载服务”停止并删除它。

- 窗口底部显示项目地址（点击在浏览器中打开）、当前版本和“更新”按钮。

界面里编辑的参数保存在 `no_vpn_gui.conf`，下次打开自动载入。

## 更新程序

点图形界面右下角的“更新”：

1. 程序读取 GitHub 上的最新发布，与当前版本比较；已是最新时会直接告诉你。
2. 有新版本时可以选择“是”自动更新，或“否”先打开发布页查看更新内容。
3. 自动更新会下载压缩包，并按 GitHub 给出的 SHA-256 校验，不一致就放弃。校验通过后停止界面里正在运行的实例，替换程序目录里有变化的文件，重启已安装的服务，最后重新打开界面。被替换的旧文件先改名为 `*.old`，下次启动时自动删除。你的 `no_vpn_gui.conf`、`no_vpn.conf`、hostlist 等文件不会被改动。

更新会访问 `api.github.com` 和 `github.com`，并使用系统的代理设置。不用界面时，也可以手动从发布页下载，解压覆盖原目录。

## 作为 Windows 服务运行

```bat
no_vpn.exe --install-service @default.conf
no_vpn.exe --uninstall-service
```

`--install-service[=服务名]` 把同一行的其余参数原样记录为服务的启动参数（工作目录也会记下，相对路径照常可用），设置为开机自动启动、失败后自动重启，并立即启动。服务没有控制台，信息写入 `no_vpn.exe` 同目录的 `服务名-service.log`；`--debug=@文件` 照常可用。服务运行时，再用相同过滤器在前台启动会被拒绝（加 `--wf-dup-check=0` 可以强制）。

## 工作方式

```
网卡 ─► WinDivert 过滤器（--wf-*，粗筛：只送端口匹配的包）
      ─► 连接跟踪（SYN 建立，统计每个方向的包数/字节/相对序号）
      ─► 协议识别（TLS ClientHello / HTTP / QUIC），跨分段 ClientHello 自动重组；
         QUIC Initial 自动解密，跨多个数据报的 ClientHello 也会重组，可按 SNI 匹配 hostlist
      ─► 选择 profile（端口、L7 协议、hostlist、ipset，按顺序第一个匹配）
      ─► 依次执行该 profile 的动作（payload 与 in/out-range 过滤）
      ─► 发送生成的报文 / 原样放行 / 丢弃原包
```

- 默认 `--wf-tcp-empty=0`：不截获无负载的 ACK，CPU 占用低。代价是计数器 `n` 只统计被截获的包。
- 伪造报文默认靠 TTL、错误校验和、TCP MD5 选项、错误的序号/确认号等方式让服务器丢弃，而让 DPI 看到。
- `--hostlist-auto=文件`：检测到连接被干扰（重传、首个响应是 RST、HTTP 跳转到其它域名，或 UDP 只发不收）时，失败计数达到阈值，就把域名写入文件，后续连接对它启用策略。

## 支持的动作

| 动作 | 作用 |
|---|---|
| `fake` | 在真实数据前发送伪造数据（blob），可配合 `ip_ttl`、`ip_autottl`、`badsum`、`tcp_md5`、`tcp_seq` 等，也可修改 TLS（`tls_mod=rnd,rndsni,dupsid,sni=域名,padencap`）。`clone` 用本次连接的真实 ClientHello 现场生成伪造包；对 QUIC，TLS 伪造包会被加密成真正的 Initial（见下文“实时伪造”） |
| `multisplit` / `multidisorder` | 按位置标记把数据切成多段，正序或倒序发送，支持 `seqovl` |
| `fakedsplit` / `fakeddisorder` | 每段之前或之后夹带同长度的伪造段 |
| `hostfakesplit` | 把主机名单独切出，并在其前后发送伪造主机名 |
| `tcpseg` | 只发送指定区间的数据段 |
| `syndata` | 在 SYN 中携带数据 |
| `wsize` / `wssize` | 修改窗口大小，迫使对端分段 |
| `http_hostcase` / `http_domcase` / `http_methodeol` / `http_unixeol` | 改写 HTTP 请求头 |
| `pktmod` / `send` / `drop` / `rst` / `pass` | 修改、复制、丢弃报文，发送 RST |
| `rstguard` | NO_VPN 新增：丢弃 TTL 与服务器不符的入站 RST（中间设备注入的重置），`ttl_delta=N` 设置允许的差值，默认 2 |

位置标记：数字（负数表示从末尾算）、`host`、`endhost`、`sld`、`midsld`、`endsld`、`method`、`extlen`、`sniext`，可以写成 `midsld+1` 的形式。NO_VPN 另外支持 `N%`（按百分比定位）。

运行 `no_vpn.exe --help` 查看全部选项。

### 实时伪造

伪造包都是在截获每个连接的第一个数据包时现场生成的：

- **克隆指纹（`fake:clone`）**：以本次连接的真实 ClientHello 为底，只用 `tls_mod` 换掉域名（`sni=域名` 或 `rndsni`），密码套件、扩展顺序、key_share 等都和浏览器一模一样，DPI 无法按 JA3/JA4 指纹分辨真假。对应 zapret2 的 `tls_client_hello_clone`。
  `--lua-desync=fake:clone:tls_mod=rndsni:tcp_md5:repeats=2`
- **QUIC 加密伪造**：QUIC 连接上，如果伪造数据是 TLS ClientHello（`blob=fake_default_tls` 或 `clone`），会按 RFC 9001 加密成真正的 Initial 数据报：QUIC 版本（v1/v2）、连接 ID 长度、数据报大小都和浏览器的一致，连接 ID 随机生成，大的 ClientHello 自动分成多个数据报。会解密 Initial 的 DPI 能读到伪造的域名。
  `--lua-desync=fake:clone:tls_mod=rndsni:repeats=4`
  原来的写法（`blob=fake_default_quic` 或自己抓取的 Initial 文件）照旧原样发送。
- **随机化**：没有指定 `--seed` 时，每次启动用系统随机数初始化，`rnd`、`rndsni` 和随机连接 ID 每次运行都不同；`--replay-pcap` 仍用固定种子，结果可复现。
- **拦截注入的 RST（`rstguard`）**：记录服务器 SYN,ACK 的 TTL，之后 TTL 相差超过 `ttl_delta` 的 RST 判定为中间设备伪造并丢弃，连接得以继续。它只看入站报文，不需要写 `--in-range`；第一个到达的就是 RST 时照常放行。误判会让连接等到超时才断开，所以默认不启用。

注意：UDP 伪造包只能靠 TTL（`ip_ttl=`）或 `badsum` 阻止服务器接收；不加时伪造的 Initial 会到达服务器，因为连接 ID 是随机的，只会形成一个被浏览器忽略的空连接，不影响真实连接。图形界面的预设“实时伪造”包含以上全部功能。

## 与 winws2 的差异

- 不运行 Lua，`--lua-init`、`--lua-gc`、`--writable` 会被忽略（并给出提示）。依赖 Lua 运行时的动作（`luaexec`、`circular`、`condition` 等）不支持；`tls_client_hello_clone` 的功能由 `fake:clone` 提供。
- 不支持按 WiFi 名称、网络位置、进程过滤，不支持服务器模式和 `udp2icmp`。
- hostlist 和 ipset 文件可以是 gzip 压缩的；`--hostlist-auto` 的文件需要追加写入，只能用未压缩的文本。
- 新增：`--auto` 自动优选策略，`--replay-pcap` 离线回放，以及 WinDivert 队列参数 `--wf-queue-*`、`--reasm-timeout`。
- 新增：`fake` 的 `clone` 参数、QUIC 伪造包自动加密、`rstguard` 动作；不写 `--seed` 时随机种子每次启动不同（winws2 里伪造包的随机化由 Lua 完成）。

## 常见问题（Windows 11）

| 现象 | 处理 |
|---|---|
| 提示需要管理员权限 | 右键“以管理员身份运行”，或在管理员终端里启动 |
| 找不到 WinDivert.dll / WinDivert64.sys | 两个文件都要放在 `no_vpn.exe` 同目录，且必须来自 x64 目录 |
| 错误码 654（已加载其它版本的驱动） | 退出 GoodbyeDPI、旧版 zapret 等同样使用 WinDivert 的程序，然后在管理员终端执行 `sc stop windivert` |
| 错误码 1275（驱动被阻止） | 杀毒软件可能把 WinDivert 识别为“黑客工具”，请把它加入白名单；企业策略或部分虚拟机/沙箱环境不允许加载驱动 |
| 错误码 577（签名校验失败） | 安装最新 Windows 更新，重新下载 WinDivert |
| 错误码 1753 | 启动“Base Filtering Engine”服务：`sc start bfe` |
| 同时开着 VPN 或代理 | 经过 VPN 隧道的流量对外是加密的，NO_VPN 不起作用，也没有必要 |
| 开启后所有网站都打不开 | 本机或网关上有终结 TCP 的代理/TUN 软件时，依赖 TTL 的伪造包会被当成真实数据。请改用 `badsum`、`ip_ttl=1` 或 `ip_autottl` |

## 离线验证（任何系统）

没有 Windows 机器也能检查策略：

```sh
no_vpn --replay-pcap=抓包.pcap --replay-out=结果.pcap --debug=1 \
  --filter-tcp=443 --lua-desync=multidisorder:pos=1,midsld
```

输入可以是 pcap 或 pcapng 文件（Wireshark 默认保存的格式）。`--replay-local=CIDR` 用来指定本机地址，程序据此判断报文方向。

## 从源码构建

```sh
# Windows 上
cargo build --release
# Linux 上交叉编译（需要 cargo-xwin）
cargo xwin build --release --target x86_64-pc-windows-msvc
```

工程结构（依赖单向：cli → win → core）：

- `crates/novpn-core`：纯计算，不做 I/O。唯一的依赖是 RustCrypto（用于解密 QUIC Initial）。包括报文解析与构造、TLS/HTTP/QUIC 识别、过滤器、连接跟踪、全部动作，以及 `replay` 引擎（输入一个报文，输出要发送的报文序列）。
- `crates/novpn-win`：WinDivert 过滤器字符串生成（与 winws2 逐字节一致）、`WINDIVERT_ADDRESS` 布局、收发循环，以及运行时加载 WinDivert.dll 的 FFI。
- `crates/novpn-cli`：`no_vpn.exe`，负责参数解析、配置文件、列表加载、pcap 回放、服务安装和 UAC 清单；解析部分也作为库给界面使用。
- `crates/novpn-gui`：`no_vpn_gui.exe`，原生 Win32 界面（不依赖 OpenGL/GPU，虚拟机和远程桌面里也能用），引擎在界面进程的后台线程里运行。

性能：`cargo run --release -p novpn-core --example bench` 测量引擎本身的吞吐（2 万条连接的握手 + ClientHello 约 140 万包/秒，已建立连接的数据包约 200 万包/秒，单核）。实际瓶颈在 WinDivert 的内核与用户态往返，过滤器只放行关键报文就是为此。

测试：`cargo test --workspace`。`scripts/e2e-windows.ps1` 在 Windows 上用真实的 WinDivert 和一个模拟 DPI（`fakedpi` 示例）端到端测试自动优选，每次推送由 GitHub Actions 运行。

## 许可证

NO_VPN 以 [MIT](LICENSE) 许可发布。

- 策略语义、过滤器字符串和默认伪造 ClientHello 移植自 [zapret2](https://github.com/bol-van/zapret2)（MIT，© bol-van）。
- WinDivert 采用 LGPLv3 / GPLv2 双许可。源码仓库不包含 WinDivert，程序也不静态链接它，只在运行时从程序目录加载 `WinDivert.dll`，用户可以自行替换。发布的压缩包原样附带官方 WinDivert 2.2.2，并在 `licenses/` 中附上许可证全文（源码：<https://github.com/basil00/WinDivert>）。

详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 免责声明

本工具仅用于在合法前提下改善网络连通性和进行网络研究。请遵守所在地的法律法规。

## 更新记录

新版本在上。每次发布都会在这里写明更新内容。

### 0.5.1（2026-12-27）

日常维护，功能和用法不变。

- 修复依赖 ctutils 的已知安全问题 RUSTSEC-2026-0385（AES-GCM 中的比较不是常量时间）。NO_VPN 只用它解密 QUIC 握手包，这部分密钥本来就是公开的，实际影响很小。
- 依赖更新：aes 0.9.4、sha2 0.11.3、flate2 1.2.0 等。编译所需的最低 Rust 版本从 1.85 提高到 1.89。
- 按新版 Rust 的建议精简了部分代码写法，逻辑不变。
- 自动测试使用的 GitHub Actions 组件升级到最新版。

### 0.5.0（2026-12-23）

- 新增“自动优选”：在你的网络上实测 12 种内置策略，淘汰会影响正常网站的，复测后选出一种。图形界面填入网站点一下即可，命令行用 `--auto`。
- `--replay-pcap` 可以直接读取 pcapng，不用再转换。
- `--hostlist`、`--ipset` 等列表文件支持 gzip 压缩。
- 每次提交都在真实的 Windows 上用 WinDivert 和模拟 DPI 自动测试命令行与图形界面。

### 0.4.0（2026-12-22）

- 新增 `fake:clone`：伪造的 ClientHello 由本次连接的真实 ClientHello 现场生成，只换域名，指纹与浏览器完全一致（TCP 和 QUIC 都支持）。
- QUIC 伪造包现在会被加密成真正的 Initial 数据报（v1/v2，随机连接 ID，大小与浏览器的数据报一致，大的 ClientHello 自动分成多个数据报），会解密 Initial 的 DPI 也能读到伪造的域名。
- 新增 `rstguard` 动作：丢弃 TTL 与服务器不符的入站 RST，拦截中间设备注入的连接重置。
- 不写 `--seed` 时，随机种子每次启动都不同，`rnd`、`rndsni` 生成的伪造内容不再每次运行都一样。
- 图形界面新增预设“实时伪造”。
- 已在 Windows 11 上用 Edge 实测：开启后 TCP 和 HTTP/3 网页正常打开，抓包解密确认伪造的 Initial 有效、域名随机、长度与真实的一致。

### 0.3.1（2026-12-21）

- 修复：带 UTF-8 BOM 的配置文件（例如用记事本保存的）第一行参数无法识别。
- 更新对话框同时注明「是 / Yes」「否 / No」「取消 / Cancel」，英文版 Windows 上也能看懂。
- 已实测“更新”按钮的完整流程：发现新版本、下载并校验、替换文件、重启服务、重新打开界面，用户的配置和 hostlist 保持不变。

### 0.3.0（2026-12-21）

- 图形界面底部新增项目地址（可点击打开）、当前版本号和“更新”按钮。
- “更新”按钮：检查 GitHub 最新发布，下载后校验 SHA-256，自动替换程序文件、重启已安装的服务并重新打开界面；也可以先打开发布页查看更新内容。
- `no_vpn.exe --version` 和 `--help` 显示项目地址。
- 自述文件重新整理：顶部加入界面截图，新增“下载与准备”“更新程序”和本节更新记录。
- 详细日志、参数错误提示全部改为中文（动作结果显示为“放行原包 / 修改原包 / 丢弃原包”）。
- 修复：程序出错时，即使输出被重定向（脚本、隐藏窗口），也会一直等待回车。
- 修复：从控制台误用 `--service` 时，服务日志里多写一行“以服务启动”。

### 0.2.0（2026-12-20）

- 新增图形界面 `no_vpn_gui.exe`：预设、参数编辑、检查参数、启动/停止、实时统计与日志、一键安装或卸载服务。原生 Win32 界面，不需要显卡。
- 新增 Windows 服务模式：`--install-service` / `--uninstall-service`，服务开机自启，崩溃后自动重启，日志写入程序目录。
- 新增 QUIC Initial 解密（v1、v2），可按 SNI 匹配 hostlist；分成多个报文发送的 QUIC ClientHello 会先重组。
- `--reasm-disable=quic_initial` 生效。
- 修复：服务运行时，在前台用相同过滤器启动没有被拒绝。
- 修复：暂存后重发的报文会重新计算校验和。
- 性能：定时任务只检查有暂存报文的连接，全表过期扫描改为每秒一次。新增 `bench` 基准示例。

### 0.1.0（2026-12-20）

- 首个版本：基于 WinDivert 的报文级 DPI 对抗，参数兼容 winws2。
- 动作：fake、multisplit、multidisorder、fakedsplit、fakeddisorder、hostfakesplit、tcpseg、syndata、wsize/wssize、HTTP 头改写、pktmod、send、drop、rst。
- profile 匹配：端口、L7 协议、hostlist、ipset，以及自动 hostlist；`--payload`、`--in-range` / `--out-range`；跨分段 TLS ClientHello 重组。
- WinDivert 过滤器生成与 winws2 逐字节一致；UAC 清单；动态加载 WinDivert.dll。
- `--replay-pcap` 离线回放，没有 Windows 也能验证策略。
