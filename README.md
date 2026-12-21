# NO_VPN

Windows 上的报文级 DPI 对抗工具。它不是 VPN，也不是代理：程序只在本机用 WinDivert 截获自己发出的少量关键报文（TCP 握手、TLS ClientHello、HTTP 请求、QUIC Initial），按策略切分、乱序或插入伪造报文后再发出，让中间的 DPI 设备识别失败。流量仍然直连目标服务器。

参数与 zapret2 的 `winws2` 兼容：常见的 `--wf-*`、`--filter-*`、`--hostlist*`、`--payload`、`--in-range/--out-range`、`--lua-desync=动作:参数` 写法可以直接沿用。区别是 NO_VPN 不运行 Lua，zapret-antidpi.lua 中常用的动作都已用 Rust 内置实现。

> **状态**：0.2.0，开发早期。核心逻辑有单元测试和离线回放覆盖，并已在 Windows 11 Pro 25H2 上实际运行测试（见 [docs/windows-test.md](docs/windows-test.md)）。欢迎在更多 Windows 10/11 x64 环境中试用并反馈。

## 准备

1. 只支持 **Windows 10/11 x64**（不支持 ARM64，WinDivert 没有 ARM64 驱动）。
2. 从 WinDivert 官方发布页 <https://github.com/basil00/WinDivert/releases> 下载 **WinDivert 2.2.2**，从压缩包的 `x64` 目录取出 `WinDivert.dll` 和 `WinDivert64.sys`，放到 `no_vpn.exe` 所在目录。
3. 以管理员身份运行（程序内嵌了 UAC 清单，双击会弹出提权确认）。

目录结构：

```
no_vpn.exe        命令行版本（服务也运行它）
no_vpn_gui.exe    图形界面（可选）
WinDivert.dll
WinDivert64.sys
```

## 快速开始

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

不同地区、不同运营商有效的策略不一样。建议先用单一动作试验（例如只用 `multisplit:pos=1`），再逐步叠加 `fake`、`fooling` 等选项。

## 图形界面

双击 `no_vpn_gui.exe`：

- 从“预设”里选一个起点，点“载入预设”，参数框里的写法与配置文件完全相同，可以直接修改；
- “检查参数”只解析参数、显示 profile 与生成的 WinDivert 过滤器；“启动 / 停止”在界面里运行，下方实时显示统计和日志，勾选“详细日志”可看到每个报文的处理过程；
- “安装为服务”把当前参数保存为程序目录下的 `no_vpn.conf`，并注册为开机自启的 Windows 服务（需要同目录有 `no_vpn.exe`）；“卸载服务”停止并删除它。

界面里编辑的参数保存在 `no_vpn_gui.conf`，下次打开自动载入。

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
| `fake` | 在真实数据前发送伪造数据（blob），可配合 `ip_ttl`、`ip_autottl`、`badsum`、`tcp_md5`、`tcp_seq` 等，也可修改 TLS（`tls_mod=rnd,rndsni,dupsid,sni=域名,padencap`） |
| `multisplit` / `multidisorder` | 按位置标记把数据切成多段，正序或倒序发送，支持 `seqovl` |
| `fakedsplit` / `fakeddisorder` | 每段之前或之后夹带同长度的伪造段 |
| `hostfakesplit` | 把主机名单独切出，并在其前后发送伪造主机名 |
| `tcpseg` | 只发送指定区间的数据段 |
| `syndata` | 在 SYN 中携带数据 |
| `wsize` / `wssize` | 修改窗口大小，迫使对端分段 |
| `http_hostcase` / `http_domcase` / `http_methodeol` / `http_unixeol` | 改写 HTTP 请求头 |
| `pktmod` / `send` / `drop` / `rst` / `pass` | 修改、复制、丢弃报文，发送 RST |

位置标记：数字（负数表示从末尾算）、`host`、`endhost`、`sld`、`midsld`、`endsld`、`method`、`extlen`、`sniext`，可以写成 `midsld+1` 的形式。NO_VPN 另外支持 `N%`（按百分比定位）。

运行 `no_vpn.exe --help` 查看全部选项。

## 与 winws2 的差异

- 不运行 Lua，`--lua-init`、`--lua-gc`、`--writable` 会被忽略（并给出提示）。依赖 Lua 运行时的动作（`luaexec`、`circular`、`condition` 等）不支持。
- 不支持按 WiFi 名称、网络位置、进程过滤，不支持服务器模式和 `udp2icmp`。
- 列表文件不支持 gzip 压缩，请先解压。
- 新增：`--replay-pcap` 离线回放，以及 WinDivert 队列参数 `--wf-queue-*`、`--reasm-timeout`。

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

输入可以是 Wireshark 保存的 pcap 文件（pcapng 需先转换）。`--replay-local=CIDR` 用来指定本机地址，程序据此判断报文方向。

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

测试：`cargo test --workspace`。

## 许可证

NO_VPN 以 [MIT](LICENSE) 许可发布。

- 策略语义、过滤器字符串和默认伪造 ClientHello 移植自 [zapret2](https://github.com/bol-van/zapret2)（MIT，© bol-van）。
- WinDivert 采用 LGPLv3 / GPLv2 双许可。NO_VPN 不包含、也不静态链接 WinDivert，只在运行时从程序目录加载 `WinDivert.dll`，用户可以自行替换。如果你把 WinDivert 和 NO_VPN 打包一起分发，需要附带 WinDivert 的许可证文本，并注明其源码地址。

详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 免责声明

本工具仅用于在合法前提下改善网络连通性和进行网络研究。请遵守所在地的法律法规。
