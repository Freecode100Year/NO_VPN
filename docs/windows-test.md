# Windows 实机测试记录

## 2026-12-20 · Windows 11 Pro 25H2（build 26200，x64，KVM 虚拟机）

环境：Defender 实时保护开启，VBS/内存完整性关闭，Secure Boot 未启用。WinDivert 2.2.2 官方发布包（驱动签名有效）。

| 项目 | 结果 |
|---|---|
| `--version`、`--dry-run @default.conf` | 通过 |
| 缺少 WinDivert.dll | 正确提示错误码 126 和放置位置 |
| 不支持的选项（`--ssid-filter`） | 给出明确的中文错误 |
| WinDivert 驱动加载与打开（2.2） | 通过，Defender 未拦截 |
| 批量收包、重新注入、生成报文发送 | 通过（pktmon 抓包确认报文顺序、TTL、长度） |
| Ctrl+C 退出 | 约 2 秒内退出，打印统计，网络恢复正常 |

各策略下 `curl` 访问 example.com（HTTPS、HTTP）、www.google.com、www.cloudflare.com，全部返回 200：

`multisplit`、`multidisorder`、`multisplit:seqovl`、`fake:badsum`、`fake:ip_ttl=1`、`fake:ip_autottl`、`fakedsplit`、`hostfakesplit`、`fake:tcp_md5`、`http_hostcase`+`http_methodeol`、`wssize`。

注意：该虚拟机的出口在 2 跳处终结 TCP（服务器方向 TTL 为 62）。在这种网络里，TTL ≥ 3 的伪造包会被当成真实数据接收，导致连接失败。这是环境造成的，不是程序问题。在有代理、TUN 模式软件或用户态 NAT 的网络中，请用 `badsum`、`ip_ttl=1` 或 `ip_autottl` 一类不依赖远端丢包的伪造方式。

### Edge 159（真实浏览器 ClientHello，含 ML-KEM，超过一个分段）

| 项目 | 结果 |
|---|---|
| TCP：1739–1833 字节的 ClientHello 分 2 段到达 | 正确重组，`fake:badsum` + `multisplit` 生效，页面正常加载 |
| QUIC：ClientHello 跨 2 个 Initial 数据报 | 解密并重组为 1699 字节，按 SNI 命中 `--hostlist-domains=google.com`，页面正常加载 |

## 0.3.0：服务与图形界面（2026-12-21）

测试在同一台 Windows 11 Pro 25H2 虚拟机中进行，由测试脚本通过 Win32 消息操作界面并截图。

### 服务（命令行）

| 项目 | 结果 |
|---|---|
| `--install-service` | 服务安装为自动启动并立即运行，命令行记录了 `--workdir` 和全部参数 |
| 服务运行时，在前台用相同过滤器启动 | 被拒绝，提示“已有一个使用相同过滤器的 NO_VPN 在运行（可能是已安装的服务）” |
| 经过服务的流量 | google.com、example.com 均返回 200 |
| 重复安装 / 重复卸载 | 分别提示“已存在 / 不存在” |
| 服务管理器停止、启动 | 正常；服务日志记录启动与退出统计 |
| 强制结束服务进程 | 5 秒后自动重启 |
| `--uninstall-service` | 停止并删除 |

### 图形界面

| 项目 | 结果 |
|---|---|
| 检查参数 | 显示 profile、动作和生成的 WinDivert 过滤器 |
| 启动 / 停止 | 状态栏实时显示捕获、生成、替换数；google.com、example.com 返回 200 |
| 详细日志 | 显示每个报文的 fake、multisplit 处理过程（中文） |
| 参数写错 | 弹出“参数错误：未知选项 --wf-bogus” |
| 安装为服务 / 卸载服务 | 确认后服务运行，状态显示“运行中（开机自启）”；卸载后显示“未安装” |
| 服务运行时在界面启动 | 弹出重复实例提示 |
| 更新按钮 | 正确读取 GitHub 最新发布并比较版本 |
| 关闭窗口 | 进程退出，参数保存到 `no_vpn_gui.conf` |

### 自动更新（「更新」按钮）

| 项目 | 结果 |
|---|---|
| 0.2.9 测试版 → v0.3.0 | 发现新版本，选“是”后约 4 秒完成下载、SHA-256 校验、替换，自动打开 0.3.0 界面 |
| 已发布的 0.3.0 → v0.3.1 | 同上，约 7 秒；从该目录安装的服务被重启，服务日志显示运行 0.3.1 |
| 用户文件 | `no_vpn_gui.conf`、`hostlist.txt` 保持不变 |
| 旧文件 | 被替换的文件改名为 `*.old`，下次启动时删除 |
| 已是最新时 | 提示“已是最新版本” |
| 选“取消” | 不更新，按钮显示“更新到 v0.3.1”，可以稍后再点 |

注意：刚发布新版本的几分钟内，GitHub 的 `releases/latest` 接口可能还返回上一个版本。

## 0.4.0：实时伪造（2026-12-22）

同一台 Windows 11 虚拟机，Edge 无头模式访问 www.google.com（TCP，以及用 `--origin-to-force-quic-on` 强制 HTTP/3）和 example.com，配置为图形界面的“实时伪造”预设。pktmon 抓包，在 Linux 上用另一套独立的实现（Python cryptography）解密核对。

| 项目 | 结果 |
|---|---|
| Windows 上的全部单元测试 | 通过（core 97、cli 7、win 9、gui 4，含图形界面预设解析） |
| 开启后访问网页 | TCP 和 HTTP/3 都正常打开，页面大小与未开启时相同 |
| `fake:clone`（TCP） | 48 个连接：伪造 ClientHello 与真实的长度相同，只有域名字节不同（13~19 字节），带 TCP MD5 选项 |
| QUIC 加密伪造 | 36 个 QUIC 连接：每个真实 Initial 前都有能被独立解密的伪造 Initial，域名随机，ClientHello 长度与真实的相同，连接 ID 随机，数据报 1250 字节与 Edge 相同，大的 ClientHello 分成 2 个数据报 |
| QUIC 后续只带 ACK 的 Initial | `clone` 跳过（不含 ClientHello），原包放行 |
| `rstguard` | 服务器发来的真实 RST（TTL 与 SYN,ACK 相同）全部放行；注入 RST 的丢弃由单元测试覆盖（测试环境里没有会注入 RST 的设备） |
| 随机种子 | 两次运行生成的随机域名不同 |

## 0.5.0：自动优选（2026-12-23）

在 GitHub Actions 的 `windows-latest` 上运行 `scripts/e2e-windows.ps1`：真实的 WinDivert 2.2.2，加上 `fakedpi` 示例模拟的 DPI（丢弃单个报文里含有完整域名 `www.wikipedia.org` 的 TLS 数据）。

| 项目 | 结果 |
|---|---|
| 没有封锁时 `--auto` | 报告不需要策略，不生成配置 |
| 有封锁时 `--auto` | 不使用策略 0/2；“域名中间”拆分、乱序、夹带伪造段有效；其余 3 种（完整域名仍在一个报文里）被正确淘汰；选出“拆分：域名中间”，复测 5/5 |
| 优选结束后 | 策略已停止，封锁恢复 |
| 用生成的配置启动 | 被封锁的网站和 example.com 都能打开，curl 的 TLS 握手约 50 ms |
| 图形界面 | 优选、询问、载入并启动、取消、关闭窗口均正常 |

未覆盖：真实运营商的 DPI。模拟 DPI 只逐个报文查找域名，不重组 TCP，也不注入 RST。

发布前又在 Windows 11 Pro 25H2（build 26200）虚拟机中用发布包测试，同样以 `fakedpi` 封锁 `www.wikipedia.org`：

| 项目 | 结果 |
|---|---|
| `scripts/e2e-windows.ps1`（命令行、图形界面） | 全部通过，同样选出“拆分：域名中间”，复测 5/5 |
| 用生成的配置安装服务 | curl 和 Edge 都能打开被封锁的网站；卸载后封锁恢复，没有残留服务 |
| 服务运行时执行 `--auto` | 拒绝，并提示先卸载或停止服务 |
| gzip 压缩的 hostlist | 正确读取 |
| `--replay-pcap` 读取 pktmon 抓取的 pcapng | 27224 个包全部读入并处理 |
