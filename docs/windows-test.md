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
