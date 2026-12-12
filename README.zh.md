# Unbihex

[Русский](README.md) · [English](README.en.md) · **中文**

一款基于自研 Rust 网络内核的订阅型 VPN 客户端。兼容 Xray 服务器：
VLESS（TLS、REALITY、XTLS Vision、XHTTP、WebSocket、HTTPUpgrade、gRPC），VMess（TCP、TLS、WebSocket、HTTPUpgrade、
gRPC），Trojan（TLS、REALITY、WebSocket、HTTPUpgrade、gRPC），Shadowsocks，SOCKS5，
Hysteria2（TCP/UDP、Salamander），以及 TrustTunnel（HTTP/2）和 NaiveProxy（HTTP/2、TCP）。
同一套代码支持 Windows、Linux、macOS、Android 和 iOS。

## 下载

现成的构建在[最新发布](https://github.com/crystalmasta/unbihex/releases/latest)页面：

| 文件 | 用途 |
|---|---|
| `Unbihex-<版本>-windows-setup.exe` | Windows 10/11 x64，安装程序 |
| `Unbihex-<版本>-windows-portable.zip` | Windows 10/11 x64 免安装版：解压后运行 `Unbihex.exe` |
| `Unbihex-<版本>-android-arm64.apk` | Android 7+（arm64） |
| `unbihex-cli-<版本>-linux-x86_64.tar.gz`、`…-aarch64`、`…-armv7`、`…-mipsel` | 不带菜单的 Linux 命令行客户端：路由器、NAS、脚本（静态二进制，适用于任何发行版） |
| `unbihex-cli-tui-<版本>-linux-x86_64.tar.gz`、`…-aarch64`、`…-armv7`、`…-mipsel` | 同一个客户端，带类似 btop 的全屏菜单：在终端里选择服务器和操作 |

macOS（Apple Silicon）没有现成的文件：可以用脚本进行非官方构建，见
[`unbihex-client/README.zh.md`](unbihex-client/README.zh.md)。
Windows SmartScreen 可能会提示发布者未知：点击“更多信息” → “仍要运行”。
文件校验和在同一发布中的 `SHA256SUMS.txt` 里。

## 源代码

| 目录 | 内容 |
|---|---|
| [`unbihex-client`](unbihex-client) | 基于 Tauri 2 的应用：订阅、服务器、系统代理、TUN、Android VpnService、iOS Packet Tunnel；命令行客户端 `unbihex-cli` |
| [`unbihex-engine`](unbihex-engine) | 内核：TUN、路由、fake-IP DNS、各种协议；说明见 `SPEC.zh.md` |
| [`unbihex-panel`](unbihex-panel) | 基于该内核的 VPN 服务管理面板：用户、套餐、订阅、节点、流量、通知；VLESS、Trojan、VMess 和 Shadowsocks 2022 服务器。说明见 [`unbihex-panel/README.zh.md`](unbihex-panel/README.zh.md) |
| [`test_server`](test_server) | 基于同一内核的测试用 VLESS / REALITY 服务器：自己的“客户端 ↔ 服务器”组合，用于测试和测量流量传输。不用于为用户提供服务 |

客户端、面板和测试服务器都通过相对路径 `../unbihex-engine` 引用内核，因此这些目录放在一起：编译其中任何一个都需要
整个仓库。编译、测试和安装程序见 [`unbihex-client/README.zh.md`](unbihex-client/README.zh.md)，内核设计见
[`unbihex-engine/SPEC.zh.md`](unbihex-engine/SPEC.zh.md)，计划见 [`unbihex-client/ROADMAP.zh.md`](unbihex-client/ROADMAP.zh.md)。

中文文档由英文版翻译而来；如有出入，以俄文版和英文版为准。

## 贡献者

感谢所有以代码、想法和错误报告帮助本项目的人：

- [Pavel Shakhmin (pshakhmin)](https://github.com/pshakhmin) — 性能（TUN 中的 TCP 窗口、套接字缓冲区、REALITY；
  #18、#20、#25），TLS 指纹（#41），XHTTP 连接池（#42），Linux 上 16 KiB 的 TUN MTU（#45），基于 Mux.Cool 的 UDP（#53），
  xray-bench 测试平台；
- [dubr1k](https://github.com/dubr1k) — 面向 CDN 的 XHTTP（#32），Hysteria2（#33），Android 上物理网络的 DNS（#36），
  VMess（#37），TrustTunnel（#38）；
- [emiliya-central-uni](https://github.com/emiliya-central-uni) — hosts 列表解析（#31）；
- [Finorion](https://github.com/Finorion) — 托盘图标（#43），设置保存栏（#58）；
- [akurach](https://github.com/akurach) — macOS 构建（#50），Android 快速设置磁贴（#51），想法：VMess（#5）、
  Trojan（#6）、禁用订阅中的服务器（#7）、自动选择服务器（#9）；
- [fenIXCoRp30](https://github.com/fenIXCoRp30) — 想法和错误报告（#14、#15、#16、#27、#28、#30、#48、#57、#72、#76），
  测试版构建的验证；
- [steppovver](https://github.com/steppovver) — 想法：Linux ARM 构建（#26）、Windows 开机自启（#39）、Android 分应用
  代理（#40）、加密 DNS（#44）；PR #63、#65、#71；
- [Lezvix](https://github.com/Lezvix) — JSON 配置（#12），PR #10、#11；
- [poikilometis](https://github.com/poikilometis) — 客户端修复和自动更新（PR #75）；
- [kreeplambor](https://github.com/kreeplambor) — Android 上的后台运行和通知（#21、#22），应用内更新（#54）；
- [Relax5180](https://github.com/Relax5180) — 负载均衡（#46），提供给服务商的设备名称（#47），Windows 规则错误（#2）；
- [Bfirex](https://github.com/Bfirex) — 规则优先级（#24），命名路由配置（#56）；
- [yujin1st](https://github.com/yujin1st)（#3）、[bondarenko43391-png](https://github.com/bondarenko43391-png)（#8）、
  [Pepsicola96](https://github.com/Pepsicola96)（#13）、[ikingmakers](https://github.com/ikingmakers)（#35）— 想法和
  错误报告。

## 作者和许可证

© 2026 Crystalmasta — https://github.com/crystalmasta。
许可证为 Business Source License 1.1，见 [`LICENSE`](LICENSE)。个人和没有收入的组织可免费使用；任何有收入的组织在
自己的基础设施或产品中使用都需要付费许可证。该许可证同样适用于面板。每个版本在发布四年后转为 Mozilla Public
License 2.0；客户端 0.2.6、内核 0.1.6 和 test_server 0.0.2 及更早的版本已经以该许可证发布。
请按 [`SECURITY.md`](SECURITY.md) 中的说明私下报告漏洞。
提交修改见 [`CONTRIBUTING.md`](CONTRIBUTING.md)；PR 作者需要接受一次 [CLA](CLA.md)。
