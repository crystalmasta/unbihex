# Unbihex 计划（草稿，2026.10.23）

[Русский](ROADMAP.md) · [English](ROADMAP.en.md) · **中文**

Unbihex 是基于自研内核的桌面、Android 和 iOS 客户端。


## 阶段 0 — 当前：客户端能连上真实的订阅
1. 完成 XTLS Vision + REALITY（已完成）。
2. TLS 指纹（fp=chrome）— 10 月 27 日完成：在打过补丁的 rustls 上实现了自己的 Chrome 模板 ClientHello。rustls 的
   ClientHello 很容易与浏览器区分；俄罗斯的 TSPU 可以按指纹封锁。可选方案：自己实现模仿 Chrome 的 ClientHello（类似
   uTLS），或者在外层 TLS/REALITY 上用 BoringSSL（`boring` crate）代替 rustls。
   没有它，REALITY 的效果可能不如 Xray 客户端。
3. 在 CI 中与真实 Xray 进行兼容性测试（Xray 由其 Go 模块编译）：
   “协议 × 传输 × Xray 版本”矩阵。它同时也是兼容性的公开证明。

## 阶段 1 — 强大的客户端
4. 规则：geosite.dat / geoip.dat（v2fly 格式）和 `.srs`（sing-box rule-set），
   紧凑的域名匹配（trie/succinct 结构），mmap。
   这会立刻改善“俄罗斯直连”（geosite:category-ru、geoip:ru）。
5. 热重载：修改规则、域名列表和服务器时不断开已建立的连接。
   做法：Router/出站表放在 `ArcSwap` 之后；每个连接持有旧版本的引用，新连接使用新版本。
6. Mux + XUDP：基于 Vision 的 UDP（游戏、通话），更少的握手。
7. XHTTP（SplitHTTP）：packet-up / stream-up / stream-one 模式，HTTP/2（h2/hyper）和 HTTP/3
   （quinn + h3），XMUX，x_padding，与 REALITY 配合使用。这是一张王牌，但排在 Vision/REALITY 之后：
   当前的订阅以它们为主。
8. 绕过 DPI：TLS ClientHello 分片、UDP“噪声”（旧客户端已有这些设置）。
9. Xray JSON 和 sing-box JSON 格式的订阅（很多面板向 Happ/v2rayN 提供这些格式）。

## 始终要做
- 对解析器做模糊测试（cargo-fuzz）：链接、VLESS/SS 头部、DNS、HTTP。
- 与 Xray 和 sing-box 的基准对比：吞吐量、延迟、内存
  （iOS 上 Network Extension 限制约 50 MB，这是 Rust 值得用数字展示的优势）。
- 兼容性是移动的目标：Xray 更新频繁，测试必须定期针对新版本运行。

## 风险
- TLS 指纹和主动探测是被封锁的主要原因，比协议数量更重要。

## 技术决定（2026.10.23 讨论）
- **TLS 指纹：** 纯 Rust，不用 BoringSSL（CMake/NASM 会破坏 iOS/Android/路由器的构建）。
  按 Chrome/Firefox 模板自己构造 ClientHello：GREASE、扩展顺序、密码套件、填充。要与 Chrome 完全一致还需要混合的
  X25519MLKEM768（纯 Rust：`ml-kem` crate）。对 REALITY，令牌只放在 SessionId 中（Random 字段保持随机，作为 HKDF
  的盐和 AES-GCM 的 nonce）— 已经通过构造两次 ClientHello 实现，无需 fork rustls。只有在无法用其他方式构造模板
  ClientHello 时才 fork rustls。
- **iOS 上的规则（约 50 MB 限制）：** 不要把 geosite.dat/geoip.dat 完整放在内存中。
  一次性转换为我们自己的紧凑二进制格式（共享后缀的有序域名 / succinct trie，用于最长前缀匹配的 IP 区间），通过
  `mmap` 读取。支持 `.srs`（sing-box）。路由器放在 `arc-swap` 之后（`ArcSwap<Router>`），无锁读取。
- **Vision：** direct 模式只用于内层 TLS 1.3；对于 TLS 1.2，填充以命令 1 结束。
  所有变体都应纳入针对 Xray 的自动测试矩阵（针对 Xray 26.3.27 的测试已经存在）。
- **XUDP：** 8 字节的 GlobalID 是 UDP 套接字源地址的带密钥哈希（blake3），密钥为每个进程随机生成，与 Xray 相同；
  没有它，服务器上的 Full Cone NAT 就无法工作（游戏、Discord、Telegram 通话）。
