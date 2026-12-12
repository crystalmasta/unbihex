# Unbihex 内核 — 规范

[Русский](SPEC.md) · [English](SPEC.en.md) · **中文**

内核 0.1.14，crate `unbihex-engine`，Rust edition 2024（stable，≥ 1.88）。
本文描述内核的**行为和接口**。线上格式来自公开规范，各节中给出链接。内核行为的修改首先更新本文的俄文版和英文版；
中文版由英文版翻译而来，如有出入，以俄文版和英文版为准。代码块和代码注释保留英文。

---

## 1. 用途

Unbihex 是客户端代理内核。它接收流量（承载设备全部流量的 TUN、本地 SOCKS5/HTTP 端口），按规则对连接进行路由，
然后直连、阻止或经代理服务器转发。

协议：VLESS（TLS、REALITY、XTLS Vision、XHTTP、WebSocket、HTTPUpgrade、gRPC；UDP 经 XUDP 和 Mux.Cool），
VMess 和 Trojan（TCP、TLS、WebSocket、HTTPUpgrade、gRPC；Trojan 还支持 REALITY），Hysteria 2（QUIC、Salamander），
TrustTunnel 和 NaiveProxy（HTTP/2），Shadowsocks AEAD，SOCKS5；一组出站之上的负载均衡器（§11.16）。
TLS 和 REALITY 发送 Chrome 或另一个所选浏览器的 ClientHello（§11.2）。规则支持域名、地址、端口、geosite/geoip
数据库和 sing-box rule-set。路由和出站可以在运行中替换，不会断开已建立的连接。

运行环境（内核宿主：§13）：

| 平台 | 谁运行内核 | 谁设置路由和 DNS |
|---|---|---|
| Windows 10+ | `unbihex-client` 应用（Tauri）或 `unbihex-cli`；TUN 模式需管理员权限，`wintun.dll` 放在旁边 | 客户端（§12） |
| Linux | `unbihex-cli`（TUN 需要 root / CAP_NET_ADMIN） | 客户端（§12）或管理员（`--no-routes`） |
| macOS | `unbihex-cli`（TUN 需要 root） | 客户端（§12） |
| Android 7+ | `unbihex-client` 应用：内核在进程内运行，TUN 来自 `VpnService` | `VpnService.Builder` |
| iOS 15+ | `NEPacketTunnelProvider` 中的静态库（`unbihex-ffi`，C ABI） | `NEPacketTunnelNetworkSettings` |

---

## 2. Crate 结构

```
unbihex-engine/
├─ Cargo.toml        # features: server (test server, §16), test-util (test helpers)
├─ SPEC.md, SPEC.en.md, HYSTERIA2.md, README*.md, LICENSE
├─ vendor/
│  ├─ rustls/        # rustls 0.23.46 + a ClientHello rewrite hook (UNBIHEX-PATCH.md)
│  ├─ ipstack/       # ipstack 1.0.1 + 5 TCP stack changes (UNBIHEX-PATCH.md)
│  └─ h2/            # h2 0.4.20 + empty DATA frames for TrustTunnel (UNBIHEX-PATCH.md)
├─ src/
│  ├─ lib.rs         # Instance, PlatformHooks (§4)
│  ├─ address.rs     # Address, TargetAddr, SOCKS5-style addresses
│  ├─ session.rs     # Session, Network
│  ├─ config.rs      # config (§5) and checks
│  ├─ link.rs        # vless://, vmess://, trojan://, ss://, hy2://, tt://, naive+https:// share links (§5.4)
│  ├─ link/          # vmess, trojan, tt, naive, finalmask (fm → fragmentation, §11.6)
│  ├─ mux.rs         # Mux.Cool frames shared by the client (outbound/mux.rs) and the server (§16)
│  ├─ router.rs      # rules (§6)
│  ├─ rules/         # geosite/geoip (geodata.rs), .srs (srs.rs), succinct trie, IP sets (§6.2)
│  ├─ dispatcher.rs  # outbound choice, address checks, hot table swap (§7)
│  ├─ relay.rs       # bidirectional copying (§7)
│  ├─ stats.rs       # traffic counters: proxied and direct
│  ├─ sniff.rs       # name from TLS SNI / HTTP Host (§10.3)
│  ├─ net/socket.rs  # SocketFactory (§9)
│  ├─ dns/           # fake IP (§8.1), TUN DNS server (§8.2), upstream client, DoT/DoH and resolvers (§8.3)
│  ├─ inbound/       # socks, http, mixed, tun (§10); vless, reality, reality_shape, mux: `server` feature only (§16)
│  └─ outbound/      # vless, trojan, vmess, ws, grpc, tls, tls_stream, fingerprint, pq, reality, vision, xudp, mux,
│                    # xhttp/, fragment, hysteria2/, shadowsocks, trusttunnel, naive, socks, direct, block, balancer (§11)
└─ tests/            # integration.rs, xray_interop.rs, singbox_interop.rs, hysteria2_interop.rs (§15)
```

客户端（`../unbihex-client`）和测试服务器（`../test_server`）通过相对路径使用内核，并带有相同的 `[patch.crates-io]`，
指向 `vendor/rustls` 和 `vendor/ipstack`。

### 2.1 依赖

- 异步和数据：`tokio`、`tokio-util`、`async-trait`、`bytes`、`arc-swap`、`parking_lot`、`serde` + `serde_json`、
  `thiserror`、`tracing`、`uuid`、`url`、`percent-encoding`、`base64`、`hex`、`idna`、`ipnet`、`rand`、`lru`、
  `regex-lite`、`flate2`。
- 网络：`socket2`、`netdev`（物理接口和网关）、`tun-rs`、`ipstack`（用户态 TCP/IP，打过补丁）。
- DNS：`hickory-proto`。
- TLS：`rustls` 0.23（打过补丁）/ `tokio-rustls`，**使用 `ring` provider**，不使用 `aws-lc-rs`（它需要 cmake 和
  nasm）；`webpki-roots`；`ml-kem` + `x25519-dalek`（X25519MLKEM768）、`hmac`、`sha2`。
- HTTP：`h2`（打过补丁，用于 TrustTunnel）、`http`（XHTTP、TrustTunnel）；自己实现的 WebSocket（§11.10），其密钥用 `sha1`。
- QUIC（Hysteria 2）：`quinn`（runtime-tokio、rustls-ring）、`h3`、`h3-quinn`；Salamander：`blake2`。
- Shadowsocks 和 VMess 的密码学：`aes-gcm`（及其 `aes`）、`chacha20poly1305`、`hkdf`、`sha1`、`md-5`；VMess 还使用
  `shake`（SHAKE128）和 `crc32fast`。
- 平台：`libc`（unix）、`windows-sys`（Windows，`IP_UNICAST_IF`）。

### 2.2 代码规则

- `unsafe_code = "deny"`。带 `#[allow(unsafe_code)]` 和注释的例外只有 `net/socket.rs`（Windows 上的 setsockopt）和
  `inbound/tun.rs`（从操作系统获取 fd）。
- `clippy::unwrap_used = "deny"`、`expect_used = "warn"`：不能因网络数据而 panic。
- 公共项必须有文档（`missing_docs = "warn"`）。

---

## 3. 核心类型

```rust
// address.rs
pub enum Address { Ip(std::net::IpAddr), Domain(String) }   // Domain is always ASCII lowercase (punycode)
pub struct TargetAddr { pub addr: Address, pub port: u16 }  // Display: "host:port", IPv6 in brackets

// session.rs
pub enum Network { Tcp, Udp }
pub struct Session {
    pub network: Network,
    pub source: Option<std::net::SocketAddr>,
    pub target: TargetAddr,          // after the domain is restored from a fake IP
    pub inbound_tag: String,
    pub sniffed: Option<String>,     // TUN: the SNI / Host name of a connection to a real IP (§10.3)
}
// Session::domain(): the target's domain, else the sniffed name; domain rule conditions see it.

// outbound/mod.rs
pub type BoxStream = Box<dyn AsyncStream>;                   // AsyncRead + AsyncWrite + Unpin + Send

#[async_trait::async_trait]
pub trait PacketStream: Send + Sync {                        // a UDP flow to ONE destination (session.target)
    async fn send(&self, payload: &[u8]) -> Result<()>;
    async fn recv(&self, buf: &mut [u8]) -> Result<usize>;
}

#[async_trait::async_trait]
pub trait Outbound: Send + Sync {
    fn tag(&self) -> &str;
    async fn connect_tcp(&self, sess: &Session) -> Result<BoxStream>;
    async fn connect_udp(&self, sess: &Session) -> Result<Box<dyn PacketStream>>;  // may return Error::Unsupported
    fn server(&self) -> Option<&ServerEndpoint> { None }     // the proxy server: its addresses stay off the TUN
    fn is_direct(&self) -> bool { false }
    fn is_block(&self) -> bool { false }
    async fn connect_tcp_resolved(&self, sess: &Session, ips: &[IpAddr]) -> Result<BoxStream>;   // connect_tcp by default
    async fn connect_udp_resolved(&self, sess: &Session, ips: &[IpAddr]) -> Result<Box<dyn PacketStream>>;
}
```

- 每个出站都会得到一个 `OutboundContext`：`SocketFactory`（§9）、目标地址的解析器、服务器名称的解析器和 fake IP 池。
  网络套接字**只能**通过 `SocketFactory` 创建。
- 入站对具体的出站一无所知，把连接交给 `Dispatcher`（§7）。

---

## 4. 生命周期

```rust
pub struct PlatformHooks {
    pub tun_fd: Option<i32>,                 // mobile: the fd from the OS; desktop: None (the engine creates the device)
    pub protect: Option<ProtectFn>,          // Android: VpnService.protect(fd)
    pub bind_interface: Option<InterfaceBinding>,  // desktop: the physical interface (§9)
    pub system_dns_bypasses_tun: bool,       // the process's system DNS bypasses the TUN (Android)
    pub bootstrap_dns: Vec<SocketAddr>,     // physical-network DNS captured before VPN startup (mobile)
}
impl Instance {
    pub async fn start(config: Config, hooks: PlatformHooks) -> Result<Instance>;
    pub async fn reload(&self, config: Config) -> Result<()>;   // hot reload
    pub fn tun_info(&self) -> Option<&TunInfo>;                 // interface name, index, addresses, DNS, MTU
    pub fn server_ips(&self) -> Vec<IpAddr>;                    // proxy server addresses (routes around the TUN, §12)
    pub fn counters(&self) -> Arc<stats::Counters>;             // proxy_up/down, direct_up/down
    pub async fn shutdown(self);                                // stops the inbounds (http/mixed/socks also close established tunnels), waits up to 5 s for the tasks
}
```

`start` 的顺序：

1. 检查配置（§5.2）。为整个进程设置 `limits.socket_buffer`。
2. 创建 `SocketFactory`：绑定取自 `route.default_interface`，否则取自 `hooks.bind_interface`；`route.default_mark`。
3. 选择解析器（§8.3）。代理服务器的名称在捕获流量**之前**解析：桌面上用系统解析器，移动端经 `dns.upstream`
   （带 `system_dns_bypasses_tun` 时先用系统解析器，issue #14）。
4. 构建出站、路由器（geosite/geoip/rule-set 进入缓存）、Dispatcher 和 TUN DNS 服务器。
5. 启动入站。任何错误都会回滚已启动的部分，并由 `start` 返回。

**热重载。** `reload` 再次检查配置，构建出站和路由器，并原子地替换 Dispatcher 的表（`arc-swap`）。已建立的连接继续
使用旧的出站；新连接立即使用新表。入站、`dns`、`limits`、`route.default_interface` 和 `route.default_mark` 不能这样修改：
如果它们不同，`reload` 返回错误且不做任何修改。重载时服务器名称通过内核自己的 DNS 客户端解析（TUN 启动后，系统解析器
会返回 fake IP）。已加载的 geosite/geoip 数据会被复用。

---

## 5. 配置（JSON）

### 5.1 示例

```json
{
  "log": { "level": "info" },
  "inbounds": [
    { "type": "tun", "tag": "tun-in", "name": "unbihex0", "mtu": 1500,
      "ipv4": "10.199.233.1/30", "ipv6": "fdb5:2f3c:9a17::1/126",
      "auto_route": true, "dns_hijack": true, "sniff": true },
    { "type": "mixed", "tag": "socks-in", "listen": "127.0.0.1:10808" },
    { "type": "http",  "tag": "http-in",  "listen": "127.0.0.1:10809" }
  ],
  "outbounds": [
    { "type": "vless", "tag": "proxy", "server": "example.com", "port": 443,
      "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "flow": "xtls-rprx-vision",
      "reality": { "server_name": "www.example.org", "public_key": "<base64url>", "short_id": "6ba85179e30d4fc2" } },
    { "type": "link", "tag": "cdn", "url": "vless://...type=xhttp&mode=packet-up&security=tls...#name" },
    { "type": "hysteria2", "tag": "hy2", "server": "hy.example", "port": 443, "password": "user:pass",
      "salamander_password": "obfs-key" },
    { "type": "shadowsocks", "tag": "ss", "server": "1.2.3.4", "port": 8388,
      "method": "chacha20-ietf-poly1305", "password": "secret" },
    { "type": "socks", "tag": "socks-out", "server": "10.0.0.5", "port": 1080, "username": "u", "password": "p" },
    { "type": "vless", "tag": "exit", "server": "exit.example", "port": 443, "uuid": "…", "detour": "proxy" },
    { "type": "direct", "tag": "direct" },
    { "type": "block",  "tag": "block" }
  ],
  "route": {
    "geosite": "geosite.dat", "geoip": "geoip.dat",
    "rule_sets": [ { "tag": "ads", "path": "ads.srs" } ],
    "rules": [
      { "domain": ["ads.example.com"], "outbound": "block" },
      { "ip_private": true, "outbound": "direct" },
      { "geosite": ["category-ru"], "outbound": "direct" },
      { "rule_set": ["ads"], "outbound": "block" },
      { "network": "udp", "port": [443], "outbound": "block" }
    ],
    "final": "proxy"
  },
  "dns": { "fakeip_range": "198.18.0.0/15", "upstream": ["1.1.1.1:53", "8.8.8.8:53"], "ttl": 10,
           "allow_private_answers": ["plex.direct"] },
  "limits": { "max_connections": 4096, "tcp_idle_secs": 300, "udp_idle_secs": 300,
              "handshake_timeout_secs": 10, "socket_buffer": 0 }
}
```

出站字段见 §11，规则见 §6，DNS 见 §8。

### 5.2 校验规则

- 至少需要一个出站。入站和出站的标签非空，并在各自列表中唯一；规则的 `outbound` 和 `route.final` 必须指向已有的标签；
  规则的 `rule_set` 必须指向 `route.rule_sets` 中的标签；带 `geosite` 或 `geoip` 的规则需要 `route.geosite` /
  `route.geoip`。
- 没有 `route.final` 时使用第一个出站。
- 未知字段是错误（`deny_unknown_fields`），这样拼写错误不会被悄悄放过。JSON 可以以 BOM 开头。
- TLS **没有**关闭证书校验的选项。
- 没有 `users` 的 SOCKS/HTTP/mixed 入站只允许监听回环地址：否则就是开放代理。
- 不带 TLS 或 REALITY 的 VLESS 会被拒绝，除非设置 `allow_plaintext: true`（§11.1）。Vision 需要 TLS 或 REALITY，
  不能用于 XHTTP、WebSocket 或 HTTPUpgrade（VLESS REALITY 也不能）。同时设置 `tls` 和 `reality` 是错误。Trojan 需要
  TLS 或 REALITY（§11.12）。
- 最多一个 tun 入站；`ipv4` 为 /30 或更短的前缀；`mtu` ≥ 576。移动端（`tun_fd`）：`name`、`auto_route` 和地址被忽略，
  由操作系统管理；有 `tun_fd` 但没有 tun 入站是错误。
- `route.default_interface` 不能为空；`route.default_mark` 不能为 0，且只用于 Linux。
- `dns.upstream` 不能为空；每一项为 `ip`、`ip:port`、`udp://ip[:port]`、`tcp://ip[:port]`、`tls://host[:port]` 或
  `https://host[:port][/path]`（§8.3），其他形式是错误。`dns.bootstrap` 只能包含以 IP 地址给出的服务器。`dns.direct`
  （“本地” DNS，§8.3）使用同样的格式，可以为空。
- `limits.socket_buffer` 为 0（由操作系统调整缓冲区：在 Linux 上显式设置大小会关闭自动调整；在 50 ms、MTU 1500 的
  链路上，自动调整得到 64 MB/s，而固定值为 55 MB/s，且没有 4 MiB 时出现的跌到 1 MB/s 的情况）或 65,536…16,777,216
  字节；它是 `SO_RCVBUF`/`SO_SNDBUF` 的上限，操作系统还会用 `net.core.{r,w}mem_max` 加以限制。
- `limits` 的默认值与示例相同。
- `detour`（§11.19）是另一个出站的标签，到本出站服务器的连接经过它。`vless`、`hysteria2`、`vmess`、`trojan`、
  `trusttunnel`、`naive`、`shadowsocks`、`socks` 和 `link` 有这个字段；`balancer`、`direct` 和 `block` 没有
  （`deny_unknown_fields`）。配置错误：未知标签（`outbound X: detour "Y" not found`）、目标是 `direct` 或 `block`、
  环（包括经过负载均衡器的环，以及出站指向自己）、超过 3 个服务器的链（`outbound X: chain longer than 3`）。目标可以是
  负载均衡器。

### 5.3 `tun` 的默认值

`name` = `unbihex0`（macOS 上为 `utunN`，由操作系统选择），`mtu` 在 Linux 上为 16,384，其他平台为 1500（协议栈按包
计算开销：在 Linux 上 16 KiB 的吞吐量约为 1500 时的 4.5 倍；wintun 和 utun 未在大 MTU 下测试），
`ipv4` = `10.199.233.1/30`，没有 `ipv6`，`auto_route` = true，`dns_hijack` = true，`sniff` = true。TUN 内的 DNS 服务器
位于 **ipv4 子网的第二个地址**（`/30` 时为 `10.199.233.2`）。客户端从“隧道 MTU”设置中取 `mtu`（1280–9000，Linux 上
最高 65,535；默认使用内核的默认值）；在移动端，同一个值同时交给 `VpnService` 和内核。

### 5.4 分享链接（`type: "link"`）

`{"type": "link", "tag", "url", "allow_plaintext"?, "fragment"?, "mux"?, "fingerprint"?, "trusted_sha256"?}` 出站在构建
时解析链接；`allow_plaintext` 和 `fragment` 传入 VLESS，`fragment` 也传入 Trojan、带 TLS 的 VMess 以及不带 `anti_dpi`
的 TrustTunnel。`fingerprint`（与 `fp` 相同的名称，§11.2；未知名称是错误）替换 VLESS、VMess、Trojan（TLS 和
REALITY）、TrustTunnel 和 NaiveProxy 链接中的指纹：客户端就是这样为所有服务器或单个服务器设置指纹的。解析
（`link.rs`）：所有参数都经过百分号解码，主机可以是方括号中的 IPv6。

- `vless://<uuid>@<host>:<port>?…#<name>`：
  - `security=tls|reality|none`；`sni` / `serverName`、`alpn`、`fp` / `fingerprint`（§11.2），`allowInsecure=1` /
    `insecure=1`（`true` 也可以）关闭证书校验（`allow_insecure`，§11.2）；`pcs`（Xray 的 `pinnedPeerCertSha256`）是
    逗号分隔的叶证书 SHA-256 列表，十六进制，可带 `:`：这样的证书不检查证书链和名称即被接受（`trusted_sha256`，§11.2）；
    不是 SHA-256 十六进制的值是链接错误；REALITY 不使用 `pcs`；REALITY 使用 `pbk` / `publicKey`、`sid` / `shortId`；
  - **没有 `sni` 时的 TLS 名称**，与 v2rayN / v2rayNG 相同：传输层的主机（`ws`/`httpupgrade`/`xhttp` 的 `host`、
    `headers` 中的 `Host`、gRPC 的 `authority`；逗号列表中的第一个），否则为服务器地址。Xray 本身只取地址，所以以 IP
    给出、证书属于 CDN 名称的服务器只能这样工作。REALITY 的名称只取 `sni`；
  - `type=tcp|raw`（或不设置），或 `type=xhttp|splithttp`，带 `path`、`host`、`mode`、`extra`（Xray 设置 JSON，§11.5），
    或 `type=ws|httpupgrade`，带 `path` 和 `host`（§11.10；`host` 取逗号列表中的第一个）；基于 WebSocket 的 Vision 和
    REALITY 是错误，与 Xray 相同；
    或 `type=grpc`（或 `gun`），带 `serviceName`（否则取 `path`）、`authority`、`mode=multi|gun`（§11.18；TLS、REALITY
    或无；基于 gRPC 的 Vision 是错误，与 Xray 相同）；
  - `fm` / `finalmask`（Xray 26 的 `finalmask`，JSON）以及旧的 `fragment=tlshello,<length>,<interval>` 表示 ClientHello
    分片（§11.6）；`vmess://`（v2rayN JSON 中的 `fm` 是对象或字符串）和 `trojan://` 也一样；
  - `ws`/`httpupgrade` 还接受客户端自己的请求头参数（§11.10）：`headers`，一个值为字符串的 JSON 对象（客户端把 Xray 的
    `wsSettings.headers` / `httpupgradeSettings.headers` 和 sing-box 的 `transport.headers` 放进去），以及 `ua`，一个
    优先于 `headers` 中同名字段的 `User-Agent`；没有 `host` 时 `headers` 中的 `Host` 生效，也决定 TLS 名称。不是 JSON
    对象、值不是字符串或包含 CR/LF 都是错误；
  - `flow=xtls-rprx-vision`（`-udp443` 也可以）；
  - 其他 `type` 值（`h2` 等）、`flow`、`encryption`、`headerType` 和 `security` 值给出明确的 `Unsupported("...")` 错误。
- `ss://<base64url(method:password)>@<host>:<port>#<name>`（SIP002）以及旧格式
  `ss://<base64(method:password@host:port)>#name`；base64 可带或不带填充。插件（`?plugin=`）是错误。
- `hysteria2://` / `hy2://<auth>@<host>[:port]/?…#<name>`（§11.7）：经百分号解码的整个 userinfo 就是认证字符串
  （包括 `user:password`）；默认端口为 443。参数：`sni` / `peer` / `serverName`、`pinSHA256`、`obfs=salamander` +
  `obfs-password`（或者像 Xray 26 那样写成带 UDP 掩码 `salamander` 和 `password` 的 `fm`；`obfs` 优先；带
  `packetSize` 的 `salamander` 和其他掩码会被跳过并给出警告），`insecure=0`。拒绝：`insecure=1`、`allowInsecure=1`、
  `skip-cert-verify=1`、`h3` 以外的 `alpn`、`tls` 以外的 `security`、端口跳跃（`mport`、`ports`、`hopInterval`）、
  `ech`、`ca`、其他混淆。跳过：`fp`（TCP/uTLS 的提示；浏览器没有 QUIC 指纹）、带宽（`up`、`down`、`upmbps`、
  `downmbps` 要求 Brutal，而它不存在）以及其他未知参数。
- `vmess://`（§11.9）：v2rayN 的 base64 JSON（`add`、`port`、`id`、`scy`、`net`、`type`、`host`、`path`、`tls`、`sni`、
  `alpn`、`fp`）或 URL 形式 `vmess://<uuid>@<host>:<port>?type=…&security=…&encryption=…#<name>`。`net`/`type`：
  不带头部伪装的 `tcp`/`raw`、`ws`、`httpupgrade`（§11.10）、`grpc`（§11.18；v2rayN JSON 中 `serviceName` 在 `path`
  中，`authority` 在 `host` 中，`multi`/`gun` 模式在 `type` 中；URL 形式有 `serviceName`、`authority`、`mode`）；
  `host` 取逗号列表中的第一个；没有 `sni` 时 TLS 名称与 VLESS 相同（`host`、gRPC 的 `authority`，然后是服务器）。
  `allowInsecure` / `insecure` 和 `pcs`（v2rayN JSON 中的 `pcs` 字段）与 VLESS 相同。`headers` 和 `ua` 与 VLESS 相同
  （v2rayN JSON 中 `headers` 是对象，或者是以字符串形式给出的同样的 JSON）。拒绝：其他传输（`h2`、`xhttp` 等）、
  `none` 以外的 `headerType`、`tls` 以外的 `security`、未知的加密方式（错误中会给出其名称）；`scy=none`/`zero` 表示
  `auto`（§11.9）。
- `trojan://<password>@<host>:<port>?…#<name>`（§11.12）：`security=tls|reality`，默认 `tls`；`sni` / `peer` /
  `serverName`、`alpn`、`fp`，REALITY 用 `pbk`、`sid`；`type=tcp|raw|ws|httpupgrade`，带 `path`、`host`、`headers` 和
  `ua`，或 `type=grpc`，带 `serviceName`、`authority`、`mode`（与 VLESS 相同，基于 TLS 或 REALITY）；没有 `sni` 时的
  TLS 名称、`allowInsecure` / `insecure` 和 `pcs` 与 VLESS 相同。拒绝：`security=none` 及其他值、其他传输、`none` 以外的
  `headerType`、`flow`、空密码。
- `tt://?<base64url TLV>`（TrustTunnel DEEP_LINK.md，版本 0–2，§11.11）：`hostname`、`addresses`（默认端口 443）、
  `custom_sni`、`has_ipv6`、用户名和密码、`certificate`（DER 证书链）、`anti_dpi` → `fragment`、`name`。
  `protocol` 2（HTTP/3）→ `quic: true`。拒绝：高于 2 的版本、`skip_verification`、1 和 2 以外的协议、
  `client_random_prefix` / `client_random_auth_key`、仅用于订阅的链接。`dns_upstreams` 和 `subscription_url` 被忽略。
  客户端把 endpoint 的订阅 JSON（`hostname`、`address` 等，PEM 格式的证书）转换为这样的链接（`link::tt_link_from_json`）。
- `naive+https://<user>:<password>@<host>[:443][/]?…#<name>`（NaiveProxy，NekoBox/Shadowrocket 的格式，§11.17）：
  `padding`（默认 `true`，`false` 关闭）、`sni` / `peer` / `serverName`、`fp`；`naive+quic://…` 是基于 HTTP/3 的同一种
  链接（`quic: true`）。拒绝：`insecure=1`、`extra-headers`。其他参数（`insecure-concurrency`）被忽略。客户端把 JSON
  订阅中 sing-box 的 `type: naive` 出站转换为这样的链接（`quic: true` 转为 `naive+quic://`）。

---

## 6. 路由

### 6.1 规则

- 规则是一个对象，包含可选的条件和必需的 `outbound`。条件：`domain`（精确名称）、`domain_suffix`、`domain_keyword`
  （子串）、`geosite`、`ip_cidr`、`ip_private`（bool）、`geoip`、`port`（u16 或 `"1000-2000"` 字符串）、`network`
  （`"tcp"` | `"udp"`）、`inbound`（标签）、`rule_set`（标签）。
- 分组：域名（`domain`、`domain_suffix`、`domain_keyword`、`geosite`）、IP（`ip_cidr`、`ip_private`、`geoip`）、
  `port`、`network`、`inbound`、`rule_set`。当**所有**分组都匹配时规则才匹配（AND）；分组内匹配一项即可（OR）。
  第一条匹配的规则生效，否则使用 `final`。
- 连续的、出站相同且只有域名（或只有 CIDR）条件的规则会合并为一条：大列表只需一次查找。匹配顺序不变。
- `domain_suffix: "example.com"` 匹配 `example.com` 和 `a.example.com`，不匹配 `badexample.com`；允许开头带点。所有
  域名都经 IDNA 转换为 ASCII 小写（`рф` → `xn--p1ai`）。
- 域名条件查看 `Session::domain()`：目标的域名或嗅探到的名称（§10.3）。只有 IP 而没有名称时，域名条件为假。目标是
  域名时，第一次选择中 IP 条件为假。
- 当选中 `direct`、目标是域名且选择不是由域名规则作出的时候，Dispatcher 自己解析该域名，并对每个地址再次匹配规则
  （类似 Xray 的 IPIfNonMatch）：任何一个地址命中 `block` 就阻止该会话；如果第一个地址指向代理，会话带着域名走代理；
  否则直连只连接已检查过的地址（不再进行第二次查询，因此 DNS 重绑定无法绕过检查）。选中代理的会话从不在本地解析：
  那会把名称泄露给本地 DNS。
- **仅凭名称作出决定**（`Router::pick_by_name`）：第一条与该名称匹配的、带域名条件的规则，如果没有端口、协议或
  rule-set 条件，就决定所有到该名称的连接。其他入站的规则和只有 IP 的规则被跳过（它们与名称无关）；在它之前没有域名
  条件的规则以及 `final` 不作这种决定。TUN DNS 服务器对这样被阻止的名称应答 NXDOMAIN（§8.2）。
- DNS 重绑定防护：如果一个带域名的直连会话得到了私有地址（`ip_private`），无论哪条规则选中了该会话，这些地址都会被
  丢弃；一个都不剩时会话被阻止。例外：单标签名称、`localhost`、`dns.fakeip_exclude` 和 `dns.allow_private_answers`
  中的后缀。在测试服务器上（存在 VLESS 入站）只有 `dns.allow_private_answers` 是例外：服务器没有自己的局域网，而
  `metadata` 或 `metadata.google.internal` 会指向云的元数据服务。
- 直连不会连接内核自己的监听地址（会形成环路），也不会连接主机的回环地址（127/8、::1、0.0.0.0、::），除非客户端就在
  这台主机上（回环源地址或 TUN 入站）。
- `ip_private`：10/8、172.16/12、192.168/16、127/8、169.254/16、100.64/10、224/4、255.255.255.255/32、::1/128、
  fc00::/7、fe80::/10、ff00::/8。
- 性能：精确名称和后缀存放在 `HashSet` 中，后缀从右往左按标签检查；10,000 条合并后的规则即使在 debug 下完成 100,000 次
  匹配也不到 2 秒。

### 6.2 大型列表：geosite、geoip、rule-set

- `route.geosite` / `route.geoip` 是 `geosite.dat` / `geoip.dat` 文件（v2fly/Xray protobuf）。它们以流的方式读取：只解码
  规则中提到的类别。`geosite: ["google@cn"]` 是带属性的类别。不需要的类别通过跳过（seek）略过，不把内容读入内存（只读
  `country_code`），因此内存峰值取决于被请求的最大类别，而不是文件中最大的条目。域名存放在 succinct trie 中（LOUDS，
  与 sing-box `.srs` 相同），地址存放在排序合并后的区间中，用二分查找。
- `route.rule_sets: [{ "tag", "path" }]` 是 sing-box 的二进制 rule-set（`.srs`，版本 1–4）：域名（trie）、关键字、
  正则、IP 网段、端口、网络、逻辑规则（`and`/`or`）和取反。对代理客户端没有意义的项（进程、Wi-Fi、`source_*`、AdGuard
  规则、网络类型）在加载时被拒绝，而不是被悄悄忽略：规则匹配的流量不能比作者预期的多。只加载被规则引用的 rule-set。
- 一切都保持紧凑，以便大型列表能放进移动 VPN 扩展的内存预算。

---

## 7. Dispatcher 和转发

```rust
impl Dispatcher {
    pub async fn dispatch_tcp(&self, sess: Session, inbound: BoxStream);
    pub async fn dispatch_tcp_sniffing(&self, sess: Session, inbound: BoxStream);   // TUN, §10.3
    pub async fn dispatch_udp(&self, sess: Session, inbound: Box<dyn PacketStream>);
    pub fn blocks_name(&self, domain: &str, inbound: &str) -> bool;                 // §6.1, §8.2
    pub fn swap_table(&self, table: Table);                                          // hot reload, §4
}
```

1. 获取一个 `Semaphore(max_connections)` 许可。达到上限时关闭传入的连接，并以 `warn` 级别记录日志（每秒最多一次）。
2. 从当前表中选择出站（§6）；对于直连，解析并检查地址（§6.1）。
3. 以 `handshake_timeout_secs` 为超时建立连接。
4. TCP 转发：双向复制。一侧关闭（EOF）时，对另一侧的写半部调用 `shutdown()`，最多等待 10 秒。`tcp_idle_secs` 内没有
   流量时关闭两端。每个方向的缓冲区为 4 KB；当一次读取把它完全填满（大流量），它增长到 64 KB：这几乎让速度翻倍；一次
   短读取（少于 4 KB）让它恢复到 4 KB，因此安静的连接不占用大缓冲区。
5. UDP 转发：上行和下行两个任务。`udp_idle_secs` 内没有数据包时关闭。缓冲区为 65,535 字节。
6. 字节数计入 `stats::Counters`：代理或直连（`Outbound::is_direct`）。
7. 每个连接的日志在 `debug` 级别（在 `info` 级别会累积成浏览记录）：
   `inbound_tag network source -> target via outbound_tag`。连接错误也在 `debug` 级别。
8. **连接日志**（客户端的开发者模式；`events.rs`，`Instance::events()`）：没有订阅者
   （`Events::subscribe(capacity)`）时不收集任何数据 — 热路径只检查一个原子标志。订阅者得到一个容量为 `capacity` 的
   事件通道（客户端：20,000）；它跟不上时新事件被丢弃，并计入 `Events::dropped()`，连接从不等待。事件是带 `ev` 字段的
   JSON：`open`（编号 `conn`、时间、`net`、`inbound`、`src`、`dst` — 应用请求的地址，在 TUN 中是 fake IP；`host` — 来自
   目标、fake IP 或嗅探的名称），`close`（同上，另加 `start`/`end`/`ms`、`rule` — 配置中的 `#N conditions`，合并规则为
   `#N-#M`，没有匹配时为 `final`，按地址重新选择时为 `(ip …)`；`outbound`、`route` = `direct`/`proxy`/`block`、负载均衡器
   的 `member`、`up`/`down` 字节数、`reason` = `closed`、`idle`、`timeout`、`refused`、`reset`、`handshake`、`dns`、
   `blocked`、`forbidden`、`limit`、`remote`、`cancelled`、`error`，以及 `error` 文本），`dns`（TUN DNS 服务器的查询和
   直连会话的名称解析：名称、类型、`resolver` — `fake-ip`、`local`、`home DNS …`、`<server> via <outbound>`…、`rcode`、
   应答、耗时），`switch`（负载均衡器（§11.16）更换了成员：`from`、`to`、`reason` — `from_down` 或带延迟的 `faster`；在
   变化后的第一个连接上被发现）和 `note`（来自应用的一行：`Events::note(category, text)`）。每个 `open` 恰好对应一个
   `close`：在路由之前的拒绝（`limit`、`dns`、`blocked`…）先写 `open` 再写 `close`；因内核停止而中断的会话（其任务被
   丢弃）以 `reason` = `cancelled` 关闭；客户端把仍然打开的记录以 `engine stopped` 关闭。

---

## 8. DNS

### 8.1 Fake IP 池

- 范围为 `dns.fakeip_range`，默认 `198.18.0.0/15`，仅 IPv4。开头和结尾各 2 个地址不分配。
- 域名 ↔ IP 映射存放在容量为 `min(范围大小, 65536)` 的双向 LRU 中。淘汰时释放最旧的一对，但只有当其地址至少
  `max(300 s, 4 × dns.ttl)` 未被使用时才淘汰：否则缓存了旧地址的客户端会连到另一个域名。如果所有地址都是新的，A 查询
  得到 SERVFAIL。
- 只要映射存在，一个域名就保持同一个 IP。`lookup_ip(ip)` 和 `is_fake(ip)`；临界区很短。
- 在多次运行之间保留（应用会缓存 fake IP）：`FakeIpPool::export()` 返回（域名、IP、距上次使用的秒数）三元组，`import()`
  把它们放入新池。丢弃：池范围以外或保留的地址、无效名称（空、超过 253 字节、含空格或控制字符）、域名或地址已被占用的
  对；最多读取池的容量；不会 panic。池分配空闲地址时跳过导入占用的地址。`Instance::export_fakeip()`、
  `import_fakeip()`、`fakeip_range()`。池属于配置中固定的部分（`dns`），因此热重载（`Instance::reload`）不会重建它，
  映射表得以保留。
- 停止时客户端把映射表写入配置目录中的 `fakeip.json`（原子写入，附带范围和写入时间）；启动时读取该文件并**总是删除**它；
  如果文件不超过 24 小时（应用会把地址在自己的缓存中保留一小时甚至更久，无论 TTL 如何）且范围相同，就采用该映射表。
  该文件包含用户访问过的域名：它只保存在配置目录中，从不写入日志。

### 8.2 TUN 内的 DNS 服务器（`dns_hijack: true`）

- 捕获发往 53 端口的**所有** UDP 数据报，无论目标 IP 是什么，以及基于 TCP/53 的 DNS（RFC 7766，带两字节长度的消息），
  这样发往路由器的查询不会以明文直接发出；同时最多 64 个 TCP 连接。
- 使用 `hickory-proto` 解析。行为依次为：
  1. 一条带域名条件、指向 `block` 的规则能单独决定的名称（§6.1），对任何类型的查询都得到 **NXDOMAIN**，不转发。广告
     拦截列表就是这样工作的：应用会立即放弃，而不是反复重试注定被重置的连接。
  2. `dns.fakeip_exclude` 中的名称（该域名及其子域；开头的 `.` / `*.` 被忽略；无效条目是配置错误）的 A/AAAA/HTTPS/SVCB
     查询与其他类型一样得到上游的真实应答。默认：`msftconnecttest.com`、`msftncsi.com`（Windows 的连通性检测会比较
     真实地址；使用 fake IP 时网络图标会显示“无 Internet”）、`local`、`lan`、`localdomain`、`home.arpa`、`internal`、
     `localhost`。空列表表示不排除任何名称。
  3. A → fake IP，TTL = `dns.ttl`，NOERROR，指向 `direct` 的名称也是如此：直连自己解析真实地址（§11.14）。
  4. AAAA、HTTPS、SVCB（28/65/64）→ 没有应答记录的 NOERROR：没有 IPv6，也没有能绕过 fake IP 的 ECH/IP 提示。
     fake 地址的 PTR（池内的 `…in-addr.arpa`）→ 它映射的名称，或 NXDOMAIN；从不发往上游。
     当所有上游都是公网地址（不是局域网、回环、链路本地或 100.64/10）时，只有本地网络才知道的名称立即得到 NXDOMAIN：
     单标签名称（`localhost` 以及关于区域的查询 NS、SOA、DS、DNSKEY、RRSIG、NSEC、NSEC3、NSEC3PARAM、CDS、CDNSKEY
     除外：对 `com.` 这样的顶级域就是这样查询的，DNSSEC 验证需要真实应答）、`local` 和 `home.arpa` 及其子域、私有、回环、
     链路本地和 100.64/10 地址的反向区域中的 PTR（RFC 6303）、`fc00::/7`、`fe80::/10`、`::1`。
     例外是规则仅凭名称就把它发往代理的名称（`Router::pick_by_name`，“始终走 VPN”）：它既不被视为本地名称，也不被视为
     `dns.fakeip_exclude`；A 得到 fake IP（由代理解析名称），其他类型经该出站转发（第 5 步）。
  5. 其他类型（MX、TXT、其他 PTR…）和单标签名称作为 UDP 会话经 Dispatcher 转发给上游（入站为 TUN 的标签）：`final` 为
     代理时，查询经代理发出，而不是明文发出。对于没有 UDP 的出站（SOCKS5），查询走 TCP。DoT/DoH 服务器（§8.3）得到一个
     到其名称或地址和端口的 TCP 会话：名称原样交给出站（代理在其一侧解析，直连通过 bootstrap 解析），规则把它当作普通
     域名看待。ID 被替换为随机值，并在应答中恢复；只接受 ID 相同、带 QR 标志且问题相同的应答。
     设置了 `dns.direct` 时，转发按查询的名称分流：出站的选择与到该名称 443 端口的 TCP 会话相同。直连：查询直接发往
     `dns.direct` 服务器（§8.3 的客户端，不经 Dispatcher）；阻止：SERVFAIL；其他：经**该**出站发往 `dns.upstream`，
     无论规则对 DNS 服务器自身地址如何规定。因此走代理的名称永远不会到达本地 DNS，而远程 DNS 只经代理查询。
  6. 格式错误的数据包 → 能读出 ID 时返回 FORMERR，否则丢弃该数据包。
- 当来自 TUN 的 TCP 或 UDP 会话到达 fake IP 时，`Session.target` 变为 `Domain(lookup_ip)`，端口不变。没有映射时（已过期：
  应用保留上一次运行中的地址比映射表存活得更久），开启 `sniff` 的 TCP 会读取开头的字节（§10.3）：来自 SNI / `Host` 的
  名称成为目标（`Domain(name)`，端口不变），会话作为普通的域名会话继续。没有名称或关闭了 `sniff`：TCP 被重置；UDP
  数据包被丢弃；记录一行 `debug` 日志。

### 8.3 上游 DNS 客户端和解析器

- 客户端：套接字**来自 SocketFactory**（§9），随机 ID，应答中检查 ID 和问题。`dns.upstream` 中的服务器：
  - `ip` / `ip:port` / `udp://ip[:port]`（端口 53；IPv6 写成 `[::1]:5353`）：基于 UDP 的普通 DNS；
  - `tcp://ip[:port]`（端口 53）：只基于 TCP 的普通 DNS（u16 长度前缀，RFC 1035 §4.2.2），从不使用 UDP，无论是直接查询
    还是从 TUN 经 Dispatcher 转发（§8.2）；
  - `tls://host[:853]`：DNS over TLS（RFC 7858），TLS 之上带 u16 长度前缀的消息；
  - `https://host[:443][/path]`：基于 HTTP/2（ALPN `h2`）的 DNS over HTTPS（RFC 8484）：向 `path`（默认 `/dns-query`）
    发送 `POST`，`content-type`/`accept: application/dns-message`，应答是 200，带最大 64 KiB 的 DNS 消息。
  DoT/DoH 的证书始终被校验（WebPKI 根证书），校验名称，或者在服务器以地址给出时校验 IP 地址（SAN）；ClientHello 是
  rustls 自己的（浏览器的 ClientHello 会提供 DoT 服务器可能拒绝的 ALPN）。连接会被保持：DoT 每个服务器最多 4 个空闲
  连接，最多保持 10 秒；DoH 所有查询共用一个 HTTP/2 连接，60 秒没有查询后关闭。被服务器关闭的连接会在同一次查询中
  被替换，不报错。
- `dns.direct` 是“本地” DNS：格式与 `dns.upstream` 相同的服务器，用于直连的名称。设置后，直连出站的解析器和
  Dispatcher（§6.1）向它查询（直接查询，使用 SocketFactory 的套接字），代替 `dns.upstream` 和系统解析器，而来自 TUN 的
  转发按名称分流（§8.2 第 5 步）。经代理的会话从不在本地解析，所以走代理的网站名称永远不会到达本地 DNS；fake IP（§8.1）
  保持不变。为空：与以前一样，`dns.upstream` 也负责直连名称。修改需要重启（热重载会拒绝）。
- DoT/DoH 服务器的名称通过 bootstrap 解析：设置了 `dns.bootstrap` 时用它，否则用 `dns.upstream` 中以 IP 地址给出的服务器，
  两者都没有时用 `https://1.1.1.1/dns-query`、`https://8.8.8.8/dns-query`（名称不会以明文发出）。bootstrap 是同一个
  客户端，遵循下面所有的规则；应答按 TTL 缓存。
- 每个服务器 2 秒超时（DoT/DoH 为 5 秒：要先完成 TCP 和 TLS 握手）。先询问上一次应答的服务器；在没有应答期间，每隔
  300 ms 并行加入下一个服务器（当所有进行中的尝试都已失败时立即加入），第一个应答胜出。没有应答时，UDP 查询每隔
  700 ms 重发给同一个服务器。被截断的应答（TC）改用 TCP 重试（u16 长度前缀，RFC 1035 §4.2.2）。
- 从 TUN 经 Dispatcher 转发的查询（§8.2）以同样的方式让服务器竞速，超时 5 秒，错开 1 秒，1 秒后重发（经代理的流需要
  几个 RTT 才能建立）。重发与接收循环并行进行，从不通过取消接收来实现：基于 TCP 的 UDP（VLESS）不能丢失读到一半的
  数据包。这条路径有自己的 DoT/DoH 连接，与直接查询的连接分开，保持方式相同；经 Dispatcher 的流在连接存活期间计入
  `max_connections`。
- 感知 TTL 的缓存：最多 4096 条，TTL 在 5 秒到 1 小时之间。`resolve(domain)` 查询 A 记录。
- 在 Android 上，在建立 VPN 之前获取当前物理网络的 DNS（从不获取另一个 VPN 的 DNS）。启动和热重载时，代理服务器名称
  的解析会在最多 3 秒内使用系统解析器（包括 Android 私人 DNS/DoT），失败后改用单独的客户端：先 `bootstrap_dns`，再
  `dns.upstream`（DoT/DoH 也包括在内），去重，使用通常的错开回退。IPv6 DNS 保留其数字作用域 ID。这不会改变用户流量的
  DNS、保存的配置或 TLS SNI。空列表保持之前的解析器选择。物理网络变化后，重新连接 VPN 以刷新列表。
- 解析器：`System`（操作系统解析器）、`Upstream`（上面的客户端）、`SystemThenUpstream`（先用操作系统，最多 3 秒，失败时
  用上游；用于 Android，那里 VPN 排除了应用本身）。有 TUN 时，直连目标通过上游解析：系统解析器会返回 fake IP。

---

## 9. SocketFactory 和路由环路防护

捕获全部流量时，内核自己的连接（到代理服务器、直连、DNS 上游）**绝不能**再次进入 TUN。

```rust
pub struct InterfaceBinding { pub name: String, pub index: u32 }
impl SocketFactory {
    pub async fn tcp_connect(&self, addr: SocketAddr) -> Result<tokio::net::TcpStream>;
    pub async fn udp_bind(&self, family_v6: bool) -> Result<tokio::net::UdpSocket>;   // QUIC too (§11.7)
}
```

套接字用 `socket2` 创建，在 `connect`/`bind` **之前**完成配置，然后交给 tokio：

| 操作系统 | 机制 |
|---|---|
| Linux / Android | 设置了绑定时用 `SO_BINDTODEVICE`；`SO_MARK` 取自 `route.default_mark` |
| macOS / iOS | `IP_BOUND_IF` / `IPV6_BOUND_IF` |
| Windows | 通过 `windows-sys` 设置 `IP_UNICAST_IF`（网络字节序的索引）和 `IPV6_UNICAST_IF`（主机字节序） |
| Android | `protect(fd)`；返回 `false` → `Error::Protect`，没有未受保护的备用套接字 |
| iOS | 无：Network Extension 的套接字不会进入自己的隧道 |

- `route.default_interface` 是一个接口名称（Windows 上为“友好”名称），所有出站套接字都绑定到它；它代替平台的绑定，接口
  不存在时启动失败。
- TCP：`TCP_NODELAY`，keepalive 30 秒（间隔 10 秒），缓冲区取自 `limits.socket_buffer`（§5.2）。
- 在桌面上，客户端还让代理服务器的地址绕过 TUN 路由（§12）。
- 只为链（§11.19）的**第一**跳创建套接字：之后的每一跳都在前一跳的流内部进行，没有设备套接字，因此不需要环路防护。
  内核从不为带 `detour` 的服务器创建出站套接字。

---

## 10. 入站

### 10.1 SOCKS5（RFC 1928、RFC 1929）

- 认证：`0x00` 无认证；设置了 `users: [{"username", "password"}]` 时为 `0x02`（用户名和密码）；常数时间比较。
  `loopback_without_auth: true` 允许来自回环地址的客户端无需密码进入（本地应用和系统代理无法发送密码），其他客户端仍需登录。
- CONNECT → `dispatch_tcp`。选好出站后立即发送应答 `0x00`，不等待远程连接；连接失败时关闭连接。BIND → `0x07`。
- UDP ASSOCIATE（`udp`，默认 `true`，mixed 的 SOCKS 部分同样如此；`false` → `0x07`；`inbound/socks_udp.rs`）：在入站
  的 IP 上（任意端口）打开 UDP 套接字；应答中的 `BND.ADDR`/`BND.PORT` 是客户端能访问的地址（监听 `0.0.0.0`/`::` 的入站
  以 TCP 连接的本地地址应答）。只接受来自 TCP 客户端 IP 的数据报（以及请求中的端口，除非为 0），认证与 TCP 相同；
  `FRAG ≠ 0` 的数据报被丢弃，以关联自己的套接字为目标的也被丢弃。每个目标都是经 `dispatch_udp` 的单独的流（带 `sniff`，
  并嗅探 QUIC，§10.3）：规则、fake IP、连接数限制和 `udp_idle_secs`、环路防护以及不让远程客户端访问回环地址，都与 TCP
  相同；应答带着目标的 SOCKS 头发回客户端。每个关联最多 512 个目标，每个目标的队列为 64 个数据报（满了就丢弃）。关联及其
  所有流的存活时间与 TCP 连接相同。
- `sniff`（默认 `true`，HTTP 和 mixed 同样如此）：当目标是纯 IP 时，用于规则的名称从 TLS SNI 或 HTTP `Host` 中读取，
  与 TUN 相同（§10.3）。当客户端（例如路由器）只给代理地址时需要它；否则域名规则（“仅被封锁”模式）对它永远不起作用。
- ATYP 1（IPv4）、3（域名，1..=255）、4（IPv6）。握手超时为 `handshake_timeout_secs`。

### 10.2 HTTP 代理（RFC 9110）

- `CONNECT host:port` → `HTTP/1.1 200 Connection Established`，然后转发。
- 带绝对 URI 的请求（`GET http://host[:port]/path`）：请求行被改写为 origin 形式；删除 `Proxy-Connection`、
  `Proxy-Authorization`、`Connection`、`Keep-Alive`；添加 `Connection: close`（`Connection: Upgrade` 除外）。客户端只能
  发送恰好一个请求体（`Content-Length` 或 chunked）；同一连接上的下一个请求会关闭连接：否则浏览器会把发往另一个主机的
  请求、cookie 和 `Proxy-Authorization` 发给这个服务器。
- 有歧义的请求体长度（`Content-Length` 与 `Transfer-Encoding` 同时出现、多个不同的 `Content-Length`、`chunked` 不在
  最后）、单独的 CR/LF 以及头名称中的空格 → `400`。超过 16 KB 的头 → `431`。
- 按 `users` 进行 Basic 认证（没有则 `407`），`loopback_without_auth` 与 SOCKS 相同。
- 同时最多 `max_connections` 个未完成的 SOCKS/HTTP 握手；多余的连接被关闭。

### 10.3 TUN

- **桌面：** 设备用 `tun-rs` 创建（`name`、`mtu`、`ipv4`、`ipv6`）。在 Windows 上使用 wintun：`wintun.dll` 放在 exe 旁边，
  否则给出明确的错误并附上 https://www.wintun.net 链接。内核不修改系统路由或 DNS：`auto_route` 是给客户端的提示（§12）；
  为 `false` 时客户端只启用接口（用于路由器和服务器的“纯隧道”）。
- **移动端：** 设备从 `tun_fd` 打开。fd 属于操作系统层；内核从不关闭它。
- 数据包由用户态协议栈 `ipstack`（`vendor/ipstack`、`UNBIHEX-PATCH.md`）处理，MTU = 设备 MTU：
  - 当应用的 SYN 提供时启用 TCP 窗口缩放（RFC 7323）；读窗口 1 MiB，发送窗口 256 KiB，MSS = MTU − 60；
  - 发给应用的分段不大于其 SYN 中的 MSS：经 TUN 转发的路由器、容器或虚拟机宣告的是其 1500 字节网络的 MSS，无法转发
    16 KiB 的分段（DF；协议栈不读取 ICMP “需要分片”）；SYN 中没有 MSS 时，与以前一样按 MTU；
  - 所有连续的数据立即交给读取方：大于 8 KiB 的分段不被拆分，被重传填补的空洞会立即释放其后的整个队列，不等待下一个
    数据包；
  - 最多接受 1 MiB 未读数据：窗口关闭，读取后自行重新打开；
  - 丢失的分段按定时器重传，而不只是在应用的下一个数据包到来时重传；重试次数用尽 → RST；
  - 关闭流不会阻塞 tokio 线程（不要求多线程运行时）；
  - 队列满时，协议栈发往设备的数据包会等待空间，而不是被丢弃（ipstack 没有拥塞控制）。
- TCP 连接 → `Session{Tcp, source, target（已恢复 fake IP）, inbound_tag}` → Dispatcher。启用 `dns_hijack` 时发往 53 端口
  的 UDP 流 → §8.2，否则 → `dispatch_udp`。ICMP 被丢弃。发往 TUN 自身地址的流量（DNS 除外）被丢弃。
- **嗅探**（`sniff`，默认 true）。当应用自己解析名称时，会出现到真实 IP 而不是 fake IP 的 TCP 连接：浏览器的 DoH、过滤
  DNS 的 AdGuard 或杀毒软件、缓存。读取它开头的字节（最多 300 ms 和 16 KB）：名称来自 TLS ClientHello 的 SNI（包括被拆分到
  多个记录中的）或 HTTP/1.x 的 `Host`。名称存入 `Session.sniffed`，只有规则（和 rule-set）的域名条件能看到它；IP 条件看
  真实地址，连接发往原始 IP（类似 Xray 的 `routeOnly`）。读到的字节原样传递。在服务器先发言的端口（21、25、110、143、
  587、3306、5900）上不等待。
  **QUIC**（`sniff/quic.rs`，类似 Xray 的 `quic` 嗅探器）：发往真实 IP 443 端口的 UDP 流（YouTube、基于 HTTP/3 的
  Chrome），其开头的数据报（最多 4 个、最多 300 ms）按 QUIC v1（RFC 9001）或 v2（RFC 9369）的客户端 Initial 包解析：
  密钥由 DCID 得出（使用该版本盐值的 HKDF），用 AES-ECB 去除头部保护，用 AES-128-GCM 解密负载；CRYPTO 帧（跳过 PADDING、
  PING 和 ACK）按偏移量拼接，因此 ClientHello 可以跨两个数据报（带 ML-KEM 的 Chrome），也可以乱序分块到达（Chrome 的
  chaos protection）；一个数据报中合并的多个包也会被解析。SNI 与 TCP 一样存入 `Session.sniffed`；读到的数据报原样传递；
  第一个数据报不是 Initial 时得不到名称。由 TUN 的同一个 `sniff` 开启，SOCKS/mixed 的 UDP ASSOCIATE 流由它们自己的
  `sniff` 开启（§10.1）。

### 10.4 Mixed（SOCKS5 + HTTP 共用一个端口）

`"type": "mixed"`，带 `socks`/`http` 的字段（`listen`、`users`、`loopback_without_auth`）。用 `peek` 读取第一个字节：`0x05`
→ SOCKS5（§10.1），否则 → HTTP（§10.2）；认证、超时和握手限制是共用的。它服务于从环境变量取 `HTTP_PROXY` 并向 SOCKS
端口发送 HTTP 的客户端。

---

## 11. 出站

### 11.1 VLESS

公开规范：https://xtls.github.io/en/development/protocols/vless.html

```json
{ "type": "vless", "tag": "proxy", "server": "example.com", "port": 443, "uuid": "<uuid>",
  "tls": { "sni": "example.com", "alpn": ["h2"], "fingerprint": "chrome", "pinned_sha256": [] },
  "reality": null, "flow": "xtls-rprx-vision", "xhttp": null, "ws": null, "fragment": null,
  "mux": true, "allow_plaintext": false }
```

客户端请求，在流的开头发送一次：

```
+---------+------------+------------+---------+---------+------+------+---------+---------+
| version | UUID       | addons len | addons  | command | port | atyp | address | payload |
| 1 B = 0 | 16 B       | 1 B = 0    | 0 B     | 1 B     | 2 B  | 1 B  | var     | ...     |
+---------+------------+------------+---------+---------+------+------+---------+---------+
command: 0x01 = TCP, 0x02 = UDP, 0x03 = Mux;  port: big-endian
atyp:    0x01 = IPv4 (4 B), 0x02 = domain (1 B length + bytes), 0x03 = IPv6 (16 B)   — codes differ from SOCKS5
```

- 如果客户端的第一批数据在 5 ms 内就绪，头部与它一起发出，否则单独发出：减少 RTT，也没有头部记录的大小特征。在第一次
  写入之前开始的读取会等待这么长时间，但一旦某次写入把头部和数据一起发出就会被唤醒；只有客户端什么都不写的连接才会
  等满整个时间。
- 服务器响应 `version | addons len (N) | addons (N B)` 在第一次读取时才惰性读取；version ≠ 0 是错误。
- UDP：两个方向上的每个数据包都是 `length u16 BE | payload`（命令 0x02）；一个 VLESS 流对应一个目标。为了让发往多个
  目标的 UDP 流不必付出三次 TCP+TLS 握手，UDP 经每个出站一个共享的 **Mux.Cool 连接**（命令 0x03）传输：每个本地套接字
  一个会话，每帧都写明目标。新的 IP 目标只需几微秒，服务器为每个套接字保持一个 NAT 映射；会话的全局 ID 来自套接字，因此
  重连后 Xray 会在接下来的一分钟内复用它的 UDP 套接字。域名目标有自己的会话：服务器解析名称，并从一个无法选择流的 IP
  应答。来自客户端从未发送过的对端的数据报暂不投递：这需要 TUN 层的 NAT，而不是每个目标一个流。唯一的例外是只有一个
  域名流的会话：它的应答来自解析出的 IP，无法与陌生人的数据报区分。XHTTP 则通过自己用于 UDP 的 h2 连接池进行多路复用
  （§11.5）；使用 Vision 时，UDP 以 XUDP 形式传输（§11.4）。不支持 Mux.Cool 的服务器会被记住 10 分钟，该流从发现拒绝的
  那个数据报开始改用普通 VLESS UDP 重试；在负载均衡器（§11.16）之后，由承载该流的成员决定。`"mux": false` 预先关闭共享
  连接。Vision 没有普通 UDP（Xray 会拒绝带 Vision flow 的 UDP 请求），因此格式保持为 XUDP，`"mux"` 选择一个共享的
  Mux.Cool 连接（`true`）或每个目标一个流（`false`）；Vision 从不回退到普通 UDP。
- 传输：经 SocketFactory 的 TCP，然后是 TLS（§11.2）或 REALITY（§11.3）；XHTTP（§11.5）可以代替原始 TCP，WebSocket
  或 HTTPUpgrade（§11.10）可以运行在 TCP 或 TLS 之上（不带 Vision 和 REALITY，与 Xray 相同）。
  没有 TLS 和 REALITY 时必须设置 `allow_plaintext: true`，否则是配置错误：UUID 和流量会以明文穿过网络。
- `uuid` 从其字符串形式解析；无效的值是配置错误。

### 11.2 TLS 客户端

- `rustls`，使用 `ring` provider、`webpki-roots` 根证书，TLS 1.2 和 1.3，`sni`（默认为主机）、`alpn`。证书校验始终开启，
  除非设置了 `allow_insecure`（来自链接的 `allowInsecure=1` 或订阅的 JSON）：此时不检查证书链和名称，但仍检查握手签名。
  `pinned_sha256`：DER 叶证书的 SHA-256，在正常校验**之上**检查（设置 `allow_insecure` 时代替正常校验）。每个出站一个
  `ClientConfig`；负载均衡器的检测（§11.16）经同一个出站进行，使用相同的 `sni`、ALPN、指纹、`allow_insecure` 和分片。
- **受信任的证书**（`trusted_sha256`，链接中的 `pcs`）。订阅中的服务器常以 IP 给出，而证书上写的是域名或另一个地址，
  因此校验失败（Xray-core 也同样失败）。用户可以明确信任一个证书：`trusted_sha256` 是 DER 叶证书 SHA-256 的十六进制列表
  （`:` 和大小写无关；非十六进制或不是 32 字节是配置错误）。列表不为空时，哈希匹配的叶证书**不检查**证书链和名称即被
  接受，其他证书则报 `Error::Tls`（“证书与受信任的指纹不符”）；握手签名照常检查。同时设置 `pinned_sha256` 时，叶证书
  必须两者都匹配；`allow_insecure` 不会削弱信任。只有显式设置才会关闭校验：空的 `trusted_sha256` 不改变任何东西。
  REALITY（§11.3）不使用该字段。Hysteria 2（QUIC）共用 `TlsClient`，但不设置该字段（§11.7）。
- **指纹探测** `unbihex_engine::probe_leaf_sha256(stream, server_name, fingerprint, alpn) -> Result<[u8; 32]>`
  （`outbound/tls.rs`）：在已打开的流上（客户端用与测延迟相同的方式打开套接字）以相同的 ClientHello 和 ALPN 握手；**只在
  探测内部**接受任何证书（检查握手签名：服务器必须持有私钥），返回叶证书的 SHA-256，然后不发送数据就关闭连接。内部限时
  20 秒，其余超时由调用方设置；取消时丢弃流。
- **浏览器指纹**（`fingerprint`，链接中的 `fp`）。rustls 的 ClientHello 很容易与浏览器区分（JA3/JA4），DPI 据此封锁。
  `vendor/rustls` 补丁在 ClientHello 被哈希和发送之前把编码后的内容交出来；内核按浏览器配置重新构造它
  （`outbound/fingerprint.rs`，一张参照 Xray 所用 uTLS 预设的 `Profile` 表）：`chrome`（默认）、`firefox`、`safari`、
  `ios`、`android`、`edge`、`360`、`qq`、`random`、`randomized`；其他名称为 `Unsupported`，`none`（或 `rustls`）发送
  rustls 自己的 ClientHello。uTLS/Xray 的名称按家族接受，不区分大小写；名称中的版本不会被精确模拟（发送我们该家族的
  预设）：`hellochrome_*` -> `chrome`、`hellofirefox_*` -> `firefox`、`hellosafari_*` -> `safari`、`helloios_*` -> `ios`、
  `helloandroid_*` -> `android`、`helloedge_*` -> `edge`、`hello360_*` -> `360`、`helloqq_*` -> `qq`、
  `hellorandomized`、`hellorandomizedalpn`、`hellorandomizednoalpn`、`randomizednoalpn` -> `randomized`、
  `hellogolang` -> 与 `none` 相同；`hellocustom` 和 `unsafe` 为 `Unsupported`。`random` 与 Xray 一样，在进程启动时随机
  抽取一个真实的预设（从 `chrome`、`firefox`、`safari` 中抽取，它们带有 REALITY 需要的 X25519MLKEM768 密钥共享）；
  `randomized` 为每个连接重新打乱其列表。Chrome：密码套件、组、版本和扩展中的 GREASE；BoringSSL 的密码套件；扩展在开头
  和结尾的 GREASE 扩展之间按连接打乱；X25519MLKEM768 和 X25519 密钥共享；ALPS。没有 GREASE ECH（uTLS 也不发送）：
  rustls 无法处理服务器的 ECH 应答，会断开连接（Cloudflare），因此 JA4 为 `t13d1515h2_8daaf6152771_eac8ad812b09`，比
  浏览器少一个扩展。保留配置中的 ALPN；只有配置中没有时，配置文件才放入自己的 ALPN。rustls 状态所依赖的一切都被保留：
  random、session_id（REALITY 的令牌）、SNI、ALPN、密钥共享、HelloRetryRequest 的 cookie。重新构造所用的随机性由
  ClientHello 的 random 导出，因此重试的 hello 和 REALITY 的第二遍会构造出相同的字节。基于 HTTP/2 的 XHTTP 发送同一个
  浏览器的 SETTINGS 和 WINDOW_UPDATE（curl-impersonate 的表）。
- **X25519MLKEM768**（0x11ec，draft-ietf-tls-ecdhe-mlkem；`outbound/pq.rs`）：客户端共享为 ML-KEM-768 封装密钥（1184 B）
  和 X25519（32 B），服务器共享为密文（1088 B）和 X25519，密钥为 ML-KEM 密钥和 X25519 密钥。X25519 部分还作为单独的密钥
  共享提供，因此不支持 ML-KEM 的服务器仍能在一个 RTT 内完成握手。
- **没有 close_notify 的结束。** 服务器不发 close_notify 就关闭 TCP 时，隧道的流（VLESS、VMess、Trojan 的 TLS，以及它们
  的 WebSocket 和 gRPC）按正常结束处理，与 Xray 和 sing-box 中 Go 的 `crypto/tls` 相同：rustls 认为这是错误，转发会拆掉
  两个方向，而不是把结束传递下去。
- **批量读取。** 不使用 Vision 时，TLS 以大块读取：一次套接字 `read` 最多 64 KB（缓冲区从 4 KB 开始，读满时翻倍，短读后
  恢复到 4 KB），rustls 从内存中解析记录；一次写入作为一个 `write`（`write_vectored`）发出。使用 Vision 时，每次读取恰好
  一条记录（`tls_stream.rs`）：在直接复制命令之后不能再多读任何内容。

### 11.3 REALITY

一种 TLS 1.3，客户端在 ClientHello 的 `session_id` 中证明自己知道服务器的公钥：

- `auth_key = HKDF-SHA256(ikm = X25519(client key share secret, server public key), salt = client_random[..20],
  info = "REALITY")`，32 字节；
- `session_id = AES-256-GCM(auth_key, nonce = client_random[20..], plaintext = ver(3) | 0 | unix_time(be32) |
  short_id(8), aad = the ClientHello with a zeroed session_id)`。

服务器用一次性的 Ed25519 证书应答，其签名字段为 `HMAC-SHA512(auth_key, public key)`；其他任何应答都意味着回应的是服务器
所伪装的真实网站，连接被拒绝。rustls 自己构造 ClientHello，因此它用相同的随机性和密钥共享构造两次：一次为了得到字节，
一次带上计算出的 session_id。设置：`server_name`（必需）、`public_key`（X25519，base64url）、`short_id`（十六进制，最多
16 个字符）、`alpn`、`fingerprint`（§11.2）。同时设置 `tls` 和 `reality` 会被拒绝。

### 11.4 XTLS Vision 和 XUDP

- **Vision**（`flow: "xtls-rprx-vision"`，需要 TLS 或 REALITY，只能基于 TCP）。每个方向的前几个数据包被包装进带填充的块，
  隐藏 TLS-in-TLS 的大小特征：
  `[UUID，仅第一个块] | command | content_len(be16) | padding_len(be16) | content | padding`；command 0 = 后面还有块，
  1 = 填充结束，2 = 填充结束且发送方不再使用外层 TLS（直接复制）。内核从不把自己的方向切换为直接复制：它以 command 1
  结束，继续通过 TLS 写入（Xray 的客户端和服务器都接受）。收到服务器的 command 2 之后，内层流量从裸 TCP 读取，这就是
  TLS 每次读取一条记录的原因（§11.2）。
- **XUDP**：Vision 用户的 UDP，与 Xray 的发送方式相同：VLESS 的 Mux 命令，目标 `v1.mux.cool:666`，然后是 Mux.Cool 帧
  `meta_len(be16) | session_id(be16)=0 | status | option | [network | port(be16) | atyp | addr] [global_id(8)]`，option 带
  0x01 位时还有 `[data_len(be16) | data]`。status：1 新建（第一个包，带目标和全局 ID），2 保持，3 结束，4 keep-alive
  （忽略）。在 Xray 中，8 字节的全局 ID 标识客户端的 UDP 套接字，并为它提供一个 NAT 映射（full-cone）。在共享的 Mux.Cool
  路径上，我们的客户端从套接字取 ID：每个套接字一个会话，每帧都带目标，因此 IP 目标经服务器端的同一个 UDP 套接字传输
  （域名有自己的会话，因为应答带的是解析出的 IP）。在回退路径上（`mux: false`），一个流承载一个目标，ID 还混入了该目标，
  因为 Xray 会把 ID 的关联移到最新的帧。`mux` 对 Vision 同样有效：`true` 共用一个 Mux.Cool 连接，`false` 为每个目标打开
  一个 XUDP 流；只有 XUDP 格式本身保持不变（Vision 没有普通 UDP），所以 Vision 从不回退到普通 UDP。尾部不以 UDP 网络开头
  的 `keep` 帧是填充，按 Xray 的 `UnmarshalFromBuffer` 的做法忽略，而不是作为结束流的错误。我们的服务器读取 ID，但不在
  重连之间保持映射。

### 11.5 XHTTP（SplitHTTP）

把 VLESS 放在看起来普通的 HTTP 请求中，与 Xray 兼容（`outbound/xhttp/`）。设置来自 VLESS 的 `xhttp` 字段（snake_case）
或 Xray 的 `xhttpSettings` / 链接的 `extra`（camelCase，严格读取：未知和未实现的键是 `Unsupported` 错误，绝不悄悄跳过）。
使用 `extra` 时，与 Xray 一样，只有 `host`、`path` 和 `mode` 来自外部，即使外部没有（此时为空）；其他外部字段不读取。
`h2Params` 被接受但不使用。

- **模式**（`mode`）：`stream-one` — 一个流式 `POST {path}` 承载两个方向；`stream-up` — `GET {path}{session}` 下载，一个
  流式 `POST` 上传；`packet-up` — `GET` 下载，上传被切分为 `POST {path}{session}/{seq}` 请求（能通过任何 CDN 或反向代理）；
  `auto` — 使用 REALITY 时为 `stream-one`，否则为 `packet-up`。
- **HTTP：** 基于 TLS 和 REALITY 的 HTTP/2；不带 TLS 或 ALPN 为 `http/1.1` 时使用 HTTP/1.1，仅限 `packet-up`。没有 HTTP/3。
- **XMUX**（`xmux`）：HTTP/2 连接被复用，并在一定数量的会话（`c_max_reuse_times`）、请求（`h_max_request_times`）或一段
  时间（`h_max_reusable_secs`）之后退役，这样长时间存活的 TLS 连接不会显得突出。`max_concurrency` 与 Xray 相同：只有当
  每个连接都承载了这么多会话时才建立新连接。`max_connections` 是按需增长的上限：只有在所有现有连接都忙时才拨号新连接，
  否则会话加入负载最轻的连接（负载相同时选最新的）；达到上限时，会话等待进行中的拨号（最多 5 秒），而不是自己拨号；之后
  它们越过 `max_concurrency` 使用任何存活的连接；还没有任何连接时，最多同时进行两个超出上限的拨号。没有 `xmux` 时：最多
  8 个连接、600–900 个请求、1800–3000 秒（Xray 在没有 `xmux` 时的默认值是 `maxConnections` 3；8 是我们的选择，这样八个
  并行下载不会挤在三条隧道里）。超过 120 秒没有会话的连接会被关闭，最新的两个保留。UDP 会话从自己的连接池中取连接（大流量
  的 TCP 下载不与它们共享 h2 窗口），默认加入任何存活的连接；显式的 `max_concurrency` 在那里同样有效。`max_connections`
  限制两个池的总和。`h_keep_alive_period`（`hKeepAlivePeriod`）：在这么多秒没有收到帧后发送 HTTP/2 PING，类似 Xray 的
  `ReadIdleTimeout`（0 表示 45 秒，负数关闭 PING）；15 秒内没有应答则连接退役。
- 在 `stream-one` 和 `stream-up` 中，写入直接进入 HTTP/2 请求体，单独的任务读取下载。未经 shutdown 就被丢弃的流（被拆掉
  的转发）会重置其请求（`RST_STREAM CANCEL`），下载停止，会话释放其连接。
- 在 `packet-up` 中，被拒绝的上行 `POST`（连接错误或非 2xx 状态）立即结束会话：下载请求被重置（HTTP/2 上为
  `RST_STREAM CANCEL`，HTTP/1.1 上关闭），流读到 EOF，连接被释放，不等待下一次写入（#67）。
- `path`（可以带查询串）、`host`（默认为 TLS/REALITY 名称，然后是服务器地址）、`headers`（不含 `Host`）、类似浏览器的
  请求头、`no_grpc_header`（流式上传不带 `Content-Type: application/grpc`）、`packet-up` 的 `sc_max_each_post_bytes`（默认
  1,000,000）和 `sc_min_posts_interval_ms`（30）。
- **在请求头和 cookie 中上传**（仅 `packet-up`）：`uplink_data_placement` 为 `body`（默认；`auto` 与之相同）、`header` 或
  `cookie`。数据包经不带 `=` 的 base64url 编码，切分为 `uplink_chunk_size` 大小的片段（请求头中 3000–4000，cookie 中
  2–3 KiB，至少 64），放在 `{uplink_data_key}-{i}`（请求头，`X-Data`）或 `{uplink_data_key}_{i}`（同一个 `Cookie` 中的
  键值对，`x_data`）下；请求体为空。Xray 服务器最多读取 `serverMaxHeaderBytes`（默认 8192），因此对这些放置方式请调低
  `sc_max_each_post_bytes`（例如调到 2000–4000），否则数据包放不下。
- **填充：** 默认在 `Referer: …?x_padding=…` 中放随机的 `x_padding`（100–1000 字节，`x_padding_bytes`，最多 65,536）。
  使用 `x_padding_obfs_mode` 时，与 Xray 相同：`x_padding_placement`（`query`、`header`、`cookie`、`queryInHeader` —
  默认）、`x_padding_key`（`x_padding`）、`x_padding_header`（`X-Padding`）、`x_padding_method`（`repeat-x` 或
  `tokenish` — 随机 base62，其长度按 HPACK Huffman 字节计算，而不是按字符）。
- **面向 CDN 的元数据：** `session_id_placement` 和 `seq_placement`（默认 `path`，还有 `query`、`header`、`cookie`），
  键 `session_id_key` / `seq_key`（请求头中为 `X-Session` / `X-Seq`，查询串和 cookie 中为 `x_session` / `x_seq`），自定义
  ID 字母表（`session_id_table`，包括 Xray 的命名字母表，URL 安全的 ASCII）以及 `session_id_length`（1–256，至少 2^31 种
  可能的 ID，带点的短字母表被拒绝），还有上传方法 `uplink_http_method`（默认 `POST`；带请求体的 `GET` 仅限 `packet-up`；
  `PUT`、`PATCH`、`DELETE`）。元数据和填充的键在连接前检查：保留的 HTTP 头（`Host`、`Content-Length`、`Cookie`、
  `Content-Type` 等）和相互冲突的键（包括填充和上传的键）是错误。
- HTTP/1.1 和 HTTP/2 使用同一个请求构造器：`path` 的查询串除传输层的键外逐字节保留；过时的传输层查询串/cookie 值绝不
  会遮盖新的值；下载不带序号。
- TLS、SNI、HTTP Host 和服务器地址彼此独立：即使源站接收不带 TLS 的 XHTTP，客户端也保持到 CDN 边缘的 TLS。未实现：
  HTTP/3、`downloadSettings`。

### 11.6 ClientHello 分片

`fragment: {"length": "100-200", "interval": "10-20", "sni_split": false}`，用于带 TLS 或 REALITY 的 VLESS、VMess、Trojan、
TrustTunnel（以及 `link`）。第一条记录（ClientHello）被切成若干个大小随机（取自 `length`）的 TLS 记录，每条在间隔
`interval`（毫秒）后用单独的一次 TCP 写入发出（在 TCP_NODELAY 套接字上 `write` + `flush`，因此各自成为一个分段），与 Xray
freedom 的 `fragment` 相同；`interval` 为 0 时所有记录在一次 TCP 写入中发出，与 Xray 的 `tlshello` 相同。在第一个分段或
第一条记录中寻找服务器名称的 DPI 只能看到名称的一部分。`sni_split`：一个记录边界恰好落在服务器名称（`server_name` 扩展）
的中间，因此没有哪条记录包含完整的名称；它前后的记录仍按 `length` 切分（Chrome 会打乱扩展顺序，名称可能出现在 ClientHello
的较后位置：第一条记录保持较小）；没有 SNI 时（以 IP 给出的服务器）按通常方式切分。TLS 允许握手消息跨越多条记录，因此
服务器会接受。

**客户端的设置**（“TLS”标签页，“Фрагментация ClientHello”）通过 `link` 的 `fragment` 为所有基于 TLS 或 REALITY 的服务器
（VLESS、VMess、Trojan、TrustTunnel；Hysteria 2 和 NaiveProxy 没有分片）开启此功能，包括负载均衡器的成员：它们的检测使用
相同的分片。预设：“light” `100-200` 字节、`1-5` 毫秒；“medium” `10-100`、`10-20`、`sni_split`；“aggressive” `5-30`、
`5-10`、`sni_split`；“custom” 用户自己的范围和切分名称的复选框。默认关闭（`state.json` 中为 `fragment_preset: off`）。

链接（VLESS、VMess、Trojan）通过 `fm`（Xray 26 的 `finalmask`，按 v26.10.31 核对）提供分片设置：
`{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"10-20","delay":"10-20"}}]}` → `length`，
`interval` = `delay`（没有 `delay` 时为 0，记录在一次 TCP 写入中发出；该掩码没有 `interval` 字段，Xray 也不读取它，因此从
旧的 `fragment` 复制它的面板得到的效果与 Xray 相同；`lengths`/`delays` 列表取第一个范围）。没有带 `fragment` 掩码的 `fm`
时，使用旧的 `fragment=`（`tlshello` 和范围：先长度，后间隔）。链接的分片设置优先于 `link` 的 `fragment`（客户端的设置及其
预设）。`packets` 不是 `tlshello` 的 `fragment` 掩码（Xray 的 `""` 和 `1-3` 切分的是 TCP 写入，而不是 TLS 记录）为
`Unsupported`，该服务器被拒绝；错误的 `length`/`delay` 是配置错误，与 Xray 相同。以下内容会在日志中给出警告并跳过，不拒绝
服务器：`maxSplit`、第二个 `fragment` 掩码、`noise`、`header-custom` 及其他掩码、UDP 掩码、没有 TLS/REALITY 时的 `fm`。
客户端把 Xray JSON 的 `streamSettings.finalmask` 转入 `fm`，并把旧的方案 — `sockopt.dialerProxy` 指向带 `settings.fragment`
（`packets: tlshello`、`length`、`interval` → `delay`、`maxSplit`）的 `freedom` — 转入同一个掩码；经另一个代理的链、
`noises` 以及作为范围的 `packets` 不会被转换。

### 11.7 Hysteria 2

公开规范：https://v2.hysteria.network/docs/developers/Protocol/

```json
{ "type": "hysteria2", "tag": "hy2", "server": "hy.example", "port": 443, "password": "user:pass",
  "sni": "hy.example", "pinned_sha256": [], "salamander_password": "obfs-key" }
```

- `password` 是完整的认证字符串（最多 4096 字节，必须是合法的 HTTP 头值）；`sni` 默认为 `server`；`pinned_sha256` 是在
  WebPKI 之上的叶证书固定；`salamander_password` 为 4–4096 字节。
- 每个出站一个 QUIC 连接（quinn，TLS 1.3，ALPN `h3`，不可关闭的 WebPKI 校验），由 TCP 和 UDP 共用。套接字由
  `SocketFactory` 创建（在交给 quinn 之前完成 protect 和绑定）。keepalive 10 秒，空闲超时 30 秒。
- **Salamander：** 每个 UDP 包是 `salt[8]` 加上与 BLAKE2b-256(password ‖ salt) 异或后的 QUIC 包；关闭 GSO，GRO 包逐个打开，
  不使用 MTU 探测（1200 字节的包为 8 字节的盐留出空间）。这只是混淆；安全性仍由 QUIC/TLS 提供。
- **认证：** HTTP/3 `POST https://hysteria/auth`，带 `Hysteria-Auth`、`Hysteria-CC-RX: 0` 和随机的 `Hysteria-Padding`。
  只有状态 233 表示成功；`Hysteria-UDP` 表示是否允许 UDP。
- **TCP：** 一个双向 QUIC 流，请求为 `varint 0x401 | varint length | host:port | varint length | padding`，响应为
  `status u8 | varint length | message | varint length | padding`；status ≠ 0 表示拒绝（服务器的文本不写入日志）。
- **UDP：** QUIC 数据报 `session u32 | packet u16 | fragment u8 | count u8 | varint length | host:port | data`，分片最大
  1200 字节。重组有上限：8 个包、128 KiB、每个包 5 秒；每个流排队 32 个包，满了就丢弃该流的包，其他流不必等待；每个连接
  最多 256 个 UDP 会话。
- **重连：** 关闭的连接只为新的流替换；已打开的流从不重放。一次拨号服务所有人（其他人等待它），每个地址最多 10 秒。失败时，
  接下来 2 秒内到达的流立即得到同样的错误，而不是各自等待 10 秒。
- 不使用带宽控制（Brutal）：拥塞控制使用 quinn 的默认算法。未实现：Hysteria 1、端口跳跃、ECH、其他混淆。详情和验证命令：
  [HYSTERIA2.md](HYSTERIA2.md)。
- **在 `detour` 之后**（§11.19），Hysteria 2 运行在前一跳的 UDP 通道之上：QUIC 得到的不是套接字，而是一个适配到该跳
  `connect_udp` 的适配器，Hysteria 2 的 TCP 流也走同一个 QUIC。该跳必须是 `udp_capable` 的，其通道 MTU 至少为 1200；使用
  `detour` 时不支持端口跳跃。详见 §11.19。

### 11.8 Shadowsocks AEAD

公开规范：https://shadowsocks.org/doc/aead.html

- 方法：`aes-128-gcm`（密钥 16，盐 16）、`aes-256-gcm`（32/32）、`chacha20-ietf-poly1305`（32/32）；标签 16 字节，nonce
  12 字节。
- 主密钥为 EVP_BytesToKey(MD5, 无盐, 1 次迭代)：`D_0 = ""`，`D_i = MD5(D_{i-1} || password)`，密钥为 `D_1||D_2||…` 的
  前 key_len 字节。会话子密钥为 `HKDF-SHA1(master_key, salt, "ss-subkey")`。
- **TCP：** 每个方向以自己的随机盐开头，然后是块 `[enc(len u16 BE)+tag][enc(payload)+tag]`，len ≤ 0x3FFF；nonce 是 12 字节
  小端计数器，**每次**加密/解密后加 1。客户端的第一个负载以 SOCKS5 风格的目标地址开头；如果数据在 5 ms 内就绪，地址和第一批
  数据放在一个块中（读取的唤醒方式与 VLESS 相同）。标签错误时不应答即关闭连接。
- **UDP：** 数据报为 `salt | seal(subkey, nonce = 0, socks_addr || payload)`，应答格式相同，其地址经检查后被去掉。
- 短于 16 个字符的密码会给出警告：由 EVP_BytesToKey(MD5) 得到的密钥可以根据录下的流量离线暴力破解。

### 11.9 VMess

逐字节复现 Xray 客户端发送的内容（Xray 源代码 `proxy/vmess/{aead,encoding}`、`common/crypto/auth.go`）：

```json
{ "type": "vmess", "tag": "vm", "server": "vm.example", "port": 443, "uuid": "…", "security": "auto",
  "tls": { "sni": "cdn.example" }, "ws": { "path": "/ws", "host": "cdn.example" } }
```

- 只使用 AEAD 头（alterId 0；链接中的 `aid` 被忽略，与 Xray 相同）。`security`：`auto`（在 x86-64 和 ARM64 上为
  AES-128-GCM，否则为 ChaCha20-Poly1305，与 Xray 的选择相同）、`aes-128-gcm`、`chacha20-poly1305`；`none` 和 `zero` 也按
  `auto` 处理：Xray 客户端自 26.7 起就是这样发送的（XTLS/Xray-core#6303），其服务器拒绝不加密的正文；由客户端选择加密方式，
  服务器接受任何一种。其他值为 `Unsupported`，错误中给出加密方式的名称。
- **请求：** `auth_id(16) | sealed len(2+16) | nonce(8) | sealed header(+16)`。用户密钥为
  `MD5(uuid ‖ "c48619fe-8f02-49e0-b9e9-edf763e17e21")`；`auth_id` = AES-128(KDF(key, "AES Auth ID Encryption"),
  time(8) ‖ random(4) ‖ CRC32)；长度和头部使用 AES-128-GCM，密钥和 nonce 来自 KDF（盐 `VMess Header AEAD Key[_Length]` /
  `Nonce[_Length]`，路径 `auth_id`、`nonce`），AAD = `auth_id`。KDF 是嵌套的 HMAC：路径的每个元素一层外层，最内层是以
  `VMess AEAD KDF` 为密钥的 HMAC-SHA256。
- **头部：** `1 | iv(16) | key(16) | v | options | pad<<4|security | 0 | cmd | port | atyp | addr | random(pad) |
  FNV-1a32`；options = `ChunkStream | ChunkMasking | GlobalPadding`（0x0D），atyp 1/2/3 = IPv4/域名/IPv6，cmd 1 = TCP，
  2 = UDP。
- **正文：** 块 `len(2) ^ mask | sealed data | random padding`；SHAKE128(iv) 为每个块先给出填充长度（`% 64`），再给出长度
  掩码。nonce 是 iv 之上的 16 位块计数器；超过 65,536 个块后回绕，与 Xray 相同（如果改为关闭，每个超过约 500 MB 的流都会被
  切断）。每块最多 8110 个数据字节；不含数据的块表示流结束，在 `shutdown` 时发出。ChaCha 的密钥为 `MD5(key) ‖ MD5(MD5(key))`。
- **响应：** `sealed len(2+16) | sealed (v | options | cmd | cmd_len | cmd)(+16)`，密钥来自 `SHA-256(key)[..16]` /
  `SHA-256(iv)[..16]`（盐 `AEAD Resp Header [Len] Key/IV`），之后的块方式相同。错误的 `v` 是错误；命令（Xray 的动态端口）
  被忽略。
- 头部与第一批数据一起发出，或在客户端等待服务器时于 5 ms 后单独发出（与 VLESS 相同）。UDP：每个数据报一个块（1–8110
  字节），没有 Mux/XUDP。
- 传输：TCP、TLS（§11.2，分片 §11.6）、WebSocket 和 HTTPUpgrade（§11.10），也可以基于 TLS。

### 11.10 WebSocket 和 HTTPUpgrade

`ws: {"path": "/ws", "host": "cdn.example", "httpupgrade": false, "headers": {"User-Agent": "…"}}`（用于 VLESS、VMess 和
Trojan）。基于 TCP 或 TLS 的 RFC 6455 客户端：`GET <path>`，带 `Host`（取自 `host`，否则取 `headers` 中的 `Host`（旧的 Xray
配置这样写），否则取 TLS SNI，否则取服务器，与 Xray 相同），`User-Agent` 取自 `headers`，否则用当前 Chrome 的 User-Agent，
其他 `headers`（如 Xray 的 `wsSettings.headers` 和 sing-box 的 `transport.headers`：有些位于 nginx 之后的服务器只对 User-Agent
正确的请求返回 `101`，对其他请求返回带网站的 `200`），然后是 `Connection: Upgrade`、`Upgrade: websocket`、随机的
`Sec-WebSocket-Key`。Upgrade 自身的头（`Connection`、`Upgrade`、`Sec-WebSocket-*`）以及 `Content-Length` /
`Transfer-Encoding` 从不取自 `headers`；不区分大小写的同一个名称只产生一个头。检查：名称是最多 128 字节的 HTTP token，值
不含控制字符（制表符除外）且最多 2 KiB，最多 32 个头，总计 8 KiB；只接受带 `Upgrade: websocket` 和正确
`Sec-WebSocket-Accept` 的 `101`。数据以带掩码的二进制帧传输（最大 16 KiB）；接受最大 1 MiB 的帧；对 ping 回复 pong（只在
未发送的数据少于 20 KiB 时回复；超过时不回复 ping，这样一个只 ping 不读的服务器无法让队列增长），对 close 回复 close 并
结束流；文本帧和扩展是错误。路径中的 `?ed=`（Xray 在握手中的早期数据）被去掉；不使用早期数据。设置 `httpupgrade: true` 时，
`101` 之后流直接承载数据，没有帧（Xray 和 sing-box 的 HTTPUpgrade 传输）；请求中没有 `Sec-WebSocket-Key` 或
`Sec-WebSocket-Version`，应答中也不需要 `Sec-WebSocket-Accept`：sing-box 服务器会把带密钥的请求当作真正的 WebSocket 并返回
404，Xray 两者都接受。使用 TLS 时 ALPN 始终为 `http/1.1`。

### 11.11 TrustTunnel

公开规范：https://github.com/TrustTunnel/TrustTunnel/blob/master/PROTOCOL.md（HTTP/2）。

```json
{ "type": "trusttunnel", "tag": "tt", "addresses": ["203.0.113.1:443"], "hostname": "vpn.example",
  "sni": null, "username": "u", "password": "p", "certificates": [], "has_ipv6": true, "fragment": null,
  "fingerprint": null }
```

- 一个 TLS 连接（ALPN `h2`，否则报错）承载出站的所有流；它的 ClientHello 使用 `fingerprint` 配置（§11.2，默认 `chrome`；
  `none` 发送 rustls 自己的）。`hostname` 是校验证书所用的名称，也是 SNI；`sni` 发送另一个名称，而校验仍针对 `hostname`。
  `certificates`（base64 DER）：只信任这些证书，代替公共根证书（endpoint 的自签名证书）。校验无法关闭。`addresses` 按顺序
  尝试；`fragment` 切分 ClientHello（§11.6，即官方客户端的“anti-DPI”）。
- **TCP：** HTTP/2 `CONNECT host:port`（`[v6]:port`），带 `proxy-authorization: Basic base64(user:password)` 和
  `user-agent: <OS> unbihex`；`200` 让该流成为字节流，`END_STREAM` 结束它；`407` 表示凭据错误：断开连接，不做任何重试；其他
  状态表示拒绝。30 秒没有应答则认为连接已失效。
- **UDP：** 所有 UDP 流共用一个 `CONNECT _udp2` 流。客户端 → endpoint：`len(4) | src(16) | sport(2) | dst(16) | dport(2) |
  0 | data`（IPv4 补 12 个零字节，没有应用名称）；返回方向没有名称字节。每个流有自己虚构的源地址；只有来自该流目标的应答
  才会投递。帧中只有 IP：发往域名的 UDP 为 `Unsupported`（在隧道外解析名称会泄露它）。每个流排队 32 个数据报。
- `has_ipv6: false`：拒绝 IPv6 目标，让应用回退到 IPv4。
- 连接：流窗口 2 MiB，连接窗口 16 MiB。空闲 30 秒的连接在承载新流之前先用 HTTP/2 PING 检查（5 秒）；没有应答就打开新
  连接。打开流时失败的连接会在新连接上重试一次。
- 官方 endpoint 每当它对我们的窗口耗尽时就发送一个空的 DATA 帧；h2 在整个生命周期内收到 100 个这样的帧后会断开连接。在
  `vendor/h2` 中（我们的补丁，`UNBIHEX-PATCH.md`），每收到 16 KiB 数据就归还一个单位的限额（连续的仍不超过 100 个）；只有
  TrustTunnel 启用它。
- **HTTP/3**（`quic: true`，链接中的 `protocol` 2，§11.20）：同样的 CONNECT 流、头、应答和 `_udp2` 帧，基于 HTTP/3（QUIC，
  ALPN `h3`）。`fingerprint` 和 `fragment` 不适用于 QUIC（`fragment` 会给出警告）；`certificates`、`hostname` 和 `sni` 与
  HTTP/2 相同。
- 未实现：`client_random_prefix` / `client_random_auth_key`、ICMP（`_icmp`）、`_check` 探测、带回退到 HTTP/2 的自动 HTTP/3
  （协议需要明确设置）。

### 11.12 Trojan

线上格式与 Xray 和 sing-box 相同（Xray 源代码 `proxy/trojan/protocol.go`）：

```json
{ "type": "trojan", "tag": "tj", "server": "tj.example", "port": 443, "password": "…",
  "tls": { "sni": "tj.example", "fingerprint": "chrome" }, "reality": null, "ws": null, "fragment": null }
```

```
request:    hex(SHA-224(password)) (56 B) | CRLF | command (1 B) | atyp | address | port | CRLF | payload…
command:    0x01 = TCP, 0x03 = UDP;  atyp/address/port as in SOCKS5 (0x01 IPv4, 0x03 domain, 0x04 IPv6), port BE
UDP packet (both ways): atyp | address | port | length (2 B BE) | CRLF | payload
```

- 密码是任意非空字符串；线上传输的是其 SHA-224 的 56 个小写十六进制字符。没有响应头：服务器发来的一切都是数据。不认识该
  密码的服务器会把连接转给它的 fallback 或关闭连接。
- 头部与客户端的第一批数据一起发出，或在 5 ms 后单独发出，与 VLESS 相同（§11.1）。
- UDP（命令 0x03）：每个目标一个流；头部随第一个包发出。一个包最多携带 8192 字节数据，与 Xray 相同（更大的包是错误）；
  不检查响应包中的地址（Xray 在那里放的是它发送到的地址）。
- 必须使用 TLS（§11.2，分片 §11.6）或 REALITY（§11.3）；两者都没有、同时使用或密码为空都是配置错误。传输：TCP，以及基于
  TLS 的 WebSocket 和 HTTPUpgrade（§11.10）。REALITY 只能基于 TCP，与 Xray 相同。

### 11.13 SOCKS5 客户端

RFC 1928/1929：CONNECT，可选的用户名和密码。域名以 ATYP 3 发送，不在本地解析。`connect_udp` → `Error::Unsupported`（经
这样的出站的 DNS 走 TCP，§8.2）。

### 11.14 直连

- TCP：域名被解析（§8.3）并由 Dispatcher 检查（§6.1）；依次尝试各个地址，每个超时 5 秒。UDP：`udp_bind` 并 `connect` 到
  目标。套接字只来自 SocketFactory。
- 没有映射的 fake IP 目标是错误（环路防护）。

### 11.15 阻止

`connect_tcp` 和 `connect_udp` 立即返回 `Error::Blocked`；传入的连接被关闭（协议栈允许时发送 TCP RST）。被域名规则阻止的
名称不会由 TUN DNS 服务器解析（§8.2）。

### 11.16 负载均衡器

`{"type": "balancer", "tag", "outbounds": [tags], "strategy"?, "probe_url"?, "probe_url_fallback"?, "probe_interval_secs"?, "probe_timeout_secs"?, "latency_threshold_ms"?, "min_dwell_secs"?, "switch_ratio_percent"?}`
是一组其他出站（issue #46）；每个**新**连接经其中一个出站，已建立的连接保持不动。

- `outbounds`：按顺序排列的成员标签，非空且不重复；成员不能是负载均衡器。未知标签是配置错误。属于负载均衡器的成员如果无法
  构建（其服务器名称无法解析），会被排除并给出警告；一个成员都不剩时是错误。
- `strategy`：`fallback`（默认），按顺序第一个存活的成员；`leastPing`（或 `least_ping`），平滑延迟最低的存活成员（检测的
  EWMA，alpha 0.3；检测失败会重置它）。滞后：健康的当前成员至少保持 `min_dwell_secs`（60；0..=86400；启动后的第一次选择
  不受限制），之后只让位给延迟不超过自己 `switch_ratio_percent`（70；1..=100）% 且至少低 50 ms 的成员。当前成员失败，或按
  阈值（见下）判定为“慢”，立即切换。尚未检测的成员视为存活，排在已测量的成员之后；已知失效的排在最后（全部不可用时，
  逐个尝试所有成员）。
- `latency_threshold_ms`（默认 0，表示关闭）：当策略选中的成员连续 2 次检测的延迟超过阈值（或失败）时，它让位给低于阈值
  的最快存活成员，前提是后者至少快阈值的五分之一（50 ms 或以上）。状态良好的当前成员保持不变；没有低于阈值的成员时当前
  成员也保持不变，这样整体都慢的组不会来回打转。每次检测后作出决定，并立即成为当前成员。
- 检测：经每个成员并行地对 `probe_url`（默认 `https://www.gstatic.com/generate_204`，`http://` 或 `https://`；TLS 使用
  rustls 自己的 ClientHello，ALPN `http/1.1`）发送 `GET`：构建时立即进行，之后每 `probe_interval_secs`（60）秒一次，连接
  失败后不早于 5 秒。存活表示在 `probe_timeout_secs`（5）内得到 **2xx** 应答：`generate_204` 返回 204，`captive.apple.com`
  返回 200；3xx（门户重定向）不算成功。延迟是收到状态行的时间。
- `probe_url_fallback`（可选，格式相同）：当 `probe_url` 没有应答（错误、非 2xx、超时）时，经该成员请求它，使用自己的
  `probe_timeout_secs`；如果它应答，成员就是存活的（延迟为备用地址的响应时间）。两者都失败则成员失效。
- 连接（TCP 和 UDP）按此顺序尝试成员；出错或 4 秒没有应答（最后一个成员可以用完整个 `handshake_timeout`）会把该成员标为
  失效，提前下一次检测，并转到下一个成员。UDP 的 `Unsupported`（SOCKS5）不算失败。
- `Instance::balancers()` 给出每个负载均衡器的当前成员（最近一次连接经过的那个）以及成员的状态（`alive`、`delay_ms`）。
  热重载替换负载均衡器时检测停止。
- 负载均衡器和 `detour`（§11.19）：负载均衡器可以是 `detour` 的目标（此时服务器之前的那一跳会为每个新连接重新选择；已有的
  流保持在原来的跳上），成员也可以有 `detour`（成员的健康状况是经过其前一跳的路径：那一跳失败会让该成员不健康）。具有相同
  `detour` 的多个成员共用其前一跳的同一个实例。前一跳无法构建的成员会被排除并给出警告，与名称无法解析的成员相同。
  `detour` 指向自己所在组的成员构成环（配置错误）。

### 11.17 NaiveProxy

`{"type": "naive", "tag", "server", "port", "username", "password", "sni"?, "certificates"?, "padding"?, "fingerprint"?, "quic"?}`
是 NaiveProxy 客户端（issue #15），与 NaiveProxy 和 sing-box（`protocol/naive`）的实现相同。

- 一个 TLS 连接（ALPN `h2`，除非 `fingerprint` 另有指定，否则使用 Chrome 的 ClientHello；§11.2）和 HTTP/2，带所选浏览器的
  SETTINGS 和 WINDOW_UPDATE，与 XHTTP 相同（§11.5）。每个 TCP 流是一个 `CONNECT host:port`，带
  `proxy-authorization: Basic base64(user:password)`；200 表示打开，407 表示用户名或密码错误，其他表示拒绝。空闲 30 秒的
  连接在承载新流之前先 ping（5 秒）；CONNECT 失败的连接被替换一次。证书根据 WebPKI 根证书或仅根据 `certificates`
  （base64 DER）校验，名称为 `sni`，否则为 `server`。
- 填充（`padding`，默认开启）：请求带一个 30–61 字节的 `padding` 头，前 16 个字节从 ``!#$()+<>?@[]^`{}`` 中随机选取（HPACK
  的 Huffman 编码无法缩短它们），其余为 `~`。当应答中也有 `padding` 时，每个方向的前 8 次写入和前 8 个读取的帧为
  `data_len(be16) | padding_len(u8) | data | padding_len 个零`（`padding_len` 在 0–255 之间随机，`data` 最多 65 535 字节，
  更大的写入会被拆分）；之后的字节原样发送。应答中没有该头（较旧的服务器）时不使用填充。sing-box 会拒绝没有 `padding` 的
  CONNECT（400）。
- NaiveProxy 没有 UDP：`connect_udp` 为 `Unsupported`（sing-box 的 UoT 是它自己的扩展，不受支持）。
- **HTTP/3**（`quic: true`、`naive+quic://`、sing-box 的 `quic: true`；§11.20）：同样的 CONNECT、头和填充帧，基于 HTTP/3
  （QUIC，ALPN `h3`）。`fingerprint` 不适用于 QUIC（使用 rustls 的 ClientHello）。

### 11.18 gRPC

`grpc: {"service_name": "svc", "authority"?, "multi_mode"?, "user_agent"?}`（用于 VLESS、VMess 和 Trojan）：Xray
（`grpcSettings`）和 sing-box（`transport.type = grpc`）的 gRPC（“gun”）传输，`outbound/grpc.rs`。

- 每个出站一个 HTTP/2 连接（基于 TLS、REALITY 或 TCP），供所有流使用，类似 Xray 共享的 `ClientConn`；空闲 30 秒的连接在
  新调用之前先用 PING 检查（5 秒），收到 GOAWAY 或断开后在新连接上重试一次。TLS 提供 `h2`：链接的 `alpn` 中没有它时，使用
  Xray 的默认列表 `h2, http/1.1`（使用指纹时由配置放入自己的 ALPN，与 Xray 中的 uTLS 相同）。不检查协商出的 ALPN，与 Xray
  中的 gRPC-Go 相同。
- 每个 TCP 连接（以及 UDP / Mux.Cool 流）是一个双向调用 `POST /<serviceName>/Tun`（使用 `multi_mode` 时为
  `/<serviceName>/TunMulti`），带 `content-type: application/grpc`、`user-agent`、`te: trailers`。服务名称按 Go 的
  `url.PathEscape` 转义；以 `/` 开头的名称是完整路径，与 Xray 相同：`/a/b/tun` 调用 `/a/b/tun`，服务器端形式
  `/a/b/tun|tunMulti` 为 `multi_mode` 提供第二个名称；空名称为 `//Tun`。`:authority` 取 `authority`，否则取 TLS SNI，否则取
  服务器名称（REALITY 下不取），否则取 `host:port`。`user_agent`：`chrome`（默认，与 Xray 26 相同）、`firefox`、`edge`、
  `golang`（空）或字面值。
- 调用不等待服务器的应答：协议头随第一批数据发出。消息为 `0 | length (be32) | Hunk { bytes data = 1; }`（最多 32 KiB
  数据）；接受最大 4 MiB 的 `Hunk` 和 `MultiHunk`（多个 `data` 拼接，跳过未知字段）；压缩的消息是错误。非 200 的应答，或者
  没有正文且 `grpc-status` 不为 0，是错误（12 表示“没有这个服务”，即 `serviceName` 错误）。关闭写方向即 END_STREAM；应答
  结束（trailers 或 RST_STREAM NO_ERROR）即结束读取。

### 11.19 链（`detour`）

客户端 → A → B [→ C] → 互联网：网站只能看到最后一个服务器，A 看到到 B 的连接，但看不到其内容。对应于 Xray 的
`dialerProxy`、sing-box 的 `detour`。

```json
{ "type": "vless", "tag": "a", "server": "a.example", "port": 443, "uuid": "…" },
{ "type": "trojan", "tag": "b", "server": "b.example", "port": 443, "password": "…", "detour": "a" }
```

- **长度。** 最多连续 3 个服务器（A → B → C，`detour` 深度 ≤ 2）；对于负载均衡器，按最差的成员计算。禁止回退到直连。
  指向 `direct`/`block` 的 `detour`，或指向（包括经嵌套的负载均衡器）含有 `direct` 或 `block` 成员的负载均衡器的
  `detour`，在加载时和 `build_order` 中被拒绝（`outbound X: detour "g" reaches direct/block outbound "d"`）；未经校验构造
  的链无法构建。“默认为 2”是客户端的设置；内核始终允许 3。
- **构建。** 出站按拓扑顺序构建（`build_order`）：出站所需的东西（其 `detour` 的目标、负载均衡器的成员）先构建，其余按配置
  顺序构建。`build_order` 的错误与配置检查（§5.2）的错误相同；它不递归。热重载会重新构建一切。
- **连接如何建立。** 跳 B 不使用 TCP 套接字，而是向 A 请求一个流：`A.connect_tcp` 到 B 的 `host:port`。从那以后它就是一个
  普通的服务器：TLS、REALITY、uTLS、WebSocket、gRPC、XHTTP、Mux、Vision 和 B 的协议头都在 A 的流内部传输。uTLS 指纹只对
  第一跳可见。每个新的 B 流都会打开一个新的 A 连接（除非 A 有 Mux 或 `xhttp` 连接池），因此建议在 A 上使用 Mux。B 上的
  Vision 会进行填充；它的原始读取（直接复制）基于 A 的流，而不是套接字。
- **DNS。** B 的名称以名称的形式交给 A（IP 字面量以 IP 形式），由 A 一侧的解析器解析；结果可能与本地不同。B 的名称从不在
  本地解析，不会为它调用 `server_resolver`，A 不应答时也不会改用本地解析。
- **失败即关闭。** 任何一跳的错误（连接、握手、认证）都是连接错误；不会直接连接 B，不会回退到直连，也不会绕过链重试。一跳
  的错误会写明是哪一跳：`chain: hop "a": …`（离故障最近的一跳；嵌套链中为最内层）；B 本身的失败不带跳的前缀。原因
  （`timeout`、`handshake` 等）取自内层错误。
- 带 `detour` 的服务器上的 **`fragment`** 会被忽略并给出警告：B 的 ClientHello 已被 A 的层加密。分片应放在第一跳上。对于带
  `detour` 的 `trusttunnel`，使用 `addresses` 中的第一个。
- **绕行路由（§12）。** `Instance::server_ips()` 只包含第一跳的地址：带 `detour` 的服务器的 `ServerEndpoint` 没有地址。位于
  `detour` 之后的服务器不会经 TUN 形成环路，因为它在 A 的流内部传输。
- **负载均衡器。** 见 §11.16。

**UDP。** `A.connect_udp(Session{ target = B })` 得到的 `PacketStream` 是到一个地址（B）的数据报通道：B 发出的每个数据报都
进入它，收到的每个数据报都从它出来，A 的协议对发往 B 的包的地址进行编码。
- *Shadowsocks-UDP 作为 B：* `SsUdp` 持有来自 `ServerEndpoint::udp` 的 `Box<dyn PacketStream>`，而不是 `UdpSocket`；加密和
  地址头不变；接收缓冲区按流保存，不为每个包分配内存。如果 A 不支持 UDP，只有 UDP 流失败（写明是哪一跳）；TCP 照常工作。
- *Hysteria 2 作为 B：* `ChainUdpSocket` 在 `Box<dyn PacketStream>` 之上实现 `quinn::AsyncUdpSocket`（发送队列 32 个、接收
  队列 64 个数据报；两个任务，被丢弃时中止）。`Transmit.destination` 被忽略；quinn 的对端是虚拟的（B 的 IP 字面量，否则为
  保留的 `240.0.0.1:port`），同一个值作为 `RecvMeta.addr` 返回；SNI 和证书检查按 `server` 进行。关闭 GSO、GRO 和 ECN。
  Salamander 不加修改地包裹它（其 8 字节的盐计入所需的大小）。关闭：丢弃套接字会中止两个任务并关闭 A 上的流；A 的发送或
  接收错误意味着通道失效：`try_send` 和 `poll_recv` 返回 `BrokenPipe`，quinn 的驱动结束，连接关闭。
- *MTU：* B 的 QUIC 以 `initial_mtu = min_mtu = 1200` 启动，并关闭 MTU 探测。如果 A 的 `PacketStream::max_payload()` 小于
  1200（使用 Salamander 时为 1208），错误为 `chain: hop "a": chain: hop cannot carry QUIC packets (max m < 1200)`，B 不会
  启动。基于真实 UDP 的跳有上限（Shadowsocks：1452 减去盐、标签和地址）；Hysteria 2 作为 A 时自己分片，不声明上限。如果 A
  通过 TCP 承载数据报（VLESS、VMess、Trojan、TrustTunnel，链中更靠后的跳也算），QUIC 就运行在 TCP 通道上，可能损失速度：
  每次构建记录一条 `warn`（`QUIC over tcp-based detour …`）。
- *校验：* QUIC 服务器（Hysteria 2；带 `quic: true` 的 NaiveProxy 和 TrustTunnel，§11.20）的 `detour` 指向不支持 UDP 的 A
  （`socks`、`naive`；对于负载均衡器，任何这样的成员；对于链，任何这样的跳），是配置错误
  `outbound X: detour target Y cannot carry UDP`（`link` 也一样）。Hysteria 2 没有端口跳跃，因此使用 `detour` 时也没有。运行
  时（`A.connect_udp` 失败）错误会写明是哪一跳，并按 Hysteria 2 通常的重连退避进行，不会回退到直连。A 失效时关闭 QUIC 连接；
  下一个连接重新经 A 拨号。
- `Outbound::udp_capable()`（默认 `true`；SOCKS5 和 NaiveProxy 为 `false`；负载均衡器取决于其所有成员）是对未经配置检查而
  构建的出站的防护；`OutboundConfig::udp_capable` 静态地给出同样的结果。

### 11.20 HTTP/3 CONNECT（`outbound/h3conn.rs`）

带 `quic: true` 的 TrustTunnel（§11.11）和 NaiveProxy（§11.17）共用的传输。

- 每个出站一个 QUIC 连接（quinn，TLS 1.3，ALPN `h3`，rustls 的 ClientHello），由所有流共用；套接字与内核的所有套接字一样
  受保护并绑定（§9）。服务器的地址按顺序尝试，QUIC 和 HTTP/3 握手限时 15 秒。keep-alive 10 秒，空闲 30 秒；窗口为每个流
  6 MB、每个连接 15 MB（Chromium 的值）。
- 一个流是一个带协议头的 HTTP/3 `CONNECT host:port`；最多等待应答 30 秒（服务器先拨号目标）。任何应答都交还给协议；`200`
  让该流成为字节流（写入为最大 64 KB 的 DATA 帧，写入结束即流结束）。打开流时连接失败会在新连接上尝试一次；流本身被拒绝
  则不重试。
- 普通的 CONNECT 只带 `:method` 和 `:authority`（RFC 9114 §4.4）：`vendor/h3`（h3 0.0.8，`UNBIHEX-PATCH.md`）不会为它添加
  `:scheme` 和 `:path`，否则严格的服务器（quic-go、TrustTunnel endpoint）会拒绝。
- 链（§11.19）：带 `detour` 的服务器经前一跳的 UDP 流到达（`ChainUdpSocket`，MTU 1200，不探测），与 Hysteria 2 相同。

---

## 12. 桌面系统网络

内核不修改系统路由或 DNS。这由客户端完成（`unbihex-client/crates/client-core/src/platform/`），针对带 `auto_route` 的 TUN，
依据 `Instance::tun_info()` 和 `Instance::server_ips()`：

- **不替换**默认路由：经 TUN 添加两条半路由 `0.0.0.0/1` 和 `128.0.0.0/1`（有 IPv6 时还有 `::/1`、`8000::/1`）。现有路由
  保持不变，回滚也简单。
- 每个代理服务器地址都得到一条经原网关和物理接口的主机路由。
- 对于链（§11.19），只有第一跳得到主机路由：其他跳在它的流内部传输，没有设备套接字。
- **Linux：** `ip route add …`，系统 DNS 服务器中的局域网地址得到 `ip route replace <dns> dev <tun>`（以便捕获 DNS）；DNS：
  `resolvectl dns <tun> <dns>` 和 `resolvectl domain <tun> '~.'`。
- **macOS：** `route -n add …`；DNS：`networksetup -setdnsservers <service> <dns>`，并保存之前的值。
- **Windows：** `netsh interface ipv4|ipv6 add route …`，metric 1，`route add <srv> mask 255.255.255.255 <gw> if <idx>`；
  DNS：在注册表中添加 NRPT 规则“所有名称 → 隧道 DNS”（带 NRPT 规则的组策略会让本地规则失效）。
- 每个操作先写入日志（数据目录中的 `routes-journal.json`，系统代理为 `proxy-journal.json`），然后执行。回滚按相反顺序进行；
  下次启动时，客户端会回滚被杀死的进程遗留的内容。日志只接受已知的命令。
- 需要权限：Linux/macOS 上为 root，Windows 上为管理员；没有权限时给出明确的错误。

---

## 13. 内核宿主

### 13.1 `unbihex-cli`

命令行客户端（`unbihex-client/crates/unbihex-cli`）：订阅、服务器、`connect` 和菜单。直接使用内核：

```
unbihex-cli run -c <config.json>     an engine config as it is (§5): routes and DNS untouched, SIGHUP reloads
unbihex-cli check -c <config.json>   validate a config
```

### 13.2 C ABI（`unbihex-client/crates/unbihex-ffi`、`include/unbihex.h`）

用于 iOS Packet Tunnel 和其他 C 宿主：

```c
typedef bool (*unbihex_protect_cb)(int32_t fd, void *ctx);              // may be NULL; false refuses the socket
int32_t     unbihex_start(const char *config_json, int32_t tun_fd, unbihex_protect_cb protect, void *ctx);
int32_t     unbihex_stop(int32_t handle);                               // 0 = ok; waits up to 5 s
bool        unbihex_stats(uint64_t *proxy_up, uint64_t *proxy_down, uint64_t *direct_up, uint64_t *direct_down);
const char *unbihex_last_error(void);                                  // thread-local, never NULL
const char *unbihex_version(void);
```

- `unbihex_start` 不阻塞：它运行自己的 tokio 运行时，带 2 个工作线程；`tun_fd = -1` 表示没有 TUN；同一时间只有一个实例；
  返回大于 0 的句柄或错误码。
- 错误码：`-1` 配置，`-2` TUN，`-3` 网络，`-4` 已在运行（在内核线程中调用 `stop`，例如在 protect 回调中，也返回此码），
  `-5` 无效句柄，`-99` panic（每个函数都包裹在 `catch_unwind` 中）。指针会检查是否为 NULL。

### 13.3 Android

内核在 `unbihex-client` 应用进程内运行：`tauri-plugin-unbihex-vpn` 插件启动一个 `VpnService`（前台服务）；
`VpnService.Builder` 得到地址 `10.199.233.1/30` 和 `fdb5:2f3c:9a17::1/126`、路由 `0.0.0.0/0` 和 `::/0`、DNS `10.199.233.2`
以及 MTU；TUN fd 和 `protect` 交给 `Instance::start`，带 `system_dns_bypasses_tun = true`，物理网络的 DNS（在 `establish()`
之前获取）作为 `bootstrap_dns`。

VPN 中的应用（客户端设置 `android_apps_mode` + `android_apps`，一个包名列表）：`all`（默认），除 Unbihex 本身以外的所有应用
（`addDisallowedApplication`）；`only`，只有所选应用（`addAllowedApplication`；Unbihex 不在列表中，始终在外）；`except`，
除所选应用和 Unbihex 以外的所有应用（`addDisallowedApplication`）。未安装的包被跳过；`only` 的包一个都找不到时按 `all`
工作。选择器列出所有已安装的包，包括系统包（`QUERY_ALL_PACKAGES` 权限）。在下一次启动 `VpnService` 时生效。

### 13.4 运营商白名单（客户端）

在“白名单”模式下，移动运营商只放行允许的网站和地址（issue #48、#57）。客户端（`unbihex-client/crates/client-core/src/whitelist.rs`，
由桌面应用、Android 和 `unbihex-cli` 共用）绕过隧道直接检测：经正在运行的内核的 `direct` 出站（桌面上为物理接口，Android
上为 `protect` 过的套接字，名称按直连流量解析），没有内核运行时用普通套接字。对一个主机的检测是到 443 端口（或指定端口）
的 TCP 加上 TLS ClientHello（TLS 1.3/1.2，名称带 SNI，IP 不带）；3 秒内收到应答的第一条记录（ServerHello 或 alert）即为
成功，超时、重置或沉默为失败。所有主机同时检测。

两组：白名单中的（`whitelist_allowed`，默认为 `ya.ru`、`vk.com`、`gosuslugi.ru`）和其他的（`whitelist_blocked`，默认为
`google.com`、`cloudflare.com`、`1.1.1.1`、`8.8.8.8`、`9.9.9.9`）。结果：白名单中的主机都没有应答，为 OFFLINE（什么都不变）；
白名单中的主机有应答而其他主机大多没有应答，为 WHITELIST；否则为 NORMAL。连续两次结果相同后状态才改变（OFFLINE 会打断
连续计数）。窗口打开时（其状态在轮询）或屏幕亮着时（Android）每 60 秒检测一次，后台每 5 分钟一次，切换到另一个网络时立即
检测（Android：`ConnectivityManager`；桌面：另一个默认接口），30 秒内有三个内核连接超时后也立即检测（Dispatcher 的 debug
行“connect timed out”，由专门的日志过滤器捕获）；10 秒后进行一次确认检测。

`whitelist_mode`：`auto`（默认）跟随检测结果，`on` 始终开启，`off` 从不开启。开启期间，`whitelist_template`（一个自动选择
模板；如果自动选择原来是关闭的，会被开启）和 `whitelist_routing` 代替所选的设置；之前的 `auto_select`、`auto_template`、
`routing` 以及设置的值保存在 `state.json` 中（`whitelist`），退出时恢复，但用户在此期间修改过的字段除外。模板和路由都没有
设置时只显示指示：主屏幕上的琥珀色按钮和“Белые списки”，Android 通知中的“Белые списки · <服务器>”。正在运行的连接通过
热重载（§4）采用新设置。

---

## 14. 安全性和健壮性

- 来自网络的每个长度都在分配内存之前检查：域名 ≤ 255，SS 块 ≤ 0x3FFF，VLESS UDP ≤ 65,535，Trojan UDP ≤ 8192，HTTP 头
  ≤ 16 KB，Hysteria 2 地址 ≤ 2048，Hysteria 2 消息和填充 ≤ 2048 / 4096，WebSocket 帧 ≤ 1 MiB，VMess 响应头 ≤ 259，
  TrustTunnel UDP 帧 ≤ 65,571。
- 握手中的每次读取都在 `handshake_timeout_secs` 超时之下进行。
- 网络数据上不使用 `unwrap()`；只有程序不变量才会 panic。`unsafe` 只用于 §2.2 所述之处。
- 敏感信息（uuid、密码、密钥、链接）从不进入日志：`Secret` 和配置的 `Debug` 显示 `***`。
- 日志从不包含流量内容；单个连接只在 `debug` 级别记录。
- TLS 证书校验只能显式关闭：配置中的 `allow_insecure`，或 VLESS、VMess、Trojan 链接中的 `allowInsecure=1` / `insecure=1`
  （与 v2rayNG 和 Happ 相同），或显式信任一个指纹：`trusted_sha256` / `pcs`（§11.2）；Hysteria 2、NaiveProxy 和 TrustTunnel
  仍然拒绝它们。不加密的 VLESS 只能配合 `allow_plaintext` 使用。
- 开放代理（不在回环地址上、没有 `users` 的 SOCKS/HTTP）是配置错误。
- 链（§11.19）不会打开绕过自身的路径：任何一跳的错误都是连接错误，不会直接连接 B，也不会回退到直连，无论是重试时还是在
  负载均衡器中；只有第一跳会进入 `server_ips`。

---

## 15. 测试

运行：`cargo test`、`cargo test --features server`、`cargo clippy --all-targets`（也加上 `--features server`）。

- 模块中的**单元测试**：配置和链接（包括 `hy2://` 和 XHTTP 的 `extra`），路由器（条件、IDNA、顺序、合并、按名称决定），
  geodata / `.srs` / succinct trie，fake IP，DNS 服务器（A、AAAA、HTTPS、FORMERR、被阻止名称的 NXDOMAIN、经 Dispatcher 转发），
  DNS 客户端（服务器竞速、重发），VLESS 和 SOCKS5 头，Shadowsocks（KDF 和加密），Vision，XUDP，REALITY，Chrome 指纹，
  X25519MLKEM768，分片，XHTTP（请求构造器、填充、元数据），Hysteria 2（varint、帧、UDP 重组、Salamander），VMess（用户密钥
  与 v2ray 的测试向量对比、KDF、头部布局、带掩码和填充的块、计数器回绕、对我们自己的服务器的流和 UDP），Trojan（密码的
  SHA-224、头部、逐字节的 UDP 包），WebSocket / HTTPUpgrade，TrustTunnel（UDP 帧、多路复用器、经真实 TLS + HTTP/2 并使用
  endpoint 自己的证书和另一个 SNI 的流、407、属于另一个名称的证书、带和不带 h2 补丁的空 DATA 帧），`vmess://`、`trojan://`
  和 `tt://` 链接，带 `type=ws|httpupgrade` 的 VLESS，TUN（嗅探、窗口、协议栈），SocketFactory。
- **集成测试**（`tests/integration.rs`，全部在 `127.0.0.1` 上运行，不访问互联网）：SOCKS → 直连 → echo；HTTP CONNECT 和普通
  请求；keep-alive 无法访问另一个主机；SOCKS → 不带 TLS（TCP 和 UDP）和带 TLS 的 VLESS；所有方法的 Shadowsocks（TCP 和 UDP）；
  阻止规则；`link` 出站和 SOCKS 认证；针对主机名的 IP 规则和拒绝环路；热重载（已有连接继续存活，新连接切换）；无密码的回环
  访问；mixed 入站；不存在的 `default_interface`。
- **对真实服务器的测试**，在设置了 `XRAY_BIN` / `SINGBOX_BIN` / `HYSTERIA_BIN` 时运行（否则测试立即返回）：
  `xray_interop.rs` — Vision 和 REALITY，所有模式的 XHTTP，基于 HTTP/2+TLS、HTTP/1.1+TLS 和不带 TLS 的 HTTP/1.1 的 XHTTP CDN
  格式（GET packet-up、tokenish、自定义会话 ID），带和不带 TLS 的基于 WebSocket 和 HTTPUpgrade 的 VLESS（`Host` 和
  `User-Agent` 取自 `headers`，错误的 `Host` 被拒绝，位于只放行一个 User-Agent 的类 nginx 网关之后，我们的请求在那里得到
  `200`），带和不带 TLS、基于 TCP、WebSocket 和 HTTPUpgrade 的两种加密方式（以及 `none`/`zero`）的 VMess，基于 TLS（TCP、
  WebSocket、HTTPUpgrade）和 REALITY 的 Trojan，带分片和错误密码（各处都有 TCP 和 UDP）；`singbox_interop.rs` — 基于
  sing-box 的 WebSocket 和 HTTPUpgrade、带 `headers` 的 VLESS，直接连接以及位于同样的网关之后；`hysteria2_interop.rs` —
  带和不带 Salamander 的 Hysteria 2（官方服务器和 Xray）：并行的 TCP 和 UDP、分片，以及错误的认证 / 根证书 / SNI / 固定和
  protect 失败时的拒绝。
- 测试服务器：§16.3。

---

## 16. 测试服务器（`server` 特性）

> 该服务器用于测试和测量：运行你自己的“客户端 ↔ 服务器”组合，观察流量如何通过。它为面板（`unbihex-panel`）提供了编程接口：
> 在运行中修改用户和 VLESS 入站、按用户统计流量、谁在线（§16.4）。它没有网络管理 API，也不支持其他面板的配置格式。

协议代码位于 `unbihex-engine` 中 `server` 特性之后：VLESS 入站（`inbound/vless.rs`）、服务器端 TLS 和 REALITY
（`inbound/reality.rs`、`inbound/reality_shape.rs`）、Mux.Cool / XUDP（`inbound/mux.rs`）。进程和 CLI 在 `test_server` crate
中（二进制 `test_server`，版本 0.0.2）。客户端构建不带 `server` 特性编译，不包含任何这些代码。

### 16.1 VLESS 入站

```json
{ "type": "vless", "tag": "vless-in", "listen": "0.0.0.0:443",
  "users": [ { "id": "6f1d7e2a-3b4c-4d5e-8f60-718293a4b5c6", "email": "alice", "flow": "xtls-rprx-vision" } ],
  "tls": { "certificate_file": "/etc/test_server/fullchain.pem", "key_file": "/etc/test_server/privkey.pem" } }
```

- `tls` 和 `reality` 必须恰好设置一个。服务器不支持不加密的 VLESS。
- `users` 可以为空（此时服务器拒绝所有人，直到面板添加用户）；`id` 是 UUID，不能重复；`flow` 为 `""`、`xtls-rprx-vision`
  或 `xtls-rprx-vision-udp443`，其他值是 `Unsupported` 错误。`email` 是日志中的用户名称。
- `tls`：PEM 格式的证书链和私钥，`alpn`（默认 `h2`、`http/1.1`，与 Xray 相同）。服务器支持 X25519MLKEM768 密钥交换。
- `reality`（类似 Xray 的 `realitySettings`）：

  | 字段 | 值 |
  |---|---|
  | `dest` | 服务器伪装的网站，`host:port` |
  | `server_names` | 允许的 SNI，不能为空 |
  | `private_key` | X25519，base64url（`test_server x25519`） |
  | `short_ids` | 最多 16 个字符的十六进制；`""` 是零 ID；不能为空 |
  | `max_time_diff_ms` | 允许的客户端时钟差；0 或不设置表示 120,000（与 Xray 不同，该检查无法关闭） |

  没有密钥的客户端（扫描器、浏览器）被透明地转接到 `dest`，看到的是真实的网站。
- 重放：已接受的 hello 的 `client_random` 会被记住，时长为 `max_time_diff_ms` 窗口的两倍；被重放的 hello（由审查者录下）
  与陌生人的一样被转到 `dest`。
- 握手大小与 `dest` 相同：对于自己的客户端，服务器与 Xray 一样把同样的 ClientHello 发给 `dest` 并读取应答，用同样的密钥
  交换组和密码套件应答（长度相同的 ServerHello），并用 TLS 1.3 记录填充（RFC 8446 §5.4）把自己的
  EncryptedExtensions…Finished 重新分帧为与 `dest` 长度相同的记录（`inbound/reality_shape.rs`）。`dest` 应答的结束以记录
  边界处的停顿判断，停顿时长为其 TCP 连接时间的四分之一（10–15 ms：更短可能在 `dest` 签署 CertificateVerify 时截断应答）；
  未完成的记录总会等待。与 Xray 一样，每次握手都探测 `dest`：我们的客户端等待 `dest` 的时间与被转接过去的陌生人相同，因此
  响应时间无法区分它们。`dest` 的应答按 ClientHello 的稳定字段（SNI、密码套件、组、ALPN、密钥共享组；忽略 GREASE）记住
  10 分钟，只在探测失败时使用；否则（或 `dest` 在 3 秒内没有应答）记录保持 rustls 的大小。`dest` 的地址缓存 5 分钟。时钟差
  和重放在 info 级别记录。
- 配置中的用户是初始用户；其他用户通过 `Instance::users()`（§16.4）加入和离开。Vision 遵循 Xray 的规则：`flow` 为 Vision 的
  用户的 TCP 必须使用 Vision；Vision 不包装 UDP 命令，Vision 用户的 Mux.Cool 流只能承载 UDP。
- UDP：VLESS 的 UDP 命令和 Mux.Cool / XUDP。VLESS 响应头随第一批下行数据发出。
- 接受的连接进入同一个 `Dispatcher`（§7）：路由、DNS 和出站与客户端共用。测试服务器用系统解析器解析目标名称；只有设置了
  `dns.allow_private_answers` 时才允许私有地址的应答。

### 16.2 CLI

```text
test_server run -c <config.json | stdin:>   运行直到 Ctrl-C / SIGTERM
test_server check -c <config.json>          检查配置
test_server uuid [-i text]                  随机 UUID，或由文本得到的 UUIDv5（与 Xray 相同）
test_server x25519 [-i key]                 REALITY 密钥对，或私钥对应的公钥
test_server version
```

配置是内核的 JSON（§5），带一个 `vless` 入站。

### 16.3 测试

全部在 `127.0.0.1` 上运行，我们的客户端对我们的服务器（`test_server/tests/`）：
- TLS 和 Vision、UDP、XUDP、多个会话的 Mux、拒绝未知用户；
- 带 Vision 和 Chrome 指纹的 REALITY、分片的 ClientHello、每种 ClientHello 形态探测一次 `dest`；
- 陌生人看到的内容：基于 TLS 和 HTTP 的真实网站；
- 运行中的用户（添加后可以连接，删除时切断已打开的连接）、按负载精确统计的用户流量（带和不带 Vision）、在运行中的入站
  旁边添加和删除入站。

### 16.4 运行中的用户和入站（供面板使用）

带 `server` 特性的 `Instance` 的编程接口（`inbound/users.rs`）；`unbihex-panel` 使用它。

- **用户表** `Instance::users() -> Arc<UserRegistry>`，所有 VLESS 入站共用一个。用户为 `UserSpec { key, id, flow, max_ips }`：
  `key` 在报告中标识它（面板的用户 id），`id` 是 VLESS UUID，`flow` 同 §16.1，`max_ips` 是同时可以连接的不同源地址的数量。
  - `replace(&[UserSpec])` 设置整个表；`upsert(spec)` 按 `key` 添加或替换；`remove(key)`；`kick(key)` 切断已打开的连接（用户
    可以重新连接）；`specs()` 返回该表。
  - 出错（错误的 UUID 或 `flow`、重复的 `key` 或 `id`）时什么都不改变。
  - 条目没有变化的用户保留其连接和计数器。被修改或删除的用户立即失去所有已打开的连接（包括 Mux 和 UDP）。
  - 每次握手都无锁地读取该表（`ArcSwap` 快照）；UUID 仍然与每个条目比较，不会提前停止。
- **流量** `take_traffic() -> TrafficBatch { seq, items }`：按 `key` 统计自上一批以来的增量（`up` 来自客户端，`down` 发往
  客户端），批次号每次加一。统计的是 VLESS 负载：请求头之后、Vision 之外（其填充不计入），包括 UDP 和 Mux。被删除的用户在其
  连接被切断之前传输的字节计入下一批。
- **在线** `online() -> Vec<UserOnline { key, connections, ips }>`：有已打开连接的用户及其地址。超出 `max_ips` 的新地址的连接
  在握手后立即被关闭。
- **入站** `add_inbound(VlessInboundConfig)` 启动一个 VLESS 入站，不影响其他入站（其配置中的用户加入共用的表；已被使用的
  tag 是错误）；`remove_inbound(tag)` 关闭监听器及其连接；`inbound_tags()`。启动时配置中的入站也以同样方式跟踪。
- **Trojan**（`inbound/trojan.rs`）：`VlessInboundConfig` 中的 `"protocol": "trojan"` — 同样的监听器、TLS 或 REALITY、用户表、
  流量统计、地址限制和踢出，只是请求不同：`hex(SHA-224(password)) | CRLF | cmd | atyp | addr | port | CRLF`。密码为
  `UserSpec::trojan`（没有密码的用户不能使用 Trojan；一个密码对应一个用户）；用户通过表索引中的密码哈希查找（无论用户多少，
  都只是在带密钥的哈希表中查找一次）。命令：CONNECT（1）和 UDP（3）；一个 UDP 连接可以向多个目标发送数据包
  （`atyp | addr | port | len(be16) | CRLF | payload`），每个目标都是经 Dispatcher 的单独的流，应答会写明来源。Trojan 没有
  响应头；不支持 Trojan mux（0x7f）。Trojan 用户只来自用户表（不来自配置）。请求头之后的所有内容都计入流量，包括 UDP 的
  分帧。
- **Shadowsocks 2022**（`inbound/ss2022.rs`）：`"protocol": "shadowsocks"` 和 `server_key`（iPSK，32 字节 base64），代替
  `tls`/`reality` — 纯 TCP，协议本身就是加密：带 SIP023 身份头的 SIP022 `2022-blake3-aes-256-gcm`，因此一个端口服务所有人。
  用户的密钥为 `UserSpec::ss`（uPSK，32 字节 base64，唯一）；客户端使用密码 `iPSK:uPSK`。早于或晚于 30 秒的请求以及最近一分钟
  内见过的盐会被拒绝（只有在头部通过认证之后才记住盐）。握手失败时不应答：一直读取连接，直到客户端关闭它或握手超时。目前只
  支持 TCP（不支持 Shadowsocks 2022 UDP）。已对照 sing-box 1.14.8 验证（`test_server/tests/singbox_server.rs`）。
- **VMess**（`inbound/vmess.rs`）：位于 TLS 或 REALITY 之后的 `"protocol": "vmess"` — Xray 和 sing-box 客户端的 AEAD 头
  （alterId 0）。用户的 VMess UUID 为 `UserSpec::vmess`（独立的，唯一）；通过 auth ID 查找用户：用每个用户的密钥进行
  AES-128（密钥在用户加入表时生成），时间在两分钟以内且 CRC-32 匹配；保留最近三分钟的 auth ID，重放被拒绝。正文为
  AES-128-GCM 或 ChaCha20-Poly1305 块，客户端要求时带长度掩码和填充（不支持带认证的长度，`none`/`zero` 被拒绝）。命令为 TCP
  和 UDP（每块一个数据报，发往头部中的目标）。响应头随第一批响应字节发出。TCP 流量统计负载，UDP 还统计其块的分帧。已用我们
  自己的客户端和 sing-box 1.14.8 验证（带和不带 `global_padding`）。
