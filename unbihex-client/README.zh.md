# Unbihex 客户端

[Русский](README.md) · [English](README.en.md) · **中文**

基于自研 **Unbihex** 内核（相邻的 `../unbihex-engine` 目录）的订阅型 VPN 客户端。
同一套代码支持 Windows、Linux、macOS、Android 和 iOS：逻辑用 Rust 编写，界面是 Tauri 2 中的 HTML/JS。

> 界面目前只有俄语和英语，因此下文中的部分按钮和标签保留了原文（如“Расширенные”）。

作者：Crystalmasta — https://github.com/crystalmasta。名称来自 unbihexium（Ubh），即假想的第 126 号元素。
Logo 是 `app/src-tauri/icons/source/logo.svg`；图标由同一目录下的 `python make-icon.py` 从它生成（只有标志，没有文字：
在托盘里看不清），然后在 `app/src-tauri` 中运行 `cargo tauri icon icons/source/icon-1024.png --ios-color "#0B1736"`
分发到所有平台。之后把 Android 前景层替换为 `android-fg-<尺寸>.png`（mdpi…xxxhdpi 对应 108/162/216/324/432），
并把 `icons/android/values/ic_launcher_background.xml` 中的背景色改为 `#0B1736`。

## 功能

- 通过 `https://…` 链接订阅：base64 和明文链接列表，面板响应头
  （`profile-title`、含流量和到期时间的 `subscription-userinfo`、`profile-update-interval`、
  `support-url`、`profile-web-page-url`），自动更新，每个订阅可设置单独的 User-Agent，
  以及为有设备数限制的面板（Remnawave 等）提供的设备信息：`x-hwid`（安装时生成的随机 id，与硬件无关）、
  `x-device-os`、`x-ver-os`、`x-device-model`（电脑名称或手机型号，可在设置中修改）。设置中的开关可以关闭它们；
  它们不会出现在 DNS 或代理流量中。
  分享链接不携带 WebSocket 头，而有些服务器只对带有面板 JSON 配置中 User-Agent 的 WebSocket 请求作出应答（其他请求
  得到一个伪装网站）。因此，当面板下发的链接中有使用 WebSocket、HTTPUpgrade 或 XHTTP 的，客户端会用 User-Agent
  `v2rayN/7.10.0` 再请求一次（面板（Remnawave 等）对它返回 Xray JSON），并带上同样的设备信息，这样面板里不会多出
  一台设备。如果返回了 JSON，就使用其中的服务器（连同传输层的 `headers`），之后的更新直接请求 JSON。订阅自己设置的
  User-Agent 原样发送，不做第二次请求。
  订阅直接获取，不经过 VPN。如果这样连不上订阅服务器（例如移动运营商只放行白名单地址，VPN 服务器在其中）而 VPN 已
  连接，就通过当前服务器（自动选择时为当前正在使用的那个）用同样的请求头重试 `https://` 请求；
  日志中显示 `subscription: fetched through the proxy …`。
  订阅和规则数据库只通过 `https://` 下载；`http://` 只允许用于本机和局域网地址（`127.0.0.1`、`localhost`、
  `192.168.x.x` 等），重定向到互联网上的 `http://` 会被拒绝。订阅响应最大 8 MB，数据库文件最大 256 MB
  （边下载边写入磁盘）。
- 手动添加 `vless://`、`vmess://`、`trojan://`、`ss://`、`socks://`、`hy2://` / `hysteria2://`、`tt://` 和
  `naive+https://` 链接，或粘贴 Xray / sing-box 的 JSON 配置。
- VLESS 的 TLS 和 REALITY 发送 Chrome 的 ClientHello（JA4 `t13d1516h2_8daaf6152771_…`、GREASE、X25519MLKEM768），
  而不是 rustls 那个容易识别的 ClientHello；链接中的 `fp=none` 可以关闭此功能。设置中的“TLS 指纹”可选“与链接相同”
  （默认）或为所有服务器指定一个：chrome、firefox、safari、ios、android、edge、360、qq、random、randomized
  （VLESS、VMess、Trojan、TrustTunnel、NaiveProxy）。服务器“⋯”菜单中的“Отпечаток TLS”只为该服务器设置指纹；与自动
  选择的排除项和模板一样，它在订阅更新后仍然保留。使用 REALITY 时，不含 ML-KEM 的指纹（ios、android、edge、360、qq）
  会被 Xray 26 服务器拒绝。
- 多种延迟测试：通过代理发送 GET 或 HEAD（请求经内核本身发往连通性检测地址，默认 `https://www.gstatic.com/generate_204`，
  从而检查整条链路）、TCP（只连接服务器端口）或 ICMP。
  TCP 和 ICMP 也能测试协议不受支持的服务器；在 TUN 模式下测试绕过隧道。
- 桌面模式：
  - **系统代理** — 不需要管理员权限；内核监听 `127.0.0.1:10809`（HTTP）和 `:10808`（SOCKS5 与 HTTP 共用一个端口，
    所以 `HTTP_PROXY=http://127.0.0.1:10808` 也可用；SOCKS5 还支持 UDP ASSOCIATE：来自使用它的程序和路由器的 UDP
    和 QUIC）；
  - **TUN** — 电脑的全部流量（需要管理员权限，`wintun.dll` 放在 exe 旁边）；
  - **仅端口** — 不改动系统；在程序中手动设置代理。
- “允许来自局域网的连接”：代理监听 `0.0.0.0`，局域网中的设备需要使用设置中的用户名和密码（密码随机生成，
  “新密码”按钮可更换）。本机程序和系统代理无需密码即可连接。
- Android 和 iOS：系统 VPN（TUN）。
- macOS（Apple Silicon）：非官方构建，见“为 macOS 构建”；TUN 模式需要 root。
- Android：在快速设置中添加 **Unbihex** 磁贴。点击即可连接所选服务器或断开，主界面不会打开。磁贴为激活状态表示 VPN
  已开启；标签显示服务器名称（自动选择时为当前使用的服务器；断开时为所选服务器），去掉了开头的旗帜和表情符号，
  以便放得下名称。长按打开应用。
- Android：VPN 中的应用（#16）：“所有应用”（默认）、“仅所选应用”或“除所选应用外的所有应用”；所有已安装应用（包括
  系统应用）按字母排列在一个可搜索的列表中（QUERY_ALL_PACKAGES 权限）。Unbihex 本身始终不经过 VPN；如果所选应用一个
  都没有安装，所有应用都走 VPN。在连接时生效：修改后应用会提示重新连接。首次使用时 Android 会请求 VPN 权限。
- 路由：“全部走 VPN”、“俄罗斯直连”（.ru/.su/.рф 和主要的俄罗斯服务）、“仅所选网站”、“仅被封锁的网站”（依据
  geosite/geoip 数据库），以及你自己的“走 VPN / 直连 / 阻止”列表。顺序：阻止 → “走 VPN” → “直连” → 其他私有地址
  （局域网）直连 → 所选模式；因此“走 VPN”列表中的子网（如 `192.168.50.0/24`）或名称（如 `nas.corp.lan`）会经过服务器，
  即使这样的名称看起来是本地的，也在服务器一侧解析。规则数据库：来自 runetfreedom/russia-v2ray-rules-dat
  （`raw.githubusercontent.com`，https）的按类别划分的 `.srs`（sing-box）：只下载你的列表和模式用到的类别
  （`geosite:category-ru`、`geosite:ru-blocked`、`geoip:ru`、`geoip:ru-blocked` 以及你自己的），每个约 0.01–0.5 MB，
  而不是约 108 MB 的完整数据库；“仅被封锁”预设下内核的内存峰值约为 8 MB，而不是 40 MB。每周更新一次（按 `ETag`
  条件请求），也可以点击“更新数据库”按钮。文件通过解析来检查；空集合或规则数量下降一半以上会被拒绝，保留之前的版本。
  没有 `.srs`（404）的类别取自完整的 `geosite.dat` / `geoip.dat`（“下载完整数据库（.dat，约 108 MB）”按钮）；两者都
  没有时，连接会失败并给出明确的错误，规则绝不会被悄悄丢弃。当所有用到的类别都有 `.srs` 后，旧的 `.dat` 文件会被删除。
  下降幅度相对于规则数量的历史最大值来衡量（从不重置）；可用的 `.srs` 不会因为 404 而被删除。
  预设类别（“Bypass RU”、“Blocked only”）缺失时不会阻止连接：主页和设置中会显示警告。
  在 TUN 中阻止 QUIC（UDP/443），让浏览器回退到经隧道的 TCP，这样更快。
- 广告和跟踪器拦截（默认关闭）：hosts 格式的列表 — AdAway（CC BY 3.0）、StevenBlack（MIT）、Peter Lowe 或你自己的
  （通过 https://）— 从作者处下载，每周更新。
  在 TUN 和 Android 上，被拦截的名称得到 NXDOMAIN。“走 VPN / 直连”列表中的网站不会被拦截。
  命令行客户端：`connect --adblock`。
  在 TUN 模式下 IPv6 也进入隧道；在 Windows 上，NRPT 规则让所有 DNS 查询只发往隧道的 DNS。
- 内核的 DNS：普通 DNS（`1.1.1.1`，带端口 `1.1.1.1:5353` 或 `udp://1.1.1.1:5353`，IPv6 `[2606:4700::1111]:53`）、
  仅 TCP（`tcp://1.1.1.1:53`）、DNS over HTTPS（`https://1.1.1.1/dns-query`，端口写成 `https://server:8443/path`）
  和 DNS over TLS（`tls://1.1.1.1`、`tls://server:853`），均校验证书；输错的地址不会被保存。
  两组 DNS，类似 Happ 的“远程”和“本地” DNS：远程 DNS 用于走 VPN 的网站（只通过服务器查询），本地 DNS 用于规则设为
  直连的网站（直接查询；它永远看不到走 VPN 的网站名称）。本地 DNS 默认为空：此时直连网站也向远程 DNS 查询（直接查询，
  与以前相同），对它的查询遵循同样的路由规则（选择“全部走 VPN”时经过服务器）。更新后，以前的服务器成为远程 DNS。
  预设：Cloudflare、Google、Quad9、AdGuard，以及用于本地 DNS 的 Yandex（`77.88.8.8`）。
- 自动选择（默认关闭）：所选服务器和其订阅中的其他服务器（最多 20 个）组成一组（“所有服务器”）；可以在服务器行的“⋯”
  菜单中把它排除。模板是来自任意订阅的一组命名服务器：模板生效时，组中只有它的服务器。模板在“Автовыбор”标签页中
  创建、重命名和删除；在那里或在服务器的“⋯”菜单中把服务器加入或移出模板。排除项和模板在订阅更新后保留，所选服务器
  始终排在第一位；旧的“仅已标记”标记变成了模板“Отмеченные”。延迟阈值（默认 500 ms，0 表示关闭）：当前服务器的检测
  连续两次超过阈值时，自动选择切换到组中低于阈值的最快服务器（前提是它明显更快）；如果全部超过阈值，则保持当前服务器。
  模板也可以在主屏幕上切换（路由选择下方的“Серверы автовыбора”列表），立即生效并重新连接。新连接按顺序走第一个可用的
  服务器，或走延迟最低的服务器。每分钟以及失败后立即向连通性检测地址发送请求来检查服务器；切换永远不会断开已有的连接，
  当前服务器显示在连接按钮下方。
- 界面：设置分为多个标签页（常规、连接、DNS、路由、广告、自动选择、应用（仅 Android）、TLS、订阅；开启开发者模式后
  还有“Расширенные”），说明通过 ⓘ 按钮展开。只有当某个标签页有未保存的修改时才显示“Сохранить / Отменить”栏
  （PR #58，Finorion）；其他标签页上有错误的字段会自动打开该标签页。“常规”中的“Сбросить все настройки”恢复默认设置
  （服务器、订阅、自动选择的排除项和模板保留）。服务器行让名称占满整行宽度，协议、传输和延迟显示在下方；它的操作
  （选择、TLS 指纹、自动选择和模板、复制名称、删除）在“⋯”菜单中，长按或右键单击也能打开。“О программе”打开“常规”
  标签页，其中有“Поддержать автора”（支持作者）链接。
- 速度和流量统计、日志、托盘图标、自动连接。
- “服务器无响应”：30 秒内有 10 个代理连接没有收到服务器的任何字节且没有一次成功时，主页显示横幅（自动选择时：组中
  没有任何服务器应答），托盘和 Android 通知发出警告，每 5 分钟最多一次；客户端绝不会自行切换服务器。
- 连通性检测（“Подключение”标签页）：通过代理测延迟和自动选择检测时经服务器请求的地址。可选：Google
  `https://www.gstatic.com/generate_204`（默认）、Cloudflare `https://cp.cloudflare.com/generate_204` 和
  `http://cp.cloudflare.com/generate_204`（无 TLS，纯延迟）、Microsoft
  `http://edge-http.microsoft.com/captiveportal/generate_204`、GrapheneOS
  `https://connectivitycheck.grapheneos.network/generate_204`、Apple `http://captive.apple.com/hotspot-detect.html`
  （应答 200 而不是 204），或你自己的地址（`http://` 或 `https://`，地址中不能有登录信息）。任何 2xx 状态都算应答；
  重定向或错误不算。备用地址（可选）在主地址无应答时尝试：如果它应答，服务器就是可用的；每个地址使用通常的超时。
  这里可以用 `http://`：探测经过代理，且不携带用户数据。白名单检测器访问自己的网站（“Автовыбор”标签页），不使用这个地址。
- 开发者模式（供测试人员使用）：在“Общие”底部的版本号上点击七次 — 显示“Режим разработчика включён”；也在那里关闭。
  “Журнал”会多出“Обычный / Соединения”开关：每个 TCP 连接和 UDP 流（时间、应用、域名或地址、端口、协议、匹配的规则、
  路由 — 直连、服务器或阻止，字节数、持续时间、关闭原因：超时、拒绝、RST、与服务器握手失败……），DNS 查询（谁应答、
  应答内容、耗时），以及关于路由变化（包括白名单）和自动选择切换服务器的记录。筛选：时间段（5 分钟 / 15 分钟 / 1 小时 /
  整个会话 / 从–到）、应用、路由、仅错误、域名或 IP 搜索；暂停和清空。每次连接都会写一份报告
  `unbihex-report-*.jsonl`（JSON Lines：开头是客户端和内核版本、平台、操作系统、模式、路由和模板，之后每行一个事件；
  密钥、UUID 和密码与保存的日志一样被遮盖）；“Сохранить отчёт сейчас”按当前筛选条件保存一份。目录可以自选（Android：
  系统目录选择器；桌面：对话框）或使用应用的目录（`reports`）；保留最近 N 份报告（默认 10，可设 1 到 100），只删除
  我们自己的旧文件。“Отчёты…”在同一查看器中打开已保存的报告，并可分享（Android）或另存一份（桌面）。所属应用的识别：
  Android（10+：`getConnectionOwnerUid`，更早版本：`/proc/net`）、Windows（按本地端口查 TCP/UDP 表）和 Linux
  （`/proc`；其他用户的进程需要 root）；macOS 和 iOS 显示“—”。关闭该模式时不收集任何数据（内核事件：SPEC §7 第 8 项）。
- 在 Windows 登录时启动：普通启动通过用户的 `Run` 项；带管理员权限的启动（TUN 需要）通过任务计划程序中在该用户登录时
  运行的任务，不需要密码，也没有 UAC 提示。只有以管理员身份运行的 Unbihex 才能开关这个任务（应用会提示重启）；卸载程序
  也会删除它。
- 安全回滚：对路由、DNS 和系统代理的修改先写入日志（数据目录中的 `routes-journal.json`、`proxy-journal.json`）。
  如果程序崩溃，下次启动时会全部恢复。

### 内核支持的内容

可用：

- **VLESS**，配合 TLS 或 REALITY，包括 XTLS Vision（`flow=xtls-rprx-vision`）；TCP 和 XHTTP 传输
  （基于 HTTP/2 的 packet-up、stream-up 和 stream-one；packet-up 也可基于 HTTP/1.1），WebSocket 和 HTTPUpgrade（不带
  Vision 和 REALITY，与 Xray 相同），gRPC。UDP 通过每个服务器一个 Mux.Cool 连接传输，每个应用套接字一个会话
  （PR #53，pshakhmin；使用 Vision 时为 XUDP 格式）；“Подключение”标签页上的“UDP через одно соединение Mux.Cool”
  设置关闭后，每个地址使用单独的连接。不支持 Mux.Cool 的服务器使用普通的 VLESS UDP。
- **VMess**（AEAD，与 Xray 客户端相同），带或不带 TLS，TCP 和 UDP；TCP、WebSocket、HTTPUpgrade 和 gRPC 传输；
  auto、aes-128-gcm 和 chacha20-poly1305 加密（`none` 和 `zero` 按 `auto` 处理，与 Xray 26.x 相同）。
- **Trojan**，配合 TLS 或 REALITY，TCP 和 UDP；TCP、WebSocket、HTTPUpgrade 和 gRPC 传输。
- gRPC 即 Xray 的“gun”传输（`type=grpc`、`serviceName`、`authority`、`mode=multi`），基于 TLS、REALITY 或 TCP；
  支持链接以及 JSON 订阅中的 `grpcSettings` / sing-box 的 `grpc` 传输。
- WebSocket 和 HTTPUpgrade 与 Xray 一样发送订阅中的请求头（`headers`，例如 User-Agent）。
- **TrustTunnel**，基于 HTTP/2，TCP 和 UDP；`tt://` 链接和 endpoint JSON 配置。
- **NaiveProxy**，基于 HTTP/2，带填充和 Chrome 指纹；仅 TCP（该协议没有 UDP）；`naive+https://` 链接和 sing-box
  JSON 订阅。暂不支持 `naive+quic://`（HTTP/3）。
- **Shadowsocks**，AEAD 加密 aes-128-gcm、aes-256-gcm、chacha20-ietf-poly1305。
- **SOCKS5**。
- **Hysteria2**：基于 QUIC/TLS 的 TCP/UDP，包括 Salamander、分享链接和 Xray/sing-box JSON 订阅。
  证书校验是强制的。Quinn 不模仿浏览器的 QUIC 指纹；不支持端口跳跃、ECH、Brutal 和不安全的 TLS
  （链接中的带宽参数会被忽略）。Hysteria2 服务器的“TCP”延迟测试通过协议本身进行：服务器监听的是 UDP。
  范围和验证见 [HYSTERIA2.md](../unbihex-engine/HYSTERIA2.md)。

暂不支持 — 这样的服务器会显示在列表中，但呈灰色：

- Hysteria 1、TUIC 和 WireGuard 协议；
- VLESS：基于 HTTP/3 的 XHTTP，以及 Vision 以外的 `flow` 类型；
- Shadowsocks：Shadowsocks 2022 和插件。

内核有意拒绝不带 TLS 或 REALITY 的 VLESS：否则 UUID 和流量会以明文传输。

灰色的服务器旁边会显示原因。当内核支持了某个协议后，只需删除 `crates/client-core/src/links.rs` 中对应的检查。

## 目录结构

```
unbihex-client/
├─ crates/client-core/        客户端逻辑（无界面）：订阅、服务器、内核配置、
│                             延迟测试、内核启动、系统代理和 TUN 路由
│   └─ src/platform/          windows.rs（netsh、route、注册表）、linux.rs、macos.rs
├─ crates/unbihex-ffi/        供 iOS 扩展使用的内核 C ABI（SPEC §13.2）：libunbihex.a + include/unbihex.h
├─ plugins/tauri-plugin-unbihex-vpn/
│   ├─ android/               VpnService（Kotlin）：建立 TUN 并把 fd 交给内核
│   └─ ios/                   NETunnelProviderManager（Swift）：启动 Packet Tunnel
├─ app/
│   ├─ ui/                    界面（index.html、styles.css、app.js）
│   └─ src-tauri/             Tauri 应用：命令、托盘、日志
│       └─ resources/wintun.dll   Windows TUN 驱动（wintun 0.14.1，amd64）
└─ ios/PacketTunnel/          iOS Network Extension 源代码
```

内核必须放在旁边：`unbihex-client` 和 `unbihex-engine` 是同级目录，与本仓库中一样。

## 构建产物

可下载的文件在 [GitHub 发布](https://github.com/crystalmasta/unbihex/releases/latest)中。
本地构建输出到 `dist/` 目录（不在仓库中）：

- `dist/Unbihex-0.2.16-setup.exe` — Windows 10/11 x64 安装程序（NSIS，`installer/build.sh`）。
- `dist/Unbihex-windows/Unbihex.exe` — 便携版；`wintun.dll` 必须放在它旁边。
  使用静态 CRT 的 MSVC 构建：不需要 Visual C++ 运行库，WebView2Loader 已内置在 exe 中。
- `dist/macos-arm64/Unbihex-<版本>-macos-arm64.zip` — Apple Silicon 上 macOS 的非官方构建
  （`installer/build-macos.sh`，只能在 Mac 上运行）。
- `dist/android/Unbihex-android-arm64.apk` — Android 7+（arm64，几乎所有手机）。
  用作者的密钥 `dist/android/unbihex.jks`（别名 `unbihex`）签名；密钥及其密码不在仓库中。要发布你自己的构建，请创建
  自己的密钥：APK 的更新必须使用与首次安装相同的密钥签名。

Windows 构建已在真实系统上测试过（系统代理和 TUN）；Android 构建尚未在设备上测试。

## 命令行客户端（Linux）

`unbihex-cli` 是没有窗口的客户端，用于服务器和没有桌面的机器。它与应用使用相同的数据和内核（`crates/client-core`）：
订阅、服务器、延迟测试、连接。

```text
unbihex-cli add <订阅 URL 或 vless://…>              添加
unbihex-cli list | ping | select <编号>               服务器
unbihex-cli connect [--mode proxy|tun|system] [--routing global|bypass-ru|only-listed|blocked-only]
```

`connect` 一直运行到 Ctrl-C 或 SIGTERM。`proxy` 模式（默认）打开本地 SOCKS5 和 HTTP 端口，`tun` 捕获机器的全部流量
（需要 root、`ip` 和 `resolvectl`），`system` 是代理加上 GNOME 的设置。数据保存在 `~/.config/unbihex-cli`（或
`--dir`、`$UNBIHEX_DIR`）。没有自动选择的命令行参数：命令行客户端从 `state.json` 的 `settings` 中读取
（`auto_select`、`auto_template`、`auto_threshold_ms`，见“数据存放位置”）。

命令行客户端有两种构建，命令相同：
- `unbihex-cli-<版本>-linux-<架构>` — 没有菜单，更小：路由器、NAS、Docker、脚本；
- `unbihex-cli-tui-<版本>-linux-<架构>` — 同上，另有全屏菜单：在终端里选择服务器和操作。
两个压缩包中的二进制文件都叫 `unbihex-cli`。从源代码构建时，菜单通过 `--features tui` 启用。

**全屏菜单**（`unbihex-cli-tui` 构建）。在终端中不带命令运行 `unbihex-cli`（或 `unbihex-cli tui`）会打开类似 btop 的
菜单：服务器及其延迟、连接状态、下载和上传速度图、经 VPN 和直连的流量、日志。按键：`↑↓` 选择服务器，`Enter` 连接
（或在运行中切换）和断开，`p` 测延迟，`u` 更新订阅，`a` 添加链接或订阅（可以粘贴），`m` 模式（代理 → TUN → 系统代理），
`r` 路由，`d` 断开，`q` 退出。内核在菜单内部运行，所以退出即断开。要使用 TUN，请用 `sudo` 启动菜单；通过 SSH 时会先
警告会话可能断开。菜单的标签是俄语。

### NAS（QNAP、Synology）或家庭服务器

Linux 二进制文件是静态链接的：可在 x86_64、ARM64 和 ARMv7 的 NAS 上通过 SSH 运行，也可以在 Docker 中运行
（QNAP Container Station、Synology Container Manager）。要把 NAS 的代理共享给网络中的设备：
`unbihex-cli connect --lan`。连接时会打印设备使用的用户名和密码。

Docker：把 [`docker/Dockerfile`](docker/Dockerfile) 放在与 NAS 处理器对应的二进制文件旁边（重命名为
`unbihex-cli`），然后运行：

```text
docker build -t unbihex-cli .
docker run --rm -v /share/Container/unbihex:/data unbihex-cli add 'https://your-subscription'
docker run -d --name unbihex --restart unless-stopped -v /share/Container/unbihex:/data -p 10808:10808 -p 10809:10809 unbihex-cli
docker logs unbihex
```

经 SOCKS 的 UDP（UDP ASSOCIATE）会在随机端口上打开套接字，`-p` 不会发布它。如果客户端需要 UDP（QUIC、游戏、通话），
请用 `--network host` 代替 `-p 10808:10808 -p 10809:10809` 运行容器。

用自己的内核配置代替订阅：`docker run … unbihex-cli run -c /data/config.json`。在容器中使用 TUN 模式需要
`--network host --cap-add NET_ADMIN --device /dev/net/tun`。

### 路由器或服务器：纯隧道

`connect --mode tun --no-routes` 建立 `unbihex0`，其他什么都不改：路由、`ip rule` 和 DNS 仍由你掌控。更多选项：
`--tun-name`、`--interface <名称>`（内核自身连接绑定的接口）、`--mark <n>`（给这些连接设置 `SO_MARK`，用于
`ip rule fwmark`）。选项会被保存，`--routes` 恢复通常的模式，`unbihex-cli settings` 显示这些选项。

路由器示例：局域网流量进入隧道，路由器本身照常工作。

```text
sudo unbihex-cli connect --mode tun --no-routes --mark 255
ip route add default dev unbihex0 table 100
ip rule add iif br-lan lookup 100        # 或 "not fwmark 255 lookup 100"：除内核之外的全部流量
sysctl -w net.ipv4.ip_forward=1
```

要让域名规则生效，请把 DNS 发进隧道：在 dnsmasq 中设置 `server=10.199.233.2`。

`unbihex-cli run -c config.json` 原样运行内核配置（格式见 `unbihex-engine/SPEC.zh.md` §5），不使用订阅和数据目录。
这种模式从不修改路由或 DNS；SIGHUP 重新加载文件，`check -c` 检查配置。

在 Windows 上为 Linux 构建：`cargo zigbuild --release -p unbihex-cli --target x86_64-unknown-linux-musl`
（需要 [zig](https://ziglang.org) 和 `cargo install cargo-zigbuild`）；在 Linux 上直接运行 `cargo build --release -p unbihex-cli`。
32 位 MIPS（MT7621 路由器，如 Keenetic Ultra II）是 tier 3 目标，需要带 std 源代码的 nightly：
`cargo +nightly zigbuild --release -p unbihex-cli --target mipsel-unknown-linux-musl -Zbuild-std=std,panic_abort`
（`rustup toolchain install nightly --component rust-src`）。

## 为 macOS 构建（Apple Silicon）

非官方构建：发布中没有 macOS 文件（issue #3）。
需要一台 Apple Silicon Mac、带命令行工具的 Xcode、带 `aarch64-apple-darwin` 目标的 Rust、Node.js 和 npm。
在仓库根目录运行：

```sh
rustup target add aarch64-apple-darwin
unbihex-client/installer/build-macos.sh
```

脚本会临时安装 Tauri CLI 2.11.4，为 macOS 11.0 构建，并检查架构、最低系统版本和签名。输出在
`unbihex-client/dist/macos-arm64/`：`Unbihex-<版本>-macos-arm64.zip`、`SHA256SUMS.txt`、`BUILD.md`、`LICENSE` 和
`LICENSE.ru.md`。如果输出目录已存在，请在重新构建前移走它。`BUILD.md` 记录源代码版本、提交和工具版本；不保证逐位
可复现。

ad-hoc 签名不是 Developer ID 签名，Apple 没有对应用进行公证，Gatekeeper 不允许双击打开。在 macOS 15 及更高版本上，
右键 → “打开”已经不起作用：先尝试打开应用，然后在“系统设置” → “隐私与安全性”中点击“仍要打开”。或者在终端中移除隔离
属性：`xattr -dr com.apple.quarantine /Applications/Unbihex.app`。TUN 模式需要 root，而应用不会自己获取（它会提示用
`sudo` 启动），所以正常启动时以系统代理模式工作。此流程没有测试 Intel、较旧的 macOS 版本和 VPN 功能。
`macOS ARM64 build` 工作流可以手动运行（Actions → macOS ARM64 build → Run workflow），也会在 `v*` 标签上运行；
它的输出是工作流产物，不会自动发布。

## 在 Windows 上构建

在 Cargo 1.99.1 和 1.100 上都能构建：需要 `tauri-build` 2.7.6 或更新版本（它能在新的 `target`/`build-dir` 布局下
自己找到 target 目录）。Rust 版本没有通过 `rust-toolchain.toml` 固定。使用 `cargo run` 时，调试构建在启动时如果 exe
旁边没有 `wintun.dll` 会自动复制过去。

1. 安装带 MSVC 工具链的 Rust（https://rustup.rs）和“Build Tools for Visual Studio”（C++）。
   Windows 10/11 已自带 WebView2。
2. 不用安装程序快速启动：
   ```
   cd unbihex-client
   cargo run --release -p unbihex-client
   ```
   `wintun.dll` 会自动复制到 exe 旁边（`target\release\`）。
3. 安装程序（NSIS 3，`winget install NSIS.NSIS`），在 Git Bash 中：
   ```
   RUSTFLAGS="-C target-feature=+crt-static" cargo build --release -p unbihex-client --target x86_64-pc-windows-msvc
   MAKENSIS="/c/Program Files (x86)/NSIS/makensis.exe" sh installer/build.sh
   ```
   输出：`installer\Unbihex-0.2.16-setup.exe`。

TUN 模式需要管理员权限；应用中有“以管理员身份重启”按钮。Windows 的一个已知限制：系统可能并行查询其他网卡的 DNS
（Smart Multi-Homed Name Resolution），因此要完全防止 DNS 泄露，请使用 TUN 而不是系统代理。

Windows 不允许 Microsoft Store 应用（WhatsApp、邮件、Xbox 等）访问 `127.0.0.1` 上的代理。“系统代理”模式中有
“允许它们使用代理”按钮（需要管理员权限）；“撤销”只删除 Unbihex 添加的内容。TUN 模式不需要这一步。

当 AdGuard（不是它的 VPN）、杀毒软件或浏览器的 DoH 负责 DNS 时，应用会直接连接真实 IP。这时内核从 TLS（SNI）或
HTTP（`Host`）中获取网站名称，所以域名规则仍然有效。

检查：
```
cargo test --workspace
cargo clippy --workspace --all-targets
```

## 为 Android 构建

需要 Android Studio（SDK + NDK）、Java 17 和以下 Rust 目标：
```
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
cargo install tauri-cli --version "^2" --locked
cd app\src-tauri
cargo tauri android init
cargo tauri android dev          # 在连接的手机或模拟器上运行
cargo tauri android build --apk  # 生成 APK
```
`ANDROID_HOME` 和 `NDK_HOME` 必须指向 SDK 和 NDK。
需要 Android SDK Platform 36（tauri-android 要求 compileSdk ≥ 36）和 NDK r27。
为发布版 APK 签名：`zipalign -p 4 in.apk out.apk && apksigner sign --ks <key>.jks out.apk`。

Windows 上的陷阱：
- 项目路径只能包含拉丁字符：NDK 链接器（`clang.cmd`）遇到西里尔字母路径会出错。`subst` 没有用，因为 tauri-cli
  会把它解析成真实路径。最简单的办法是把仓库克隆到只含拉丁字符的目录，例如 `C:\src\unbihex`，在那里构建。
- 没有开启 Windows“开发人员模式”时无法创建指向 `.so` 的符号链接，`cargo tauri android build` 会在 Rust 构建之后
  失败。这时把 `target\aarch64-linux-android\release\libunbihex_client_lib.so` 复制到
  `app\src-tauri\gen\android\app\src\main\jniLibs\arm64-v8a\`，然后直接运行 Gradle：
  `gradlew :app:assembleArm64Release -x rustBuildArm64Release`。

插件会自己把带 `BIND_VPN_SERVICE` 权限的 `VpnService` 加入清单。
内核在应用内运行；应用本身被排除在 VPN 之外（`addDisallowedApplication`），因此它的连接不会绕回隧道。

## 为 iOS 构建

在设备上签名和安装需要 Mac、Xcode 和付费的 Apple Developer 账号（免费账号无法使用 Network Extension 权限）。没有
账号时，由 CI 检查构建。

**CI 构建。** `iOS build` 工作流（`.github/workflows/ios.yml`）可以手动运行（Actions → iOS build → Run workflow），
也会在 `v*` 标签上运行。它生成 Xcode 项目，添加 `PacketTunnel` 扩展，**不签名**归档，并上传产物
`Unbihex-ios-unsigned`：`Unbihex-<版本>-ios-unsigned.ipa`（含 `PlugIns/PacketTunnel.appex` 的 `Payload/Unbihex.app`）
和 `SHA256SUMS.txt`。这个 .ipa 证明应用和扩展能够编译和链接；它不能安装到 iPhone 上。不需要任何密钥。

**在 Mac 上执行相同的步骤**（在 `unbihex-client/` 中）：
```
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
cargo install tauri-cli --version 2.11.4 --locked   # 与 CI 中的版本相同
brew install xcodegen
cd app/src-tauri && cargo tauri ios init && cd ../..
sh ios/PacketTunnel/build-ffi.sh          # libunbihex-{ios,sim}.a + unbihex.h（`ios`：仅真机）
ruby ios/add-packet-tunnel.rb             # PacketTunnel 目标，由 xcodegen 重新生成项目
```
`ios/add-packet-tunnel.rb` 代替了在 Xcode 中的手动设置：它把 `PacketTunnel` 应用扩展目标加入
`gen/apple/project.yml`（Bundle ID 为 `<app id>.tunnel`，默认 `com.unbihex.client.tunnel`；使用 `ios/PacketTunnel/`
中的 `PacketTunnelProvider.swift`、`Info.plist`、`PacketTunnel.entitlements` 和桥接头文件，以及
`libunbihex-ios.a` / `libunbihex-sim.a`），把它嵌入应用，为应用添加 Packet Tunnel 能力和
`SystemConfiguration.framework`，并重新生成 `.xcodeproj`。每次 `cargo tauri ios init` 之后都要运行它；重复运行是安全的。
然后使用 `cargo tauri ios dev` / `cargo tauri ios build` 或在 Xcode 中构建。CI 使用 `--prebuilt-rust` 运行脚本：
“Build Rust Code”阶段（`tauri ios xcode-script`）只能在 `cargo tauri ios build/dev` 下工作，所以 CI 自己构建
`libapp.a`（`cargo build --release -p unbihex-client --lib --target aarch64-apple-ios`），并把它放到
`gen/apple/Externals/arm64/release/`。`gen/apple` 不提交到仓库。

`Cargo.lock` 中 `libc` 固定为 0.2.189：在 libc ≥ 0.2.190 时 `netdev` 无法为 iOS 构建（缺少 `in6_ifreq`，
shellrow/netdev#192）。在 netdev 修复之前不要升级 libc。

**有了账号后添加签名：**
1. 注册带 Network Extensions 能力的 App ID `com.unbihex.client` 和 `com.unbihex.client.tunnel`，创建 Apple
   Distribution 证书和这两个 ID 的两个（App Store）描述文件。
2. 添加仓库密钥：`IOS_CERT_P12_BASE64`、`IOS_CERT_PASSWORD`、`IOS_PROFILE_APP_BASE64`、`IOS_PROFILE_TUNNEL_BASE64`、
   `APPLE_TEAM_ID`，以及 App Store Connect API 密钥：`ASC_KEY_ID`、`ASC_ISSUER_ID`、`ASC_KEY_P8_BASE64`。
3. 在 `ios.yml` 中取消“Signing and TestFlight”部分的注释：它把证书和描述文件导入临时钥匙串，导出归档并上传到
   TestFlight。在归档步骤中，把 `CODE_SIGNING_ALLOWED=NO …` 换成
   `DEVELOPMENT_TEAM="$APPLE_TEAM_ID" CODE_SIGN_STYLE=Manual`，并指定描述文件（每个目标的
   `PROVISIONING_PROFILE_SPECIFIER`）。团队也可以写在 `tauri.conf.json` 的 `bundle.iOS.developmentTeam` 中：脚本会把它
   复制到 `PacketTunnel` 目标。

应用把现成的内核 JSON 配置交给扩展；扩展用 `unbihex_start(config, utun_fd, NULL, NULL)` 启动内核。Network
Extension 的内存限制约为 50 MB。

## 开发者模式：“Расширенные”标签页

该标签页只在开发者模式下可见（在“Общие”中的版本号上点击七次）；其中的值只在该模式开启时生效，关闭时使用默认值
（保存的值会保留）。每个字段都有取值范围、ⓘ 提示和“По умолчанию”按钮；“Сбросить «Расширенные»”恢复整个部分（确认
后先在表单中恢复，再点“Сохранить”）。保存方式与主要设置相同：VPN 开启时，能在运行中修改的就直接生效（自动选择、
检测器、数据库更新、补丁），否则重新启动连接（限制、fake IP、隧道、接口）。

- 内核限制：TCP 和 UDP 空闲时间、握手超时、连接数上限、套接字缓冲区（SPEC §5）。
- 隧道：fake IP 范围、接口名称、“全部流量进入隧道”、内核自身连接的接口和标记；MTU 和 DNS 服务器在这里显示，在各自的
  标签页中修改。
- 自动选择：检测间隔和超时、在一个服务器上停留的时间（`MIN_DWELL`，60 秒）和触发切换的延迟比例（`SWITCH_RATIO`，
  70 %），负载均衡器的 `min_dwell_secs` 和 `switch_ratio_percent`（SPEC §11.16）。延迟阈值仍在“Автовыбор”标签页中。
- “服务器无响应”：时间窗口（30 秒）、失败次数（10）、两次提示之间的间隔（5 分钟）。
- 规则数据库：更新频率（7 天）；数据库地址在这里显示，在“Маршрутизация”中修改。
- 内核配置覆盖（JSON）：一个 RFC 7396 补丁（对象合并，`null` 删除键，数组整体替换），在每次启动前叠加到客户端生成的
  配置上。配置和结果都要通过内核的检查；出错时显示错误，不保存任何内容。“Показать итоговый конфиг”只读，敏感信息被
  遮盖（uuid、密码、`pbk`、`sid`、密钥、登录名）。补丁可能削弱保护（`route.final: "direct"` 会让流量绕过服务器），
  在开发者模式之外不生效。客户端在内核配置之外的机制不会被补丁关闭：TUN 模式下绕过服务器的路由和系统 DNS 由客户端
  设置，它从最终配置中获取需要绕过的服务器地址。客户端没有单独的 Kill Switch。

## 服务器链

服务器 B 可以通过服务器 A 打开：到 B 的连接在到 A 的连接内部运行（内核 SPEC §11.19）。
你的网络服务商只能看到 A，而 B 看到的是 A 的地址而不是你的。服务器的“⋯”菜单中有“通过服务器”字段（界面阶段 C2）；
在 `client-core` 中对应 `Client::set_server_via(id, Option<Uuid>)`。“链”屏幕（在“服务器”之后）显示“创建链”表单
（三个下拉框：第一个、中间和最后一个服务器；`max_chain` 会自动调高），以及所选每一步的延迟和“测试候选”按钮（经过
已选的服务器测试，命令 `ping_chain` 和 `ping_chain_candidates`，不修改 `via`），还有你的链列表，带“连接”和“删除”按钮。
表单中有服务器池（“所有服务器”或某个自动选择模板）、名称搜索、“按延迟排序”开关（默认关闭；选项按该步最近一次“测试
候选”的结果排序，未测量的排在最后）、“测试所有步骤”按钮和“自动选择”：它直接测量服务器池，每一步从最快的 5 个可用服务器
中随机选一个，下一步经过已选的服务器测量（长度取自 `max_chain`）。它只填写表单；只有点“创建”才会生成链。一批
ping_chain_candidates 总共限时 25 秒。

- 长度：`settings.max_chain` 为 1（关闭链）、2（默认：A → B）或 3（A2 → A → B）。内核本身始终限制为最多三个服务器。
- 安全：链绝不会被直连代替。当 A 从订阅中移除、链中有环、长度超过 `max_chain` 或中间服务器不受支持时，服务器 B 被标为
  不可用（“中间服务器已移除或不可用”、“链中有环”、“链长于 N”、“链已关闭”），不会启动。这样的服务器也不在自动选择组中。
- ClientHello 分片只作用于链的第一个服务器（只有它打开套接字）。内核只为第一个服务器添加绕过 TUN 的路由；客户端不为
  B 添加任何路由。
- 自动选择和模板作用于最终的服务器 B；A 不是负载均衡器的成员，被多个 B 共用的 A 只写入配置一次（`via-<id>`）。
- 链式服务器的延迟测试始终是真实的（经过链的 GET/HEAD）：直接对 B 的 TCP 和 ICMP 测的是错误的路径，并且绕过了链，
  因此对这类服务器会改用 GET。错误信息指明是哪一跳：“第一个服务器（名称）不可用：…”，连接错误中也一样。
- 读取链后面服务器的证书（“信任证书…”）被禁用：探测会绕过链直接连接 B。这类服务器的指纹可以手动输入。
- 导入：Xray 配置中指向另一个代理出站的 `streamSettings.sockopt.dialerProxy`（以及旧的 `proxySettings.tag`）会变成链：
  那个出站也作为服务器导入，主出站获得 `via`。sing-box 的 `detour` 也是如此。带 `fragment` 的 `freedom` 仍然表示分片。
  不在服务器中的标签绝不会变成“直连”：该服务器被标为不可用。分享链接没有链的标准，保持不变。

## 数据存放位置

`state.json`（订阅、服务器、设置）位于应用数据目录：
Windows — `%APPDATA%\com.unbihex.client`，Android/iOS — 应用的内部目录。
服务器链接包含访问密钥：不要公开这个文件。

其中的内容（旧文件中缺少的字段取默认值）：

- `subscriptions`、`servers`：订阅和服务器。除了链接，服务器还有 `fingerprint`（它自己的 TLS 指纹，`null`：取自设置
  或链接）和 `auto_excluded`（从自动选择的“所有服务器”中排除）；服务器在订阅更新后保持同一个 id，所以这些字段和模板
  得以保留。`trusted_sha256` 是服务器受信任的证书（叶证书的十六进制 SHA-256，`null`：无；服务器的主机或端口变化时
  固定被取消）。订阅的 `trust_certs` 表示开启了对其服务器证书的信任。`via` 是打开本服务器所经过的服务器 id（链，见
  “服务器链”；`null`：直接连接）：与 `fingerprint` 一样是用户的值，在订阅更新后保留；导入 Xray/sing-box JSON 时根据
  `dialerProxy`/`detour` 设置。给界面的快照还为服务器加上 `via_name` 和 `chain_error`（从不写入文件）。
- **信任服务器证书。** 当 TLS（非 REALITY）服务器的证书属于另一个名称或是自签名的（“TLS 错误”、“证书不属于这个地址”），
  服务器的“⋯”菜单提供“信任证书…”：客户端读取证书，显示其 SHA-256 指纹，确认后该服务器只接受这一个证书（不检查证书链
  和名称）。证书改变会报错（“服务器证书已改变”）；固定只能通过“重置受信任的证书”取消。订阅卡片上的“信任服务器证书”
  开关对所有符合条件的服务器做同样的事，并在更新时固定新服务器的证书；关闭它会取消其服务器的固定。“服务器”屏幕上的
  “全部信任”按钮一次性固定所有仍可信任的服务器的证书（订阅的开关不变，新服务器不会被固定）。修改从下一次连接开始生效。
  链接中带 `allowInsecure`、`pcs` 的服务器以及 REALITY 服务器不符合条件。
- `auto_templates`：自动选择模板，`[{"id", "name", "servers": [服务器 id, …]}]`。旧的 `auto_marked` 标记和
  `auto_group: "marked"` 模式在第一次打开文件时变成模板“Отмеченные”。
- `settings`：设置。0.2.9–0.2.10 新增：
  - `auto_select`：`off` / `fallback` / `least_ping`；`auto_template`：当前模板的 id，“所有服务器”为 `null`；
    `auto_threshold_ms`：延迟阈值（500，`0` 表示关闭），作为 `latency_threshold_ms` 传给内核的负载均衡器（SPEC §11.16）；
  - `tls_fingerprint`：所有服务器使用的同一个指纹，为空表示使用链接自己的；
  - `dns_upstream`：远程 DNS，`dns_direct`：本地 DNS（为空：无），格式见上面的“内核的 DNS”；
  - `mux`：UDP 经一个 Mux.Cool 连接传输；
  - `android_apps_mode`：`all` / `only` / `except`，`android_apps`：包名；
  - （0.2.11）`fragment_preset`：所有 TLS/REALITY 服务器的 ClientHello 分片：`off`（默认）/ `light` / `medium` /
    `aggressive` / `custom`；`custom` 使用 `fragment_length`、`fragment_interval`（“从-到”范围）和 `fragment_sni`
    （在服务器名称内部切分）；订阅自己的分片设置（`fm`）优先。旧的 `fragment: true` 在读取文件时变成 `custom`
    （内核 SPEC §11.6）；
  - `check_updates`：自动检查更新（默认开启，每天最多一次）；
  - `whitelist_mode`：运营商白名单，`auto`（默认，通过绕过 VPN 的直接检测）/ `on` / `off`；`whitelist_template` 和
    `whitelist_routing`：此期间使用的自动选择模板和路由（`null` 表示保持不变；两者都为 `null`：只在电源按钮上显示
    指示）；`whitelist_allowed` / `whitelist_blocked`：要检测的主机（为空：使用默认值）。旁边的 `whitelist` 保存该模式
    是否开启以及它替换了什么（退出时恢复，除非你自己改过）。详见 SPEC §13.4。
  - `max_chain`：服务器链的最大长度：1（关闭）、2（默认）或 3；
  - `probe_url`：连通性检测地址（默认 `https://www.gstatic.com/generate_204`），`probe_url_fallback`：备用地址
    （为空：无）；
  - `advanced`：“Расширенные”标签页的值（`tcp_idle_secs`、`udp_idle_secs`、`handshake_timeout_secs`、
    `max_connections`、`socket_buffer`、`fakeip_range`、`probe_interval_secs`、`probe_timeout_secs`、`min_dwell_secs`、
    `switch_ratio_percent`、`health_window_secs`、`health_failures`、`health_notice_mins`、`geo_update_days`）和
    `config_patch`（内核配置的 JSON 补丁）；这些都只在开发者模式开启时生效；
  - `dev_mode`：开发者模式；`report_dir`：连接报告的目录（路径或 Android 的 `content://` 树；为空：数据目录中的
    `reports`）；`report_keep`：保留多少份报告（10，1–100）。

旁边的 `update.json` 保存最近一次检查更新的时间和结果（GitHub 上 `crystalmasta/unbihex` 的最新发布；从不提供预发布
版本）。只有点击“Обновить”按钮（Windows x64、Android）才会下载文件，并且只通过 HTTPS 从
`github.com/crystalmasta/unbihex/releases/download/` 下载，运行前与同一发布的 `SHA256SUMS.txt` 核对；不一致时不安装
任何东西。在 Windows x64 上，客户端把校验过的文件（安装程序或便携版压缩包，取决于当前副本的安装方式）保存在数据目录中，
断开 VPN 并退出；一个辅助程序（PowerShell，命令中不拼接任何数据）再次检查 SHA-256，安装更新（安装程序静默运行并请求
管理员权限），然后重新启动 Unbihex。失败原因会在下次启动时显示一次（`update-error.txt`）。安装程序从不在数据目录中
运行：提升权限的系统 PowerShell 把它复制到一个只有 Administrators 和 SYSTEM 可写的新目录，再次检查副本的 SHA-256 后
从那里运行；拒绝 UAC 不会改变任何东西。macOS 和 Linux 得到发布链接，`unbihex-cli` 有 `check-update` 命令。

客户端运行时（桌面：应用和 `unbihex-cli`）数据目录被 `client.lock` 文件锁定：使用同一目录的第二个进程不会启动，因此
它无法回滚正在运行的会话的网络设置。订阅会显示其期限：“有效”及到期日期、“今天到期”、“已过期”、“无限期订阅”
（`expire=0`）或“未提供到期日期”。

## 作者和许可证

© 2026 Crystalmasta — https://github.com/crystalmasta。
许可证为 Business Source License 1.1，见 `LICENSE` 文件：个人和没有收入的组织可免费使用；每个版本在发布四年后转为 MPL-2.0。
