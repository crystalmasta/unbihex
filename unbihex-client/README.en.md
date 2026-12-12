# Unbihex Client

[Русский](README.md) · **English** · [中文](README.zh.md)

A VPN client for subscriptions, built on its own **Unbihex** engine (the `../unbihex-engine` folder next to it).
One code base for Windows, Linux, macOS, Android and iOS: the logic is in Rust, the UI is HTML/JS inside Tauri 2.

Author: Crystalmasta — https://github.com/crystalmasta. The name comes from unbihexium (Ubh), the hypothetical
element 126. The logo is `app/src-tauri/icons/source/logo.svg`; the icons are built from it (the mark only, without
the wordmark: it cannot be read in the tray) by `python make-icon.py` in the same folder and spread over all platforms
with `cargo tauri icon icons/source/icon-1024.png --ios-color "#0B1736"` run from `app/src-tauri`. After that the
Android foreground layer is replaced with `android-fg-<size>.png` (108/162/216/324/432 for mdpi…xxxhdpi), and the
background colour in `icons/android/values/ic_launcher_background.xml` with `#0B1736`.

## Features

- Subscriptions by `https://…` link: base64 and plain link lists, panel headers
  (`profile-title`, `subscription-userinfo` with traffic and expiry, `profile-update-interval`,
  `support-url`, `profile-web-page-url`), automatic updates, a User-Agent per subscription,
  and device data for panels with a device limit (Remnawave and others): `x-hwid` (a random id of the installation,
  nothing from the hardware), `x-device-os`, `x-ver-os`, `x-device-model` — the computer's name or the phone's model,
  which can be changed in the settings. A switch in the settings turns them off; they never go into DNS or proxied
  traffic.
  Share links carry no WebSocket headers, and some servers answer a WebSocket only with the User-Agent from the
  panel's JSON config (any other request gets a stub site). So when a panel sends links and some use WebSocket,
  HTTPUpgrade or XHTTP, the client asks once more with the User-Agent `v2rayN/7.10.0`, for which panels (Remnawave
  and others) give an Xray JSON, and the same device data, so no extra device shows up in the panel. If JSON comes
  back, its servers are used (with the transport `headers`), and later updates ask for it right away. A
  subscription's own User-Agent is sent as is, without the second request.
  A subscription is fetched directly, outside the VPN. When its server cannot be reached that way (say, a mobile
  carrier lets through only allowed addresses, the VPN server among them) and the VPN is connected, an `https://`
  request is repeated through the current server (with auto-select, the one working now) with the same headers;
  the log shows `subscription: fetched through the proxy …`.
  Subscriptions and rule databases are downloaded over `https://` only; `http://` is allowed just for addresses
  of this computer and the local network (`127.0.0.1`, `localhost`, `192.168.x.x` and so on), and redirects to
  `http://` on the internet are refused. A subscription response is at most 8 MB, a database file at most 256 MB
  (written to disk as it downloads).
- Adding `vless://`, `vmess://`, `trojan://`, `ss://`, `socks://`, `hy2://` / `hysteria2://`, `tt://` and `naive+https://`
  links by hand, or pasting an Xray / sing-box JSON config.
- VLESS TLS and REALITY send a Chrome ClientHello (JA4 `t13d1516h2_8daaf6152771_…`, GREASE, X25519MLKEM768) instead of
  rustls's recognisable one; `fp=none` in a link turns this off. "TLS fingerprint" in the settings is "As in the
  link" (the default) or one for every server: chrome, firefox, safari, ios, android, edge, 360, qq, random,
  randomized (VLESS, VMess, Trojan, TrustTunnel, NaiveProxy). "Отпечаток TLS" in a server's "⋯" menu sets one for that server only;
  like the auto-select exclusions and templates, it survives subscription updates. With REALITY, fingerprints without ML-KEM (ios,
  android, edge, 360, qq) are refused by an Xray 26 server.
- A choice of ping tests: through the proxy with GET or HEAD (the request goes through the engine itself to
  the connectivity-check address, `https://www.gstatic.com/generate_204` by default, so the whole chain is checked), TCP (a connection to the server port only) or ICMP.
  TCP and ICMP also test servers whose protocol is not supported; in TUN mode the tests bypass the tunnel.
- Desktop modes:
  - **System proxy** — no administrator rights; the engine listens on `127.0.0.1:10809` (HTTP) and `:10808` (SOCKS5 and
    HTTP on one port, so `HTTP_PROXY=http://127.0.0.1:10808` works too; SOCKS5 also takes UDP ASSOCIATE: UDP
    and QUIC from programs and routers that use it);
  - **TUN** — all of the computer's traffic (administrator, `wintun.dll` next to the exe);
  - **Port only** — the system is left alone; set the proxy in your programs by hand.
- "Allow connections from the local network": the proxy listens on `0.0.0.0`, and devices on the network need the
  login and password from the settings (the password is random; the "New password" button changes it).
  Programs on this computer and the system proxy connect without a password.
- Android and iOS: the system VPN (TUN).
- macOS (Apple Silicon): an unofficial build, see "Building for macOS"; TUN mode needs root.
- Android: add the **Unbihex** tile in Quick Settings. Tap it to connect to the selected server or disconnect;
  the main screen stays closed. An active tile means the VPN is on; its label is the server (with auto-select, the
  one working now; when disconnected, the selected one), without leading flags and emoji so the name fits.
  Long-press opens the app.
- Android: apps in the VPN (#16): "All apps" (the default), "Only the chosen ones" or "All but the chosen ones";
  one alphabetical, searchable list of every installed app, system ones too (QUERY_ALL_PACKAGES permission). Unbihex itself always stays outside the VPN; when none of the chosen apps is
  installed, every app uses the VPN. Applied on connect: after a change the app offers to reconnect. Android asks for VPN permission on first use.
- Routing: "Everything through VPN", "Russia direct" (.ru/.su/.рф and major Russian services),
  "Only selected sites", "Only blocked sites" (by the geosite/geoip databases),
  plus your own "through VPN / direct / block" lists. Order: block → "through VPN" → "direct" → other private
  addresses (the LAN) direct → the chosen mode; so a subnet such as `192.168.50.0/24` or a name such as `nas.corp.lan` in
  the "through VPN" list goes through the server, and such a name is resolved on its side even when it looks local. Rule databases: per-category `.srs` (sing-box)
  from runetfreedom/russia-v2ray-rules-dat (`raw.githubusercontent.com`, https): only the categories your lists and the
  mode use are downloaded (`geosite:category-ru`, `geosite:ru-blocked`, `geoip:ru`, `geoip:ru-blocked` and your own),
  roughly 0.01-0.5 MB each instead of the ~108 MB full databases; the engine's peak memory for the "Only blocked" preset is about 8 MB
  instead of 40 MB. Updated weekly (conditional request by `ETag`) and by the "Update databases" button. A file is
  checked by parsing it; an empty set or a drop of more than half the rules is refused and the previous version stays.
  A category with no `.srs` (404) comes from the full `geosite.dat` / `geoip.dat` (the "Download full databases (.dat,
  ~108 MB)" button); with neither, connecting fails with a clear error and the rule is never dropped silently. Old `.dat`
  files are removed once every category in use has a `.srs`.
  The drop is measured against the historical maximum of rules (never reset); a working `.srs` is not deleted over a 404.
  A missing preset category ("Bypass RU", "Blocked only") does not block connecting: a warning is shown on the home page and in settings.
  QUIC (UDP/443) is blocked in TUN so that browsers fall back to TCP through the tunnel, which is faster.
- Ad and tracker blocking (off by default): hosts-format lists — AdAway (CC BY 3.0), StevenBlack (MIT),
  Peter Lowe or your own over https:// — are downloaded from their authors and refreshed weekly.
  In TUN and on Android blocked names get NXDOMAIN. Sites in the "through VPN / direct" lists are not blocked.
  The console client: `connect --adblock`.
  IPv6 also goes into the tunnel in TUN mode, and on Windows an NRPT rule sends all DNS queries to the tunnel's DNS only.
- The engine's DNS: plain (`1.1.1.1`, with a port `1.1.1.1:5353` or `udp://1.1.1.1:5353`, IPv6
  `[2606:4700::1111]:53`), TCP only (`tcp://1.1.1.1:53`), DNS over HTTPS (`https://1.1.1.1/dns-query`, a port as
  `https://server:8443/path`) and over TLS (`tls://1.1.1.1`, `tls://server:853`) with the certificate checked; a
  mistyped address is not saved.
  Two sets, like the "remote" and "home" DNS of Happ: the remote one for sites through the VPN (asked only through
  the server), the home one for sites the rules send direct (asked directly; it never sees names of sites through the
  VPN). The home DNS is empty by default: then direct sites are asked of the remote DNS too, directly, as before, and
  queries to it follow the same routing rules (through the server with "Everything through VPN"). Earlier servers
  become the remote DNS on update. Presets: Cloudflare, Google, Quad9, AdGuard, and Yandex (`77.88.8.8`) for the home
  DNS.
- Auto-select (off by default): the selected server and the other servers of its subscription (up to 20) form a
  group ("All servers"); a server can be left out of it in its row's "⋯" menu. A template is a named set of servers
  from any subscriptions: while one is active, the group is its servers only. Templates are created, renamed and
  deleted on the "Автовыбор" tab; a server goes in or out of a template there or in its "⋯" menu. Exclusions and
  templates survive subscription updates, and the selected server always comes first; the old "Only marked" marks
  became the template "Отмеченные". Latency threshold (500 ms by default, 0 turns it off): when the current server's
  checks show more than that twice in a row, auto-select moves to the group's fastest server below it, if that one is
  clearly faster; when all are over it, the current one stays. The template can also be switched on the home screen
  (the "Серверы автовыбора" list under the routing choice), at once, with a reconnect. New connections go through the first working one in order or through the one with the lowest delay. Servers
  are checked with a request to the connectivity-check address every minute and right after a failure; switching never
  drops open connections, and the current server shows under the connect button.
- Interface: the settings are split into tabs (General, Connection, DNS, Routing, Ads, Auto-select, Apps on Android
  only, TLS, Subscriptions; with developer mode also "Расширенные"), descriptions open with an ⓘ button. A "Сохранить / Отменить" bar shows only while some tab
  has unsaved changes (PR #58, Finorion); a field with an error on another tab opens that tab. "Сбросить все
  настройки" in General restores the defaults (servers, subscriptions, auto-select exclusions and templates stay). A
  server row gives the name the full width, with protocol, transport and ping underneath; its actions (select, TLS
  fingerprint, auto-select and templates, copy the name, delete) are in a "⋯" menu, which a long press or a right
  click also opens. "О программе" opens the General tab, with a "Поддержать автора" (support the author) link.
- Speed and traffic statistics, a log, a tray icon, auto-connect.
- "Server not responding": 10 proxy connections within 30 s with no byte from the server and no success shows a banner on Home (with auto-select: none of the group answers), a tray and Android notification warning, at most once per 5 minutes; the client never switches the server by itself.
- Connectivity check (the "Подключение" tab): the address requested through a server by the through-proxy ping and by
  the auto-select checks. Ready choices: Google `https://www.gstatic.com/generate_204` (default), Cloudflare
  `https://cp.cloudflare.com/generate_204` and `http://cp.cloudflare.com/generate_204` (no TLS, pure delay), Microsoft
  `http://edge-http.microsoft.com/captiveportal/generate_204`, GrapheneOS
  `https://connectivitycheck.grapheneos.network/generate_204`, Apple `http://captive.apple.com/hotspot-detect.html`
  (answers 200, not 204), or your own (`http://` or `https://`, no login in the address). Any 2xx status counts as an
  answer; a redirect or an error does not. A fallback address (optional) is tried when the main one does not answer: if
  it answers, the server is alive; the time limits are the usual ones for each address. `http://` is fine here: the
  probe goes through the proxy and carries no user data. The whitelist detector visits its own sites ("Автовыбор" tab)
  and does not use this address.
- Developer mode (for testers): seven taps on the version line at the bottom of "Общие" — "Режим разработчика
  включён"; it is turned off there too. "Журнал" gets an "Обычный / Соединения" switch: every TCP connection and UDP
  flow (time, application, domain or address, port, protocol, the rule that matched, the route — direct, server or
  block, bytes, duration, why it closed: timeout, refused, RST, handshake failure with the server…), DNS queries (who
  answered, the answer, the time) and lines about routing changes (whitelists included) and auto-select switching
  servers. Filters: period (5 min / 15 min / 1 h / whole session / from–to), application, route, errors only,
  domain or IP search; pause and clear. Each connection writes a report `unbihex-report-*.jsonl` (JSON Lines: a
  header with the client and engine versions, platform, OS, mode, routing and template, then one event per line;
  keys, UUIDs and passwords masked as in the saved log); "Сохранить отчёт сейчас" saves one with the current
  filters. The folder is your own (Android: the system folder picker; desktop: a dialog) or the app's (`reports`);
  the last N reports are kept (10, from 1 to 100), and only our own old files are deleted. "Отчёты…" opens a saved
  report in the same viewer and shares it (Android) or saves a copy (desktop). The owning application is found on
  Android (10+: `getConnectionOwnerUid`, older: `/proc/net`), Windows (the TCP/UDP tables by local port) and Linux
  (`/proc`; other users' processes need root); macOS and iOS show "—". With the mode off nothing is collected
  (engine events: SPEC §7, item 8).
- Start at Windows login: a plain one through the user's `Run` entry; one with administrator rights (TUN needs them)
  through a Task Scheduler task at this user's logon, with no password and no UAC prompt. Only Unbihex running as
  administrator can switch that task on or off (the app offers a restart); the uninstaller removes it too.
- Safe rollback: changes to routes, DNS and the system proxy are written to a journal first
  (`routes-journal.json`, `proxy-journal.json` in the data folder). If the program crashes,
  everything is restored on the next start.

### What the engine supports

Works:

- **VLESS** with TLS or REALITY, including XTLS Vision (`flow=xtls-rprx-vision`); the TCP and XHTTP transports
  (packet-up, stream-up and stream-one over HTTP/2; packet-up also over HTTP/1.1), WebSocket and HTTPUpgrade (without
  Vision and REALITY, as in Xray), gRPC. UDP goes through one Mux.Cool connection per server with a session per app
  socket (PR #53, pshakhmin; in the XUDP format with Vision); the "UDP через одно
  соединение Mux.Cool" setting on the Connection tab, when off, gives every address its own connection. A server
  without Mux.Cool gets plain VLESS UDP.
- **VMess** (AEAD, as Xray's client) with or without TLS, TCP and UDP; the TCP, WebSocket, HTTPUpgrade
  and gRPC transports; the auto, aes-128-gcm and chacha20-poly1305 ciphers (`none` and `zero` act as `auto`, as in Xray 26.x).
- **Trojan** with TLS or REALITY, TCP and UDP; the TCP, WebSocket, HTTPUpgrade and gRPC transports.
- gRPC is Xray's "gun" transport (`type=grpc`, `serviceName`, `authority`, `mode=multi`) over TLS, REALITY or TCP;
  links and `grpcSettings` / sing-box's `grpc` transport from JSON subscriptions.
- WebSocket and HTTPUpgrade send the request headers from the subscription (`headers`, such as a User-Agent), as Xray.
- **TrustTunnel** over HTTP/2, TCP and UDP; `tt://` links and endpoint JSON profiles.
- **NaiveProxy** over HTTP/2 with padding and Chrome's fingerprint; TCP only (the protocol has no UDP); `naive+https://`
  links and sing-box JSON subscriptions. `naive+quic://` (HTTP/3) is not supported yet.
- **Shadowsocks** with the AEAD ciphers aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305.
- **SOCKS5**.
- **Hysteria2**: TCP/UDP over QUIC/TLS, including Salamander, share links and Xray/sing-box JSON subscriptions.
  Certificate verification is mandatory. Quinn does not mimic a browser QUIC fingerprint; hopping, ECH, Brutal and insecure TLS are unsupported
  (bandwidth in a link is skipped). The "TCP" ping of a Hysteria2 server goes through the protocol itself: the server listens on UDP.
  See [HYSTERIA2.md](../unbihex-engine/HYSTERIA2.md) for scope and verification.

Not supported yet — such servers are listed, but greyed out:

- the Hysteria 1, TUIC and WireGuard protocols;
- for VLESS: XHTTP over HTTP/3 and `flow` kinds other than Vision;
- for Shadowsocks: Shadowsocks 2022 and plugins.

The engine refuses VLESS without TLS or REALITY on purpose: the UUID and traffic would go in the clear.

A greyed-out server shows the reason next to it. When the engine gains a protocol,
it is enough to remove the matching check in `crates/client-core/src/links.rs`.

## Layout

```
unbihex-client/
├─ crates/client-core/        client logic (no UI): subscriptions, servers, engine config,
│                             ping, engine start, system proxy and TUN routes
│   └─ src/platform/          windows.rs (netsh, route, registry), linux.rs, macos.rs
├─ crates/unbihex-ffi/        the engine's C ABI (SPEC §13.2) for the iOS extension: libunbihex.a + include/unbihex.h
├─ plugins/tauri-plugin-unbihex-vpn/
│   ├─ android/               VpnService (Kotlin): brings up the TUN and hands its fd to the engine
│   └─ ios/                   NETunnelProviderManager (Swift): starts the Packet Tunnel
├─ app/
│   ├─ ui/                    the UI (index.html, styles.css, app.js)
│   └─ src-tauri/             the Tauri app: commands, tray, log
│       └─ resources/wintun.dll   the Windows TUN driver (wintun 0.14.1, amd64)
└─ ios/PacketTunnel/          Network Extension sources for iOS
```

The engine must sit next to it: `unbihex-client` and `unbihex-engine` are sibling folders, as in this repository.

## Builds

Downloads are in the [GitHub releases](https://github.com/crystalmasta/unbihex/releases/latest).
Local builds go to the `dist/` folder (it is not in the repository):

- `dist/Unbihex-0.2.16-setup.exe` — installer for Windows 10/11 x64 (NSIS, `installer/build.sh`).
- `dist/Unbihex-windows/Unbihex.exe` — portable version; `wintun.dll` must sit next to it.
  An MSVC build with a static CRT: no Visual C++ Redistributable needed, WebView2Loader is built into the exe.
- `dist/macos-arm64/Unbihex-<version>-macos-arm64.zip` — an unofficial build for macOS on Apple Silicon
  (`installer/build-macos.sh`, on a Mac only).
- `dist/android/Unbihex-android-arm64.apk` — Android 7+ (arm64, almost all phones).
  Signed with the author's key `dist/android/unbihex.jks` (alias `unbihex`); the key and its password are not in the
  repository. To publish your own build, make your own key: APK updates must be signed with the same key as the
  first install.

The Windows build has been tested on a live system (system proxy and TUN); the Android build has not been tested on a
device yet.

## Console client (Linux)

`unbihex-cli` is the client without a window, for servers and machines without a desktop. Same data and engine as
the app (`crates/client-core`): subscriptions, servers, ping, the connection.

```text
unbihex-cli add <subscription URL or vless://…>       add
unbihex-cli list | ping | select <number>             servers
unbihex-cli connect [--mode proxy|tun|system] [--routing global|bypass-ru|only-listed|blocked-only]
```

`connect` runs until Ctrl-C or SIGTERM. The `proxy` mode (the default) opens local SOCKS5 and HTTP ports, `tun`
captures all traffic of the machine (needs root, `ip` and `resolvectl`), `system` is the proxy plus GNOME's settings.
Data lives in `~/.config/unbihex-cli` (or `--dir`, `$UNBIHEX_DIR`). There are no auto-select flags: the console
client takes it from `settings` in `state.json` (`auto_select`, `auto_template`, `auto_threshold_ms`, see "Where data
is stored").

The console client comes in two builds with the same commands:
- `unbihex-cli-<version>-linux-<arch>` — no menu, smaller: routers, NAS, Docker, scripts;
- `unbihex-cli-tui-<version>-linux-<arch>` — the same plus the full-screen menu: servers and hands-on console use.
The binary in both archives is called `unbihex-cli`. From source the menu is built with `--features tui`.

**Full-screen menu** (the `unbihex-cli-tui` build). `unbihex-cli` without a command in a terminal (or `unbihex-cli tui`) opens a btop-like menu:
servers with their ping, the connection state, download and upload speed graphs, traffic through the VPN and direct,
the log. Keys: `↑↓` pick a server, `Enter` connects (or switches on the fly) and disconnects, `p` ping, `u` update
subscriptions, `a` add a link or subscription (pasting works), `m` mode (proxy → TUN → system proxy), `r` routing,
`d` disconnect, `q` quit. The engine runs inside the menu, so quitting disconnects. For TUN start the menu with
`sudo`; over SSH it first warns that the session may drop. The menu's labels are in Russian.

### A NAS (QNAP, Synology) or a home server

The Linux binaries are static: they run on x86_64, ARM64 and ARMv7 NAS devices, over SSH as well as in Docker
(QNAP Container Station, Synology Container Manager). To share the NAS's proxy with devices in the network:
`unbihex-cli connect --lan`. The login and password for the devices are printed on connecting.

Docker: put [`docker/Dockerfile`](docker/Dockerfile) next to the binary for the NAS's processor (renamed to
`unbihex-cli`) and run:

```text
docker build -t unbihex-cli .
docker run --rm -v /share/Container/unbihex:/data unbihex-cli add 'https://your-subscription'
docker run -d --name unbihex --restart unless-stopped -v /share/Container/unbihex:/data -p 10808:10808 -p 10809:10809 unbihex-cli
docker logs unbihex
```

UDP over SOCKS (UDP ASSOCIATE) opens a socket on a random port that `-p` does not publish. If clients need UDP
(QUIC, games, calls), run the container with `--network host` instead of `-p 10808:10808 -p 10809:10809`.

Your own engine config instead of a subscription: `docker run … unbihex-cli run -c /data/config.json`. TUN mode in
a container needs `--network host --cap-add NET_ADMIN --device /dev/net/tun`.

### A router or a server: a clean tunnel

`connect --mode tun --no-routes` brings up `unbihex0` and changes nothing else: routes, `ip rule` and DNS stay
yours. More options: `--tun-name`, `--interface <name>` (the interface the engine's own connections are bound to),
`--mark <n>` (`SO_MARK` on them, for `ip rule fwmark`). The options are saved, `--routes` brings back the usual
mode, and `unbihex-cli settings` shows them.

A router example: LAN traffic goes into the tunnel, the router itself works as before.

```text
sudo unbihex-cli connect --mode tun --no-routes --mark 255
ip route add default dev unbihex0 table 100
ip rule add iif br-lan lookup 100        # or "not fwmark 255 lookup 100": everything but the engine
sysctl -w net.ipv4.ip_forward=1
```

For domain rules to work, send DNS into the tunnel: `server=10.199.233.2` in dnsmasq.

`unbihex-cli run -c config.json` runs an engine config as it is (the format is in `unbihex-engine/SPEC.en.md`, §5),
without subscriptions and the data folder. This mode never touches routes or DNS; SIGHUP reloads the file, and
`check -c` validates a config.

Building for Linux from Windows: `cargo zigbuild --release -p unbihex-cli --target x86_64-unknown-linux-musl`
(needs [zig](https://ziglang.org) and `cargo install cargo-zigbuild`); on Linux itself, `cargo build --release -p unbihex-cli`.
32-bit MIPS (MT7621 routers such as the Keenetic Ultra II) is a tier 3 target and needs nightly with the std sources:
`cargo +nightly zigbuild --release -p unbihex-cli --target mipsel-unknown-linux-musl -Zbuild-std=std,panic_abort`
(`rustup toolchain install nightly --component rust-src`).

## Building for macOS (Apple Silicon)

An unofficial build: releases have no macOS files (issue #3).
You need an Apple Silicon Mac, Xcode with command-line tools, Rust with the
`aarch64-apple-darwin` target, Node.js and npm. From the repository root:

```sh
rustup target add aarch64-apple-darwin
unbihex-client/installer/build-macos.sh
```

The script temporarily installs Tauri CLI 2.11.4, builds for macOS 11.0 and checks the architecture,
minimum system version and signature. Output is in `unbihex-client/dist/macos-arm64/`:
`Unbihex-<version>-macos-arm64.zip`, `SHA256SUMS.txt`, `BUILD.md`, `LICENSE` and `LICENSE.ru.md`.
Move the output directory before rebuilding if it already exists. `BUILD.md` records the source version,
commit and tool versions; bit-for-bit reproducibility is not guaranteed.

The ad-hoc signature is not a Developer ID signature, Apple has not notarized the app, and Gatekeeper will
not open it with a double click. On macOS 15 and later a right click → "Open" no longer helps: try to open
the app, then use System Settings → Privacy & Security → "Open Anyway". Or remove the quarantine in Terminal:
`xattr -dr com.apple.quarantine /Applications/Unbihex.app`. TUN mode needs root and the app does not get it
by itself (it asks to be started with `sudo`), so a normal start works in system proxy mode. Intel, older
macOS versions and VPN functionality are not tested by this procedure. The `macOS ARM64 build` workflow runs
manually (Actions → macOS ARM64 build → Run workflow) and on `v*` tags; its output is a workflow artifact,
and no release is published automatically.

## Building on Windows

The build works on Cargo 1.99.1 and on 1.100: `tauri-build` 2.7.6 or newer is required (it finds the target directory
itself with the new `target`/`build-dir` layout). The Rust version is not pinned by a `rust-toolchain.toml`. For
`cargo run`, a debug build copies `wintun.dll` next to the exe at start when it is not there.

1. Install Rust (https://rustup.rs) with the MSVC toolchain and "Build Tools for Visual Studio" (C++).
   WebView2 already ships with Windows 10/11.
2. Quick start without an installer:
   ```
   cd unbihex-client
   cargo run --release -p unbihex-client
   ```
   `wintun.dll` is copied next to the exe automatically (`target\release\`).
3. Installer (NSIS 3, `winget install NSIS.NSIS`), from Git Bash:
   ```
   RUSTFLAGS="-C target-feature=+crt-static" cargo build --release -p unbihex-client --target x86_64-pc-windows-msvc
   MAKENSIS="/c/Program Files (x86)/NSIS/makensis.exe" sh installer/build.sh
   ```
   Output: `installer\Unbihex-0.2.16-setup.exe`.

TUN mode needs administrator rights; the app has a "Restart as administrator" button. A known Windows limitation:
the system may query the DNS of other adapters in parallel (Smart Multi-Homed Name Resolution), so for full
protection against DNS leaks use TUN rather than the system proxy.

Windows does not let Microsoft Store apps (WhatsApp, Mail, Xbox and others) reach a proxy on `127.0.0.1`. The
"System proxy" mode has an "Allow them the proxy" button (needs administrator rights); "Undo" removes only what
Unbihex added. TUN mode does not need it.

When AdGuard (not its VPN), an antivirus or browser DoH handles DNS, apps connect to real IPs. The engine then
takes the site name from TLS (SNI) or HTTP (`Host`), so domain rules keep working.

Checks:
```
cargo test --workspace
cargo clippy --workspace --all-targets
```

## Building for Android

You need Android Studio (SDK + NDK), Java 17 and the Rust targets:
```
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
cargo install tauri-cli --version "^2" --locked
cd app\src-tauri
cargo tauri android init
cargo tauri android dev          # on a connected phone or an emulator
cargo tauri android build --apk  # the APK
```
`ANDROID_HOME` and `NDK_HOME` must point to the SDK and the NDK.
Android SDK Platform 36 (tauri-android needs compileSdk ≥ 36) and NDK r27 are required.
To sign a release APK: `zipalign -p 4 in.apk out.apk && apksigner sign --ks <key>.jks out.apk`.

Pitfalls on Windows:
- The project path must be Latin-only: the NDK linker (`clang.cmd`) breaks on Cyrillic paths. `subst` does not help,
  since tauri-cli resolves it to the real path. The simplest fix is to clone the repository into a Latin-only folder,
  for example `C:\src\unbihex`, and build from there.
- Without Windows "Developer Mode" a symlink to the `.so` cannot be created, and `cargo tauri android build` fails
  after the Rust build. Then copy `target\aarch64-linux-android\release\libunbihex_client_lib.so`
  to `app\src-tauri\gen\android\app\src\main\jniLibs\arm64-v8a\` and run Gradle directly:
  `gradlew :app:assembleArm64Release -x rustBuildArm64Release`.

The plugin adds the `VpnService` with the `BIND_VPN_SERVICE` permission to the manifest itself.
The engine runs inside the app; the app itself is excluded from the VPN (`addDisallowedApplication`),
so its connections do not loop back.

## Building for iOS

Signing and installing on a device need a Mac, Xcode and a paid Apple Developer account (the Network
Extension entitlement is not available to free accounts). Without an account, CI checks the build.

**CI build.** The `iOS build` workflow (`.github/workflows/ios.yml`) runs manually (Actions → iOS build →
Run workflow) and on `v*` tags. It generates the Xcode project, adds the `PacketTunnel` extension, archives
**without signing** and uploads the `Unbihex-ios-unsigned` artifact: `Unbihex-<version>-ios-unsigned.ipa`
(`Payload/Unbihex.app` with `PlugIns/PacketTunnel.appex`) and `SHA256SUMS.txt`. This .ipa proves that the app
and the extension compile and link; it cannot be installed on an iPhone. No secrets are needed.

**The same steps on a Mac** (from `unbihex-client/`):
```
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
cargo install tauri-cli --version 2.11.4 --locked   # the same version as in CI
brew install xcodegen
cd app/src-tauri && cargo tauri ios init && cd ../..
sh ios/PacketTunnel/build-ffi.sh          # libunbihex-{ios,sim}.a + unbihex.h (`ios`: device only)
ruby ios/add-packet-tunnel.rb             # the PacketTunnel target, project regenerated by xcodegen
```
`ios/add-packet-tunnel.rb` replaces the manual Xcode setup: it adds the `PacketTunnel` app extension target
to `gen/apple/project.yml` (Bundle ID `<app id>.tunnel`, by default `com.unbihex.client.tunnel`;
`PacketTunnelProvider.swift`, `Info.plist`, `PacketTunnel.entitlements` and the bridging header from
`ios/PacketTunnel/`, `libunbihex-ios.a` / `libunbihex-sim.a`), embeds it into the app, gives the app the Packet
Tunnel capability and `SystemConfiguration.framework`, and regenerates the `.xcodeproj`. Run it after every
`cargo tauri ios init`; running it again is safe. Then use `cargo tauri ios dev` / `cargo tauri ios build` or
build from Xcode. CI runs the script with `--prebuilt-rust`: the "Build Rust Code" phase
(`tauri ios xcode-script`) only works under `cargo tauri ios build/dev`, so CI builds `libapp.a` itself
(`cargo build --release -p unbihex-client --lib --target aarch64-apple-ios`) and puts it into
`gen/apple/Externals/arm64/release/`. `gen/apple` is not committed.

`libc` is pinned to 0.2.189 in `Cargo.lock`: with libc ≥ 0.2.190 `netdev` does not build for iOS (no
`in6_ifreq`, shellrow/netdev#192). Do not update libc until netdev fixes it.

**Adding signing** once there is an account:
1. Register the App IDs `com.unbihex.client` and `com.unbihex.client.tunnel` with the Network Extensions
   capability, create an Apple Distribution certificate and two (App Store) profiles for these IDs.
2. Add repository secrets: `IOS_CERT_P12_BASE64`, `IOS_CERT_PASSWORD`, `IOS_PROFILE_APP_BASE64`,
   `IOS_PROFILE_TUNNEL_BASE64`, `APPLE_TEAM_ID` and an App Store Connect API key: `ASC_KEY_ID`,
   `ASC_ISSUER_ID`, `ASC_KEY_P8_BASE64`.
3. In `ios.yml`, uncomment the "Signing and TestFlight" block: it imports the certificate and profiles into a
   temporary keychain, exports the archive and uploads it to TestFlight. In the archive step, replace
   `CODE_SIGNING_ALLOWED=NO …` with `DEVELOPMENT_TEAM="$APPLE_TEAM_ID" CODE_SIGN_STYLE=Manual` and name the
   profiles (`PROVISIONING_PROFILE_SPECIFIER` per target). The team can also go into
   `bundle.iOS.developmentTeam` in `tauri.conf.json`: the script copies it to the `PacketTunnel` target.

The app passes a ready engine JSON config to the extension; the extension starts the engine with
`unbihex_start(config, utun_fd, NULL, NULL)`. The Network Extension memory limit is about 50 MB.

## Developer mode: the "Расширенные" tab

The tab is visible only in developer mode (seven taps on the version in "Общие"); its values apply while the mode is
on, and with it off the defaults are in force (the saved values are kept). Every field has a range, an ⓘ hint and a
"По умолчанию" button; "Сбросить «Расширенные»" returns the whole section (after a confirmation, in the form: then
"Сохранить"). Saving goes the same way as the main settings: with the VPN on, what can change live does (auto-select,
the detector, database updates, the patch), otherwise the connection restarts (limits, fake IP, tunnel, interface).

- Engine limits: TCP and UDP idle time, the handshake timeout, the connection limit, the socket buffer (SPEC §5).
- Tunnel: the fake IP range, the interface name, "all traffic into the tunnel", the interface and mark of the engine's
  own connections; the MTU and DNS servers are shown here and changed on their own tabs.
- Auto-select: the check interval and timeout, the time on a server (`MIN_DWELL`, 60 s) and the delay share to switch
  (`SWITCH_RATIO`, 70 %), the balancer's `min_dwell_secs` and `switch_ratio_percent` (SPEC §11.16). The latency
  threshold stays on the "Автовыбор" tab.
- "Server does not answer": the window (30 s), the number of failures (10), the pause between notices (5 min).
- Rule databases: how often to update (7 days); the database addresses are shown here and changed on "Маршрутизация".
- Engine config overrides (JSON): an RFC 7396 patch (objects merge, `null` removes a key, arrays are replaced as a
  whole) laid over the config the client builds before every start. The config and the result pass the engine's checks;
  an error is shown and nothing is saved. "Показать итоговый конфиг" is read-only, with secrets masked (uuid,
  passwords, `pbk`, `sid`, keys, logins). A patch can weaken protection (`route.final: "direct"` sends traffic around
  the server) and does not apply outside developer mode. The client's own mechanisms outside the engine config are not
  switched off by a patch: the routes around the server and the system DNS in TUN mode are set by the client, which
  takes the server addresses to bypass from the final config. The client has no separate Kill Switch.

## Server chains

Server B can be opened through server A: the connection to B runs inside the connection to A (engine SPEC §11.19).
Your provider sees only A, and B sees A's address instead of yours. The server's "⋯" menu gets a "Through server"
field (UI stage C2); in `client-core` this is `Client::set_server_via(id, Option<Uuid>)`. The "Chains" screen (after "Servers") shows
a "Create chain" form (three dropdowns: first, middle and last server; `max_chain` is raised automatically) with the delay of each chosen step and a "Ping options" button (through the servers already chosen, commands `ping_chain` and `ping_chain_candidates`, `via` is not changed), and the list of your chains with "Connect" and "Delete" buttons.
The form has a server pool ("All servers" or an auto-select template), a name search, a "Sort by ping" switch (off by default; the options follow the last "Ping options" of the step, unmeasured last), a "Ping all steps" button and "Pick automatically": it measures the pool directly and picks a random one of the 5 fastest working servers per step, each next step through the ones already picked (length from `max_chain`). It only fills the form; the chain is made by "Create" alone. A batch of ping_chain_candidates is limited to 25 s in total.

- Length: `settings.max_chain` is 1 (chains off), 2 (default: A → B) or 3 (A2 → A → B). The engine itself is always
  limited to three servers.
- Safety: a chain is never replaced by a direct connection. When A is removed from the subscription, the chain has a
  cycle, is longer than `max_chain`, or an intermediate server is unsupported, server B is marked unavailable
  ("intermediate server was removed or is unavailable", "cycle in the chain", "chain longer than N", "chains are
  off") and does not start. Such a server stays out of the auto-select group.
- ClientHello fragmentation applies to the first server of the chain only (it alone opens a socket). The engine adds
  TUN bypass routes for the first server only; the client adds none for B.
- Auto-select and templates work on the final servers B; A is not a balancer member, and an A shared by several Bs is
  written to the config once (`via-<id>`).
- A delay test of a chained server is always the real one (GET/HEAD through the chain): TCP and ICMP straight to B
  would measure the wrong path and bypass the chain, so for such servers they are replaced by GET. The error names
  the hop: "first server (name) is unavailable: …", the same in a connection error.
- Reading the certificate behind a chain ("Trust the certificate…") is disabled: the probe would open a direct
  connection to B around the chain. Such a server's fingerprint can be entered by hand.
- Import: in an Xray config `streamSettings.sockopt.dialerProxy` (and the older `proxySettings.tag`) naming another
  proxy outbound becomes a chain: that outbound is imported as a server too and the main one gets `via`. sing-box
  `detour` works the same way. A `freedom` with `fragment` still gives fragmentation. A tag that is not among the
  servers never becomes "direct": the server is marked unavailable. Share links have no chain standard and are unchanged.

## Where data is stored

`state.json` (subscriptions, servers, settings) in the app data folder:
Windows — `%APPDATA%\com.unbihex.client`, Android/iOS — the app's internal folder.
Server links contain access keys: do not publish this file.

What it holds (fields an older file lacks get their defaults):

- `subscriptions`, `servers`: subscriptions and servers. Besides its link a server has `fingerprint` (its own TLS
  fingerprint, `null`: from the settings or the link) and `auto_excluded` (left out of auto-select's "All servers");
  a server keeps its id across subscription updates, so these fields and the templates survive them. `trusted_sha256` is
  the server's trusted certificate (hex SHA-256 of the leaf, `null`: none; the pin is dropped when the server's host or port
  changes). A subscription's `trust_certs` means trust in its servers' certificates is on. `via` is the id of the server
  this one is opened through (a chain, see "Server chains"; `null`: directly): like `fingerprint` it is the user's value
  and survives subscription updates; importing Xray/sing-box JSON sets it from `dialerProxy`/`detour`. The snapshot for
  the interface adds `via_name` and `chain_error` to a server (never written to the file).
- **Trusting a server certificate.** When a TLS (not REALITY) server's certificate is for another name or self-signed
  ("TLS error", "certificate is not for this address"), the server's "⋯" menu offers "Trust the certificate…": the client reads
  the certificate, shows its SHA-256 fingerprint and, once confirmed, accepts only that certificate for the server (no chain
  or name check). A changed certificate is an error ("server certificate changed"); the pin is removed only by "Reset trusted
  certificate". The "Trust server certificates" switch on a subscription card does the same for all eligible servers and
  pins new ones on updates; turning it off removes the pins of its servers. The "Trust all" button on the Servers screen pins, once, the certificates of every server that can still be trusted (subscription switches are unchanged, new servers are not pinned). A change applies from the next connection.
  Servers with `allowInsecure`, `pcs` in the link or REALITY are not eligible.
- `auto_templates`: auto-select templates, `[{"id", "name", "servers": [server id, …]}]`. The old `auto_marked`
  marks and the `auto_group: "marked"` mode become the template "Отмеченные" the first time the file is opened.
- `settings`: the settings. New in 0.2.9–0.2.10:
  - `auto_select`: `off` / `fallback` / `least_ping`; `auto_template`: the active template's id, `null` for "All
    servers"; `auto_threshold_ms`: the latency threshold (500, `0` turns it off), passed to the engine's balancer as
    `latency_threshold_ms` (SPEC §11.16);
  - `tls_fingerprint`: one fingerprint for all servers, empty for the link's own;
  - `dns_upstream`: the remote DNS, `dns_direct`: the home DNS (empty: none), in the forms listed under "The engine's DNS"
    above;
  - `mux`: UDP through one Mux.Cool connection;
  - `android_apps_mode`: `all` / `only` / `except`, `android_apps`: package names;
  - (0.2.11) `fragment_preset`: ClientHello fragmentation for every TLS/REALITY server: `off` (the default) /
    `light` / `medium` / `aggressive` / `custom`; `custom` takes `fragment_length`, `fragment_interval` ("from-to"
    ranges) and `fragment_sni` (the cut inside the server name); a subscription's own fragmentation (`fm`) wins. The
    old `fragment: true` becomes `custom` when the file is read (engine SPEC §11.6);
  - `check_updates`: check for updates automatically (on by default, at most once a day);
  - `whitelist_mode`: operator whitelists, `auto` (the default, by direct checks around the VPN) / `on` / `off`;
    `whitelist_template` and `whitelist_routing`: the auto-select template and routing for that time (`null` keeps
    them; both `null`: only the indicator on the power button); `whitelist_allowed` / `whitelist_blocked`: the hosts to
    check (empty: the defaults). Next to it, `whitelist` holds whether the mode is on and what it replaced (given back
    on leaving unless you changed it yourself). Details: SPEC §13.4.
  - `max_chain`: the longest chain of servers: 1 (off), 2 (default) or 3;
  - `probe_url`: the connectivity-check address (default `https://www.gstatic.com/generate_204`),
    `probe_url_fallback`: the fallback (empty: none);
  - `advanced`: the values of the "Расширенные" tab (`tcp_idle_secs`, `udp_idle_secs`, `handshake_timeout_secs`,
    `max_connections`, `socket_buffer`, `fakeip_range`, `probe_interval_secs`, `probe_timeout_secs`, `min_dwell_secs`,
    `switch_ratio_percent`, `health_window_secs`, `health_failures`, `health_notice_mins`, `geo_update_days`) and
    `config_patch`, a JSON patch of the engine config; all of this applies only while developer mode is on;
  - `dev_mode`: developer mode; `report_dir`: the folder for connection reports (a path or an Android `content://`
    tree; empty: `reports` in the data folder); `report_keep`: how many reports to keep (10, 1–100).

Next to it, `update.json` keeps the time and result of the last update check (the latest release of
`crystalmasta/unbihex` on GitHub; pre-releases are never offered). The file is downloaded only with the "Обновить"
button (Windows x64, Android), only over HTTPS from `github.com/crystalmasta/unbihex/releases/download/`, and is
checked against `SHA256SUMS.txt` of the same release before it is run; on a mismatch nothing is installed. On
Windows x64 the client keeps the verified file (the setup program or the portable archive, depending on how this copy
was installed) in the data folder, disconnects the VPN and exits; a helper (PowerShell, no data pasted into the
command) checks the SHA-256 once more, installs the update (the setup runs silently and asks for administrator
rights) and starts Unbihex again. The reason of a failure is shown once at the next start (`update-error.txt`).
The setup never runs from the data folder: an elevated system PowerShell copies it into a new folder only Administrators and SYSTEM can write to, checks the SHA-256 of the copy again and runs it from there; declining UAC changes nothing.
macOS and Linux get the release link, `unbihex-cli` has the `check-update` command.

The data folder is locked by the `client.lock` file while the client runs (desktop: the app and `unbihex-cli`): a
second process with the same folder does not start, so it cannot roll back the network settings of a live session.
A subscription shows its term: "Active" with the end date, "Expires today", "Expired", "Unlimited subscription"
(`expire=0`) or "No end date reported".

## Author and license

© 2026 Crystalmasta — https://github.com/crystalmasta.
License — Business Source License 1.1, see the `LICENSE` file: free for individuals and organizations without revenue; each version becomes MPL-2.0 four years after its release.
