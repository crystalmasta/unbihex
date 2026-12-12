# Unbihex Engine — спецификация

**Русский** · [English](SPEC.en.md) · [中文](SPEC.zh.md)

Ядро 0.1.14, крейт `unbihex-engine`, Rust edition 2024 (stable, ≥ 1.88).
Документ описывает **поведение и интерфейсы** ядра. Форматы на проводе взяты из публичных спецификаций, ссылки даны в
разделах. Перед изменением поведения ядра правится этот документ и его английская версия.

---

## 1. Назначение

Unbihex — клиентское прокси-ядро. Оно принимает трафик (TUN со всем трафиком устройства, локальные SOCKS5/HTTP-порты),
маршрутизирует соединения по правилам и отправляет их напрямую, блокирует или передаёт через прокси-сервер.

Протоколы: VLESS (TLS, REALITY, XTLS Vision, XHTTP, WebSocket, HTTPUpgrade, gRPC; UDP через XUDP и Mux.Cool),
VMess и Trojan (TCP, TLS, WebSocket, HTTPUpgrade, gRPC; у Trojan ещё REALITY), Hysteria 2 (QUIC, Salamander),
TrustTunnel и NaiveProxy (HTTP/2), Shadowsocks AEAD, SOCKS5; балансировщик над группой outbound-ов (§11.16).
TLS и REALITY отправляют ClientHello как у Chrome или другого выбранного браузера (§11.2). Правила понимают домены, адреса, порты, базы geosite/geoip и
rule-set-ы sing-box. Маршрутизацию и outbound-ы можно сменить на лету, не разрывая открытые соединения.

Где работает (хосты ядра — §13):

| Платформа | Кто запускает ядро | Кто настраивает маршруты и DNS |
|---|---|---|
| Windows 10+ | приложение `unbihex-client` (Tauri) или `unbihex-cli`; режим TUN — от администратора, рядом `wintun.dll` | клиент (§12) |
| Linux | `unbihex-cli` (root / CAP_NET_ADMIN для TUN) | клиент (§12) или администратор (`--no-routes`) |
| macOS | `unbihex-cli` (root для TUN) | клиент (§12) |
| Android 7+ | приложение `unbihex-client`: ядро внутри процесса, TUN — из `VpnService` | `VpnService.Builder` |
| iOS 15+ | статическая библиотека (`unbihex-ffi`, C ABI) в `NEPacketTunnelProvider` | `NEPacketTunnelNetworkSettings` |

---

## 2. Устройство крейта

```
unbihex-engine/
├─ Cargo.toml        # features: server (тестовый сервер, §16), test-util (помощники для тестов)
├─ SPEC.md, SPEC.en.md, HYSTERIA2.md, README*.md, LICENSE
├─ vendor/
│  ├─ rustls/        # rustls 0.23.46 + хук переписывания ClientHello (UNBIHEX-PATCH.md)
│  ├─ ipstack/       # ipstack 1.0.1 + 5 правок TCP-стека (UNBIHEX-PATCH.md)
│  └─ h2/            # h2 0.4.20 + пустые DATA-кадры для TrustTunnel (UNBIHEX-PATCH.md)
├─ src/
│  ├─ lib.rs         # Instance, PlatformHooks (§4)
│  ├─ address.rs     # Address, TargetAddr, адреса в формате SOCKS5
│  ├─ session.rs     # Session, Network
│  ├─ config.rs      # конфиг (§5) и проверки
│  ├─ link.rs        # share-ссылки vless://, vmess://, trojan://, ss://, hy2://, tt://, naive+https:// (§5.4)
│  ├─ link/          # vmess, trojan, tt, naive, finalmask (fm → фрагментация, §11.6)
│  ├─ mux.rs         # кадры Mux.Cool: общие для клиента (outbound/mux.rs) и сервера (§16)
│  ├─ router.rs      # правила (§6)
│  ├─ rules/         # geosite/geoip (geodata.rs), .srs (srs.rs), succinct-trie, наборы IP (§6.2)
│  ├─ dispatcher.rs  # выбор outbound, проверки адресов, горячая замена таблицы (§7)
│  ├─ relay.rs       # двунаправленное копирование (§7)
│  ├─ stats.rs       # счётчики трафика: через прокси и напрямую
│  ├─ sniff.rs       # имя из TLS SNI / HTTP Host (§10.3)
│  ├─ net/socket.rs  # SocketFactory (§9)
│  ├─ dns/           # fake-IP (§8.1), DNS-сервер TUN (§8.2), клиент к upstream, DoT/DoH и резолверы (§8.3)
│  ├─ inbound/       # socks, http, mixed, tun (§10); vless, reality, reality_shape, mux — только feature server (§16)
│  └─ outbound/      # vless, trojan, vmess, ws, grpc, tls, tls_stream, fingerprint, pq, reality, vision, xudp, mux,
│                    # xhttp/, fragment, hysteria2/, shadowsocks, trusttunnel, naive, socks, direct, block, balancer (§11)
└─ tests/            # integration.rs, xray_interop.rs, singbox_interop.rs, hysteria2_interop.rs (§15)
```

Клиент (`../unbihex-client`) и тестовый сервер (`../test_server`) подключают ядро по относительному пути и несут тот же
`[patch.crates-io]` для `vendor/rustls` и `vendor/ipstack`.

### 2.1 Зависимости

- Асинхронность и данные: `tokio`, `tokio-util`, `async-trait`, `bytes`, `arc-swap`, `parking_lot`, `serde` + `serde_json`,
  `thiserror`, `tracing`, `uuid`, `url`, `percent-encoding`, `base64`, `hex`, `idna`, `ipnet`, `rand`, `lru`,
  `regex-lite`, `flate2`.
- Сеть: `socket2`, `netdev` (физический интерфейс и шлюз), `tun-rs`, `ipstack` (userspace TCP/IP, свой патч).
- DNS: `hickory-proto`.
- TLS: `rustls` 0.23 (свой патч) / `tokio-rustls` **с провайдером `ring`**, без `aws-lc-rs` (ему нужны cmake и nasm);
  `webpki-roots`; `ml-kem` + `x25519-dalek` (X25519MLKEM768), `hmac`, `sha2`.
- HTTP: `h2` (свой патч, TrustTunnel), `http` (XHTTP, TrustTunnel); WebSocket свой (§11.10), `sha1` для его ключа.
- QUIC (Hysteria 2): `quinn` (runtime-tokio, rustls-ring), `h3`, `h3-quinn`; Salamander — `blake2`.
- Шифрование Shadowsocks и VMess: `aes-gcm` (и его `aes`), `chacha20poly1305`, `hkdf`, `sha1`, `md-5`; VMess ещё
  `shake` (SHAKE128) и `crc32fast`.
- Платформа: `libc` (unix), `windows-sys` (Windows, `IP_UNICAST_IF`).

### 2.2 Правила кода

- `unsafe_code = "deny"`. Исключения с `#[allow(unsafe_code)]` и комментарием — только `net/socket.rs` (setsockopt на
  Windows) и `inbound/tun.rs` (приём fd от ОС).
- `clippy::unwrap_used = "deny"`, `expect_used = "warn"`: на данных из сети паник нет.
- Документация публичных элементов обязательна (`missing_docs = "warn"`).

---

## 3. Базовые типы

```rust
// address.rs
pub enum Address { Ip(std::net::IpAddr), Domain(String) }   // Domain — всегда ASCII lowercase (punycode)
pub struct TargetAddr { pub addr: Address, pub port: u16 }  // Display: "host:port", IPv6 в скобках

// session.rs
pub enum Network { Tcp, Udp }
pub struct Session {
    pub network: Network,
    pub source: Option<std::net::SocketAddr>,
    pub target: TargetAddr,          // после восстановления домена из fake-IP
    pub inbound_tag: String,
    pub sniffed: Option<String>,     // TUN: имя из SNI / Host соединения к настоящему IP (§10.3)
}
// Session::domain() — домен цели, иначе sniffed: его видят доменные условия правил.

// outbound/mod.rs
pub type BoxStream = Box<dyn AsyncStream>;                   // AsyncRead + AsyncWrite + Unpin + Send

#[async_trait::async_trait]
pub trait PacketStream: Send + Sync {                        // UDP-поток к ОДНОМУ адресу (session.target)
    async fn send(&self, payload: &[u8]) -> Result<()>;
    async fn recv(&self, buf: &mut [u8]) -> Result<usize>;
}

#[async_trait::async_trait]
pub trait Outbound: Send + Sync {
    fn tag(&self) -> &str;
    async fn connect_tcp(&self, sess: &Session) -> Result<BoxStream>;
    async fn connect_udp(&self, sess: &Session) -> Result<Box<dyn PacketStream>>;  // может вернуть Error::Unsupported
    fn server(&self) -> Option<&ServerEndpoint> { None }     // прокси-сервер: его адреса держатся вне TUN
    fn is_direct(&self) -> bool { false }
    fn is_block(&self) -> bool { false }
    async fn connect_tcp_resolved(&self, sess: &Session, ips: &[IpAddr]) -> Result<BoxStream>;   // по умолчанию connect_tcp
    async fn connect_udp_resolved(&self, sess: &Session, ips: &[IpAddr]) -> Result<Box<dyn PacketStream>>;
}
```

- Все outbound-ы получают `OutboundContext`: `SocketFactory` (§9), резолвер целей, резолвер имён серверов и пул fake-IP.
  Сетевые сокеты создаются **только** через `SocketFactory`.
- Inbound-ы ничего не знают о конкретных outbound-ах и передают соединения в `Dispatcher` (§7).

---

## 4. Жизненный цикл

```rust
pub struct PlatformHooks {
    pub tun_fd: Option<i32>,                 // mobile: fd от ОС; desktop: None (ядро создаёт устройство само)
    pub protect: Option<ProtectFn>,          // Android: VpnService.protect(fd)
    pub bind_interface: Option<InterfaceBinding>,  // desktop: физический интерфейс (§9)
    pub system_dns_bypasses_tun: bool,       // системный DNS процесса идёт мимо TUN (Android)
    pub bootstrap_dns: Vec<SocketAddr>,     // DNS физической сети до запуска VPN (mobile)
}
impl Instance {
    pub async fn start(config: Config, hooks: PlatformHooks) -> Result<Instance>;
    pub async fn reload(&self, config: Config) -> Result<()>;   // горячая перезагрузка
    pub fn tun_info(&self) -> Option<&TunInfo>;                 // имя, индекс, адреса, DNS, MTU интерфейса
    pub fn server_ips(&self) -> Vec<IpAddr>;                    // адреса прокси-серверов (маршруты мимо TUN, §12)
    pub fn counters(&self) -> Arc<stats::Counters>;             // proxy_up/down, direct_up/down
    pub async fn shutdown(self);                                // останавливает inbound-ы (http/mixed/socks закрывают и установленные туннели), ждёт задачи до 5 с
}
```

Порядок `start`:

1. Проверить конфиг (§5.2). Установить `limits.socket_buffer` для всего процесса.
2. Создать `SocketFactory`: привязка — `route.default_interface`, иначе `hooks.bind_interface`; `route.default_mark`.
3. Выбрать резолверы (§8.3). Имена прокси-серверов резолвятся **до** перехвата трафика: на десктопе системным
   резолвером, на мобильных — через `dns.upstream` (с `system_dns_bypasses_tun` — сначала системным, issue #14).
4. Собрать outbound-ы, маршрутизатор (geosite/geoip/rule-set загружаются в кеш), Dispatcher и DNS-сервер TUN.
5. Запустить inbound-ы. Любая ошибка — откат запущенного и ошибка из `start`.

**Горячая перезагрузка.** `reload` заново проверяет конфиг, строит outbound-ы и маршрутизатор и атомарно подменяет
таблицу Dispatcher-а (`arc-swap`). Открытые соединения остаются на прежних outbound-ах, новые сразу идут по новой
таблице. Inbound-ы, `dns`, `limits`, `route.default_interface` и `route.default_mark` так не меняются: если они
отличаются, `reload` возвращает ошибку и ничего не меняет. Имена серверов при reload резолвятся уже своим DNS-клиентом
(системный резолвер при поднятом TUN отвечает fake-IP). Загруженные geosite/geoip переиспользуются.

---

## 5. Конфигурация (JSON)

### 5.1 Пример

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

Поля outbound-ов описаны в §11, правил — в §6, DNS — в §8.

### 5.2 Правила проверки

- Нужен хотя бы один outbound. Теги inbound-ов и outbound-ов непустые и уникальны в своём списке; `outbound` правил и
  `route.final` ссылаются на существующие теги; `rule_set` правила — на тег из `route.rule_sets`; правило с `geosite`
  или `geoip` требует `route.geosite` / `route.geoip`.
- `route.final` не задан — берётся первый outbound.
- Неизвестные поля — ошибка (`deny_unknown_fields`), чтобы опечатки не проходили молча. JSON может начинаться с BOM.
- В TLS **нет** опции отключения проверки сертификата.
- SOCKS/HTTP/mixed-inbound без `users` разрешён только на loopback-адресе: иначе это открытый прокси.
- VLESS без TLS и REALITY запрещён без `allow_plaintext: true` (§11.1). Vision требует TLS или REALITY и не работает
  поверх XHTTP, WebSocket и HTTPUpgrade (REALITY у VLESS — тоже). `tls` и `reality` вместе — ошибка. Trojan требует
  TLS или REALITY (§11.12).
- Не больше одного tun-inbound-а; `ipv4` — /30 или короче; `mtu` ≥ 576. Mobile (`tun_fd`): `name`, `auto_route` и
  адреса игнорируются, ими управляет ОС; без tun-inbound-а `tun_fd` — ошибка.
- `route.default_interface` не пустой; `route.default_mark` не 0 и только на Linux.
- `dns.upstream` не пуст; элемент — `ip`, `ip:port`, `udp://ip[:port]`, `tcp://ip[:port]`, `tls://host[:port]` или
  `https://host[:port][/path]` (§8.3), иначе
  ошибка. `dns.bootstrap` — только серверы, заданные IP-адресом. `dns.direct` («домашний» DNS, §8.3) — в той же
  форме, может быть пуст.
- `limits.socket_buffer` — 0 (буферы подстраивает ядро ОС: на Linux явный размер отключает автонастройку, на пути
  50 мс с MTU 1500 автонастройка дала 64 MB/s против 55 и без провалов до 1 MB/s, которые бывали с 4 МиБ) или
  65 536…16 777 216 байт; это потолок `SO_RCVBUF`/`SO_SNDBUF`, ядро ОС ограничивает его `net.core.{r,w}mem_max`.
- Значения `limits` по умолчанию — как в примере.
- `detour` (§11.19) — тег другого outbound-а, через который идёт соединение к серверу этого. Есть у `vless`,
  `hysteria2`, `vmess`, `trojan`, `trusttunnel`, `naive`, `shadowsocks`, `socks` и `link`; у `balancer`, `direct` и
  `block` поля нет (`deny_unknown_fields`). Ошибка конфига: неизвестный тег (`outbound X: detour "Y" not found`),
  `direct` или `block` в роли цели, цикл (в том числе через балансировщик, в том числе outbound сам на себя), цепочка
  длиннее 3 серверов (`outbound X: chain longer than 3`). Целью может быть балансировщик.

### 5.3 Значения по умолчанию для `tun`

`name` = `unbihex0` (на macOS — `utunN`, выбирается ОС), `mtu` = 16 384 на Linux и 1500 на остальных платформах
(стек тратит время на каждый пакет: на Linux 16 КиБ дали ~4,5× пропускной способности 1500; wintun и utun с большим MTU
не проверялись), `ipv4` = `10.199.233.1/30`, `ipv6` нет, `auto_route` = true, `dns_hijack` = true, `sniff` = true.
Адрес DNS-сервера внутри TUN — **второй адрес подсети ipv4** (для `/30` это `10.199.233.2`). Клиент берёт `mtu` из
настройки «MTU туннеля» (1280–9000, на Linux — до 65 535; по умолчанию то же, что у ядра); на мобильных одно и то же
значение получают и `VpnService`, и ядро.

### 5.4 Share-ссылки (`type: "link"`)

Outbound `{"type": "link", "tag", "url", "allow_plaintext"?, "fragment"?, "mux"?, "fingerprint"?, "trusted_sha256"?}` разбирает ссылку при
сборке outbound-а; `allow_plaintext` и `fragment` переносятся в VLESS, `fragment` — ещё в Trojan, VMess с TLS и
TrustTunnel без `anti_dpi`. `fingerprint` (имя как у `fp`, §11.2; неизвестное — ошибка) заменяет отпечаток ссылки у
VLESS, VMess, Trojan (TLS и REALITY), TrustTunnel и NaiveProxy — так клиент задаёт отпечаток для всех серверов или одного. `trusted_sha256` (hex SHA-256 листьев, §11.2) добавляется к доверенным листьям TLS ссылки VLESS, VMess и Trojan (не REALITY) — так клиент закрепляет сертификат сервера. Разбор (`link.rs`), все параметры percent-decoded, host может быть
IPv6 в скобках:

- `vless://<uuid>@<host>:<port>?…#<name>`:
  - `security=tls|reality|none`; `sni` / `serverName`, `alpn`, `fp` / `fingerprint` (§11.2), `allowInsecure=1` /
    `insecure=1` (`true` тоже) — без проверки сертификата (`allow_insecure`, §11.2); `pcs` (Xray
    `pinnedPeerCertSha256`) — SHA-256 leaf-сертификатов через запятую, hex с необязательным `:`: сертификат принимается
    без проверки цепочки и имени (`trusted_sha256`, §11.2); значение не из SHA-256 hex — ошибка ссылки; для REALITY
    `pcs` не используется; для REALITY — `pbk` /
    `publicKey`, `sid` / `shortId`;
  - **имя для TLS без `sni`** — как в v2rayN / v2rayNG: host транспорта (`host` у `ws`/`httpupgrade`/`xhttp`, `Host`
    из `headers`, у gRPC — `authority`; первый из списка через запятую), иначе адрес сервера. Сам Xray берёт только
    адрес, поэтому сервер по IP с сертификатом на имя CDN проходит только так. У REALITY имя — только `sni`;
  - `type=tcp|raw` (или нет) либо `type=xhttp|splithttp` с `path`, `host`, `mode`, `extra` (JSON настроек Xray, §11.5),
    либо `type=ws|httpupgrade` с `path` и `host` (§11.10; `host` — первый из списка через запятую); Vision и REALITY
    поверх WebSocket — ошибка, как в Xray;
    либо `type=grpc` (или `gun`) с `serviceName` (если его нет — `path`), `authority`, `mode=multi|gun` (§11.18;
    TLS, REALITY или без шифрования; Vision поверх gRPC — ошибка, как в Xray);
  - `fm` / `finalmask` — `finalmask` Xray 26 (JSON) и старый `fragment=tlshello,<length>,<interval>` дают
    фрагментацию ClientHello (§11.6); то же у `vmess://` (в JSON v2rayN `fm` — объект или строка) и `trojan://`;
  - у `ws`/`httpupgrade` — свои параметры клиента для заголовков запроса (§11.10): `headers` — JSON-объект строк
    (клиент переносит в него `wsSettings.headers` / `httpupgradeSettings.headers` Xray и `transport.headers`
    sing-box), `ua` — один `User-Agent`, он главнее `User-Agent` из `headers`; `Host` из `headers` работает, когда
    нет `host`, и тоже даёт имя для TLS. Не JSON-объект, не строка в значении, CR/LF — ошибка;
  - `flow=xtls-rprx-vision` (`-udp443` тоже);
  - другие `type` (`h2`, …), `flow`, `encryption`, `headerType`, а также `security` — понятная ошибка
    `Unsupported("...")`.
- `ss://<base64url(method:password)>@<host>:<port>#<name>` (SIP002) и legacy `ss://<base64(method:password@host:port)>#name`;
  base64 с паддингом и без. Плагины (`?plugin=`) — ошибка.
- `hysteria2://` / `hy2://<auth>@<host>[:port]/?…#<name>` (§11.7): весь percent-decoded userinfo — строка
  аутентификации (в том числе `user:password`), порт по умолчанию 443. Параметры: `sni` / `peer` / `serverName`,
  `pinSHA256`, `obfs=salamander` + `obfs-password` (или `fm` с UDP-маской `salamander` и `password`, как пишет Xray 26;
`obfs` главнее; `salamander` с `packetSize` и другие маски пропускаются с предупреждением), `insecure=0`. Отклоняются: `insecure=1`, `allowInsecure=1`,
  `skip-cert-verify=1`, `alpn` кроме `h3`, `security` кроме `tls`, port hopping (`mport`, `ports`, `hopInterval`),
  `ech`, `ca`, другие obfs. Пропускаются: `fp` (подсказка TCP/uTLS, браузерного QUIC-отпечатка нет), скорости
  (`up`, `down`, `upmbps`, `downmbps` — просят Brutal, его нет) и прочие незнакомые параметры.
- `vmess://` (§11.9): base64 JSON v2rayN (`add`, `port`, `id`, `scy`, `net`, `type`, `host`, `path`, `tls`, `sni`,
  `alpn`, `fp`) или URL-вид `vmess://<uuid>@<host>:<port>?type=…&security=…&encryption=…#<name>`. `net`/`type`:
  `tcp`/`raw` без маскировки заголовка, `ws`, `httpupgrade` (§11.10), `grpc` (§11.18; в JSON v2rayN `serviceName` в
  `path`, `authority` в `host`, режим `multi`/`gun` в `type`; в URL-виде — `serviceName`, `authority`, `mode`); `host` — первый из списка через запятую; без
  `sni` имя для TLS — как у VLESS (`host`, у gRPC — `authority`, затем сервер). `allowInsecure` / `insecure` — как у
  VLESS; `pcs` — тоже (в JSON v2rayN — поле `pcs`). `headers` и `ua` — как у VLESS (в JSON v2rayN
  `headers` — объект или та же JSON-строка). Отклоняются: другие транспорты (`h2`,
  `xhttp`, …), `headerType` кроме `none`, `security` кроме `tls`, незнакомый шифр (ошибка
  называет его); `scy=none`/`zero` — это `auto` (§11.9).
- `trojan://<password>@<host>:<port>?…#<name>` (§11.12): `security=tls|reality`, по умолчанию `tls`; `sni` / `peer` /
  `serverName`, `alpn`, `fp`, для REALITY — `pbk`, `sid`; `type=tcp|raw|ws|httpupgrade` с `path`, `host`, `headers` и
  `ua` или `type=grpc` с `serviceName`, `authority`, `mode` (как у VLESS, поверх TLS или REALITY); имя для TLS без
  `sni`, `allowInsecure` / `insecure` и `pcs` — как у VLESS. Отклоняются: `security=none` и другие, другие транспорты,
  `headerType` кроме `none`, `flow`, пустой пароль.
- `tt://?<base64url TLV>` (TrustTunnel DEEP_LINK.md, версии 0–2, §11.11): `hostname`, `addresses` (порт по умолчанию
  443), `custom_sni`, `has_ipv6`, логин и пароль, `certificate` (цепочка DER), `anti_dpi` → `fragment`, `name`.
  `protocol` 2 (HTTP/3) → `quic: true`. Отклоняются: версия новее 2, `skip_verification`, протокол кроме 1 и 2,
  `client_random_prefix` / `client_random_auth_key`,
  ссылка из одной подписки. `dns_upstreams` и `subscription_url` игнорируются. JSON подписки эндпоинта
  (`hostname`, `address`, …, сертификат в PEM) клиент переводит в такую ссылку (`link::tt_link_from_json`).
- `naive+https://<user>:<password>@<host>[:443][/]?…#<name>` (NaiveProxy, формат NekoBox/Shadowrocket, §11.17):
  `padding` (`true` по умолчанию, `false` — без дополнения), `sni` / `peer` / `serverName`, `fp`;
  `naive+quic://…` — то же поверх HTTP/3 (`quic: true`). Отклоняются: `insecure=1`, `extra-headers`. Прочие
  параметры (`insecure-concurrency`) игнорируются.
  Outbound sing-box `type: naive` из JSON-подписки клиент переводит в такую ссылку (`quic: true` — в `naive+quic://`).

---

## 6. Маршрутизация

### 6.1 Правила

- Правило — объект с необязательными условиями и обязательным `outbound`. Условия: `domain` (точное имя),
  `domain_suffix`, `domain_keyword` (подстрока), `geosite`, `ip_cidr`, `ip_private` (bool), `geoip`, `port` (u16 или
  строка `"1000-2000"`), `network` (`"tcp"` | `"udp"`), `inbound` (теги), `rule_set` (теги).
- Группы: доменная (`domain`, `domain_suffix`, `domain_keyword`, `geosite`), IP (`ip_cidr`, `ip_private`, `geoip`),
  `port`, `network`, `inbound`, `rule_set`. Правило срабатывает, если выполнены **все** заданные группы (И); внутри
  группы достаточно одного совпадения (ИЛИ). Первое сработавшее правило выигрывает, иначе — `final`.
- Подряд идущие правила с одним outbound и только доменными (или только CIDR) условиями сливаются в одно: большие
  списки стоят одного поиска. Порядок срабатывания от этого не меняется.
- `domain_suffix: "example.com"` совпадает с `example.com` и `a.example.com`, но не с `badexample.com`; ведущая точка
  допустима. Все домены переводятся в ASCII lowercase через IDNA (`рф` → `xn--p1ai`).
- Доменные условия смотрят на `Session::domain()`: домен цели или имя из sniffing (§10.3). Если у цели только IP и
  имени нет, доменные условия ложны. Если цель — домен, IP-условия ложны при первом выборе.
- Если выбран `direct`, цель — домен, а решение приняло не доменное правило, Dispatcher резолвит домен сам и заново
  прогоняет правила по каждому адресу (как IPIfNonMatch в Xray): хоть один адрес попал в `block` — сессия блокируется;
  первый адрес ведёт в прокси — сессия уходит в прокси с доменом; иначе direct подключается только к проверенным
  адресам (без повторного резолвинга, чтобы DNS rebinding не обошёл проверку). Сессии, выбранные для прокси, локально
  не резолвятся: это утечка имени в локальный DNS.
- **Решение по одному имени** (`Router::pick_by_name`): первое правило с доменными условиями, совпавшее с именем, решает
  за все соединения к нему, если у него нет условий на порт, протокол и rule-set. Правила других inbound-ов и правила
  только по IP пропускаются (имени они не касаются); правило без доменных условий раньше него и `final` такого
  решения не дают. По нему DNS-сервер TUN отвечает NXDOMAIN заблокированным именам (§8.2).
- Защита от DNS rebinding: если direct-сессия с доменом получила приватные адреса (`ip_private`), они отбрасываются,
  какое бы правило ни выбрало сессию; не осталось адресов — сессия блокируется. Исключения: однословные имена,
  `localhost`, суффиксы `dns.fakeip_exclude` и `dns.allow_private_answers`. На тестовом сервере (есть VLESS inbound)
  исключения — только `dns.allow_private_answers`: у сервера нет своей LAN, а `metadata` или
  `metadata.google.internal` ведут к метаданным облака.
- Direct не подключается к собственным listen-адресам движка (петля) и к loopback-адресам хоста (127/8, ::1, 0.0.0.0,
  ::), если клиент не на этом хосте (источник не loopback и inbound не TUN).
- `ip_private`: 10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, 100.64/10, 224/4, 255.255.255.255/32, ::1/128, fc00::/7,
  fe80::/10, ff00::/8.
- Производительность: точные имена и суффиксы — в `HashSet`, суффиксы проверяются по меткам справа налево; 10 000
  слитых правил дают 100 000 сопоставлений быстрее 2 с даже в debug.

### 6.2 Большие списки: geosite, geoip, rule-set-ы

- `route.geosite` / `route.geoip` — файлы `geosite.dat` / `geoip.dat` (protobuf v2fly/Xray). Читаются потоково:
  декодируются только категории, которые упомянуты в правилах. `geosite: ["google@cn"]` — категория с атрибутом.
  Ненужные категории пропускаются перемещением по файлу без чтения их тел в память (читается только `country_code`),
  поэтому пик памяти при загрузке — размер самой большой запрошенной категории, а не самой большой записи файла.
  Домены хранятся в succinct-trie (LOUDS, как в `.srs` sing-box), адреса — в отсортированных слитых диапазонах с
  двоичным поиском.
- `route.rule_sets: [{ "tag", "path" }]` — бинарные rule-set-ы sing-box (`.srs`, версии 1–4): домены (trie), keyword,
  regex, IP-подсети, порты, сеть, логические правила (`and`/`or`) и инверсия. Элементы, которые для прокси-клиента не
  имеют смысла (процессы, Wi-Fi, `source_*`, AdGuard-правила, тип сети), отклоняются при загрузке, а не молча
  игнорируются: правило не должно совпадать с бо́льшим трафиком, чем задумал автор. Загружаются только rule-set-ы,
  на которые ссылаются правила.
- Всё хранится компактно, чтобы большие списки помещались в лимит памяти мобильных VPN-расширений.

---

## 7. Dispatcher и relay

```rust
impl Dispatcher {
    pub async fn dispatch_tcp(&self, sess: Session, inbound: BoxStream);
    pub async fn dispatch_tcp_sniffing(&self, sess: Session, inbound: BoxStream);   // TUN, §10.3
    pub async fn dispatch_udp(&self, sess: Session, inbound: Box<dyn PacketStream>);
    pub fn blocks_name(&self, domain: &str, inbound: &str) -> bool;                 // §6.1, §8.2
    pub fn swap_table(&self, table: Table);                                          // горячая перезагрузка, §4
}
```

1. Получить разрешение `Semaphore(max_connections)`. Лимит исчерпан — закрыть входящее соединение и залогировать на
   уровне `warn` (не чаще раза в секунду).
2. Выбрать outbound (§6) по текущей таблице; для direct — резолвинг и проверки адресов (§6.1).
3. Подключиться с таймаутом `handshake_timeout_secs`.
4. TCP relay: двунаправленное копирование. Когда одна сторона закрылась (EOF), сделать `shutdown()` записи на другой и
   ждать вторую не дольше 10 с. Нет трафика `tcp_idle_secs` — закрыть оба конца. Буфер направления — 4 КБ; когда
   чтение заполнило его целиком (поток данных), он растёт до 64 КБ: это почти вдвое поднимает скорость; короткое чтение
   (меньше 4 КБ) возвращает его к 4 КБ, поэтому молчащие соединения не держат большие буферы.
5. UDP relay: две задачи, вверх и вниз. Нет пакетов `udp_idle_secs` — закрыть. Буфер — 65 535 байт.
6. Байты считаются в `stats::Counters`: через прокси или напрямую (`Outbound::is_direct`).
7. Логи на соединение — на уровне `debug` (на `info` они складывали бы историю посещений):
   `inbound_tag network source -> target via outbound_tag`. Ошибки подключения — тоже `debug`.
8. **Журнал соединений** (режим разработчика клиента; `events.rs`, `Instance::events()`): пока никто не подписан
   (`Events::subscribe(capacity)`), не собирается ничего — горячий путь проверяет один атомарный флаг. Подписчик
   получает канал на `capacity` событий (клиент — 20 000); не успевает — новые события отбрасываются со счётчиком
   `Events::dropped()`, соединения не ждут. События — JSON с полем `ev`:
   `open` (номер `conn`, время, `net`, `inbound`, `src`, `dst` — адрес как его запросило приложение, в TUN это fake-IP;
   `host` — имя из цели, fake-IP или сниффинга), `close` (то же плюс `start`/`end`/`ms`, `rule` — `#N условия` из
   конфига, `#N-#M` для слитых правил, `final` без совпадения, `(ip …)` при повторном выборе по адресу; `outbound`,
   `route` = `direct`/`proxy`/`block`, `member` балансировщика, `up`/`down` в байтах, `reason` = `closed`, `idle`,
   `timeout`, `refused`, `reset`, `handshake`, `dns`, `blocked`, `forbidden`, `limit`, `remote`, `cancelled`, `error` и текст
   `error`), `dns` (запросы DNS-сервера TUN и резолвинг direct-сессий: имя, тип, `resolver` — `fake-ip`, `local`,
   `home DNS …`, `<сервер> via <outbound>`…, `rcode`, ответ, время), `switch` (балансировщик §11.16 сменил участника:
   `from`, `to`, `reason` — `from_down` или `faster` с задержками; замечается на первом соединении после смены) и
   `note` (строка приложения: `Events::note(category, text)`). На каждый `open` приходится ровно один `close`: отказ до
   маршрута (`limit`, `dns`, `blocked`…) тоже пишет `open` перед `close`, а сессия, прерванная остановкой движка
   (задача сброшена), закрывается с `reason` = `cancelled`; клиент закрывает оставшиеся открытыми записи
   с `engine stopped`.

---

## 8. DNS

### 8.1 Fake-IP пул

- Диапазон `dns.fakeip_range`, по умолчанию `198.18.0.0/15`, только IPv4. Первые и последние 2 адреса не выдаются.
- Отображения domain ↔ ip — в двунаправленном LRU ёмкостью `min(размер диапазона, 65536)`. При вытеснении освобождается
  старейшая пара, но только если её адрес не использовался не меньше `max(300 с, 4 × dns.ttl)`: иначе клиент со старым
  адресом в кеше попал бы на чужой домен. Все адреса свежие — A-запрос получает SERVFAIL.
- Один домен получает один и тот же IP, пока пара жива. `lookup_ip(ip)` и `is_fake(ip)`; критические секции короткие.
- Перенос между запусками (приложения держат fake-IP в кеше): `FakeIpPool::export()` отдаёт пары (домен, IP, секунд
  с последнего использования), `import()` принимает их в новый пул. Отбрасываются адреса вне диапазона пула и
  зарезервированные, неверные имена (пустые, длиннее 253 байт, с пробелами и управляющими символами), пары, чей домен
  или адрес уже заняты; читается не больше ёмкости пула; паник нет. Свободные адреса пул выдаёт в обход занятых
  импортом. `Instance::export_fakeip()`, `import_fakeip()`, `fakeip_range()`. Пул принадлежит неизменяемой части
  конфига (`dns`), поэтому hot reload (`Instance::reload`) его не пересоздаёт и таблица его переживает.
- Клиент при остановке движка пишет таблицу в `fakeip.json` в каталоге профиля (атомарно, вместе с диапазоном и
  временем записи), при старте читает и **всегда удаляет** файл; таблица принимается, если файлу не больше 24 часов (приложения держат адрес
  в своём кеше до часа и дольше, TTL им не указ) и
  диапазон тот же. В файле домены, которые посещал пользователь: он лежит только в профиле и не логируется.

### 8.2 DNS-сервер внутри TUN (`dns_hijack: true`)

- Перехватываются **все** UDP-датаграммы на порт 53, какой бы ни был IP назначения, и DNS по TCP/53 (RFC 7766,
  сообщения с двухбайтовой длиной), чтобы запросы к роутеру не шли напрямую открытым текстом; не больше 64 TCP-соединений
  одновременно.
- Разбор через `hickory-proto`. Поведение по порядку:
  1. Имя, которое целиком решает правило с доменными условиями, ведущее в `block` (§6.1), — **NXDOMAIN** на запрос
     любого типа без пересылки. Так работают списки блокировки рекламы: приложения сразу сдаются вместо повторных
     соединений, которые всё равно были бы сброшены.
  2. Имена из `dns.fakeip_exclude` (сам домен и поддомены; ведущие `.` / `*.` игнорируются; некорректная запись —
     ошибка конфига) на A/AAAA/HTTPS/SVCB получают настоящий ответ upstream, как остальные типы. По умолчанию:
     `msftconnecttest.com`, `msftncsi.com` (проверка подключения Windows сравнивает настоящие адреса, с fake-IP значок
     сети показывает «нет интернета»), `local`, `lan`, `localdomain`, `home.arpa`, `internal`, `localhost`. Пустой
     список отключает исключения.
  3. A → fake-IP, TTL = `dns.ttl`, NOERROR — и для имён, ведущих в `direct`: direct резолвит настоящий адрес сам (§11.14).
  4. AAAA, HTTPS, SVCB (28/65/64) → NOERROR без ответов: IPv6 и ECH/IP-hints в обход fake-IP не появляются.
     PTR адреса fake-IP (`…in-addr.arpa` из пула) → имя, на которое он выдан, или NXDOMAIN; в upstream не уходит.
     Если все upstream — публичные адреса (не LAN, не loopback, не link-local, не 100.64/10), имена, известные только
     локальной сети, получают NXDOMAIN сразу: однословные (кроме `localhost` и вопросов о зоне — NS, SOA, DS, DNSKEY,
     RRSIG, NSEC, NSEC3, NSEC3PARAM, CDS, CDNSKEY: так спрашивают о TLD вроде `com.`, и проверке DNSSEC нужен
     настоящий ответ), `local` и `home.arpa` с поддоменами,
     PTR обратных зон частных, loopback-, link-local- и 100.64/10-адресов (RFC 6303), `fc00::/7`, `fe80::/10`, `::1`.
     Исключение — имя, которое правило по одному имени (`Router::pick_by_name`) отправляет в прокси («всегда через
     VPN»): оно не считается локальным и не попадает в `dns.fakeip_exclude` — A получает fake-IP (имя резолвит прокси),
     остальные типы пересылаются через этот outbound (п. 5).
  5. Остальные типы (MX, TXT, прочие PTR …) и однословные имена пересылаются в upstream как UDP-сессия через Dispatcher (inbound
     — тег TUN): при `final` = прокси запрос уходит через прокси, а не открытым текстом. Outbound без UDP (SOCKS5) —
     запрос по TCP. DoT/DoH-сервер (§8.3) — TCP-сессия к его имени или адресу и порту: имя уходит в outbound как есть
     (прокси резолвит его у себя, direct — через bootstrap), правила видят его как обычный домен. ID заменяется
     случайным и восстанавливается в ответе; принимается только ответ с тем же ID, флагом QR и тем же вопросом.
     С `dns.direct` пересылка делится по имени из вопроса: outbound выбирается, как для TCP-сессии к этому имени
     на порт 443. Direct — запрос идёт прямо в серверы `dns.direct` (клиент §8.3, мимо Dispatcher); block — SERVFAIL;
     иначе — в `dns.upstream` через **этот** outbound, что бы правила ни говорили об адресе самого DNS-сервера. Так
     имя, которое идёт через прокси, не попадает в домашний DNS, а удалённый DNS спрашивается только через прокси.
  6. Некорректный пакет → FORMERR, если читается ID, иначе пакет отбрасывается.
- Когда TCP- или UDP-сессия из TUN приходит на fake-IP, `Session.target` становится `Domain(lookup_ip)` с тем же
  портом. Отображения нет (устарело: приложение держит адрес из прошлого запуска дольше, чем живёт таблица) — у TCP при
  `sniff` читаются первые байты (§10.3): имя из SNI / `Host` становится целью (`Domain(имя)`, тот же порт), сессия идёт
  дальше как обычная доменная. Имени нет или `sniff` выключен — TCP сбрасывается; UDP-пакет отбрасывается; лог `debug`.

### 8.3 DNS-клиент к upstream и резолверы

- Клиент: сокеты **из SocketFactory** (§9), случайный ID, проверка ID и вопроса в ответе. Серверы `dns.upstream`:
  - `ip` / `ip:port` / `udp://ip[:port]` (порт 53; IPv6 — `[::1]:5353`) — обычный DNS по UDP;
  - `tcp://ip[:port]` (порт 53) — обычный DNS только по TCP (u16-префикс длины, RFC 1035 §4.2.2), без UDP — и
    напрямую, и при пересылке из TUN через Dispatcher (§8.2);
  - `tls://host[:853]` — DNS over TLS (RFC 7858): сообщения с u16-префиксом длины поверх TLS;
  - `https://host[:443][/path]` — DNS over HTTPS (RFC 8484) поверх HTTP/2 (ALPN `h2`): `POST` на `path` (по умолчанию
    `/dns-query`), `content-type`/`accept: application/dns-message`, ответ — 200 с DNS-сообщением до 64 КиБ.
  У DoT/DoH сертификат проверяется всегда (корни WebPKI) — по имени или по IP-адресу (SAN), если сервер задан адресом;
  ClientHello — собственный rustls (браузерный предлагал бы ALPN, который DoT-сервер может отвергнуть). Соединения
  держатся: DoT — до 4 простаивающих на сервер, не дольше 10 с; DoH — одно HTTP/2-соединение на все запросы,
  закрывается после 60 с без запросов. Закрытое сервером соединение заменяется новым в том же запросе, без ошибки.
- `dns.direct` — «домашний» DNS: серверы в той же форме, что `dns.upstream`, для имён, которые идут напрямую. Если
  задан, резолвер direct-outbound и Dispatcher (§6.1) спрашивают его (напрямую, сокетами SocketFactory) вместо
  `dns.upstream` и системного резолвера, а пересылка из TUN делится по имени (§8.2, п. 5). Сессии через прокси
  локально не резолвятся, поэтому имена прокси-сайтов в домашний DNS не попадают; fake-IP (§8.1) не меняется. Пусто —
  всё как раньше: `dns.upstream` отвечает и за direct-имена. Изменение требует перезапуска (hot reload его отклоняет).
- Имя DoT/DoH-сервера резолвится через bootstrap: `dns.bootstrap`, если задан, иначе — серверы `dns.upstream`,
  заданные IP-адресом, а без них — `https://1.1.1.1/dns-query`, `https://8.8.8.8/dns-query` (имя не уходит открытым
  текстом). Bootstrap — тот же клиент со всеми правилами ниже, ответ кешируется по TTL.
- Таймаут 2 с на сервер (DoT/DoH — 5 с: сначала рукопожатия TCP и TLS). Первым спрашивается сервер, ответивший
  последним; пока ответа нет, каждые 300 мс параллельно подключается следующий (сразу, если все запущенные попытки уже
  ошиблись), побеждает первый ответ. Без ответа UDP-запрос повторяется тому же серверу каждые 700 мс. Усечённый ответ
  (TC) — повтор по TCP (u16-префикс длины, RFC 1035 §4.2.2).
- Запросы, пересылаемые из TUN через Dispatcher (§8.2), опрашивают серверы так же, но с таймаутом 5 с, сдвигом 1 с и
  повтором через 1 с (поток через прокси открывается за несколько RTT). Повтор идёт параллельно приёму, а не прерывая
  его: UDP поверх TCP (VLESS) не должен терять наполовину прочитанный пакет. Соединения DoT/DoH у этого пути свои,
  отдельно от прямых, и держатся так же; поток через Dispatcher учитывается в `max_connections`, пока соединение живо.
- Кеш с учётом TTL: до 4096 записей, TTL от 5 с до 1 ч. `resolve(domain)` спрашивает A.
- На Android до создания VPN сохраняются DNS активной физической сети (не другой VPN). Для адресов
  прокси-серверов при подключении и hot reload сохраняется системный резолвер до 3 с (в том числе Android
  Private DNS/DoT); при ошибке используется отдельный клиент: сначала `bootstrap_dns`, затем
  `dns.upstream` (DoT/DoH тоже), без повторов адресов и с обычным параллельным fallback. IPv6 DNS сохраняют числовой scope ID.
  Это не меняет DNS пользовательского трафика, сохранённую конфигурацию или TLS SNI. Если список пуст,
  сохраняется прежний выбор резолвера. При смене физической сети клиент вызывает `Instance::set_network_dns(dns)`
  и затем hot reload: адреса серверов резолвятся заново через DNS новой сети, TUN, fake-IP и открытые соединения
  остаются. Пустой список — резолвер `dns.upstream` (как при старте без DNS сети). Без мобильного TUN вызов ничего не делает.
- Резолверы: `System` (резолвер ОС), `Upstream` (клиент выше), `SystemThenUpstream` (сначала ОС до 3 с, при ошибке —
  upstream; Android, где VPN исключает само приложение). С TUN цели direct резолвятся через upstream: системный
  резолвер отвечал бы fake-IP.

---

## 9. SocketFactory и защита от петли маршрутизации

Если перехвачен весь трафик, собственные соединения ядра (к прокси-серверу, direct, DNS upstream) **не должны** снова
попадать в TUN.

```rust
pub struct InterfaceBinding { pub name: String, pub index: u32 }
impl SocketFactory {
    pub async fn tcp_connect(&self, addr: SocketAddr) -> Result<tokio::net::TcpStream>;
    pub async fn udp_bind(&self, family_v6: bool) -> Result<tokio::net::UdpSocket>;   // и для QUIC (§11.7)
}
```

Сокет создаётся через `socket2`, настраивается **до** `connect`/`bind`, затем переводится в tokio:

| ОС | Механизм |
|---|---|
| Linux / Android | `SO_BINDTODEVICE`, если задана привязка; `SO_MARK` из `route.default_mark` |
| macOS / iOS | `IP_BOUND_IF` / `IPV6_BOUND_IF` |
| Windows | `IP_UNICAST_IF` (индекс в network order) и `IPV6_UNICAST_IF` (host order) через `windows-sys` |
| Android | `protect(fd)`; `false` → `Error::Protect`, обходного незащищённого сокета нет |
| iOS | ничего: сокеты Network Extension не идут в собственный туннель |

- `route.default_interface` — имя интерфейса (на Windows можно «дружественное»), к которому привязываются все
  исходящие сокеты; заменяет привязку платформы, несуществующий интерфейс — ошибка старта.
- TCP: `TCP_NODELAY`, keepalive 30 с (интервал 10 с), буферы — `limits.socket_buffer` (§5.2).
- Клиент на десктопе дополнительно направляет адреса прокси-серверов мимо TUN (§12).
- Сокеты создаются только для **первого** звена цепочки (§11.19): все следующие звенья идут внутри потока
  предыдущего и сокета устройства не имеют, поэтому защита от петли им не нужна. Исходящего сокета к серверу с
  `detour` ядро не создаёт никогда.

---

## 10. Inbound-ы

### 10.1 SOCKS5 (RFC 1928, RFC 1929)

- Аутентификация: `0x00` без неё; `0x02` (логин и пароль), если заданы `users: [{"username", "password"}]`; сравнение в
  постоянное время. `loopback_without_auth: true` — клиенты с loopback-адреса входят без пароля (локальные приложения
  и системный прокси пароль отправить не могут), остальные — с паролем.
- CONNECT → `dispatch_tcp`. Ответ `0x00` уходит сразу после выбора outbound, без ожидания удалённого соединения;
  подключение не удалось — соединение закрывается. BIND → `0x07`.
- UDP ASSOCIATE (`udp`, по умолчанию `true`, так же у SOCKS-части mixed; `false` → `0x07`; `inbound/socks_udp.rs`):
  UDP-сокет на IP входа (порт любой); в ответе `BND.ADDR`/`BND.PORT` — адрес, по которому клиент до него достучится
  (вход на `0.0.0.0`/`::` отвечает локальным адресом TCP-соединения). Датаграммы принимаются только с IP клиента
  TCP-соединения (и с порта из запроса, если он не 0), аутентификация — та же, что у TCP; `FRAG ≠ 0` отбрасывается,
  цель — сам сокет ассоциации — тоже. На каждую цель — отдельный поток через `dispatch_udp` (с `sniff` — со
  сниффингом QUIC, §10.3): правила, fake IP, лимиты соединений и `udp_idle_secs`, защита от петли и доступа удалённых
  клиентов к loopback — как у TCP; ответы уходят клиенту с SOCKS-заголовком цели. До 512 целей на ассоциацию, очередь
  64 датаграммы на цель (переполнение — отброс). Ассоциация и все её потоки живут, пока открыто TCP-соединение.
- `sniff` (по умолчанию `true`, так же у HTTP и mixed): если цель — голый IP, имя для правил берётся из SNI TLS
  или `Host` HTTP, как у TUN (§10.3). Нужно, когда клиент — например, роутер — передаёт прокси только адреса;
  иначе доменные правила (режим «только заблокированное») к нему не применяются.
- ATYP 1 (IPv4), 3 (домен 1..=255), 4 (IPv6). Таймаут рукопожатия — `handshake_timeout_secs`.

### 10.2 HTTP-прокси (RFC 9110)

- `CONNECT host:port` → `HTTP/1.1 200 Connection Established`, затем relay.
- Запрос с absolute-URI (`GET http://host[:port]/path`): строка запроса переписывается в origin-form; удаляются
  `Proxy-Connection`, `Proxy-Authorization`, `Connection`, `Keep-Alive`; добавляется `Connection: close` (кроме
  `Connection: Upgrade`). Клиенту разрешается отправить ровно одно тело запроса (`Content-Length` или chunked);
  следующий запрос в том же соединении его закрывает: иначе браузер отдал бы этому серверу запросы, cookie и
  `Proxy-Authorization` для другого хоста.
- Неоднозначная длина тела (`Content-Length` вместе с `Transfer-Encoding`, разные `Content-Length`, `chunked` не
  последним), голые CR/LF и пробелы в именах заголовков → `400`. Заголовки больше 16 КБ → `431`.
- Basic-аутентификация по `users` (без неё → `407`), `loopback_without_auth` — как у SOCKS.
- Незавершённых рукопожатий SOCKS/HTTP одновременно — не больше `max_connections`, лишние соединения закрываются.

### 10.3 TUN

- **Desktop:** устройство создаётся через `tun-rs` (`name`, `mtu`, `ipv4`, `ipv6`). На Windows — wintun: `wintun.dll`
  рядом с exe, без него — понятная ошибка со ссылкой https://www.wintun.net. Маршруты и DNS системы ядро не меняет:
  `auto_route` — указание клиенту (§12); при `false` клиент только поднимает интерфейс («чистый туннель» для роутеров и
  серверов).
- **Mobile:** устройство открывается из `tun_fd`. Fd принадлежит ОС-слою, ядро его не закрывает.
- Пакеты разбирает userspace-стек `ipstack` (`vendor/ipstack`, `UNBIHEX-PATCH.md`), MTU = MTU устройства:
  - масштабирование окна TCP (RFC 7323), если его предлагает SYN приложения; окно чтения 1 МиБ, отправки 256 КиБ,
    MSS = MTU − 60;
  - сегменты приложению — не больше MSS из его SYN: роутер, контейнер или ВМ, пересылающие трафик через TUN, объявляют
    MSS своей сети на 1500 и не смогли бы передать дальше сегмент на 16 КиБ (DF, ICMP «нужна фрагментация» стек не
    читает); без MSS в SYN — по MTU, как раньше;
  - всё непрерывное отдаётся читателю сразу: сегменты больше 8 КиБ не режутся, а заполненная повтором дыра освобождает
    всю очередь за ней, не дожидаясь следующего пакета;
  - не принимает больше 1 МиБ непрочитанных данных: окно закрывается, после чтения стек сам объявляет новое;
  - переотправляет потерянное по таймеру, а не только по следующему пакету приложения; исчерпал попытки — RST;
  - закрытие потока не блокирует потоки tokio (многопоточный runtime не обязателен);
  - пакеты стека в устройство при полной очереди ждут места, а не отбрасываются (у ipstack нет управления перегрузкой).
- TCP-соединение → `Session{Tcp, source, target (с восстановлением fake-IP), inbound_tag}` → Dispatcher. UDP-поток на
  порт 53 при `dns_hijack` → §8.2, иначе `dispatch_udp`. ICMP отбрасывается. Трафик к адресу самого TUN (кроме DNS)
  отбрасывается.
- **Sniffing** (`sniff`, по умолчанию true). TCP-соединение к настоящему IP, а не к fake-IP, бывает, когда приложение
  резолвит имя само: DoH в браузере, AdGuard или антивирус, фильтрующие DNS, кэш. Его первые байты (до 300 мс и 16 КБ)
  читаются: имя из SNI в TLS ClientHello (в том числе разбитом на несколько записей) или из `Host` в HTTP/1.x. Имя
  попадает в `Session.sniffed` и видно только доменным условиям правил (и rule-set-ам); IP-условия смотрят на настоящий
  адрес, подключение идёт к исходному IP (как `routeOnly` в Xray). Прочитанные байты отдаются дальше без изменений. На
  портах, где сервер говорит первым (21, 25, 110, 143, 587, 3306, 5900), ожидания нет.
  **QUIC** (`sniff/quic.rs`, как сниффер `quic` у Xray): UDP-поток к настоящему IP на порт 443 (YouTube, Chrome по
  HTTP/3) — первые датаграммы (до 4 и до 300 мс) разбираются как Initial-пакеты клиента QUIC v1 (RFC 9001) или v2
  (RFC 9369): ключи выводятся из DCID (HKDF с солью версии), защита заголовка снимается AES-ECB, полезная нагрузка
  расшифровывается AES-128-GCM; из кадров CRYPTO (PADDING, PING и ACK пропускаются) собирается поток по смещениям —
  ClientHello может занимать две датаграммы (Chrome с ML-KEM) и приходить кусками вперемешку (chaos protection Chrome),
  склеенные пакеты в датаграмме тоже разбираются. Имя из SNI попадает в `Session.sniffed` так же, как у TCP;
  прочитанные датаграммы отдаются дальше без изменений, первая не-Initial — имени нет. Включается тем же `sniff`
  у TUN, а у SOCKS/mixed — их `sniff` для потоков UDP ASSOCIATE (§10.1).

### 10.4 Mixed (SOCKS5 + HTTP на одном порту)

`"type": "mixed"` с полями `socks`/`http` (`listen`, `users`, `loopback_without_auth`). Первый байт читается через
`peek`: `0x05` → SOCKS5 (§10.1), иначе HTTP (§10.2); аутентификация, таймаут и лимит рукопожатий общие. Нужен
клиентам, которые берут `HTTP_PROXY` из окружения и шлют HTTP на SOCKS-порт.

---

## 11. Outbound-ы

### 11.1 VLESS

Публичная спецификация: https://xtls.github.io/en/development/protocols/vless.html

```json
{ "type": "vless", "tag": "proxy", "server": "example.com", "port": 443, "uuid": "<uuid>",
  "tls": { "sni": "example.com", "alpn": ["h2"], "fingerprint": "chrome", "pinned_sha256": [] },
  "reality": null, "flow": "xtls-rprx-vision", "xhttp": null, "ws": null, "fragment": null,
  "mux": true, "allow_plaintext": false }
```

Запрос клиента, один раз в начале потока:

```
+---------+------------+------------+---------+---------+------+------+---------+---------+
| version | UUID       | addons len | addons  | command | port | atyp | address | payload |
| 1 B = 0 | 16 B       | 1 B = 0    | 0 B     | 1 B     | 2 B  | 1 B  | var     | ...     |
+---------+------------+------------+---------+---------+------+------+---------+---------+
command: 0x01 = TCP, 0x02 = UDP, 0x03 = Mux;  port: big-endian
atyp:    0x01 = IPv4 (4 B), 0x02 = домен (1 B длина + байты), 0x03 = IPv6 (16 B)   — коды отличаются от SOCKS5
```

- Заголовок уходит вместе с первыми данными клиента, если они готовы в течение 5 мс, иначе отдельно: меньше RTT и нет
  размерной сигнатуры отдельной записи. Чтение, начатое раньше первой записи, ждёт этот срок, но просыпается сразу, как
  только запись отправила заголовок с данными; весь срок ждут только соединения, где клиент ничего не пишет.
- Ответ сервера `version | addons len (N) | addons (N B)` читается лениво, при первом чтении; version ≠ 0 — ошибка.
- UDP: каждый пакет в обе стороны — `length u16 BE | payload` (command 0x02), один VLESS-поток — один адрес
  назначения. Чтобы UDP-потоки к нескольким адресам не платили три TCP+TLS-хендшейка, UDP идёт через **одно общее
  Mux.Cool-соединение** (command 0x03) на outbound: **одна сессия на локальный сокет**, а адрес назначения — в каждом
  кадре. Новый IP-адрес стоит микросекунды, и сервер держит на сокет одно NAT-отображение; global ID сессии считается
  от сокета, поэтому после переподключения Xray ещё минуту переиспользует свой UDP-сокет. Адрес-домен получает
  отдельную сессию: сервер резолвит имя и отвечает с IP, которым нельзя выбрать поток. Входящие пакеты от пира,
  которому клиент ничего не отправлял, пока не доставляются: для этого нужен NAT на уровне TUN, а не поток на адрес.
  Исключение — сессия с единственным доменным потоком: ответ приходит с резолвнутого IP, и отличить его от чужого
  пакета нечем.
  XHTTP мультиплексирует сам, через свой пул h2 для UDP (§11.5); при Vision UDP — XUDP (§11.4). Сервер без
  Mux.Cool запоминается на 10 минут, и поток повторяется обычным VLESS UDP — с той же датаграммы, на которой
  обнаружился отказ; у балансировщика (§11.16) это решает член, через который шёл поток. `"mux": false` отключает
  общее соединение сразу. Для Vision обычного UDP нет: Xray отвергает UDP-запрос с flow Vision, поэтому формат
  остаётся XUDP, а `"mux"` выбирает, идёт он общим соединением Mux.Cool (`true`) или своим на каждый адрес
  (`false`); отката на обычный UDP у Vision нет.
- Транспорт: TCP через SocketFactory, затем TLS (§11.2) или REALITY (§11.3); вместо прямого TCP может быть XHTTP
  (§11.5), а поверх TCP или TLS — WebSocket или HTTPUpgrade (§11.10; без Vision и REALITY, как в Xray). Без TLS и REALITY нужен
  `allow_plaintext: true` — иначе ошибка конфига: UUID и трафик шли бы открытым текстом.
- `uuid` разбирается из строкового вида, неверный — ошибка конфига.

### 11.2 TLS-клиент

- `rustls` с провайдером `ring`, корни `webpki-roots`, TLS 1.2 и 1.3, `sni` (по умолчанию host), `alpn`. Проверка
  сертификата включена, кроме `allow_insecure` (из `allowInsecure=1` ссылки или JSON подписки): тогда цепочка и имя
  не проверяются, подпись рукопожатия — проверяется. `pinned_sha256` — SHA-256 DER leaf-сертификата **поверх**
  обычной проверки (с `allow_insecure` — вместо неё). `ClientConfig` один на outbound; проверки балансировщика
  (§11.16) идут через тот же outbound — с теми же `sni`, ALPN, отпечатком, `allow_insecure` и фрагментацией.
- **Доверенный сертификат** (`trusted_sha256`, `pcs` ссылки). Серверы подписки часто заданы по IP, а сертификат выдан
  на домен или другой адрес, и проверка падает (Xray-core — так же). Пользователь может явно довериться
  конкретному сертификату: `trusted_sha256` — список hex SHA-256 DER leaf-сертификата (`:` и регистр не важны; не
  hex или не 32 байта — ошибка конфига). Если список не пуст, leaf с таким хешем принимается **без** проверки
  цепочки и имени, любой другой — `Error::Tls` («certificate does not match the trusted fingerprint»); подпись
  рукопожатия проверяется как обычно. Вместе с `pinned_sha256` leaf обязан совпасть с обоими; `allow_insecure` доверие
  не ослабляет. Проверка отключается только явно: пустой `trusted_sha256` ничего не меняет. REALITY (§11.3) поле не
  использует. Hysteria 2 (QUIC) тот же `TlsClient`, но поле не выставляет (§11.7).
- **Проба отпечатка** `unbihex_engine::probe_leaf_sha256(stream, server_name, fingerprint, alpn) -> Result<[u8; 32]>`
  (`outbound/tls.rs`): рукопожатие поверх уже открытого потока (сокет открывает клиент тем же путём, что и ping) с
  теми же ClientHello и ALPN; принимает любой сертификат **только внутри пробы** (подпись рукопожатия проверяется:
  сервер обязан владеть ключом), возвращает SHA-256 leaf и закрывает соединение, не отправив данных. Внутренний
  предел — 20 с, остальной таймаут за вызывающим; при его отмене поток закрывается.
- **Отпечаток браузера** (`fingerprint`, `fp` ссылки). ClientHello rustls легко отличить от браузерного (JA3/JA4), и
  DPI блокирует по нему. Патч `vendor/rustls` отдаёт закодированный ClientHello до хеширования и отправки; ядро
  пересобирает его по профилю браузера (`outbound/fingerprint.rs`, таблица `Profile` по пресетам uTLS, на которых
  работает Xray): `chrome` (по умолчанию), `firefox`, `safari`, `ios`, `android`, `edge`, `360`, `qq`, `random`,
  `randomized`; другое имя — `Unsupported`, `none` (или `rustls`) — родной ClientHello rustls. Имена uTLS/Xray
  принимаются по семейству, регистр не важен, версия в имени точно не эмулируется (отдаётся наш пресет семейства):
  `hellochrome_*` → `chrome`, `hellofirefox_*` → `firefox`, `hellosafari_*` → `safari`, `helloios_*` → `ios`,
  `helloandroid_*` → `android`, `helloedge_*` → `edge`, `hello360_*` → `360`, `helloqq_*` → `qq`,
  `hellorandomized`, `hellorandomizedalpn`, `hellorandomizednoalpn`, `randomizednoalpn` → `randomized`,
  `hellogolang` → как `none`; `hellocustom` и `unsafe` — `Unsupported`. `random` — как у Xray,
  один настоящий пресет, выбранный случайно при запуске процесса (из `chrome`, `firefox`, `safari` — у них есть
  X25519MLKEM768, без которого не пускает REALITY); `randomized` перемешивает списки на каждое соединение. Chrome:
  GREASE в шифрах, группах, версиях и расширениях; набор шифров BoringSSL; перемешанные на каждое соединение расширения между
  ведущим и замыкающим GREASE; key share X25519MLKEM768 и X25519; ALPS. GREASE ECH не отправляется (как и в uTLS):
  rustls не понимает ответ сервера с ECH и рвёт соединение (Cloudflare), поэтому JA4 —
  `t13d1515h2_8daaf6152771_eac8ad812b09`, на одно расширение короче браузерного. ALPN из конфига сохраняется, профиль
  подставляет свой, только если в конфиге его нет. Сохраняется всё, от чего зависит состояние rustls: random,
  session_id (токен REALITY), SNI, ALPN, key share, cookie HelloRetryRequest. Случайность пересборки выводится из random
  ClientHello, поэтому повторный hello и второй проход REALITY дают те же байты. XHTTP по HTTP/2 шлёт SETTINGS и
  WINDOW_UPDATE того же браузера (таблица curl-impersonate).
- **X25519MLKEM768** (0x11ec, draft-ietf-tls-ecdhe-mlkem; `outbound/pq.rs`): share клиента — ключ инкапсуляции
  ML-KEM-768 (1184 Б) и X25519 (32 Б), share сервера — шифртекст (1088 Б) и X25519, секрет — ключ ML-KEM и секрет X25519.
  Половина X25519 предлагается и отдельным key share, поэтому сервер без ML-KEM укладывается в один RTT.
- **Конец без close_notify.** Сервер, закрывший TCP без close_notify, для туннеля (TLS у VLESS, VMess, Trojan, их
  WebSocket и gRPC) — обычный конец потока, как в Go `crypto/tls` у Xray и sing-box: rustls называет его ошибкой, и
  ретранслятор рвал бы сразу оба направления вместо передачи конца дальше.
- **Чтение блоками.** Без Vision TLS читается крупно: один `read` сокета до 64 КБ (буфер стартует с 4 КБ, удваивается на полных чтениях и
  возвращается к 4 КБ после короткого), rustls разбирает записи из памяти;
  запись уходит одним `write` (`write_vectored`). С Vision чтение идёт ровно по одной записи (`tls_stream.rs`): после
  команды перехода на прямое копирование ничего лишнего не должно быть прочитано.

### 11.3 REALITY

TLS 1.3, в котором клиент доказывает знание открытого ключа сервера внутри `session_id` ClientHello:

- `auth_key = HKDF-SHA256(ikm = X25519(секрет key share клиента, открытый ключ сервера), salt = client_random[..20],
  info = "REALITY")`, 32 байта;
- `session_id = AES-256-GCM(auth_key, nonce = client_random[20..], plaintext = ver(3) | 0 | unix_time(be32) |
  short_id(8), aad = ClientHello с обнулённым session_id)`.

Сервер отвечает одноразовым Ed25519-сертификатом, в поле подписи которого `HMAC-SHA512(auth_key, открытый ключ)`;
другое — значит, ответил настоящий сайт, под который сервер маскируется, и соединение отклоняется. rustls строит
ClientHello сам, поэтому он строится дважды с той же случайностью и key share: чтобы узнать байты и с вычисленным
session_id. Настройки: `server_name` (обязателен), `public_key` (X25519, base64url), `short_id` (hex до 16 символов),
`alpn`, `fingerprint` (§11.2). `tls` и `reality` вместе запрещены.

### 11.4 XTLS Vision и XUDP

- **Vision** (`flow: "xtls-rprx-vision"`, нужен TLS или REALITY, только поверх TCP). Первые пакеты каждого
  направления заворачиваются в блоки с дополнением, скрывающие размеры TLS-в-TLS:
  `[UUID, только первый блок] | command | content_len(be16) | padding_len(be16) | content | padding`; command 0 —
  дальше снова блоки, 1 — дополнение кончилось, 2 — дополнение кончилось и отправитель перестаёт использовать внешний
  TLS (прямое копирование). Своё направление ядро на прямое копирование не переключает: заканчивает командой 1 и пишет
  дальше через TLS (это принимают и клиенты, и серверы Xray). При команде 2 от сервера внутренний трафик читается с
  голого TCP — поэтому TLS читается по одной записи (§11.2).
- **XUDP** — UDP пользователей Vision, как у Xray: VLESS-команда Mux, цель `v1.mux.cool:666`, затем кадры Mux.Cool
  `meta_len(be16) | session_id(be16)=0 | status | option | [network | port(be16) | atyp | addr] [global_id(8)]`,
  `[data_len(be16) | data]` при бите 0x01 в option. status: 1 new (первый пакет, с адресом и global ID), 2 keep, 3 end,
  4 keep-alive (игнорируется). У Xray 8-байтный global ID обозначает UDP-сокет клиента и даёт ему одно
  NAT-отображение (full-cone). В общем Mux.Cool-пути наш клиент берёт ID от сокета: одна сессия на сокет, адрес в
  каждом кадре, поэтому IP-адреса идут через один серверный UDP-сокет. Домен получает отдельную сессию: ответ несёт
  резолвнутый IP. В резервном пути (`mux: false`) поток несёт одно назначение, и ID включает ещё и адрес — Xray
  перевешивает линк по одному ID. На Vision `mux` тоже действует: `true` — общее соединение Mux.Cool, `false` — своё
  соединение XUDP на каждый адрес; не выключается только сам формат XUDP (обычного UDP у Vision нет), поэтому откат
  на обычный UDP для Vision не делается. `keep`-кадр с хвостом, который не начинается с сети UDP, считается дополнением и игнорируется, как
  у Xray (`UnmarshalFromBuffer`), а не ошибкой потока. Наш сервер ID читает, но NAT-отображение между
  переподключениями не сохраняет.

### 11.5 XHTTP (SplitHTTP)

VLESS внутри обычных на вид HTTP-запросов, совместимо с Xray (`outbound/xhttp/`). Настройки — поле `xhttp` VLESS
(snake_case) или `xhttpSettings` / `extra` ссылки Xray (camelCase, строгий разбор: незнакомые и нереализованные ключи —
ошибка `Unsupported`, а не молчаливый пропуск). С `extra`, как в Xray, снаружи берутся только `host`, `path` и `mode` —
даже отсутствующие (тогда пустые); остальные внешние поля не читаются. `h2Params` принимается и не используется.

- **Режимы** (`mode`): `stream-one` — один потоковый `POST {path}` в обе стороны; `stream-up` — `GET {path}{session}`
  на скачивание и один потоковый `POST` на отдачу; `packet-up` — `GET` на скачивание, отдача нарезается на запросы
  `POST {path}{session}/{seq}` (проходит любой CDN и обратный прокси); `auto` — `stream-one` с REALITY, иначе
  `packet-up`.
- **HTTP:** HTTP/2 поверх TLS и REALITY; HTTP/1.1 без TLS или с ALPN `http/1.1` — только `packet-up`. HTTP/3 нет.
- **XMUX** (`xmux`): HTTP/2-соединения переиспользуются и выводятся из оборота по числу сессий
  (`c_max_reuse_times`), запросов (`h_max_request_times`) или по времени (`h_max_reusable_secs`), чтобы долгие
  TLS-соединения не выделялись. `max_concurrency` — как в Xray: новое соединение, только когда на каждом уже столько
  сессий. `max_connections` — потолок с ростом по требованию: новое соединение открывается, только пока все
  имеющиеся заняты, иначе сессия садится на наименее загруженное (из равных — на самое свежее); у потолка сессии ждут
  идущих подключений (до 5 с), а не открывают свои; дольше — садятся на любое живое соединение сверх
  `max_concurrency`, а если соединений ещё нет, сверх потолка одновременно дозваниваются не больше двух. UDP-сессии
  берут соединения из отдельного пула (большая TCP-загрузка не делит с ними окно h2) и по умолчанию садятся на любое
  живое; явный `max_concurrency` действует и там. `max_connections` — общий потолок обоих пулов. Без `xmux` — до 8 соединений, 600–900 запросов, 1800–3000 с
  (у Xray без `xmux` `maxConnections` = 3; 8 — наше отличие: восемь параллельных загрузок не делят три туннеля).
  Соединение без сессий дольше 120 с закрывается, два самых свежих остаются. `h_keep_alive_period`
  (`hKeepAlivePeriod`): HTTP/2 PING после стольких секунд без входящих кадров, как `ReadIdleTimeout` в Xray (0 — 45 с,
  отрицательное — без PING); нет ответа 15 с — соединение выводится из оборота.
- В `stream-one` и `stream-up` запись идёт прямо в тело HTTP/2-запроса, скачивание читает отдельная задача. Поток,
  закрытый без shutdown (обрыв relay), сбрасывает запрос (`RST_STREAM CANCEL`), скачивание останавливается, сессия
  освобождает соединение.
- В `packet-up` отказ любого `POST` отдачи (ошибка соединения или статус не 2xx) сразу завершает сессию: запрос
  скачивания сбрасывается (`RST_STREAM CANCEL` в HTTP/2, закрытие в HTTP/1.1), поток отдаёт EOF, соединение
  освобождается; ожидание следующей записи не нужно (#67).
- `path` (может нести query), `host` (по умолчанию имя TLS/REALITY, затем адрес сервера), `headers` (без `Host`),
  браузерные заголовки, `no_grpc_header` (без `Content-Type: application/grpc` у потоковой отдачи),
  `sc_max_each_post_bytes` (по умолчанию 1 000 000) и `sc_min_posts_interval_ms` (30) для `packet-up`.
- **Отдача в заголовках и cookie** (только `packet-up`): `uplink_data_placement` — `body` (по умолчанию; `auto` — то
  же), `header` или `cookie`. Пакет кодируется base64url без `=` и режется на куски `uplink_chunk_size` (3000–4000 в
  заголовках, 2–3 КиБ в cookie, не меньше 64) с ключами `{uplink_data_key}-{i}` (заголовки, `X-Data`) или
  `{uplink_data_key}_{i}` (пары одного `Cookie`, `x_data`); тело запроса пустое. Сервер Xray читает не больше
  `serverMaxHeaderBytes` (8192 по умолчанию) — `sc_max_each_post_bytes` для этих режимов нужно снизить (например до
  2000–4000), иначе пакет не влезет.
- **Дополнение:** по умолчанию случайный `x_padding` (100–1000 байт, `x_padding_bytes`, не больше 65 536) в `Referer:
  …?x_padding=…`. С `x_padding_obfs_mode` — как в Xray: `x_padding_placement` (`query`, `header`, `cookie`,
  `queryInHeader` — по умолчанию), `x_padding_key` (`x_padding`), `x_padding_header` (`X-Padding`), `x_padding_method`
  (`repeat-x` или `tokenish` — случайный base62, длина которого считается в байтах HPACK Huffman, а не в символах).
- **Метаданные для CDN:** `session_id_placement` и `seq_placement` (`path` по умолчанию, `query`, `header`, `cookie`),
  ключи `session_id_key` / `seq_key` (`X-Session` / `X-Seq` в заголовках, `x_session` / `x_seq` в query и cookie),
  свой алфавит ID (`session_id_table`, в том числе именованные алфавиты Xray, URL-safe ASCII) с длиной
  `session_id_length` (1–256, пространство не меньше 2^31 ID, короткие алфавиты с точкой отклоняются), метод отдачи
  `uplink_http_method` (`POST` по умолчанию, `GET` с телом — только в `packet-up`, а также `PUT`, `PATCH`, `DELETE`).
  Ключи метаданных и дополнения проверяются до подключения: зарезервированные заголовки HTTP (`Host`,
  `Content-Length`, `Cookie`, `Content-Type`, …) и совпадающие ключи (в том числе дополнения и отдачи) — ошибка.
- Один построитель запроса для HTTP/1.1 и HTTP/2: query из `path` сохраняется побайтно, кроме ключей транспорта;
  старые значения транспортных query/cookie не подменяют новые; у скачивания нет номера последовательности.
- TLS, SNI, HTTP Host и адрес сервера независимы: клиент держит TLS до edge CDN, даже если origin принимает XHTTP
  без TLS. Не реализованы: HTTP/3, `downloadSettings`.

### 11.6 Фрагментация ClientHello

`fragment: {"length": "100-200", "interval": "10-20", "sni_split": false}` у VLESS, VMess, Trojan, TrustTunnel с TLS
или REALITY (и у `link`). Первая запись (ClientHello) режется на несколько TLS-записей случайного размера из
`length`, каждая уходит отдельной записью TCP (`write` + `flush`, сокет с TCP_NODELAY — отдельным сегментом) после
паузы из `interval` (мс), как `fragment` у freedom Xray; при `interval` 0 все записи уходят одной записью TCP, как у
`tlshello` Xray. DPI, ищущий имя сервера в первом сегменте или первой записи, видит только часть. `sni_split`:
одна из границ записей проходит ровно посередине имени сервера (расширение `server_name`), так что целиком имени нет
ни в одной записи; записи до и после неё по-прежнему режутся по `length` (у Chrome расширения перемешаны, и имя
бывает в конце ClientHello — первая запись всё равно маленькая); без SNI (сервер по IP) — обычный разрез. TLS разрешает сообщению рукопожатия
занимать несколько записей, серверы это принимают.

**Настройка клиента** (вкладка «TLS», «Фрагментация ClientHello») включает это для всех серверов с TLS или REALITY
(VLESS, VMess, Trojan, TrustTunnel; у Hysteria 2 и NaiveProxy фрагментации нет) через `fragment` у `link`, в том числе
для участников балансировщика — его проверки идут с той же фрагментацией. Пресеты: «Лёгкая» — `100-200` байт,
`1-5` мс; «Средняя» — `10-100`, `10-20`, `sni_split`; «Агрессивная» — `5-30`, `5-10`, `sni_split`; «Своя» — свои
диапазоны и галочка разреза имени. По умолчанию выключено (`fragment_preset: off` в `state.json`).

Из ссылки (VLESS, VMess, Trojan) фрагментация берётся из `fm` — `finalmask` Xray 26 (сверено с v26.10.31):
`{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"10-20","delay":"10-20"}}]}` →
`length`, `interval` = `delay` (без `delay` — 0, записи одной записью TCP; поля `interval` у маски нет, Xray его не
читает — панели, копирующие его из старого `fragment`, получают то же, что у Xray; из списков `lengths`/`delays`
берётся первый диапазон). Нет `fm` с маской `fragment` — старый `fragment=` (`tlshello` и диапазоны: сначала длина,
затем пауза). Фрагментация ссылки главнее `fragment` у `link` (настройки клиента, в том числе её пресетов). Маска `fragment` с `packets` не
`tlshello` (у Xray `""` и `1-3` режут записи TCP, а не TLS) — `Unsupported`, сервер отклоняется; ошибка в
`length`/`delay` — ошибка конфигурации, как у Xray. Пропускаются с предупреждением в журнале, не отклоняя сервер:
`maxSplit`, вторая маска `fragment`, маски `noise`, `header-custom` и другие, UDP-маски, `fm` без TLS/REALITY.
Клиент переносит `streamSettings.finalmask` Xray JSON в `fm`, а старую схему — `sockopt.dialerProxy` на `freedom` с
`settings.fragment` (`packets: tlshello`, `length`, `interval` → `delay`, `maxSplit`) — в такую же маску; цепочки
через другой прокси, `noises` и `packets` диапазоном не переносятся.

### 11.7 Hysteria 2

Публичная спецификация: https://v2.hysteria.network/docs/developers/Protocol/

```json
{ "type": "hysteria2", "tag": "hy2", "server": "hy.example", "port": 443, "password": "user:pass",
  "sni": "hy.example", "pinned_sha256": [], "salamander_password": "obfs-key" }
```

- `password` — вся строка аутентификации (до 4096 байт, допустимое значение заголовка HTTP); `sni` по умолчанию —
  `server`; `pinned_sha256` — leaf-пины поверх WebPKI; `salamander_password` — 4–4096 байт.
- Одно QUIC-соединение на outbound (quinn, TLS 1.3, ALPN `h3`, проверка WebPKI; отключения проверки нет), общее для
  TCP и UDP. Сокет создаёт `SocketFactory` (protect и привязка — до передачи в quinn). Keepalive 10 с, idle 30 с.
- **Salamander:** каждый UDP-пакет — `salt[8]` и QUIC-пакет, сложенный по XOR с BLAKE2b-256(пароль ‖ salt); GSO
  выключен, пакеты GRO разбираются по одному, MTU discovery не используется (1200-байтные пакеты с учётом 8 байт соли).
  Это обфускация, защита — по-прежнему QUIC/TLS.
- **Аутентификация:** HTTP/3 `POST https://hysteria/auth` с `Hysteria-Auth`, `Hysteria-CC-RX: 0` и случайным
  `Hysteria-Padding`. Успех — только статус 233; `Hysteria-UDP` говорит, разрешён ли UDP.
- **TCP:** двунаправленный QUIC-поток, запрос `varint 0x401 | varint длина | host:port | varint длина | padding`,
  ответ `status u8 | varint длина | сообщение | varint длина | padding`; status ≠ 0 — отказ (текст сервера в лог не
  попадает).
- **UDP:** QUIC datagram `session u32 | packet u16 | fragment u8 | count u8 | varint длина | host:port | данные`,
  фрагменты до 1200 байт. Сборка ограничена: 8 пакетов, 128 КиБ, 5 с на пакет; очередь потока — 32 пакета, при
  переполнении отбрасываются пакеты этого потока, остальные не ждут; не больше 256 UDP-сессий на соединение.
- **Переподключение:** закрытое соединение заменяется только для новых потоков, открытые не переигрываются. Подключение
  одно на всех (остальные ждут его), к каждому адресу не дольше 10 с. Если оно не удалось, потоки, пришедшие в
  следующие 2 с, сразу получают ту же ошибку, а не ждут каждый свои 10 с.
- Скорости (Brutal) не используются: управление перегрузкой — штатное в quinn. Не реализованы: Hysteria 1, port
  hopping, ECH, другие obfs. Подробности и команды проверки — [HYSTERIA2.md](HYSTERIA2.md).
- **За `detour`** (§11.19) Hysteria 2 работает поверх UDP-канала предыдущего звена: QUIC получает вместо сокета
  адаптер к `connect_udp` этого звена, а TCP-потоки Hysteria 2 идут в том же QUIC. Нужны `udp_capable` звено и
  MTU канала не меньше 1200; port hopping с `detour` не поддерживается. Подробности — §11.19.

### 11.8 Shadowsocks AEAD

Публичная спецификация: https://shadowsocks.org/doc/aead.html

- Методы: `aes-128-gcm` (ключ 16, соль 16), `aes-256-gcm` (32/32), `chacha20-ietf-poly1305` (32/32); tag 16 байт,
  nonce 12 байт.
- Мастер-ключ — EVP_BytesToKey(MD5, без соли, 1 итерация): `D_0 = ""`, `D_i = MD5(D_{i-1} || password)`, ключ —
  первые key_len байт `D_1||D_2||…`. Подключ сессии — `HKDF-SHA1(master_key, salt, "ss-subkey")`.
- **TCP:** каждое направление начинается со своей случайной соли, затем чанки `[enc(len u16 BE)+tag][enc(payload)+tag]`,
  len ≤ 0x3FFF; nonce — 12-байтный little-endian счётчик, +1 после **каждой** операции seal/open. Первый payload
  клиента начинается с адреса в формате SOCKS5; адрес и первые данные идут одним чанком, если данные готовы за 5 мс
  (чтение просыпается, как у VLESS). Ошибка тега — закрыть соединение без ответа.
- **UDP:** датаграмма `salt | seal(subkey, nonce = 0, socks_addr || payload)`, ответ того же формата, адрес в ответе
  проверяется и отбрасывается.
- Пароль короче 16 символов — предупреждение: ключ из EVP_BytesToKey(MD5) подбирается офлайн по записанному трафику.

### 11.9 VMess

Как у клиента Xray, байт в байт (исходники Xray `proxy/vmess/{aead,encoding}`, `common/crypto/auth.go`):

```json
{ "type": "vmess", "tag": "vm", "server": "vm.example", "port": 443, "uuid": "…", "security": "auto",
  "tls": { "sni": "cdn.example" }, "ws": { "path": "/ws", "host": "cdn.example" } }
```

- Только AEAD-заголовок (alterId 0; `aid` в ссылках игнорируется, как в Xray). `security`: `auto` (AES-128-GCM на
  x86-64 и ARM64, иначе ChaCha20-Poly1305 — как выбирает Xray), `aes-128-gcm`, `chacha20-poly1305`; `none` и `zero`
  — тоже `auto`: так их отправляет клиент Xray с 26.7 (XTLS/Xray-core#6303), а его сервер тело без шифрования
  отклоняет; шифр выбирает клиент, сервер принимает любой. Другие значения — `Unsupported` с названием шифра.
- **Запрос:** `auth_id(16) | sealed len(2+16) | nonce(8) | sealed header(+16)`. Ключ пользователя —
  `MD5(uuid ‖ "c48619fe-8f02-49e0-b9e9-edf763e17e21")`; `auth_id` = AES-128(KDF(key, "AES Auth ID Encryption"),
  время(8) ‖ random(4) ‖ CRC32); длина и заголовок — AES-128-GCM с ключами и nonce из KDF (соли
  `VMess Header AEAD Key[_Length]` / `Nonce[_Length]`, путь `auth_id`, `nonce`), AAD = `auth_id`. KDF — вложенные
  HMAC: внешний слой на каждый элемент пути, внутри HMAC-SHA256 с ключом `VMess AEAD KDF`.
- **Заголовок:** `1 | iv(16) | key(16) | v | options | pad<<4|security | 0 | cmd | port | atyp | addr | random(pad) |
  FNV-1a32`; options = `ChunkStream | ChunkMasking | GlobalPadding` (0x0D), atyp 1/2/3 = IPv4/домен/IPv6, cmd 1 = TCP,
  2 = UDP.
- **Тело:** чанки `len(2) ^ mask | sealed data | random padding`; SHAKE128(iv) выдаёт каждому чанку сначала длину
  дополнения (`% 64`), затем маску длины. Nonce — 16-битный счётчик чанков поверх iv; после 65 536 чанков он идёт по
  кругу, как у Xray (закрыть поток значило бы рвать любой поток длиннее ~500 МБ). Данных в чанке до 8110 байт; чанк
  без данных — конец потока, он уходит при `shutdown`. Ключ ChaCha — `MD5(key) ‖ MD5(MD5(key))`.
- **Ответ:** `sealed len(2+16) | sealed (v | options | cmd | cmd_len | cmd)(+16)` под ключами из
  `SHA-256(key)[..16]` / `SHA-256(iv)[..16]` (соли `AEAD Resp Header [Len] Key/IV`), затем чанки тем же способом.
  Неверный `v` — ошибка; команда (динамический порт Xray) игнорируется.
- Заголовок уходит вместе с первыми данными или один через 5 мс, если клиент ждёт сервер (как у VLESS). UDP: одна
  датаграмма — один чанк (1–8110 байт), без Mux/XUDP.
- Транспорты: TCP, TLS (§11.2, фрагментация §11.6), WebSocket и HTTPUpgrade (§11.10), в том числе поверх TLS.

### 11.10 WebSocket и HTTPUpgrade

`ws: {"path": "/ws", "host": "cdn.example", "httpupgrade": false, "headers": {"User-Agent": "…"}}` (у VLESS, VMess и
Trojan). Клиентская часть RFC 6455 поверх TCP или TLS: `GET <path>` с `Host` (из `host`, иначе `Host` из `headers` —
так в старых конфигах Xray, иначе TLS SNI, иначе сервер — как у Xray), `User-Agent` из `headers`, а без него —
текущего Chrome, остальные `headers` (как `wsSettings.headers` у Xray и `transport.headers` у sing-box: некоторые
серверы за nginx отдают `101` только запросу с нужным User-Agent, а остальным — `200` и сайт), затем
`Connection: Upgrade`, `Upgrade: websocket`, случайный `Sec-WebSocket-Key`. Заголовки самого Upgrade (`Connection`,
`Upgrade`, `Sec-WebSocket-*`) и `Content-Length` / `Transfer-Encoding` из `headers` не берутся; одно имя без учёта
регистра — один заголовок. Проверка: имя — токен HTTP до 128 байт, в значении нет управляющих символов (кроме
табуляции), значение до 2 КиБ, не больше 32 заголовков и 8 КиБ на все; ответ — только `101` с `Upgrade: websocket` и верным
`Sec-WebSocket-Accept`. Данные — бинарные кадры с маской (до 16 КиБ), принимаются кадры до 1 МиБ; ping получает pong
(пока неотправленного меньше 20 КиБ, иначе ping остаётся без ответа — сервер, который шлёт ping и не читает, не
раздувает очередь), close — ответный close и конец потока; текстовые кадры и расширения — ошибка. `?ed=` (ранние данные Xray в заголовке)
из пути убирается, ранние данные не используются. С `httpupgrade: true` после `101` поток идёт как есть, без кадров
(транспорт HTTPUpgrade Xray и sing-box); запрос — без `Sec-WebSocket-Key` и `Sec-WebSocket-Version`, а
`Sec-WebSocket-Accept` в ответе не нужен: сервер sing-box запрос с ключом считает настоящим WebSocket и отвечает
404, Xray принимает оба. С TLS ALPN всегда `http/1.1`.

### 11.11 TrustTunnel

Публичная спецификация: https://github.com/TrustTunnel/TrustTunnel/blob/master/PROTOCOL.md (HTTP/2).

```json
{ "type": "trusttunnel", "tag": "tt", "addresses": ["203.0.113.1:443"], "hostname": "vpn.example",
  "sni": null, "username": "u", "password": "p", "certificates": [], "has_ipv6": true, "fragment": null,
  "fingerprint": null }
```

- Одно TLS-соединение (ALPN `h2`, иначе ошибка) на все потоки outbound-а; ClientHello — отпечаток `fingerprint`
  (§11.2, по умолчанию `chrome`; `none` — ClientHello rustls). `hostname` — имя, на которое проверяется
  сертификат, и SNI; `sni` — другое имя в SNI при той же проверке на `hostname`. `certificates` (base64 DER) —
  доверять только им вместо публичных корней (самоподписанный сертификат эндпоинта). Отключить проверку нельзя.
  `addresses` пробуются по порядку; `fragment` — фрагментация ClientHello (§11.6, «anti-DPI» официального клиента).
- **TCP:** HTTP/2 `CONNECT host:port` (`[v6]:port`) с `proxy-authorization: Basic base64(user:password)` и
  `user-agent: <ОС> unbihex`; `200` — поток стал байтовым, конец — `END_STREAM`; `407` — неверный логин, соединение
  сбрасывается, повтора нет; другой статус — отказ. Без ответа 30 с — соединение считается мёртвым.
- **UDP:** один поток `CONNECT _udp2` на все UDP-потоки. Клиент → эндпоинт: `len(4) | src(16) | sport(2) | dst(16) |
  dport(2) | 0 | данные` (IPv4 дополняется 12 нулями, имени приложения нет); обратно — без байта имени. Каждому потоку
  выдаётся свой условный адрес-источник; ответ доставляется, только если пришёл от цели потока. В кадре только IP:
  UDP к домену — `Unsupported` (резолвить имя снаружи туннеля значило бы светить его). Очередь потока — 32 датаграммы.
- `has_ipv6: false` — IPv6-цели отклоняются, приложения переходят на IPv4.
- Соединение: окна 2 МиБ на поток и 16 МиБ на соединение. Простоявшее 30 с соединение перед новым потоком проверяется
  HTTP/2 PING (5 с); не ответило — открывается новое. Сбой соединения при открытии потока — одна попытка на новом.
- Официальный эндпоинт шлёт пустой DATA-кадр каждый раз, когда его окно к нам исчерпано; h2 разрывает соединение
  после 100 таких кадров за всю его жизнь. В `vendor/h2` (свой патч, `UNBIHEX-PATCH.md`) каждые 16 КиБ полученных
  данных возвращают одну единицу этого лимита (подряд — по-прежнему не больше 100); включено только у TrustTunnel.
- **HTTP/3** (`quic: true`, в ссылке `protocol` 2, §11.20): те же CONNECT-потоки, заголовки, ответы и кадры `_udp2`
  поверх HTTP/3 (QUIC, ALPN `h3`). `fingerprint` и `fragment` к QUIC не применяются (`fragment` — с предупреждением);
  `certificates`, `hostname` и `sni` — как у HTTP/2.
- Не реализованы: `client_random_prefix` / `client_random_auth_key`, ICMP (`_icmp`), проверка `_check`,
  автовыбор HTTP/3 с откатом на HTTP/2 (протокол задаётся явно).

### 11.12 Trojan

Формат на проводе — как у Xray и sing-box (исходники Xray `proxy/trojan/protocol.go`):

```json
{ "type": "trojan", "tag": "tj", "server": "tj.example", "port": 443, "password": "…",
  "tls": { "sni": "tj.example", "fingerprint": "chrome" }, "reality": null, "ws": null, "fragment": null }
```

```
запрос:   hex(SHA-224(password)) (56 B) | CRLF | command (1 B) | atyp | address | port | CRLF | payload…
command:  0x01 = TCP, 0x03 = UDP;  atyp/address/port — как в SOCKS5 (0x01 IPv4, 0x03 домен, 0x04 IPv6), port BE
UDP-пакет (в обе стороны): atyp | address | port | length (2 B BE) | CRLF | payload
```

- Пароль — любая непустая строка; на провод уходят 56 строчных hex-цифр его SHA-224. Ответного заголовка нет: всё,
  что пришло от сервера, — данные. Сервер без нужного пароля уводит соединение на свой fallback или закрывает его.
- Заголовок уходит вместе с первыми данными клиента или один через 5 мс, как у VLESS (§11.1).
- UDP (command 0x03): один поток на адрес назначения; заголовок — с первым пакетом. Данных в пакете до 8192 байт, как
  у Xray (больший пакет — ошибка); адрес в ответных пакетах не сверяется (Xray пишет туда адрес, куда отправил).
- Нужен TLS (§11.2, фрагментация §11.6) или REALITY (§11.3); без них, с обоими сразу и с пустым паролем — ошибка
  конфига. Транспорты: TCP, WebSocket и HTTPUpgrade (§11.10) поверх TLS. REALITY — только поверх TCP, как в Xray.

### 11.13 SOCKS5-клиент

RFC 1928/1929: CONNECT, опционально логин и пароль. Домены передаются как ATYP 3, без локального резолвинга.
`connect_udp` → `Error::Unsupported` (DNS через такой outbound идёт по TCP, §8.2).

### 11.14 Direct

- TCP: домен резолвится (§8.3) и проверяется Dispatcher-ом (§6.1); адреса пробуются по очереди с таймаутом 5 с на
  адрес. UDP: `udp_bind` и `connect` на цель. Сокеты — только из SocketFactory.
- Цель — fake-IP без отображения — ошибка (защита от петли).

### 11.15 Block

`connect_tcp` и `connect_udp` сразу возвращают `Error::Blocked`; входящее соединение закрывается (TCP RST, если стек
позволяет). Имена, которые блокирует доменное правило, DNS-сервер TUN не резолвит (§8.2).

### 11.16 Balancer

`{"type": "balancer", "tag", "outbounds": [теги], "strategy"?, "probe_url"?, "probe_url_fallback"?, "probe_interval_secs"?, "probe_timeout_secs"?, "latency_threshold_ms"?, "min_dwell_secs"?, "switch_ratio_percent"?}`
— группа других outbound-ов (issue #46); каждое **новое** соединение идёт через один из них, открытые остаются, где были.

- `outbounds` — теги участников по порядку, непустой список без повторов; участник — не балансировщик. Неизвестный тег —
  ошибка конфига. Участник, который не удалось собрать (имя сервера не резолвится), исключается с предупреждением, если
  он входит в балансировщик; без единого участника — ошибка.
- `strategy`: `fallback` (по умолчанию) — первый живой по порядку; `leastPing` (или `least_ping`) — живой с
  наименьшей сглаженной задержкой (EWMA проверок, α = 0,3; неудачная проверка сбрасывает её). Гистерезис: здоровый
  текущий участник держится не меньше `min_dwell_secs` (60; 0..=86400; первый выбор после старта не держится), потом
  уступает только тому, чья задержка не больше `switch_ratio_percent` (70; 1..=100) % его задержки и меньше её хотя бы на 50 мс. Сбой текущего или «медленный»
  по порогу (ниже) — смена сразу. Ещё не
  проверенные считаются живыми и идут после измеренных; известные как неработающие — в конце (если не работает
  никто, пробуются все).
- `latency_threshold_ms` (0 — выключено, по умолчанию): участник, выбранный стратегией, у которого 2 проверки подряд
  дали задержку выше порога (или не прошли), уступает место самому быстрому живому участнику с задержкой ниже порога,
  если тот быстрее хотя бы на пятую часть порога (не меньше 50 мс). Текущий участник, у которого всё в порядке,
  остаётся; если ниже порога нет никого подходящего, тоже остаётся текущий — группа, медленная целиком, не
  перебирает участников по кругу. Решение принимается после каждой проверки и сразу становится текущим участником.
- Проверка: `GET` на `probe_url` (по умолчанию `https://www.gstatic.com/generate_204`, `http://` или `https://`;
  TLS — собственный ClientHello rustls, ALPN `http/1.1`) через каждого участника параллельно — сразу при сборке, потом
  каждые `probe_interval_secs` (60) и не раньше чем через 5 с после сбоя соединения. Живой — ответ **2xx** за
  `probe_timeout_secs` (5): 204 у `generate_204`, 200 у `captive.apple.com`; 3xx (перенаправление портала) — не успех.
  Задержка — время до строки статуса.
- `probe_url_fallback` (необязательный, тот же формат): если `probe_url` не ответил (ошибка, не 2xx, тайм-аут), через
  участника запрашивается он, со своим `probe_timeout_secs`; ответил — участник жив (задержка — время ответа запасного
  адреса). Не ответили оба — участник неработающий.
- Соединение (TCP и UDP): участники по этому порядку; ошибка или 4 с без ответа (последнему — весь
  `handshake_timeout`) — участник помечается неработающим, проверка запускается раньше, соединение пробует
  следующего. `Unsupported` у UDP (SOCKS5) не считается сбоем.
- `Instance::balancers()` — для каждого балансировщика текущий участник (через кого шло последнее соединение) и
  состояние участников (`alive`, `delay_ms`). Проверка останавливается, когда балансировщик заменён hot reload.
- Балансировщик и `detour` (§11.19): балансировщик может быть целью `detour` (тогда звено перед сервером выбирается на
  каждое новое соединение, живые потоки остаются у своего звена) и участник может иметь `detour` (здоровье участника —
  это путь через звено перед ним: сбой того звена делает участника неработающим). Несколько участников с одним
  `detour` делят один экземпляр звена перед ними. Участник, чьё звено не удалось собрать, исключается с
  предупреждением, как и участник с неразрешившимся именем. `detour` участника на ту же группу — цикл (ошибка конфига).

### 11.17 NaiveProxy

`{"type": "naive", "tag", "server", "port", "username", "password", "sni"?, "certificates"?, "padding"?, "fingerprint"?, "quic"?}`
— клиент NaiveProxy (issue #15), как его понимают NaiveProxy и sing-box (`protocol/naive`).

- Одно TLS-соединение (ALPN `h2`, ClientHello Chrome, если не задан `fingerprint`; §11.2) и HTTP/2 с SETTINGS и
  WINDOW_UPDATE выбранного браузера, как у XHTTP (§11.5). Каждый TCP-поток — `CONNECT host:port` с
  `proxy-authorization: Basic base64(user:password)`; 200 — поток открыт, 407 — неверный логин или пароль, другое —
  отказ. Соединение, простоявшее 30 с, проверяется PING (5 с) перед новым потоком; обрыв соединения при CONNECT —
  одна повторная попытка на новом. Сертификат — по корням WebPKI или только по `certificates` (base64 DER), имя —
  `sni`, иначе `server`.
- Дополнение (`padding`, по умолчанию включено): запрос несёт заголовок `padding` — 30–61 байт, первые 16 случайны из
  ``!#$()+<>?@[]^`{}`` (их не сжимает Хаффман HPACK), остальные `~`. Если и ответ несёт `padding`, первые 8 записей и
  первые 8 кадров чтения в каждом направлении — `data_len(be16) | padding_len(u8) | data | padding_len нулей`
  (`padding_len` случайно 0–255, `data` до 65 535 байт, большая запись делится); дальше байты идут как есть. Без
  заголовка в ответе (старые серверы) — без дополнения. sing-box отвергает CONNECT без `padding` (400).
- UDP в NaiveProxy нет: `connect_udp` — `Unsupported` (UoT sing-box — его собственное расширение, не поддерживается).
- **HTTP/3** (`quic: true`, `naive+quic://`, sing-box `quic: true`; §11.20): те же CONNECT, заголовок и кадры
  дополнения поверх HTTP/3 (QUIC, ALPN `h3`). `fingerprint` к QUIC не применяется (ClientHello rustls).

### 11.18 gRPC

`grpc: {"service_name": "svc", "authority"?, "multi_mode"?, "user_agent"?}` (у VLESS, VMess и Trojan) — транспорт gRPC
(«gun») Xray (`grpcSettings`) и sing-box (`transport.type = grpc`), `outbound/grpc.rs`.

- Одно соединение HTTP/2 на outbound (поверх TLS, REALITY или TCP) на все потоки, как общий `ClientConn` Xray;
  соединение, простоявшее 30 с, проверяется PING (5 с) перед новым вызовом, после GOAWAY или обрыва — одна повторная
  попытка на новом. TLS предлагает `h2`: если в `alpn` ссылки его нет — список Xray по умолчанию `h2, http/1.1`
  (с отпечатком профиль ставит свой ALPN, как uTLS в Xray). Согласованный ALPN не проверяется — так же gRPC-Go в Xray.
- Каждое TCP-соединение (и поток UDP / Mux.Cool) — двунаправленный вызов `POST /<serviceName>/Tun`
  (`/<serviceName>/TunMulti` при `multi_mode`) с `content-type: application/grpc`, `user-agent`, `te: trailers`.
  Имя сервиса экранируется как `url.PathEscape` Go; имя, начинающееся с `/`, — целый путь, как в Xray: `/a/b/tun`
  вызывает `/a/b/tun`, серверная форма `/a/b/tun|tunMulti` даёт второе имя для `multi_mode`; пустое имя — `//Tun`.
  `:authority` — `authority`, иначе SNI TLS, иначе имя сервера (без REALITY), иначе `host:port`. `user_agent`:
  `chrome` (по умолчанию, как Xray 26), `firefox`, `edge`, `golang` (пустой) или значение как есть.
- Вызов не ждёт ответа сервера: заголовок протокола уходит с первыми данными. Сообщение — `0 | длина (be32) |
  Hunk { bytes data = 1; }` (до 32 КиБ данных); принимаются `Hunk` и `MultiHunk` (несколько `data` склеиваются,
  незнакомые поля пропускаются) до 4 МиБ; сжатое сообщение — ошибка. Ответ не 200 или `grpc-status` ≠ 0 без тела —
  ошибка (12 — «нет такого сервиса», неверный `serviceName`). Закрытие записи — END_STREAM, конец ответа (трейлеры или
  RST_STREAM NO_ERROR) — конец чтения.

### 11.19 Цепочки (`detour`)

Клиент → A → B [→ C] → интернет: сайт видит только последний сервер, A видит соединение до B, но не его содержимое.
Аналоги: `dialerProxy` у Xray, `detour` у sing-box.

```json
{ "type": "vless", "tag": "a", "server": "a.example", "port": 443, "uuid": "…" },
{ "type": "trojan", "tag": "b", "server": "b.example", "port": 443, "password": "…", "detour": "a" }
```

- **Длина.** До 3 серверов в ряд (A → B → C, глубина `detour` ≤ 2); для балансировщика считается худший участник.
  Fallback на direct запрещён. `detour` на `direct`/`block` и на балансировщик, у которого (в том числе через вложенные) есть
  участник `direct` или `block`, отвергается при загрузке и в `build_order` (`outbound X: detour "g" reaches direct/block
  outbound "d"`); цепь, собранная без валидации, даёт ошибку сборки. Ограничение «по умолчанию 2» — настройка клиента, ядро всегда допускает 3.
- **Сборка.** Outbound-ы собираются в топологическом порядке (`build_order`): то, что нужно outbound-у (цель его
  `detour`, участники балансировщика), собирается раньше, остальное — в порядке конфига. Ошибки `build_order` те же, что
  у проверки конфига (§5.2); он не использует рекурсию. Hot reload пересобирает всё целиком.
- **Как идёт соединение.** Звено B вместо TCP-сокета просит поток у A: `A.connect_tcp` к `host:port` сервера B. Дальше
  всё как у обычного сервера: TLS, REALITY, uTLS, WebSocket, gRPC, XHTTP, Mux, Vision, пакетный заголовок B идут внутри
  потока A. Отпечаток uTLS виден только первому звену. Каждый новый поток B открывает новое соединение A (если у A нет
  Mux или `xhttp`-пула): Mux у A рекомендуется. Vision у B работает с padding; прямое чтение без TLS (direct copy) —
  поверх потока A, а не сокета.
- **DNS.** Имя B уходит к A как имя (IP-литерал — как IP) и резолвится на стороне A своим резолвером, ответ может
  отличаться от локального. Локально имя B не резолвится, `server_resolver` для него не вызывается, при отказе A
  локального резолва вместо него нет.
- **Fail-closed.** Любая ошибка звена (подключение, рукопожатие, аутентификация) — ошибка соединения; никакого
  подключения к B напрямую, fallback на direct и повтора мимо цепочки нет. Ошибка звена называет его:
  `chain: hop "a": …` (ближайшее к сбою звено, у вложенной цепочки — самое внутреннее); сбой самого B без
  префикса хопа. Причина (`timeout`, `handshake`, …) берётся из вложенной ошибки.
- **`fragment`** у сервера с `detour` игнорируется с предупреждением: ClientHello B зашифрован слоем A. Фрагментацию
  ставят на первое звено. Для `trusttunnel` с `detour` берётся первый адрес из `addresses`.
- **Bypass-маршруты (§12).** `Instance::server_ips()` содержит адреса только первого звена: у `ServerEndpoint` сервера с
  `detour` адресов нет. Сервер за `detour` в TUN не петляет, потому что идёт внутри потока A.
- **Балансировщики.** §11.16.

**UDP.** `PacketStream` от
`A.connect_udp(Session{ target = B })` — канал датаграмм к одному адресу B; все исходящие датаграммы B идут в него, все
входящие приходят из него, а адрес пакета до B кодирует протокол A.
- *Shadowsocks-UDP как B:* `SsUdp` держит `Box<dyn PacketStream>` из `ServerEndpoint::udp` вместо `UdpSocket`; шифрование и
  заголовок адреса не меняются; приёмный буфер потока один на поток, без аллокации на пакет. Если A не умеет UDP, ошибка — только у UDP-потока (с хопом), TCP работает.
- *Hysteria 2 как B:* `ChainUdpSocket` реализует `quinn::AsyncUdpSocket` поверх `Box<dyn PacketStream>` (очередь
  отправки 32, приёма 64 датаграммы; две задачи, прерываемые при drop). `Transmit.destination` игнорируется; пир у
  quinn виртуальный (IP-литерал B, иначе зарезервированный `240.0.0.1:port`), и он же отдаётся как `RecvMeta.addr`;
  SNI и проверка сертификата идут по `server`. GSO, GRO и ECN выключены. Salamander ложится поверх без изменений (его восемь байт соли входят в требуемый размер).
  Закрытие: drop сокета прерывает обе задачи и закрывает поток у A; ошибка отправки или приёма у A — смерть канала:
  `try_send` и `poll_recv` дают `BrokenPipe`, драйвер quinn завершается, соединение закрывается.
- *MTU:* QUIC B стартует с `initial_mtu = min_mtu = 1200`, поиск MTU выключен. Если `PacketStream::max_payload()` у A
  меньше 1200 (1208 с Salamander) — ошибка `chain: hop "a": chain: hop cannot carry QUIC packets (max m < 1200)`, B не
  стартует. Лимит есть у звена на настоящем UDP (Shadowsocks: 1452 минус соль, тег и адрес); Hysteria 2 как A
  фрагментирует сам и лимита не объявляет. Если A несёт датаграммы по TCP
  (VLESS, VMess, Trojan, TrustTunnel, в том числе дальше по цепочке), QUIC идёт поверх TCP-канала, возможна потеря
  скорости: один `warn` на сборку (`QUIC over tcp-based detour …`).
- *Валидация:* QUIC-сервер (Hysteria 2; NaiveProxy и TrustTunnel с `quic: true`, §11.20) с `detour` на A, который не
  умеет UDP (`socks`, `naive`; для балансировщика — любой такой участник, для цепочки — любое такое звено), — ошибка
  конфига `outbound X: detour target Y cannot carry UDP` (для ссылки-`link` то же). Port hopping в Hysteria 2 не реализован, поэтому его нет и с `detour`. Во время работы (`A.connect_udp` вернул ошибку) — ошибка с хопом
  и штатный backoff повторного подключения Hysteria 2 без fallback на direct. Смерть A закрывает QUIC-соединение;
  следующее соединение подключается заново через A.
- `Outbound::udp_capable()` (по умолчанию `true`; `false` у SOCKS5 и NaiveProxy; у балансировщика — все участники) —
  защита для outbound-ов, собранных без проверки конфига; статически то же даёт `OutboundConfig::udp_capable`.

### 11.20 HTTP/3 CONNECT (`outbound/h3conn.rs`)

Общий транспорт TrustTunnel (§11.11) и NaiveProxy (§11.17) с `quic: true`.

- Одно QUIC-соединение на outbound (quinn, TLS 1.3, ALPN `h3`, ClientHello rustls), общее для всех потоков; сокет
  защищён и привязан, как все сокеты ядра (§9). Адреса сервера пробуются по порядку, 15 с на рукопожатие QUIC и
  HTTP/3. keep-alive 10 с, простой 30 с; окна 6 МБ на поток и 15 МБ на соединение (как у Chromium).
- Поток — HTTP/3 `CONNECT host:port` с заголовками протокола; ответ ждётся до 30 с (сервер сначала подключается к
  цели). Любой ответ отдаётся протоколу; `200` — поток стал байтовым (запись — DATA-кадры до 64 КБ, конец записи —
  конец потока). Сбой соединения при открытии потока — одна попытка на новом соединении; отказ самого потока —
  без повтора.
- Обычный CONNECT несёт только `:method` и `:authority` (RFC 9114 §4.4): `vendor/h3` (h3 0.0.8, `UNBIHEX-PATCH.md`)
  не добавляет к нему `:scheme` и `:path`, иначе строгие серверы (quic-go, эндпоинты TrustTunnel) отвечают отказом.
- Цепочки (§11.19): сервер с `detour` подключается через UDP-поток звена перед ним (`ChainUdpSocket`, MTU 1200 без
  поиска), как Hysteria 2.

---

## 12. Системная сеть на десктопе

Ядро маршруты и DNS системы не меняет. Это делает клиент (`unbihex-client/crates/client-core/src/platform/`) для TUN с
`auto_route`, по `Instance::tun_info()` и `Instance::server_ips()`:

- Маршрут по умолчанию **не заменяется**: через TUN добавляются полумаршруты `0.0.0.0/1` и `128.0.0.0/1` (и `::/1`,
  `8000::/1` с IPv6). Существующие маршруты сохраняются, откат простой.
- Каждый адрес прокси-сервера получает host-маршрут через исходный шлюз и физический интерфейс.
- Для цепочки (§11.19) host-маршрут получает только первое звено: остальные идут внутри его потока и сокетов
  устройства не имеют.
- **Linux:** `ip route add …`, LAN-адреса DNS системы — `ip route replace <dns> dev <tun>` (DNS попадает в
  перехват); DNS — `resolvectl dns <tun> <dns>` и `resolvectl domain <tun> '~.'`.
- **macOS:** `route -n add …`; DNS — `networksetup -setdnsservers <служба> <dns>` с сохранением прежнего значения.
- **Windows:** `netsh interface ipv4|ipv6 add route …` с метрикой 1, `route add <srv> mask 255.255.255.255 <gw> if <idx>`;
  DNS — правило NRPT «все имена → DNS туннеля» в реестре (политика групп с правилами NRPT отключает локальные).
- Каждое действие сначала записывается в журнал (`routes-journal.json`, у системного прокси — `proxy-journal.json` в
  папке данных), потом выполняется. Откат — в обратном порядке; при следующем запуске клиент откатывает то, что
  осталось после убитого процесса. Журнал принимает только известные команды.
- Нужны права: root на Linux/macOS, администратор на Windows; без них — понятная ошибка.

---

## 13. Хосты ядра

### 13.1 `unbihex-cli`

Консольный клиент (`unbihex-client/crates/unbihex-cli`): подписки, серверы, `connect` и меню. Для ядра напрямую:

```
unbihex-cli run -c <config.json>     конфиг ядра как есть (§5): маршруты и DNS не трогаются, SIGHUP — reload
unbihex-cli check -c <config.json>   проверка конфига
```

### 13.2 C ABI (`unbihex-client/crates/unbihex-ffi`, `include/unbihex.h`)

Для iOS Packet Tunnel и других хостов на C:

```c
typedef bool (*unbihex_protect_cb)(int32_t fd, void *ctx);              // может быть NULL; false — сокет отклонить
int32_t     unbihex_start(const char *config_json, int32_t tun_fd, unbihex_protect_cb protect, void *ctx);
int32_t     unbihex_stop(int32_t handle);                               // 0 = ок; ждёт до 5 с
bool        unbihex_stats(uint64_t *proxy_up, uint64_t *proxy_down, uint64_t *direct_up, uint64_t *direct_down);
const char *unbihex_last_error(void);                                  // thread-local, не NULL
const char *unbihex_version(void);
```

- `unbihex_start` не блокирует: запускает свой tokio runtime с 2 рабочими потоками; `tun_fd = -1` — без TUN; одна
  копия за раз; возвращает handle > 0 или код ошибки.
- Коды: `-1` конфиг, `-2` TUN, `-3` сеть, `-4` уже запущено (и `stop` из потока ядра, например из protect), `-5` неверный
  handle, `-99` паника (все функции обёрнуты в `catch_unwind`). Указатели проверяются на NULL.

### 13.3 Android

Ядро работает внутри процесса приложения `unbihex-client`: плагин `tauri-plugin-unbihex-vpn` поднимает `VpnService`
(служба переднего плана), `VpnService.Builder` получает адреса `10.199.233.1/30` и `fdb5:2f3c:9a17::1/126`, маршруты
`0.0.0.0/0` и `::/0`, DNS `10.199.233.2` и MTU; fd TUN и `protect` передаются в `Instance::start` с
`system_dns_bypasses_tun = true`, а DNS физической сети (снимок до `establish()`) — как `bootstrap_dns`.

Приложения в VPN (настройка клиента `android_apps_mode` + `android_apps`, список пакетов): `all` (по умолчанию) — все,
кроме самого Unbihex (`addDisallowedApplication`); `only` — только выбранные (`addAllowedApplication`; Unbihex в
список не входит и остаётся снаружи); `except` — все, кроме выбранных и Unbihex (`addDisallowedApplication`).
Пакеты, которых нет на телефоне, пропускаются; `only`, в котором не нашлось ни одного пакета, работает как `all`.
Список для выбора — все установленные пакеты, включая системные (разрешение `QUERY_ALL_PACKAGES`). Применяется при
следующем запуске `VpnService`.

### 13.4 Белые списки оператора (клиент)

Мобильные операторы при «белых списках» пропускают только разрешённые сайты и адреса (issues #48, #57). Клиент
(`unbihex-client/crates/client-core/src/whitelist.rs`, общий для десктопа, Android и `unbihex-cli`) проверяет это
напрямую, в обход туннеля: через outbound `direct` работающего ядра (физический интерфейс на десктопе, сокет с
`protect` на Android, имена — как у прямого трафика), без ядра — обычными сокетами. Проверка хоста — TCP на порт 443
(или указанный) и TLS ClientHello (TLS 1.3/1.2, SNI для имён, без SNI для IP); успех — первая запись ответа (ServerHello
или alert) за 3 с, тайм-аут, сброс или молчание — неуспех. Все хосты проверяются одновременно.

Две группы: из белого списка (`whitelist_allowed`, по умолчанию `ya.ru`, `vk.com`, `gosuslugi.ru`) и прочие
(`whitelist_blocked`, по умолчанию `google.com`, `cloudflare.com`, `1.1.1.1`, `8.8.8.8`, `9.9.9.9`). Итог: ни один
белый не ответил — OFFLINE (ничего не меняется); белые отвечают, а большинство прочих нет — WHITELIST; иначе — NORMAL.
Состояние меняется после двух одинаковых итогов подряд (OFFLINE прерывает серию). Проверки: раз в 60 с, пока открыто
окно (опрос статуса) или включён экран (Android), раз в 5 минут в фоне, сразу при смене сети (Android —
`ConnectivityManager`, десктоп — другой интерфейс по умолчанию) и после трёх тайм-аутов соединений ядра за 30 с
(строка dispatcher «connect timed out» уровня debug, её ловит отдельный фильтр журнала), через 10 с — подтверждающая.

Режим `whitelist_mode`: `auto` (по умолчанию) — по проверкам, `on` — всегда, `off` — никогда. Пока он включён,
`whitelist_template` (шаблон автовыбора; автовыбор включается, если был выключен) и `whitelist_routing` заменяют
выбранные; прежние `auto_select`, `auto_template`, `routing` и поставленные значения хранятся в `state.json`
(`whitelist`) и возвращаются при выходе — кроме полей, которые пользователь сменил за это время. Без шаблона и
маршрутизации — только индикатор: жёлтая кнопка и «Белые списки» на главной, «Белые списки · <сервер>» в уведомлении
Android. Работающее подключение получает новые настройки горячей перезагрузкой (§4).

---

## 14. Безопасность и надёжность

- Каждая длина из сети проверяется до выделения памяти: домен ≤ 255, SS-чанк ≤ 0x3FFF, VLESS UDP ≤ 65 535, Trojan UDP ≤ 8192,
  HTTP-заголовки ≤ 16 КБ, адрес Hysteria 2 ≤ 2048, сообщения и дополнение Hysteria 2 ≤ 2048 / 4096, кадр WebSocket
  ≤ 1 МиБ, заголовок ответа VMess ≤ 259, UDP-кадр TrustTunnel ≤ 65 571.
- Каждое чтение рукопожатия идёт под таймаутом `handshake_timeout_secs`.
- Нет `unwrap()` на данных из сети; паника — только для инвариантов программы. `unsafe` — только §2.2.
- Секреты (uuid, пароли, ключи, ссылки) не пишутся в логи: `Secret` и `Debug` конфигов показывают `***`.
- В логах нет содержимого трафика; отдельные соединения пишутся только на уровне `debug`.
- Проверка сертификата TLS отключается только явно: `allow_insecure` в конфиге или `allowInsecure=1` / `insecure=1`
  в ссылке VLESS, VMess, Trojan (как в v2rayNG и Happ) или явное доверие отпечатку: `trusted_sha256` / `pcs`
  (§11.2); у Hysteria 2, NaiveProxy, TrustTunnel такие параметры
  по-прежнему отклоняются. VLESS без шифрования — только с `allow_plaintext`.
- Открытый прокси (SOCKS/HTTP без `users` не на loopback) — ошибка конфига.
- Цепочка (§11.19) не открывает обходного пути: ошибка любого звена — ошибка соединения, подключения к B напрямую и
  fallback на direct нет, ни при повторе, ни у балансировщика; в `server_ips` попадает только первое звено.

---

## 15. Тесты

Запуск: `cargo test`, `cargo test --features server`, `cargo clippy --all-targets` (и с `--features server`).

- **Unit-тесты** в модулях: конфиг и ссылки (в том числе `hy2://`, XHTTP `extra`), маршрутизатор (условия, IDNA,
  порядок, слияние, решение по имени), geodata / `.srs` / succinct-trie, fake-IP, DNS-сервер (A, AAAA, HTTPS, FORMERR,
  NXDOMAIN заблокированных имён, пересылка через Dispatcher), DNS-клиент (гонка серверов, повтор), заголовки VLESS и
  SOCKS5, Shadowsocks (KDF и шифрование), Vision, XUDP, REALITY, отпечаток Chrome, X25519MLKEM768, фрагментация,
  XHTTP (построитель запросов, дополнение, метаданные), Hysteria 2 (varint, кадры, сборка UDP, Salamander), VMess
  (ключ пользователя по вектору v2ray, KDF, раскладка заголовка, чанки с маской и дополнением, перенос счётчика,
  поток и UDP против своего сервера), Trojan (SHA-224 пароля, заголовок, UDP-пакеты по байту), WebSocket /
  HTTPUpgrade, TrustTunnel (кадры UDP, мультиплексор, поток через
  настоящий TLS + HTTP/2 с собственным сертификатом и другим SNI, 407, чужое имя в сертификате, пустые DATA-кадры с
  патчем h2 и без), ссылки `vmess://`, `trojan://` и `tt://`, VLESS с `type=ws|httpupgrade`, TUN (sniffing, окна, стек), SocketFactory.
- **Интеграционные** (`tests/integration.rs`, всё на `127.0.0.1` без интернета): SOCKS → direct → echo; HTTP CONNECT и
  обычный запрос; keep-alive не пускает к другому хосту; SOCKS → VLESS без TLS (TCP и UDP) и с TLS; Shadowsocks всеми
  методами (TCP и UDP); правило block; outbound `link` и аутентификация SOCKS; IP-правила для имён и запрет петель;
  горячая перезагрузка (открытые соединения живут, новые идут по-новому); loopback без пароля; mixed-inbound;
  несуществующий `default_interface`.
- **Против настоящих серверов**, если заданы `XRAY_BIN` / `SINGBOX_BIN` / `HYSTERIA_BIN` (иначе тесты сразу выходят): `xray_interop.rs`
  — Vision и REALITY, XHTTP во всех режимах, CDN-формат XHTTP (GET packet-up, tokenish, свои session ID) по HTTP/2+TLS,
  HTTP/1.1+TLS и HTTP/1.1 без TLS, VLESS поверх WebSocket и HTTPUpgrade с TLS и без (`Host` и `User-Agent` из
  `headers`, неверный `Host` отклоняется, за шлюзом вроде nginx, пропускающим один User-Agent, — наш получает `200`), VMess обоими шифрами (и `none`/`zero`) поверх TCP,
  WebSocket и HTTPUpgrade с TLS и без, Trojan поверх TLS (TCP, WebSocket, HTTPUpgrade) и REALITY с фрагментацией и
  неверным паролем (везде TCP и UDP); `singbox_interop.rs` — VLESS поверх WebSocket и HTTPUpgrade sing-box с
  `headers` напрямую и за тем же шлюзом;
  `hysteria2_interop.rs` — Hysteria 2 (официальный сервер и Xray) с Salamander и без:
  параллельные TCP и UDP, фрагменты, отказы при неверных auth / корне / SNI / пине и при отказе protect.
- Тестовый сервер — §16.3.

---

## 16. Тестовый сервер (feature `server`)

> Сервер нужен для тестов и замеров: поднять свою пару «клиент ↔ сервер» и смотреть, как проходит трафик. Для
> панели (`unbihex-panel`) у него есть программный интерфейс: пользователи и VLESS inbound-ы на лету, трафик по
> пользователям, онлайн (§16.4). Сетевого API управления и форматов конфигов чужих панелей в нём нет.

Код протоколов — в `unbihex-engine` за фичей `server`: VLESS inbound (`inbound/vless.rs`), серверный TLS и REALITY
(`inbound/reality.rs`, `inbound/reality_shape.rs`), Mux.Cool / XUDP (`inbound/mux.rs`). Процесс и CLI — в крейте
`test_server` (бинарник `test_server`, версия 0.0.2). Клиентские сборки собираются без фичи `server` и этого кода не
содержат.

### 16.1 VLESS inbound

```json
{ "type": "vless", "tag": "vless-in", "listen": "0.0.0.0:443",
  "users": [ { "id": "6f1d7e2a-3b4c-4d5e-8f60-718293a4b5c6", "email": "alice", "flow": "xtls-rprx-vision" } ],
  "tls": { "certificate_file": "/etc/test_server/fullchain.pem", "key_file": "/etc/test_server/privkey.pem" } }
```

- Задано ровно одно из `tls` и `reality`. VLESS без шифрования на сервере не поддерживается.
- `users` может быть пустым (тогда, пока панель не добавит пользователей, сервер отказывает всем); `id` — UUID,
  повторы запрещены; `flow` — `""`, `xtls-rprx-vision` или `xtls-rprx-vision-udp443`,
  другое — ошибка `Unsupported`. `email` — имя пользователя в логах.
- `tls`: цепочка сертификатов и ключ в PEM, `alpn` (по умолчанию `h2`, `http/1.1`, как у Xray). Сервер поддерживает
  обмен ключами X25519MLKEM768.
- `reality` (аналог `realitySettings` Xray):

  | Поле | Значение |
  |---|---|
  | `dest` | сайт, под который маскируется сервер, `host:port` |
  | `server_names` | разрешённые SNI, не пустой |
  | `private_key` | X25519, base64url (`test_server x25519`) |
  | `short_ids` | hex до 16 символов; `""` — нулевой ID; не пустой |
  | `max_time_diff_ms` | допустимое расхождение часов клиента; 0 или нет поля — 120 000 (в отличие от Xray, проверку не выключить) |

  Клиент без ключа (сканер, браузер) прозрачно пересылается на `dest` и видит настоящий сайт.
- Повтор: `client_random` принятых приветствий запоминаются на двойное окно `max_time_diff_ms`; повторённое
  приветствие (записанное цензором) идёт на `dest`, как чужое.
- Размеры рукопожатия как у `dest`: для своего клиента сервер, как Xray, отправляет то же ClientHello на `dest` и
  читает ответ, отвечает той же группой обмена ключами и тем же шифром (ServerHello той же длины), а свои
  EncryptedExtensions…Finished перекладывает в записи длин `dest` с дополнением TLS 1.3 (RFC 8446 §5.4)
  (`inbound/reality_shape.rs`). Конец ответа `dest` — пауза на границе записи в четверть времени TCP-подключения к нему
  (10–15 мс: меньше — успевает оборвать ответ, пока `dest` подписывает CertificateVerify); недочитанная запись
  дожидается всегда. `dest` опрашивается на каждое рукопожатие, как у Xray: свой клиент ждёт `dest` так же, как
  пересланный на него чужой, и время ответа их не различает. Ответ `dest` запоминается на 10 минут по стабильным полям
  ClientHello (SNI, шифры, группы, ALPN, группы key_share; GREASE не учитывается) и берётся, только если проба не
  удалась; иначе (или если `dest` не ответил за 3 с) записи остаются размеров rustls. Адреса `dest` кешируются на
  5 минут. Расхождение часов и повтор пишутся в лог на уровне info.
- Пользователи из конфига — начальные; остальные приходят и уходят через `Instance::users()` (§16.4). Vision — по правилам Xray: пользователь с `flow` Vision обязан его
  использовать для TCP; Vision не заворачивает команду UDP, а поток Mux.Cool пользователя Vision может нести только UDP.
- UDP: команда UDP VLESS и Mux.Cool / XUDP. Ответный заголовок VLESS уходит вместе с первыми данными вниз.
- Принятые соединения идут в тот же `Dispatcher` (§7): маршрутизация, DNS и outbound-ы общие с клиентом. Имена целей
  тестовый сервер резолвит системным резолвером; приватные ответы разрешены только для `dns.allow_private_answers`.

### 16.2 CLI

```text
test_server run -c <config.json | stdin:>   запуск до Ctrl-C / SIGTERM
test_server check -c <config.json>          проверка конфига
test_server uuid [-i текст]                 случайный UUID или UUIDv5 из текста (как у Xray)
test_server x25519 [-i ключ]                пара ключей REALITY или публичный ключ к приватному
test_server version
```

Конфиг — JSON ядра (§5) с inbound-ом `vless`.

### 16.3 Тесты

Всё на `127.0.0.1`, наш клиент против нашего сервера (`test_server/tests/`):
- TLS и Vision, UDP, XUDP, Mux с несколькими сессиями, отказ чужим пользователям;
- REALITY с Vision и отпечатком Chrome, фрагментированный ClientHello, одна проба `dest` на форму ClientHello;
- что видят чужие: настоящий сайт по TLS и HTTP;
- пользователи на лету (подключение после добавления, обрыв открытого соединения при удалении), трафик по
  пользователям ровно по полезной нагрузке (с Vision и без), inbound-ы на лету рядом с работающим.

### 16.4 Пользователи и inbound-ы на лету (для панели)

Программный интерфейс `Instance` при фиче `server` (`inbound/users.rs`); его использует `unbihex-panel`.

- **Таблица пользователей** `Instance::users() -> Arc<UserRegistry>` — одна на все VLESS inbound-ы. Пользователь —
  `UserSpec { key, id, flow, max_ips }`: `key` — имя в отчётах (id пользователя панели), `id` — UUID VLESS, `flow` —
  как в §16.1, `max_ips` — сколько разных адресов источника разрешено одновременно.
  - `replace(&[UserSpec])` — вся таблица целиком; `upsert(spec)` — добавить или заменить по `key`; `remove(key)`;
    `kick(key)` — оборвать открытые соединения, переподключаться можно; `specs()` — что сейчас в таблице.
  - Ошибка (плохой UUID или `flow`, `key` или `id` дважды) не меняет ничего.
  - Пользователь, чья запись не изменилась, сохраняет соединения и счётчики. Изменённый или удалённый — сразу
    теряет все открытые соединения (включая Mux и UDP).
  - Таблицу читает каждое рукопожатие без блокировок (снимок `ArcSwap`); UUID сравнивается со всеми записями без
    раннего выхода, как раньше.
- **Трафик** `take_traffic() -> TrafficBatch { seq, items }` — приросты с прошлой пачки по каждому `key` (`up` — от
  клиента, `down` — к клиенту), номер пачки растёт на единицу. Считается полезная нагрузка VLESS: после заголовка
  запроса, снаружи Vision (его выравнивание не засчитывается), включая UDP и Mux. Байты удалённого пользователя,
  прошедшие до обрыва его соединений, попадают в следующую пачку.
- **Онлайн** `online() -> Vec<UserOnline { key, connections, ips }>` — пользователи с открытыми соединениями и их
  адреса. Соединение с новым адресом сверх `max_ips` закрывается сразу после рукопожатия.
- **Inbound-ы** `add_inbound(VlessInboundConfig)` — запустить VLESS inbound, не трогая остальные (его пользователи из
  конфига добавляются в общую таблицу; занятый тег — ошибка); `remove_inbound(tag)` — закрыть слушатель и его
  соединения; `inbound_tags()`. Inbound-ы из конфига при старте учитываются так же.
- **Trojan** (`inbound/trojan.rs`): `"protocol": "trojan"` в `VlessInboundConfig` — тот же слушатель, TLS или REALITY,
  та же таблица, подсчёт трафика, лимит адресов и обрыв соединений, другой запрос: `hex(SHA-224(пароль)) | CRLF | cmd |
  atyp | addr | port | CRLF`. Пароль — `UserSpec::trojan` (у кого его нет, тот не входит в Trojan; один пароль — один
  пользователь); пользователь находится по хешу пароля в индексе таблицы (одна выборка из хеш-таблицы с ключом, сколько бы ни было пользователей). Команды: CONNECT (1) и UDP (3); UDP-соединение
  может слать пакеты разным адресатам (`atyp | addr | port | len(be16) | CRLF | payload`), каждый адресат — свой поток
  через диспетчер, ответ называет, откуда пришёл. Ответного заголовка у Trojan нет; Trojan-mux (0x7f) не
  поддерживается. Пользователи Trojan берутся только из таблицы (из конфига — нет). Считается всё после заголовка
  запроса, включая UDP-обрамление.
- **Shadowsocks 2022** (`inbound/ss2022.rs`): `"protocol": "shadowsocks"` и `server_key` (iPSK, 32 байта base64) вместо
  `tls`/`reality` — простой TCP, шифрование самого протокола: SIP022 `2022-blake3-aes-256-gcm` с заголовком
  идентичности SIP023, так что один порт обслуживает всех. Ключ пользователя — `UserSpec::ss` (uPSK, 32 байта base64,
  уникален); клиент указывает пароль `iPSK:uPSK`. Запрос старше или новее 30 секунд и соль, виденная за последнюю
  минуту, отвергаются (соль запоминается только после проверки заголовка). На неудачное рукопожатие сервер не отвечает:
  читает соединение до закрытия клиентом или таймаута рукопожатия. Пока только TCP (UDP Shadowsocks 2022 не
  поддержан). Проверено против sing-box 1.14.8 (`test_server/tests/singbox_server.rs`).
- **VMess** (`inbound/vmess.rs`): `"protocol": "vmess"` за TLS или REALITY — заголовок AEAD клиентов Xray и sing-box
  (alterId 0). UUID пользователя VMess — `UserSpec::vmess` (свой у каждого, уникален); пользователь находится по auth
  ID: AES-128 с ключом каждого пользователя (ключи готовятся при добавлении в таблицу), время в пределах двух минут и
  совпадение CRC-32; auth ID последних трёх минут запоминаются, повтор отвергается. Тело — AES-128-GCM или
  ChaCha20-Poly1305 кусками, маскирование длины и выравнивание — если клиент их просит (опция аутентифицированной
  длины не поддержана, `none`/`zero` отвергаются). Команды TCP и UDP (датаграмма на кусок, к адресату заголовка).
  Ответный заголовок идёт с первыми данными ответа. Трафик TCP — полезная нагрузка, UDP — вместе с обрамлением кусков. Проверено своим клиентом и sing-box 1.14.8 (с `global_padding`
  и без).
