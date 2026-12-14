# unbihex-panel

[Русский](README.md) · [English](README.en.md) · **中文**

基于 Unbihex 内核的 VPN 服务管理面板：用户、套餐、订阅、节点、流量和通知。一个 Rust 二进制文件，自带
SQLite 数据库和网页界面。功能上与 Marzban 相当，但没有它的缺点：用户和入站（inbound）在运行中的内核里直接
修改，无需重启；被禁用的用户会立即断开连接；节点上的流量既不会丢失，也不会被重复计算。

> **面板与内核一起编译。** 它通过相对路径 `../unbihex-engine` 引用 `unbihex-engine`（启用 `server` 特性），
> 因此需要克隆整个仓库，而不只是这个目录：
> ```sh
> git clone https://github.com/crystalmasta/unbihex.git
> cd unbihex/unbihex-panel
> ```
> 内核的说明见 [`../unbihex-engine/SPEC.zh.md`](../unbihex-engine/SPEC.zh.md)，服务器部分在 §16.4。

## 功能

- **协议：** VLESS（REALITY、TLS、XTLS Vision）、Trojan、VMess AEAD（在 TLS 或 REALITY 之后）、Shadowsocks 2022
  （`2022-blake3-aes-256-gcm`，所有用户共用一个端口，每个用户有自己的密钥）。服务器端已与 sing-box 做过互通测试。
- **用户：** 流量上限和到期时间，按计划重置流量（每天、每周、每月、每年），`on_hold`（从第一次连接开始计时），
  套餐队列，设备数限制（按 `x-hwid`）和同时在线 IP 数限制，自动删除，流量或时间将尽时的提醒，批量操作。
- **套餐：** 流量和期限的模板；可以只允许代理商使用其中一部分。
- **管理员：** 所有者和带配额的代理商（用户数、流量、入站、套餐），双重验证（TOTP），登录尝试次数限制，
  短时效的访问令牌和可撤销的会话，审计日志。
- **订阅：** `/sub/{token}` 提供链接（`vless://`、`trojan://`、`vmess://`、`ss://`）、sing-box、Clash（mihomo）
  和 Xray JSON 格式；格式按 User-Agent 或 `?format=` 选择。响应头 `subscription-userinfo`、`profile-title`、
  `profile-update-interval`、`support-url`。二维码。
- **用户门户：** 通过订阅链接、Telegram 或密码登录；查看状态、剩余量、链接、设备和每日流量。
- **节点：** `unbihex-node` 是运行在另一台服务器上的同一个内核。双向固定证书的 TLS 1.3，流量按批次上报并确认，
  每个节点可设流量倍率，健康检查。
- **通知：** 使用 HMAC-SHA256 签名的 webhook，Telegram（所有者、用户所属的管理员、用户本人），Discord；
  发送失败时自动重试。
- **运维：** 管理员和备份的命令行工具，带轮换的自动备份，Prometheus 指标，向所有者发送告警。
- **从 Marzban 迁移：** 导入 Marzban 0.8 数据库，保留密钥和流量（客户端无需重新配置），旧的订阅链接继续有效，
  可选的 Marzban 兼容 API 供旧的机器人和脚本使用。

## 编译

需要 Rust 1.99 或更新版本（edition 2024）。

```sh
cd unbihex-panel
cargo build --release
# target/release/unbihex-panel 是面板，target/release/unbihex-node 是节点
cargo test --workspace
```

如果指定了 sing-box 的路径（`SINGBOX_BIN=/path/to/sing-box`），还会运行与真实客户端的互通测试。

## 运行

> 在服务器上从全新 VPS 到第一个用户的逐步安装见 [`INSTALL.zh.md`](INSTALL.zh.md)。

```sh
export OWNER_USERNAME=admin
export OWNER_PASSWORD='一个足够长的密码'
./unbihex-panel
```

首次启动时会创建数据库 `panel.sqlite3`，并在还没有所有者时用 `OWNER_USERNAME` / `OWNER_PASSWORD` 创建所有者。
面板开启两个监听器：

| 监听器 | 默认地址 | 提供的内容 |
|---|---|---|
| 管理 | `127.0.0.1:8000` | 管理网页界面、API `/api/v1`、`/metrics`、Marzban API（启用时） |
| 公共 | `0.0.0.0:8080` | 订阅 `/sub/{token}`、用户门户 `/portal/` |

两个监听器都使用普通 HTTP：请在前面放一个带 TLS 的反向代理（Caddy、nginx），并设置 `PUBLIC_TRUST_PROXY=true`。
没有必要时不要把管理监听器暴露到公网，用 SSH 隧道访问即可。`--role admin` 或 `--role public` 只启动一个监听器。

### 设置（环境变量）

| 变量 | 默认值 | 作用 |
|---|---|---|
| `DATABASE_PATH` | `panel.sqlite3` | 数据库文件；不存在时自动创建 |
| `ADMIN_LISTEN` | `127.0.0.1:8000` | 管理监听器地址 |
| `PUBLIC_LISTEN` | `0.0.0.0:8080` | 公共监听器地址 |
| `OWNER_USERNAME`、`OWNER_PASSWORD` | — | 没有所有者时创建的第一个所有者 |
| `ACCESS_TOKEN_MINUTES` | `15` | 管理员访问令牌的有效期 |
| `REFRESH_TOKEN_DAYS` | `30` | 管理员会话的有效期 |
| `PUBLIC_RATE_PER_MINUTE` | `120` | 公共监听器上每个地址每分钟的请求数 |
| `PUBLIC_TRUST_PROXY` | `false` | 从 `X-Forwarded-For` 获取客户端地址（在反向代理之后） |
| `PANEL_LOCAL_CORE` | `true` | 在面板进程内运行内核；`false` 表示流量只走节点 |
| `TELEGRAM_BOT_TOKEN` | — | 用于告警、通知和 Telegram 登录门户的机器人 |
| `MARZBAN_COMPAT_API` | `false` | 在管理监听器的 `/api` 下提供 Marzban API |
| `METRICS_TOKEN` | — | `/metrics` 的 bearer 令牌；不设置则指标公开 |
| `BACKUP_DIR` | — | 自动备份目录；不设置则不自动备份 |
| `BACKUP_EVERY_HOURS` | `24` | 备份间隔 |
| `BACKUP_KEEP` | `7` | 保留最近多少份备份 |
| `RUST_LOG` | `info` | 日志级别 |

其余设置（提醒、门户登录方式、客服链接、配置名称、自动删除）在网页界面的“设置”页面中修改。

### 命令行

```text
unbihex-panel admin create <名称> [--owner]   新建代理商或所有者（密码取自 ADMIN_PASSWORD 或从终端输入）
unbihex-panel admin passwd <名称>             设置新密码；该管理员的会话全部结束
unbihex-panel admin reset2fa <名称>           关闭双重验证（手机丢失时）
unbihex-panel admin disable|enable <名称>
unbihex-panel admin list
unbihex-panel user-links <名称>               输出用户的订阅链接
unbihex-panel backup <文件>                   数据库的完整副本，面板运行时也可执行
unbihex-panel import-marzban <db.sqlite3>     导入 Marzban 0.8 数据库
```

这些命令使用同一个数据库（`DATABASE_PATH`），不会启动内核。

## 节点

在节点服务器上：

```sh
export NODE_PANEL_CERT_SHA256=<面板“节点”页面上显示的面板证书指纹>
./unbihex-node          # 启动时打印自己的证书指纹
```

然后在面板中：“节点” → “新节点”，填写地址、端口（默认 `62050`）和节点指纹。节点只允许这个面板连接，面板也只与
这个节点通信。`NODE_LISTEN` 修改节点 API 的地址，`NODE_DATA_DIR` 修改存放其证书的目录（默认 `./node-data`）。

## 从 Marzban 迁移

```sh
unbihex-panel import-marzban /var/lib/marzban/db.sqlite3
```

导入内容：管理员（保留原密码）、模板（作为套餐）、用户及其流量、期限、`on_hold`、自动删除设置和 VLESS / VMess /
Trojan 密钥，以及后续套餐队列。Marzban 数据库以只读方式打开。由于 Marzban 使用不同的加密方式，Shadowsocks 密钥会
重新生成，命令会报告受影响的用户数量。在面板中重新生成用户的订阅链接之前，Marzban 的订阅链接继续有效。

## 文档

- [`INSTALL.zh.md`](INSTALL.zh.md)：在 VPS 上逐步安装，包括现成的二进制文件或安装 Rust 后编译、systemd、订阅的 HTTPS、节点和常见问题。
- [`SPEC.zh.md`](SPEC.zh.md)：面板的工作原理，包括架构、数据、后台任务、API、格式、节点和安全。

## 限制

- 暂不支持 Shadowsocks 2022 的 UDP（TCP 可用）。
- Unbihex 客户端暂不支持 Shadowsocks 2022，这类入站供其他客户端使用（sing-box、Happ、v2rayN）。

## 许可证

与整个仓库相同，采用 Business Source License 1.1，见 [`../LICENSE`](../LICENSE)。© 2026 Crystalmasta。
