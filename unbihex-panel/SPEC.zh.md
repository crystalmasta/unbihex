# unbihex-panel — 规范

[Русский](SPEC.md) · [English](SPEC.en.md) · **中文**

> 中文版译自英文版。如有出入，以俄文和英文版为准。

面板的工作方式：层和 crate、数据、内核和节点、后台任务、API、订阅格式、通知和安全。如何构建和运行见
[`README.zh.md`](README.zh.md)。内核的服务器端（运行中的用户、流量统计、Trojan、VMess、Shadowsocks 2022）见
[`../unbihex-engine/SPEC.zh.md`](../unbihex-engine/SPEC.zh.md) §16.4。

## 1. 层和 crate

```
            ┌──────────────────────────────── unbihex-panel (bin) ───────────────┐
            │  config, composition root, CLI, API tests                          │
            └───────┬──────────────────────────┬─────────────────────────────────┘
                    │                          │
             panel-api (axum)           panel-infra (sqlx, bcrypt, jwt, clock, RNG, X25519, HTTP sending)
             DTOs, handlers,            port implementations, migrations,
             errors → HTTP, web UI      outbox and audit log in the same transaction
                                        panel-core-local: the unbihex-engine core inside the panel
                                        panel-core-remote: unbihex-node nodes over HTTPS
                    │                          │
                    └────────────┬─────────────┘
                                 │
                          panel-app (use cases)
             ports (traits), use cases, permissions, quotas, jobs,
             event envelopes (who, when, from where), audit projection, subscription formats
                                 │
        ┌────────────────┬───────┴────────┬──────────────────┐
   panel-iam        panel-catalog    panel-subscribers      panel-network
   admins,          plans, plans     users, credentials,    inbounds, hosts,
   sessions, TOTP,  allowed to       plan queue, statuses   nodes
   passwords        resellers
        └────────────────┴───────┬────────┴──────────────────┘
                           panel-kernel
              id types, UnixTime, Username, Clock and Random ports
```

另外两个 crate：`panel-node-proto` — 面板 ↔ 节点的线上格式和带固定证书的 TLS；`unbihex-node` — 节点的二进制程序。

依赖只能指向下层。领域 crate（`kernel`、`iam`、`catalog`、`subscribers`、`network`）对 `sqlx`、`axum`、`tokio`、`serde`
一无所知，彼此之间也互不了解：它们的 `Cargo.toml` 中没有这些依赖，因此边界由编译器检查。领域只能使用纯计算的 crate：
`chrono`（UTC 日历）、`thiserror`、`hmac`、`sha1`、`sha2`、`data-encoding`（TOTP、refresh 令牌的哈希）。

## 2. 领域规则

- **聚合自己维护不变量。** 字段是私有的；状态只能通过一个方法改变，该方法检查规则并记录领域事件。用户的状态无法绕过规则
  设置。
- **时间和随机性通过端口** `Clock` 和 `Random` 获得。领域是确定性的；测试不需要数据库。
- **事件。** 用例取出聚合的事件（`take_events`），把它们包装成 `Envelope { at, actor, ip, event }`。仓储在**同一个事务**中
  保存聚合、审计日志行和 outbox。
- **审计是事件的投影。** 什么写入日志、使用哪个 `action`，由一个函数 `panel_app::audit::project` 决定，而不是由分散在各个
  服务中的调用决定。
- **上下文之间只通过 app 交流。** app 以 `PlanTerms` 快照的形式把套餐交给用户，以 `ResellerQuota` 值的形式给出代理商的配额。
- **错误。** 领域返回自己的类型（`QuotaError::TrafficReached`、`AdminError::LastOwner`），app 把它们转换为
  `AppError { kind, code, message }`，api 再转换为带 JSON `{"error": code, "message": text}` 的 HTTP（500 响应还带有 `ref`，
  即日志条目的编号）。
- **时间**在各处都是 UTC 的 Unix 秒；服务器的时区无关紧要。

## 3. 数据

通过 `sqlx` 使用 SQLite；迁移 `crates/infra/migrations/0001…0012` 在启动时运行。主要的表：

| 表 | 内容 |
|---|---|
| `admins`、`sessions`、`admin_plans` | 管理员（角色、配额、bcrypt 哈希、TOTP 密钥）、会话（refresh 令牌的哈希）、允许代理商使用的套餐 |
| `plans` | 套餐：流量限额、期限、重置策略、设备和 IP 限制 |
| `users`、`user_credentials`、`user_plans` | 用户；各协议的密钥；套餐队列 |
| `subscriptions`、`devices` | 订阅令牌（可撤销）；按 `x-hwid` 区分的设备 |
| `inbounds`、`hosts`、`nodes` | 内核入站、给客户端的地址、节点 |
| `usage_daily`、`user_reminders` | 每天的流量（用户 × 节点 × UTC 日）；已发送的提醒 |
| `outbox`、`outbox_cursors` | 供消费者（内核、通知）使用的事件及其游标 |
| `webhooks`、`deliveries` | 通知接收方和投递队列 |
| `audit_log` | 操作日志 |
| `settings` | 在网页界面中设置的面板设置 |
| `portal_sessions`、`portal_passwords` | 客户门户的会话和密码 |
| `marzban_users` | 导入后用于旧 Marzban 订阅链接的数据 |

`users.next_reset_at` 和 `users.delete_at` 列是派生的：仓储在每次保存时根据聚合写入它们，因此任务用一次带索引的查询就能
找到到期的用户。

用户状态：`active`、`disabled`（被管理员关闭）、`limited`（流量用完）、`expired`（期限已到）、`on_hold`（期限尚未开始 —
在第一次连接时或 `on_hold_until` 时开始）。

## 4. 内核

面板数据库是事实来源。`Core` 端口以期望状态的方式与内核交流：“这些入站”、“这些用户”、“添加 / 删除一个”、“给我流量”。
实现：`LocalCore`（在面板进程内带 `server` 特性的 `unbihex-engine` 内核）和 `RemoteCore`（节点）；设置
`PANEL_LOCAL_CORE=false` 时面板只使用节点。

- **入站协议：** VLESS、Trojan、VMess（位于 TLS 或 REALITY 之后）和 Shadowsocks 2022（自己的服务器密钥，没有 TLS；密钥由
  面板生成）。每个用户都有每种协议的凭据：VLESS 和 VMess 的 UUID、Trojan 密码、Shadowsocks 密钥。
- **在运行中修改。** 用户和入站在运行中的内核里修改，无需重启。变为 `disabled`、`limited` 或 `expired` 的用户会从内核中
  删除，其已打开的连接立即关闭。
- **IP 限制。** 内核拒绝用户来自超出 `max_ips` 个并发地址的新地址的连接。

## 5. 后台任务

| 任务 | 周期 | 作用 |
|---|---|---|
| `core-outbox` | 1 秒 | 从自己的游标处读取 outbox，把受影响的用户添加到内核或从内核删除；只有在内核接受了全部内容之后游标才移动 |
| `core-sync` | 启动时和每 5 分钟 | 把完整的期望状态交给内核；丢失的步骤会自行修复，未改变的用户保留其连接 |
| `usage` | 10 秒 | 从内核取流量和在线用户；流量计入用户和 `usage_daily`，第一次连接开始 `on_hold`，达到限额使用户变为 `limited` |
| `time` | 30 秒 | 到期、在 `on_hold_until` 时开始 `on_hold`、队列中的下一个套餐、定时流量重置、自动删除 |
| `reminders` | 10 分钟 | 关于期限的提醒（流量提醒随 `usage` 发出） |
| `notify` | 2 秒 | 把 outbox 事件转换为投递 |
| `deliver` | 5 秒 | 发送投递，带重试 |
| `nodes` | 15 秒 | 节点健康状况，以及与恢复的节点进行完整同步 |
| `backup` | `BACKUP_EVERY_HOURS` | 备份到 `BACKUP_DIR`，删除超出 `BACKUP_KEEP` 的旧备份 |

- **定时重置：** 新的周期在计划的时间开始，而不是在检查的时刻，因此周期不会漂移。
- **自动删除：** 在套餐彻底结束 `auto_delete_days` 天之后 — 期限已到或流量用完且之后没有重置，并且套餐队列为空。
- **提醒：** 流量的百分比阈值和到期前的天数在设置中指定。对于已达到的最紧迫的阈值发送一条提醒；当条件不再成立时（重置、
  续期），该提醒被遗忘，之后可以再次发送。
- **每天的流量**（`usage_daily`，UTC 日 = 秒数 / 86400）在用户被删除后保留：面板的总量不会事后改变。

## 6. 节点

`unbihex-node` 是位于 HTTPS API `/v1`（`panel-node-proto`）之后的同一个内核，默认端口为 `62050`。

- **TLS 1.3；两个证书都是自签名的，并按 SHA-256 固定。** 节点只允许指纹为 `NODE_PANEL_CERT_SHA256` 的面板接入；面板只与
  所有者在添加时输入了其指纹的节点通信。不涉及任何证书颁发机构。
- 节点得到分配给它的入站和所有用户。
- **分批的流量。** 节点按递增的编号分批交出流量；面板在下一个请求中确认已接受的批次，并在计入之前把最后一批的编号保存在
  `nodes.last_seq` 中。中途的故障会丢失一批，而不是重复计数。流量乘以节点的倍率，并带节点 id 写入 `usage_daily`。
- **健康状况。** 没有应答的节点退出快速任务；`nodes` 任务询问它的健康状况（CPU、内存、网络、版本），恢复后把完整状态交给
  它。告警 `node:{id}` — 问题开始时一条消息，结束时一条消息。

## 7. API

### 7.1. 管理 API `/api/v1`

登录为 `POST /auth/login`（名称、密码，启用时还有 TOTP 代码）→ access 令牌（JWT，15 分钟）和 refresh 令牌。其他请求带
`Authorization: Bearer <access>`。错误为 `{"error": code, "message": text}`。

| 路径 | 作用 |
|---|---|
| `/auth/login`、`/auth/refresh`、`/auth/logout`、`/auth/sessions[/{id}]`、`/auth/totp/setup\|enable\|disable` | 登录、刷新令牌、退出、会话、两步验证 |
| `/me`、`/me/password` | 自己的账户 |
| `/admins[/{id}]`、`/admins/{id}/plans` | 管理员、他们的配额和允许的套餐（所有者） |
| `/users`（`GET` 带筛选、排序和分页；`POST`）、`/users/{id}` | 用户 |
| `/users/bulk`、`/users/bulk-create` | 批量操作：修改、续期、重置、删除、批量创建 |
| `/users/{id}/reset`、`/users/{id}/revoke` | 重置流量、签发新密钥 |
| `/users/{id}/plans[/{qid}]` | 套餐队列 |
| `/users/{id}/subscriptions[/reissue\|/qr]` | 订阅链接、重新签发、二维码（SVG） |
| `/users/{id}/devices[/{did}]`、`/users/{id}/portal-password` | 设备、门户密码 |
| `/users/{id}/usage`、`/usage` | 单个用户和整个面板每天的流量 |
| `/plans[/{id}]` | 套餐 |
| `/inbounds[/{id}]`、`/hosts[/{id}]`、`/system/online` | 入站、主机、谁在线 |
| `/nodes[/{id}]`、`/nodes/panel-cert` | 节点、面板证书的指纹 |
| `/webhooks[/{id}]`、`/webhooks/{id}/test`、`/deliveries` | 通知 |
| `/settings`、`/audit` | 面板设置、操作日志 |

代理商只能看到和修改自己的用户，并且不超出自己的配额（用户数量、总流量、入站和套餐）。

### 7.2. 订阅和门户（公共监听器）

- `GET /sub/{token}` — 订阅；`GET /sub/{token}/info` — JSON 格式的用户信息。
- `/portal/` — 客户门户；其 API 为 `/portal/api/…`：`info`、`login`（使用订阅链接）、`login/telegram`、`login/password`、
  `password`、`logout`、`me`、`devices[/{id}]`、`subscription[/reissue|/qr]`、`usage`。用户只能看到自己。
- 请求有频率限制：每个地址 `PUBLIC_RATE_PER_MINUTE` 次。

### 7.3. Marzban 兼容

设置 `MARZBAN_COMPAT_API=true` 时，管理监听器以 Marzban 的格式提供 `/api/admin/token`、`/api/user…`、`/api/users`、
`/api/system`，供旧的机器人和脚本使用。它们调用相同的用例，检查相同的权限。

### 7.4. 指标

管理监听器上的 `GET /metrics`（Prometheus 格式）：按状态统计的用户、在线、流量、投递、outbox 延迟、节点、请求和 5xx 错误。
设置 `METRICS_TOKEN` 时需要 `Authorization: Bearer` 头。

## 8. 订阅

格式由 `?format=` 选择；没有它时按 User-Agent 选择：

| 格式 | `?format=` | User-Agent 包含 |
|---|---|---|
| sing-box | `singbox` | `sing-box`、`sfa/`、`sfi/`、`sfm/` |
| Clash（mihomo） | `clash` | `clash`、`mihomo`、`stash`、`verge` |
| Xray JSON | `xray`、`json` | `happ/` |
| 链接（base64） | `links` | 其他任何值 |

- **链接：** `vless://`、`trojan://`、`vmess://`（base64 编码的 v2rayN JSON）、`ss://`（SIP002，密码为
  `2022-blake3-aes-256-gcm:<server key>:<user key>`）。
- 用户的每个入站的每个已启用主机各生成一个链接。主机决定客户端看到的地址、端口、SNI 和 TLS 指纹。
- **响应头：** `subscription-userinfo`（upload、download、total、expire）、`profile-title`、`profile-update-interval`、
  `support-url`、`Cache-Control: no-store`。
- **设备。** 当客户端发送 `x-hwid` 时（Unbihex 客户端和 Happ 会发送），面板记录该设备（`x-device-os`、`x-ver-os`、
  `x-device-model`、`x-app-version`、User-Agent）。超出限制的新设备被拒绝；已知设备继续工作。
- 重新签发链接会使旧令牌失效。

## 9. 通知

outbox 消费者 `notify` 把事件转换为投递；投递和游标在同一个事务中写入。

- **Webhook：** 带 JSON `{id, kind, at, user_id, actor, target, details}` 的 `POST`。头
  `x-unbihex-signature: t=<seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<body>")>` 防止伪造和重放；`x-unbihex-delivery` 是用于
  丢弃重复投递的编号。
- **Telegram** 发给所有者、用户所属的管理员以及用户本人（设置了其 `telegram_id` 时）；**Discord** 通过 Discord webhook 发送。
- **重试：** 1 分钟、5 分钟、30 分钟、2 小时、12 小时；第六次尝试后投递放弃，并触发 `deliveries` 告警。一个故障的接收方
  既不会阻塞 outbox，也不会阻塞其他接收方。
- 第一次启动时游标设在 outbox 的末尾：旧的历史不会被发出。
- **给所有者的告警：** 内核没有应答、500 错误激增、节点宕机、投递放弃、备份失败。问题开始时一条消息，结束时一条消息；写入
  日志并发到 Telegram（`TELEGRAM_BOT_TOKEN`）。

## 10. 安全

- **管理员密码**使用 bcrypt。登录尝试按“地址 + 名称”对限制：15 分钟内失败 5 次后，登录需要等待。
- **令牌。** access 令牌是 15 分钟的 JWT；refresh 令牌只以哈希形式存储，每个会话一个，会话可以被撤销。修改自己的密码会结束
  该管理员的其他会话；`admin passwd` 会结束其全部会话。
- **门户。** 密码登录默认关闭。检查未知名称所用的时间与错误密码相同（与一个虚拟的 bcrypt 哈希比较），并且尝试次数有限制。
- **网页界面。** 严格的 CSP：只允许面板自己的脚本和样式（门户还允许 Telegram 小部件），没有 `eval`，没有内联脚本。DOM 只
  通过 `textContent` 构建，样式通过 CSSOM 设置。管理员的 access 令牌保存在页面内存中，refresh 令牌保存在 `sessionStorage` 中。
- **审计日志**与修改在同一个事务中写入。webhook 地址只保留域名：其路径可能包含敏感信息。
- 订阅链接和密钥是敏感信息；面板不会把它们写入日志。

## 11. 网页界面

`web/` 中是不经打包的普通 ES 模块，嵌入在二进制程序中（`crates/api/src/ui.rs`）。

- **管理界面** — 管理监听器上的 `/`：概览、用户（表格和卡片）、套餐、入站和主机、节点、管理员、通知、设置、日志、自己的
  账户（两步验证、会话）。
- **门户** — 公共监听器上的 `/portal/`：登录、状态、剩余量、期限、链接和二维码、设备、流量。

## 12. 命令行和备份

- 子命令：`admin create|passwd|reset2fa|disable|enable|list`（密码来自 `ADMIN_PASSWORD` 或在终端中无回显输入）、
  `user-links <name>`、`backup <file>`、`import-marzban <db.sqlite3>`。它们使用同一个数据库，不启动内核。
- **备份**使用 `VACUUM INTO`：在面板运行时得到一致的完整副本；已存在的文件不会被覆盖。自动备份：`BACKUP_DIR`、
  `BACKUP_EVERY_HOURS`、`BACKUP_KEEP`。

## 13. 从 Marzban 迁移

`import-marzban` 以只读方式打开 Marzban 0.8 的数据库（SQLite）并导入：

- 管理员（bcrypt 哈希原样保留，sudo → 所有者）；
- 用户模板 → 套餐；
- 用户及其流量（包括过去的重置）、期限、`on_hold`、自动删除以及 VLESS、VMess、Trojan 密钥 — 客户端无需任何修改；
  Shadowsocks 密钥重新签发（加密方式不同），命令会说明这影响了多少用户；
- 下一个套餐 → 套餐队列。

已被占用的名称会被跳过并列出。Marzban 的订阅链接（两种形式，用其数据库中的密钥签名，遵守其撤销记录）在面板中重新签发该
用户的链接之前继续有效。

## 14. 限制

- 不支持 Shadowsocks 2022 的 UDP。
- 一个 SQLite 数据库：面板设计为单实例运行（节点可以有任意多个）。
