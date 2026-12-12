# unbihex-panel — specification

[Русский](SPEC.md) · **English** · [中文](SPEC.zh.md)

How the panel works: layers and crates, data, the core and nodes, background jobs, API, subscription formats,
notifications and security. How to build and run it is in [`README.en.md`](README.en.md). The server side of the
core (live users, traffic accounting, Trojan, VMess, Shadowsocks 2022) is described in
[`../unbihex-engine/SPEC.en.md`](../unbihex-engine/SPEC.en.md), §16.4.

## 1. Layers and crates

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

Two more crates: `panel-node-proto` — the panel ↔ node wire format and TLS with pinned certificates;
`unbihex-node` — the node binary.

Dependencies point only downwards. The domain crates (`kernel`, `iam`, `catalog`, `subscribers`, `network`) know
nothing of `sqlx`, `axum`, `tokio`, `serde` or each other: those dependencies are absent from their `Cargo.toml`,
so the compiler checks the boundaries. The domain may use only pure computational crates: `chrono` (UTC calendar),
`thiserror`, `hmac`, `sha1`, `sha2`, `data-encoding` (TOTP, refresh token hash).

## 2. Domain rules

- **An aggregate keeps its own invariants.** Fields are private; state changes only through a method that checks
  the rule and records a domain event. A user's status cannot be set around the rules.
- **Time and randomness come through ports** `Clock` and `Random`. The domain is deterministic; tests need no
  database.
- **Events.** A use case takes the aggregate's events (`take_events`) and wraps them in
  `Envelope { at, actor, ip, event }`. The repository saves the aggregate, the audit log rows and the outbox **in
  one transaction**.
- **Audit is a projection of events.** What goes into the log and with which `action` is decided by one function,
  `panel_app::audit::project`, not by calls scattered across services.
- **Contexts talk only through app.** app hands a plan to a user as a `PlanTerms` snapshot and a reseller's quota
  as a `ResellerQuota` value.
- **Errors.** The domain returns its own types (`QuotaError::TrafficReached`, `AdminError::LastOwner`), app turns
  them into `AppError { kind, code, message }`, api into HTTP with JSON `{"error": code, "message": text}` (a 500
  response also has `ref`, the number of the log entry).
- **Time** is Unix seconds in UTC everywhere; the server's time zone does not matter.

## 3. Data

SQLite through `sqlx`; migrations `crates/infra/migrations/0001…0012` run at start. The main tables:

| Table | What it holds |
|---|---|
| `admins`, `sessions`, `admin_plans` | admins (role, quotas, bcrypt hash, TOTP secret), sessions (refresh token hash), plans allowed to a reseller |
| `plans` | plans: traffic limit, term, reset strategy, device and IP limits |
| `users`, `user_credentials`, `user_plans` | users; keys per protocol; the plan queue |
| `subscriptions`, `devices` | subscription tokens (revocable); devices by `x-hwid` |
| `inbounds`, `hosts`, `nodes` | core inbounds, addresses for clients, nodes |
| `usage_daily`, `user_reminders` | traffic per day (user × node × UTC day); reminders sent |
| `outbox`, `outbox_cursors` | events for consumers (core, notifications) and their cursors |
| `webhooks`, `deliveries` | notification receivers and the delivery queue |
| `audit_log` | the action log |
| `settings` | panel settings from the web UI |
| `portal_sessions`, `portal_passwords` | client portal sessions and passwords |
| `marzban_users` | data for old Marzban subscription links after an import |

The columns `users.next_reset_at` and `users.delete_at` are derived: the repository writes them from the aggregate
on every save, so jobs find the users that are due with one indexed query.

User statuses: `active`, `disabled` (turned off by an admin), `limited` (out of traffic), `expired` (out of time),
`on_hold` (the term has not started — it starts at the first connection or at `on_hold_until`).

## 4. The core

The panel database is the source of truth. The `Core` port speaks to the core in terms of desired state: "these
inbounds", "these users", "add / remove one", "give me the traffic". Implementations: `LocalCore` (the
`unbihex-engine` core with the `server` feature inside the panel process) and `RemoteCore` (nodes); with
`PANEL_LOCAL_CORE=false` the panel works with nodes only.

- **Inbound protocols:** VLESS, Trojan, VMess (behind TLS or REALITY) and Shadowsocks 2022 (its own server key, no
  TLS; the panel makes the key). Each user has credentials for every protocol: a UUID for VLESS and VMess, a
  Trojan password, a Shadowsocks key.
- **Live changes.** Users and inbounds change in the running core with no restart. A user who becomes `disabled`,
  `limited` or `expired` is removed from the core, and their open connections are closed at once.
- **IP limit.** The core refuses a user's new connection from an address beyond `max_ips` concurrent addresses.

## 5. Background jobs

| Job | Period | What it does |
|---|---|---|
| `core-outbox` | 1 s | reads the outbox from its cursor and adds affected users to the core or removes them; the cursor moves only after the core has accepted everything |
| `core-sync` | at start and every 5 min | gives the core the whole desired state; a lost step heals itself, unchanged users keep their connections |
| `usage` | 10 s | takes traffic and online users from the core; traffic goes to the user and to `usage_daily`, the first connection starts `on_hold`, the limit makes the user `limited` |
| `time` | 30 s | expiry, `on_hold` start at `on_hold_until`, the next plan from the queue, scheduled traffic reset, automatic deletion |
| `reminders` | 10 min | reminders about the term (traffic reminders come with `usage`) |
| `notify` | 2 s | turns outbox events into deliveries |
| `deliver` | 5 s | sends deliveries, with retries |
| `nodes` | 15 s | node health and a full sync with a node that came back |
| `backup` | `BACKUP_EVERY_HOURS` | a backup into `BACKUP_DIR` and removal of old ones beyond `BACKUP_KEEP` |

- **Scheduled reset:** a new period starts at the scheduled time, not at the moment of the check, so periods do
  not drift.
- **Automatic deletion:** `auto_delete_days` after the plan has ended for good — the term expired or traffic ran
  out with no reset ahead, and the plan queue is empty.
- **Reminders:** traffic thresholds in percent and days before the end are set in the settings. One reminder comes
  for the most urgent threshold reached; when the condition stops holding (a reset, an extension), the reminder is
  forgotten and may come again.
- **Traffic per day** (`usage_daily`, UTC day = seconds / 86400) stays after a user is deleted: panel totals do
  not change after the fact.

## 6. Nodes

`unbihex-node` is the same core behind an HTTPS API `/v1` (`panel-node-proto`), on port `62050` by default.

- **TLS 1.3; both certificates are self-signed and pinned by SHA-256.** The node lets in only the panel with
  fingerprint `NODE_PANEL_CERT_SHA256`; the panel talks only to a node whose fingerprint the owner entered when
  adding it. No certificate authorities are involved.
- A node gets the inbounds assigned to it and all users.
- **Traffic in batches.** A node hands out traffic in batches with growing numbers; the panel acknowledges the
  accepted ones with the next request and keeps the number of the last one in `nodes.last_seq` until it is
  counted. A failure in between loses a batch rather than counting it twice. Traffic is multiplied by the node's
  ratio and written to `usage_daily` with the node id.
- **Health.** A node that did not answer drops out of the fast jobs; the `nodes` job asks it about its health (CPU,
  memory, network, version) and, once it is back, gives it the whole state. Alert `node:{id}` — one message when
  the problem starts and one when it ends.

## 7. API

### 7.1. Admin API `/api/v1`

Login is `POST /auth/login` (name, password, TOTP code when enabled) → an access token (JWT, 15 minutes) and a
refresh token. Other requests carry `Authorization: Bearer <access>`. Errors are
`{"error": code, "message": text}`.

| Paths | What they do |
|---|---|
| `/auth/login`, `/auth/refresh`, `/auth/logout`, `/auth/sessions[/{id}]`, `/auth/totp/setup\|enable\|disable` | login, token refresh, logout, sessions, 2FA |
| `/me`, `/me/password` | own account |
| `/admins[/{id}]`, `/admins/{id}/plans` | admins, their quotas and allowed plans (owner) |
| `/users` (`GET` with filters, sorting and pages; `POST`), `/users/{id}` | users |
| `/users/bulk`, `/users/bulk-create` | bulk operations: change, extend, reset, delete, create many |
| `/users/{id}/reset`, `/users/{id}/revoke` | reset traffic, issue new keys |
| `/users/{id}/plans[/{qid}]` | the plan queue |
| `/users/{id}/subscriptions[/reissue\|/qr]` | subscription links, reissue, QR code (SVG) |
| `/users/{id}/devices[/{did}]`, `/users/{id}/portal-password` | devices, portal password |
| `/users/{id}/usage`, `/usage` | traffic per day for a user and for the whole panel |
| `/plans[/{id}]` | plans |
| `/inbounds[/{id}]`, `/hosts[/{id}]`, `/system/online` | inbounds, hosts, who is online |
| `/nodes[/{id}]`, `/nodes/panel-cert` | nodes, the panel's certificate fingerprint |
| `/webhooks[/{id}]`, `/webhooks/{id}/test`, `/deliveries` | notifications |
| `/settings`, `/audit` | panel settings, the action log |

A reseller sees and changes only their own users, within their quotas (number of users, total traffic, inbounds
and plans).

### 7.2. Subscriptions and the portal (public listener)

- `GET /sub/{token}` — the subscription; `GET /sub/{token}/info` — the user's details as JSON.
- `/portal/` — the client portal; its API is `/portal/api/…`: `info`, `login` (with the subscription link),
  `login/telegram`, `login/password`, `password`, `logout`, `me`, `devices[/{id}]`, `subscription[/reissue|/qr]`,
  `usage`. A user sees only themselves.
- Requests are rate-limited: `PUBLIC_RATE_PER_MINUTE` per address.

### 7.3. Marzban compatibility

With `MARZBAN_COMPAT_API=true` the admin listener serves `/api/admin/token`, `/api/user…`, `/api/users`,
`/api/system` in Marzban's shape, for old bots and scripts. They call the same use cases and check the same
permissions.

### 7.4. Metrics

`GET /metrics` on the admin listener (Prometheus format): users by status, online, traffic, deliveries, outbox lag,
nodes, requests and 5xx errors. With `METRICS_TOKEN` an `Authorization: Bearer` header is required.

## 8. Subscriptions

`?format=` picks the format; without it the User-Agent does:

| Format | `?format=` | User-Agent contains |
|---|---|---|
| sing-box | `singbox` | `sing-box`, `sfa/`, `sfi/`, `sfm/` |
| Clash (mihomo) | `clash` | `clash`, `mihomo`, `stash`, `verge` |
| Xray JSON | `xray`, `json` | `happ/` |
| links (base64) | `links` | anything else |

- **Links:** `vless://`, `trojan://`, `vmess://` (v2rayN JSON in base64), `ss://` (SIP002, password
  `2022-blake3-aes-256-gcm:<server key>:<user key>`).
- One link per enabled host of each of the user's inbounds. A host sets the address, port, SNI and TLS
  fingerprint the client sees.
- **Response headers:** `subscription-userinfo` (upload, download, total, expire), `profile-title`,
  `profile-update-interval`, `support-url`, `Cache-Control: no-store`.
- **Devices.** When a client sends `x-hwid` (the Unbihex client and Happ do), the panel records the device
  (`x-device-os`, `x-ver-os`, `x-device-model`, `x-app-version`, User-Agent). A new device beyond the limit is
  refused; known ones keep working.
- Reissuing a link makes the old token invalid.

## 9. Notifications

The outbox consumer `notify` turns events into deliveries; deliveries and the cursor are written in one transaction.

- **Webhook:** a `POST` with JSON `{id, kind, at, user_id, actor, target, details}`. The header
  `x-unbihex-signature: t=<seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<body>")>` protects against forgery and
  replays; `x-unbihex-delivery` is a number for dropping duplicates.
- **Telegram** to owners, to the admin the user belongs to and to the user (when their `telegram_id` is set);
  **Discord** through a Discord webhook.
- **Retries:** 1 min, 5 min, 30 min, 2 h, 12 h; after the sixth attempt a delivery gives up and raises the
  `deliveries` alert. One broken receiver holds up neither the outbox nor the others.
- On the first start the cursor is set to the end of the outbox: old history is not sent out.
- **Owner alerts:** the core does not answer, a burst of 500 errors, a node is down, deliveries give up, a backup
  failed. One message when the problem starts and one when it ends; to the log and to Telegram
  (`TELEGRAM_BOT_TOKEN`).

## 10. Security

- **Admin passwords** are bcrypt. Login attempts are limited per "address + name" pair: after 5 failures within
  15 minutes the login waits.
- **Tokens.** The access token is a 15-minute JWT; the refresh token is stored only as a hash, one per session,
  and a session can be revoked. Changing one's own password ends the admin's other sessions; `admin passwd` ends
  all of them.
- **Portal.** Password login is off by default. An unknown name takes as long to check as a wrong password (a
  comparison with a dummy bcrypt hash), and attempts are limited.
- **Web UI.** A strict CSP: only the panel's own scripts and styles (the portal also allows the Telegram widget),
  no `eval` and no inline scripts. The DOM is built only through `textContent`, styles through the CSSOM. The admin
  access token lives in page memory, the refresh token in `sessionStorage`.
- **The audit log** is written in the same transaction as the change. Only the domain of a webhook address is kept:
  its path may hold secrets.
- Subscription links and keys are secrets; the panel does not write them to the log.

## 11. Web UIs

`web/` holds plain ES modules with no bundler, embedded in the binary (`crates/api/src/ui.rs`).

- **Admin UI** — `/` on the admin listener: overview, users (table and card), plans, inbounds and hosts, nodes,
  admins, notifications, settings, log, own account (2FA, sessions).
- **Portal** — `/portal/` on the public listener: login, status, what is left, term, links and QR code, devices,
  traffic.

## 12. Command line and backups

- Subcommands: `admin create|passwd|reset2fa|disable|enable|list` (password from `ADMIN_PASSWORD` or from the
  terminal without echo), `user-links <name>`, `backup <file>`, `import-marzban <db.sqlite3>`. They use the same
  database and do not start the core.
- **Backup** is `VACUUM INTO`: a whole consistent copy while the panel runs; an existing file is not overwritten.
  Automatic backups: `BACKUP_DIR`, `BACKUP_EVERY_HOURS`, `BACKUP_KEEP`.

## 13. Moving from Marzban

`import-marzban` opens a Marzban 0.8 database (SQLite) read-only and brings in:

- admins (bcrypt hashes as they are, sudo → owner);
- user templates → plans;
- users with traffic (past resets included), terms, `on_hold`, automatic deletion and VLESS, VMess, Trojan keys —
  clients need no changes; Shadowsocks keys are issued anew (another cipher), and the command says how many users
  this affects;
- next plans → the plan queue.

Names already taken are skipped and listed. Marzban subscription links (both forms, signed with the secret from its
database, honouring its revocations) keep working until the user's link is reissued in the panel.

## 14. Limitations

- UDP for Shadowsocks 2022 is not supported.
- One SQLite database: the panel is meant to run as a single instance (there can be any number of nodes).
