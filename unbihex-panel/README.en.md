# unbihex-panel

[Русский](README.md) · **English** · [中文](README.zh.md)

A management panel for a VPN service on the Unbihex core: users, plans, subscriptions, nodes, traffic and
notifications. One Rust binary with an SQLite database and a built-in web UI. Feature-wise it is on par with
Marzban, without its weak spots: users and inbounds change in the running core with no restart, a disabled user
loses their connections at once, and traffic from nodes is neither lost nor counted twice.

> **The panel is built together with the core.** It uses `unbihex-engine` (with the `server` feature) through the
> relative path `../unbihex-engine`, so you need the whole repository, not just this folder:
> ```sh
> git clone https://github.com/crystalmasta/unbihex.git
> cd unbihex/unbihex-panel
> ```
> The core is described in [`../unbihex-engine/SPEC.en.md`](../unbihex-engine/SPEC.en.md); its server side is in §16.4.

## Features

- **Protocols:** VLESS (REALITY, TLS, XTLS Vision), Trojan, VMess AEAD (behind TLS or REALITY), Shadowsocks 2022
  (`2022-blake3-aes-256-gcm`, one port for everyone, a key per user). The server side is tested against sing-box.
- **Users:** traffic limit and expiry, scheduled traffic reset (day, week, month, year), `on_hold` (the term starts
  at the first connection), a plan queue, device limit (by `x-hwid`) and concurrent IP limit, automatic deletion,
  reminders before traffic or time runs out, bulk operations.
- **Plans:** templates of limits and terms; a reseller can be allowed only some of them.
- **Admins:** owners and resellers with quotas (number of users, traffic, inbounds, plans), 2FA (TOTP), login
  attempt limits, a short-lived access token and revocable sessions, an audit log.
- **Subscriptions:** `/sub/{token}` as links (`vless://`, `trojan://`, `vmess://`, `ss://`), sing-box, Clash
  (mihomo) and Xray JSON; the format is picked by User-Agent or `?format=`. Headers `subscription-userinfo`,
  `profile-title`, `profile-update-interval`, `support-url`. QR codes.
- **Client portal:** login with the subscription link, Telegram or a password; status, what is left, links,
  devices, traffic per day.
- **Nodes:** `unbihex-node` is the same core on another server. TLS 1.3 with certificates pinned both ways,
  traffic in acknowledged batches, a traffic ratio per node, health checks.
- **Notifications:** webhooks signed with HMAC-SHA256, Telegram (owners, the user's admin, the user), Discord;
  retries when delivery fails.
- **Operations:** a CLI for admins and backups, automatic backups with rotation, Prometheus metrics, alerts to
  owners.
- **Moving from Marzban:** import of a Marzban 0.8 database with keys and traffic (clients need no changes), old
  subscription links keep working, an optional Marzban-compatible API for bots and scripts.

## Building

Rust 1.99 or newer (edition 2024).

```sh
cd unbihex-panel
cargo build --release
# target/release/unbihex-panel is the panel, target/release/unbihex-node is the node
cargo test --workspace
```

Interop tests with a real client run when sing-box is given: `SINGBOX_BIN=/path/to/sing-box`.

## Running

> A step-by-step install on a server, from a clean VPS to the first user, is in [`INSTALL.en.md`](INSTALL.en.md).

```sh
export OWNER_USERNAME=admin
export OWNER_PASSWORD='a-long-password'
./unbihex-panel
```

The first start creates the `panel.sqlite3` database and an owner from `OWNER_USERNAME` / `OWNER_PASSWORD` (when
there is no owner yet). The panel opens two listeners:

| Listener | Default | What is on it |
|---|---|---|
| admin | `127.0.0.1:8000` | the admin web UI, API `/api/v1`, `/metrics`, the Marzban API (when enabled) |
| public | `0.0.0.0:8080` | subscriptions `/sub/{token}`, the client portal `/portal/` |

Both speak plain HTTP: put a reverse proxy with TLS in front of them (Caddy, nginx) and set
`PUBLIC_TRUST_PROXY=true`. Keep the admin listener off the internet unless you need it — an SSH tunnel is enough.
`--role admin` or `--role public` runs only one listener.

### Settings (environment variables)

| Variable | Default | What it sets |
|---|---|---|
| `DATABASE_PATH` | `panel.sqlite3` | the database file; created when missing |
| `ADMIN_LISTEN` | `127.0.0.1:8000` | address of the admin listener |
| `PUBLIC_LISTEN` | `0.0.0.0:8080` | address of the public listener |
| `OWNER_USERNAME`, `OWNER_PASSWORD` | — | the first owner, when there are no owners |
| `ACCESS_TOKEN_MINUTES` | `15` | lifetime of an admin access token |
| `REFRESH_TOKEN_DAYS` | `30` | lifetime of an admin session |
| `PUBLIC_RATE_PER_MINUTE` | `120` | requests per minute from one address on the public listener |
| `PUBLIC_TRUST_PROXY` | `false` | take the client address from `X-Forwarded-For` (behind a reverse proxy) |
| `PANEL_LOCAL_CORE` | `true` | run the core inside the panel; `false`: traffic goes through nodes only |
| `TELEGRAM_BOT_TOKEN` | — | the bot for alerts, notifications and portal login with Telegram |
| `MARZBAN_COMPAT_API` | `false` | the Marzban API under `/api` on the admin listener |
| `METRICS_TOKEN` | — | bearer token for `/metrics`; without it the metrics are open |
| `BACKUP_DIR` | — | directory for automatic backups; without it there are none |
| `BACKUP_EVERY_HOURS` | `24` | how often to back up |
| `BACKUP_KEEP` | `7` | how many newest backups to keep |
| `RUST_LOG` | `info` | log level |

Everything else (reminders, portal login, support links, profile title, automatic deletion) is set on the
Settings page of the web UI.

### Command line

```text
unbihex-panel admin create <name> [--owner]   a new reseller or owner (password from ADMIN_PASSWORD or the terminal)
unbihex-panel admin passwd <name>             a new password; the admin's sessions end
unbihex-panel admin reset2fa <name>           turn 2FA off (a lost phone)
unbihex-panel admin disable|enable <name>
unbihex-panel admin list
unbihex-panel user-links <name>               a user's subscription links
unbihex-panel backup <file>                   a full copy of the database, safe while the panel runs
unbihex-panel import-marzban <db.sqlite3>     bring in a Marzban 0.8 database
```

The commands use the same database (`DATABASE_PATH`) and do not start the core.

## Nodes

On the node's server:

```sh
export NODE_PANEL_CERT_SHA256=<the panel's fingerprint from the Nodes page>
./unbihex-node          # prints its own certificate fingerprint
```

Then in the panel: Nodes → New node, with the address, the port (`62050` by default) and the node's fingerprint.
The node lets in only this panel, and the panel talks only to this node. `NODE_LISTEN` changes the node's API
address, `NODE_DATA_DIR` the directory with its certificate (`./node-data`).

## Moving from Marzban

```sh
unbihex-panel import-marzban /var/lib/marzban/db.sqlite3
```

It brings in admins (with their passwords), templates (as plans), users with their traffic, terms, `on_hold`,
automatic deletion and VLESS / VMess / Trojan keys, and the queue of next plans. The Marzban database is opened
read-only. Shadowsocks keys are issued anew because Marzban uses another cipher; the command says how many users
this affects. Marzban subscription links keep working until the user's link is reissued in the panel.

## Documentation

- [`INSTALL.en.md`](INSTALL.en.md) — a step-by-step install on a VPS: a ready binary or a build with Rust
  installed, systemd, HTTPS for subscriptions, nodes, common problems.
- [`SPEC.en.md`](SPEC.en.md) — how the panel works: architecture, data, background jobs, API, formats, nodes,
  security.

## Limitations

- UDP for Shadowsocks 2022 is not supported yet (TCP works).
- The Unbihex client does not speak Shadowsocks 2022 yet — such inbounds are for other clients (sing-box, Happ,
  v2rayN).

## License

Business Source License 1.1, like the whole repository: see [`../LICENSE`](../LICENSE). © 2026 Crystalmasta.
