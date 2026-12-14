# Installing the panel on a VPS

[Русский](INSTALL.md) · **English** · [中文](INSTALL.zh.md)

A step-by-step install of the Unbihex panel on a remote server: from a clean VPS to the first user with a working
subscription. The panel is one binary: it holds the web interface, the SQLite database and the Unbihex core.
Docker, PostgreSQL, Redis and a separate Xray are not needed.

## What you need

- **A VPS** with Ubuntu 22.04 / 24.04 or Debian 12, an x86_64 or aarch64 (ARM) CPU. 1 GB of memory is enough to
  run it; building from source needs 2 GB (or a swap file, see below).
- **SSH access** as root or as a user with `sudo`. All commands below are run as root.
- **A domain for subscriptions**, for example `sub.example.com`, with an A record pointing to the server's IP.
  Without a domain, subscription links go over plain HTTP and users' tokens are visible on the network.

## Ports

| Port | What is on it | Open to the internet |
|---|---|---|
| 443 | VPN: VLESS + REALITY | yes |
| 8443 | subscriptions and the client portal through Caddy (HTTPS) | yes |
| 80 | Caddy, only to issue the certificate | yes |
| 8000 | the panel's admin interface | **no**, only through an SSH tunnel |
| 8080 | the panel's public listener, behind Caddy | no |

Port 443 goes to the VPN, so the traffic looks like ordinary HTTPS. Subscriptions live on 8443.

---

## Step 1. Get the binary

There are two ways. If unsure, take **way A**.

### Way A: a ready binary from the release

```bash
apt update && apt install -y curl
cd /tmp
ARCH=$(uname -m)            # x86_64 or aarch64
VER=0.1.0                   # panel version
REL=v0.2.16                 # the release that carries it
curl -LO https://github.com/crystalmasta/unbihex/releases/download/$REL/unbihex-panel-$VER-linux-$ARCH.tar.gz
curl -LO https://github.com/crystalmasta/unbihex/releases/download/$REL/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt     # must print: OK
tar xzf unbihex-panel-$VER-linux-$ARCH.tar.gz
install -m 755 unbihex-panel-$VER-linux-$ARCH/unbihex-panel /usr/local/bin/
install -m 755 unbihex-panel-$VER-linux-$ARCH/unbihex-node  /usr/local/bin/
```

The binaries are static (musl) and need no libraries on the server. Go on to [step 2](#step-2-user-and-directories).

### Way B: build from source

For when you want to build it yourself or need a version newer than the release.

**1. Build tools:**

```bash
apt update
apt install -y build-essential pkg-config git curl
```

**2. Swap, if the server has less than 2 GB of memory.** Without it the build may stop with the word `Killed`:

```bash
fallocate -l 2G /swapfile
chmod 600 /swapfile
mkswap /swapfile
swapon /swapfile
```

The swap can be turned off after the build: `swapoff /swapfile && rm /swapfile`.

**3. Rust.** Installed with the official rustup installer into the home directory; system packages are untouched:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
. "$HOME/.cargo/env"
rustc --version
```

Rust **1.99 or newer** is needed. If yours is older: `rustup update stable`.

**4. Source and build.** Clone the whole repository: the panel is built together with the core from the
neighbouring `unbihex-engine` directory.

```bash
git clone https://github.com/crystalmasta/unbihex.git /opt/unbihex-src
cd /opt/unbihex-src/unbihex-panel
cargo build --release --locked
install -m 755 target/release/unbihex-panel /usr/local/bin/
install -m 755 target/release/unbihex-node  /usr/local/bin/
```

On 1–2 cores the build takes 10 to 30 minutes and needs about **3 GB of free disk** (`df -h /`). Build only with
`--release`: a debug build (`cargo build` without the flag, `cargo run`, `cargo test`) takes more than 6 GB and on
a small disk fails with `No space left on device`.

After installing, the intermediate build files can be removed: `cargo clean`. Rust can stay for updates or be
removed: `rustup self uninstall`.

---

## Step 2. User and directories

The panel runs as a separate system user that cannot log in:

```bash
useradd --system --home /var/lib/unbihex-panel --shell /usr/sbin/nologin unbihex
mkdir -p /var/lib/unbihex-panel/backups
chown -R unbihex:unbihex /var/lib/unbihex-panel
```

## Step 3. Settings

Create the file `/etc/unbihex-panel.env`:

```bash
cat > /etc/unbihex-panel.env <<'EOF'
DATABASE_PATH=/var/lib/unbihex-panel/panel.sqlite3
ADMIN_LISTEN=127.0.0.1:8000
PUBLIC_LISTEN=127.0.0.1:8080
PUBLIC_TRUST_PROXY=true
BACKUP_DIR=/var/lib/unbihex-panel/backups
OWNER_USERNAME=admin
OWNER_PASSWORD=replace-with-a-long-password
EOF
chmod 600 /etc/unbihex-panel.env
nano /etc/unbihex-panel.env      # change the password
```

`OWNER_USERNAME` and `OWNER_PASSWORD` are only needed on the first start, to create the owner. Remove these two
lines after the first start. The other settings are described in the
[README](README.en.md#settings-environment-variables).

## Step 4. systemd service

```bash
cat > /etc/systemd/system/unbihex-panel.service <<'EOF'
[Unit]
Description=Unbihex panel
After=network-online.target
Wants=network-online.target

[Service]
User=unbihex
WorkingDirectory=/var/lib/unbihex-panel
EnvironmentFile=/etc/unbihex-panel.env
ExecStart=/usr/local/bin/unbihex-panel
Restart=on-failure
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now unbihex-panel
systemctl status unbihex-panel --no-pager
```

`CAP_NET_BIND_SERVICE` lets the panel take port 443 without running as root.

Once the panel is up, remove the owner's password from the settings file:

```bash
sed -i '/^OWNER_/d' /etc/unbihex-panel.env
systemctl restart unbihex-panel
```

Logs: `journalctl -u unbihex-panel -f`.

## Step 5. HTTPS for subscriptions (Caddy)

Caddy gets and renews the Let's Encrypt certificate by itself.

```bash
apt install -y caddy
cat > /etc/caddy/Caddyfile <<'EOF'
sub.example.com:8443 {
    reverse_proxy 127.0.0.1:8080
}
EOF
nano /etc/caddy/Caddyfile        # replace sub.example.com with your domain
systemctl reload caddy
```

The certificate is issued through port 80, so it must be open (step 6) and the domain's A record must already
point to the server. Caddy does not take port 443: it stays for the VPN.

## Step 6. Firewall

```bash
apt install -y ufw
ufw allow 22/tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw allow 8443/tcp
ufw enable
```

**Do not open** ports 8000 and 8080: the admin interface is reachable only through an SSH tunnel.

## Step 7. Log in to the admin interface

On your own computer, open a tunnel (PowerShell on Windows, a terminal on Linux and macOS):

```sh
ssh -L 8000:127.0.0.1:8000 root@SERVER_IP
```

While that window is open, the admin interface is at <http://localhost:8000> in your browser. Log in as the owner
and turn on two-factor login right away, in "My account" («Мой аккаунт»).

The admin interface is in Russian for now, so below each menu item is also given in Russian, in «quotes».

## Step 8. Set up the panel

1. **"Settings" («Настройки») → "Subscription address" («Адрес подписок»):** `https://sub.example.com:8443`.
2. **"Inbounds and hosts" («Inbound-ы и хосты») → a new inbound:**
   - protocol **VLESS**, address `0.0.0.0`, port `443`, type **REALITY**;
   - **REALITY dest** is someone else's website the server poses as, as `site:443`. It must support TLS 1.3 and
     HTTP/2, preferably close to the VPS geographically. Check from the server:
     `curl -sI --tlsv1.3 --http2 https://site | head -1`; the answer must say `HTTP/2`;
   - **server names** is that site's domain name;
   - leave the **private key** empty: the panel creates it.
3. **A host** for this inbound, on the same page (what the client sees in the link):
   - address is the server's IP or your domain;
   - SNI is the same name as in "server names";
   - fingerprint is `chrome`.
4. **"Plans"** («Тарифы», optional) and **"Users"** («Пользователи») → a new user. The user's card has the subscription link and a QR code.
   They go into the Unbihex client, Happ, v2rayN, Hiddify and others.

To check: add the subscription to a client and connect. In the admin interface the user shows up as online, and
traffic starts counting within 10 seconds.

---

## Maintenance

The panel's commands work with the same database, so run them with the settings file:

```bash
set -a; . /etc/unbihex-panel.env; set +a
sudo -E -u unbihex unbihex-panel admin list
sudo -E -u unbihex unbihex-panel admin passwd admin      # new password
sudo -E -u unbihex unbihex-panel admin reset2fa admin    # lost the phone with 2FA
sudo -E -u unbihex unbihex-panel user-links vera         # a user's links
```

**Backups** are made automatically once a day in `/var/lib/unbihex-panel/backups` (the last 7 are kept). A manual
copy can be made while the panel is running:

```bash
sudo -E -u unbihex unbihex-panel backup /var/lib/unbihex-panel/backups/manual.sqlite3
```

Copy the backups to another machine too: if the server is lost, the database is all you need to restore.

### Updating

1. Make a copy of the database (the command above).
2. Get the new binary: way A with new `VER` and `REL`, or way B:
   `cd /opt/unbihex-src && git pull && cd unbihex-panel && cargo build --release --locked`
   and `install -m 755 ...` again.
3. `systemctl restart unbihex-panel`.

Database migrations are applied automatically on start.

### Moving from Marzban

On the same server, stop Marzban first: it holds port 443.

```bash
set -a; . /etc/unbihex-panel.env; set +a
sudo -E -u unbihex unbihex-panel import-marzban /var/lib/marzban/db.sqlite3
systemctl restart unbihex-panel
```

Admins with their passwords, templates (as plans) and users with their traffic, expiry and keys are moved. Old
Marzban subscription links keep working. More in the [README](README.en.md#moving-from-marzban).

---

## More servers (nodes)

A node is the Unbihex core on a separate VPS, managed by the panel. On each node:

1. Install `unbihex-node` (step 1, way A or B: it sits next to the panel in the archive and in the build).
2. Take the panel's fingerprint from the "Nodes" («Узлы») page and create the service:

```bash
useradd --system --home /var/lib/unbihex-node --shell /usr/sbin/nologin unbihex
mkdir -p /var/lib/unbihex-node && chown unbihex:unbihex /var/lib/unbihex-node
cat > /etc/systemd/system/unbihex-node.service <<'EOF'
[Unit]
Description=Unbihex node
After=network-online.target
Wants=network-online.target

[Service]
User=unbihex
WorkingDirectory=/var/lib/unbihex-node
Environment=NODE_PANEL_CERT_SHA256=PANEL_FINGERPRINT
Environment=NODE_DATA_DIR=/var/lib/unbihex-node/node-data
ExecStart=/usr/local/bin/unbihex-node
Restart=on-failure
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now unbihex-node
journalctl -u unbihex-node -n 20 --no-pager     # the node's fingerprint is here
```

3. Open the node's API only to the panel's IP, and the VPN port to everyone:

```bash
ufw allow 22/tcp
ufw allow from PANEL_IP to any port 62050 proto tcp
ufw allow 443/tcp
ufw enable
```

4. In the panel: "Nodes" («Узлы») → "New node" («Новый узел»): the node's IP, port `62050` and the node's fingerprint from its log.

---

## Common problems

| What you see | Cause and fix |
|---|---|
| `Address already in use` in the logs, port 443 | Another program holds the port (Marzban, nginx, Xray). To see which: `ss -ltnp \| grep :443`. |
| Caddy does not issue the certificate | The domain's A record does not point to the server, or port 80 is closed. Check: `journalctl -u caddy -n 50`. |
| The build stops with the word `Killed` | Out of memory: add swap (way B, item 2). |
| `No space left on device` while building | Out of disk. Most often the build was run without `--release`: a debug build takes more than 6 GB. `cargo clean`, then `cargo build --release --locked`. About 3 GB of free space is needed. |
| `error: package requires rustc 1.99` | Old Rust: `rustup update stable`. |
| The client does not connect | Check that port 443 is open (`ufw status`), the dest answers over HTTP/2, and the host's SNI matches the inbound's "server names". |
| Forgot the owner's password | `admin passwd` from "Maintenance". |
