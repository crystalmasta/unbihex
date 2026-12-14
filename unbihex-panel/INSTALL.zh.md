# 在 VPS 上安装面板

[Русский](INSTALL.md) · [English](INSTALL.en.md) · **中文**

在远程服务器上逐步安装 Unbihex 面板：从一台全新的 VPS 到第一个能正常使用订阅的用户。面板是一个二进制文件，
其中包含网页界面、SQLite 数据库和 Unbihex 内核。不需要 Docker、PostgreSQL、Redis，也不需要单独的 Xray。

## 准备工作

- **VPS**：Ubuntu 22.04 / 24.04 或 Debian 12，x86_64 或 aarch64（ARM）处理器。运行只需 1 GB 内存；
  从源码编译需要 2 GB（或交换文件，见下文）。
- **SSH 访问**：root 或有 `sudo` 权限的用户。下面所有命令都以 root 身份执行。
- **用于订阅的域名**，例如 `sub.example.com`，A 记录指向服务器 IP。没有域名时，订阅链接走明文 HTTP，
  用户的令牌在网络上可见。

## 端口

| 端口 | 用途 | 对外开放 |
|---|---|---|
| 443 | VPN：VLESS + REALITY | 是 |
| 8443 | 订阅和客户门户，经 Caddy（HTTPS） | 是 |
| 80 | Caddy，仅用于申请证书 | 是 |
| 8000 | 面板管理界面 | **否**，只通过 SSH 隧道 |
| 8080 | 面板的公共监听器，位于 Caddy 之后 | 否 |

443 端口留给 VPN，这样流量看起来就是普通的 HTTPS。订阅放在 8443。

---

## 第 1 步：获取二进制文件

有两种方式。不确定的话，选**方式 A**。

### 方式 A：从发布页下载现成的二进制文件

```bash
apt update && apt install -y curl
cd /tmp
ARCH=$(uname -m)            # x86_64 或 aarch64
VER=0.1.0                   # 面板版本
REL=v0.2.16                 # 包含它的发布版本
curl -LO https://github.com/crystalmasta/unbihex/releases/download/$REL/unbihex-panel-$VER-linux-$ARCH.tar.gz
curl -LO https://github.com/crystalmasta/unbihex/releases/download/$REL/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt     # 应输出：OK
tar xzf unbihex-panel-$VER-linux-$ARCH.tar.gz
install -m 755 unbihex-panel-$VER-linux-$ARCH/unbihex-panel /usr/local/bin/
install -m 755 unbihex-panel-$VER-linux-$ARCH/unbihex-node  /usr/local/bin/
```

二进制文件是静态链接的（musl），服务器上不需要任何库。接下来请看[第 2 步](#第-2-步用户和目录)。

### 方式 B：从源码编译

适用于想自己编译，或需要比发布版更新的版本。

**1. 编译工具：**

```bash
apt update
apt install -y build-essential pkg-config git curl
```

**2. 内存少于 2 GB 时添加交换文件。** 否则编译可能以 `Killed` 中断：

```bash
fallocate -l 2G /swapfile
chmod 600 /swapfile
mkswap /swapfile
swapon /swapfile
```

编译完成后可以关闭交换文件：`swapoff /swapfile && rm /swapfile`。

**3. Rust。** 用官方安装程序 rustup 安装到主目录，不影响系统软件包：

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
. "$HOME/.cargo/env"
rustc --version
```

需要 Rust **1.99 或更新版本**。如果版本较旧：`rustup update stable`。

**4. 源码和编译。** 需要克隆整个仓库：面板要和相邻目录 `unbihex-engine` 中的内核一起编译。

```bash
git clone https://github.com/crystalmasta/unbihex.git /opt/unbihex-src
cd /opt/unbihex-src/unbihex-panel
cargo build --release --locked
install -m 755 target/release/unbihex-panel /usr/local/bin/
install -m 755 target/release/unbihex-node  /usr/local/bin/
```

在 1–2 核上编译需要 10 到 30 分钟，并需要约 **3 GB 空闲磁盘**（`df -h /`）。只能用 `--release` 编译：
调试版本（不带该参数的 `cargo build`、`cargo run`、`cargo test`）占用超过 6 GB，在小磁盘上会因
`No space left on device` 失败。

安装后可以删除编译中间文件：`cargo clean`。Rust 可以保留以便更新，也可以卸载：`rustup self uninstall`。

---

## 第 2 步：用户和目录

面板以一个不能登录的独立系统用户运行：

```bash
useradd --system --home /var/lib/unbihex-panel --shell /usr/sbin/nologin unbihex
mkdir -p /var/lib/unbihex-panel/backups
chown -R unbihex:unbihex /var/lib/unbihex-panel
```

## 第 3 步：设置

创建文件 `/etc/unbihex-panel.env`：

```bash
cat > /etc/unbihex-panel.env <<'EOF'
DATABASE_PATH=/var/lib/unbihex-panel/panel.sqlite3
ADMIN_LISTEN=127.0.0.1:8000
PUBLIC_LISTEN=127.0.0.1:8080
PUBLIC_TRUST_PROXY=true
BACKUP_DIR=/var/lib/unbihex-panel/backups
OWNER_USERNAME=admin
OWNER_PASSWORD=请替换为长密码
EOF
chmod 600 /etc/unbihex-panel.env
nano /etc/unbihex-panel.env      # 修改密码
```

`OWNER_USERNAME` 和 `OWNER_PASSWORD` 只在首次启动时用于创建所有者。首次启动后请删除这两行。其他设置见
[README](README.zh.md)。

## 第 4 步：systemd 服务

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

`CAP_NET_BIND_SERVICE` 让面板无需 root 即可占用 443 端口。

面板启动后，从设置文件中删除所有者密码：

```bash
sed -i '/^OWNER_/d' /etc/unbihex-panel.env
systemctl restart unbihex-panel
```

日志：`journalctl -u unbihex-panel -f`。

## 第 5 步：订阅的 HTTPS（Caddy）

Caddy 会自动申请并续期 Let's Encrypt 证书。

```bash
apt install -y caddy
cat > /etc/caddy/Caddyfile <<'EOF'
sub.example.com:8443 {
    reverse_proxy 127.0.0.1:8080
}
EOF
nano /etc/caddy/Caddyfile        # 把 sub.example.com 换成你的域名
systemctl reload caddy
```

证书通过 80 端口申请，所以 80 端口必须开放（第 6 步），域名的 A 记录也必须已经指向服务器。Caddy 不会占用
443 端口，它留给 VPN。

## 第 6 步：防火墙

```bash
apt install -y ufw
ufw allow 22/tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw allow 8443/tcp
ufw enable
```

**不要开放** 8000 和 8080 端口：管理界面只能通过 SSH 隧道访问。

## 第 7 步：登录管理界面

在你自己的电脑上打开隧道（Windows 用 PowerShell，Linux 和 macOS 用终端）：

```sh
ssh -L 8000:127.0.0.1:8000 root@服务器IP
```

只要这个窗口开着，就能在浏览器中打开管理界面：<http://localhost:8000>。用所有者登录，并立即在
「我的账户」（«Мой аккаунт»）中开启两步验证。

管理界面目前只有俄语，所以下面每个菜单项也给出俄语名称，写在 «» 中。

## 第 8 步：配置面板

1. **「设置」（«Настройки»）→「订阅地址」（«Адрес подписок»）：** `https://sub.example.com:8443`。
2. **「入站和主机」（«Inbound-ы и хосты»）→ 新建入站：**
   - 协议 **VLESS**，地址 `0.0.0.0`，端口 `443`，类型 **REALITY**；
   - **REALITY dest** 是服务器伪装成的别人的网站，格式为 `网站:443`。它必须支持 TLS 1.3 和 HTTP/2，
     最好在地理上靠近 VPS。在服务器上检查：`curl -sI --tlsv1.3 --http2 https://网站 | head -1`，
     返回中应包含 `HTTP/2`；
   - **服务器名称** 填这个网站的域名；
   - **私钥** 留空：面板会自动生成。
3. 在同一页为这个入站添加**主机**（客户端在链接中看到的内容）：
   - 地址：服务器 IP 或你的域名；
   - SNI：与「服务器名称」相同；
   - 指纹：`chrome`。
4. **「套餐」**（«Тарифы»，可选）和**「用户」**（«Пользователи»）→ 新建用户。用户卡片里有订阅链接和二维码，
   可导入 Unbihex 客户端、Happ、v2rayN、Hiddify 等。

检查：把订阅加到客户端并连接。管理界面中该用户会显示为在线，流量在 10 秒内开始计数。

---

## 维护

面板的命令使用同一个数据库，所以要带上设置文件运行：

```bash
set -a; . /etc/unbihex-panel.env; set +a
sudo -E -u unbihex unbihex-panel admin list
sudo -E -u unbihex unbihex-panel admin passwd admin      # 新密码
sudo -E -u unbihex unbihex-panel admin reset2fa admin    # 丢失了两步验证的手机
sudo -E -u unbihex unbihex-panel user-links vera         # 某个用户的链接
```

**备份**每天自动保存在 `/var/lib/unbihex-panel/backups`（保留最近 7 份）。面板运行时也可以手动备份：

```bash
sudo -E -u unbihex unbihex-panel backup /var/lib/unbihex-panel/backups/manual.sqlite3
```

请把备份也复制到另一台机器上：服务器丢失时，恢复只需要数据库。

### 更新

1. 备份数据库（上面的命令）。
2. 获取新的二进制文件：方式 A（使用新的 `VER` 和 `REL`），或方式 B：
   `cd /opt/unbihex-src && git pull && cd unbihex-panel && cargo build --release --locked`，
   然后再次执行 `install -m 755 ...`。
3. `systemctl restart unbihex-panel`。

数据库迁移会在启动时自动执行。

### 从 Marzban 迁移

在同一台服务器上，先停止 Marzban：它占用 443 端口。

```bash
set -a; . /etc/unbihex-panel.env; set +a
sudo -E -u unbihex unbihex-panel import-marzban /var/lib/marzban/db.sqlite3
systemctl restart unbihex-panel
```

迁移内容包括管理员及其密码、模板（作为套餐），以及用户及其流量、期限和密钥。旧的 Marzban 订阅链接继续有效。
详见 [README](README.zh.md#从-marzban-迁移)。

---

## 更多服务器（节点）

节点是独立 VPS 上由面板管理的 Unbihex 内核。在每个节点上：

1. 安装 `unbihex-node`（第 1 步，方式 A 或 B：在压缩包和编译结果中它都与面板放在一起）。
2. 在「节点」（«Узлы»）页面取得面板的指纹，然后创建服务：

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
Environment=NODE_PANEL_CERT_SHA256=面板指纹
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
journalctl -u unbihex-node -n 20 --no-pager     # 节点的指纹在这里
```

3. 节点 API 只对面板的 IP 开放，VPN 端口对所有人开放：

```bash
ufw allow 22/tcp
ufw allow from 面板IP to any port 62050 proto tcp
ufw allow 443/tcp
ufw enable
```

4. 在面板中：「节点」（«Узлы»）→「新建节点」（«Новый узел»）：填写节点 IP、端口 `62050` 和日志中的节点指纹。

---

## 常见问题

| 现象 | 原因和解决办法 |
|---|---|
| 日志中出现 `Address already in use`，端口 443 | 端口被其他程序占用（Marzban、nginx、Xray）。查看：`ss -ltnp \| grep :443`。 |
| Caddy 申请不到证书 | 域名的 A 记录没有指向服务器，或 80 端口未开放。检查：`journalctl -u caddy -n 50`。 |
| 编译以 `Killed` 中断 | 内存不足：添加交换文件（方式 B 第 2 项）。 |
| 编译时出现 `No space left on device` | 磁盘满了。最常见的原因是编译时没有加 `--release`：调试版本占用超过 6 GB。先 `cargo clean`，再 `cargo build --release --locked`。需要约 3 GB 空闲空间。 |
| `error: package requires rustc 1.99` | Rust 版本过旧：`rustup update stable`。 |
| 客户端连不上 | 检查 443 端口是否开放（`ufw status`）、dest 是否支持 HTTP/2，以及主机的 SNI 是否与入站的「服务器名称」一致。 |
| 忘记了所有者密码 | 使用「维护」中的 `admin passwd`。 |
