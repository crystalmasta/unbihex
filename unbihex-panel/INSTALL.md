# Установка панели на VPS

**Русский** · [English](INSTALL.en.md) · [中文](INSTALL.zh.md)

Пошаговая установка панели Unbihex на удалённый сервер: от чистого VPS до первого пользователя с работающей
подпиской. Панель — один бинарник: в нём веб-интерфейс, база SQLite и ядро Unbihex. Docker, PostgreSQL, Redis
и отдельный Xray не нужны.

## Что понадобится

- **VPS** с Ubuntu 22.04 / 24.04 или Debian 12, процессор x86_64 или aarch64 (ARM). Для работы хватит 1 ГБ
  памяти; для сборки из исходников нужно 2 ГБ (или файл подкачки, см. ниже).
- **Доступ по SSH** под root или пользователем с `sudo`. Все команды ниже выполняются от root.
- **Домен для подписок**, например `sub.example.com`, с A-записью на IP сервера. Без домена ссылки подписок
  пойдут по голому HTTP, и токены пользователей будет видно в сети.

## Схема портов

| Порт | Что на нём | Открыт наружу |
|---|---|---|
| 443 | VPN: VLESS + REALITY | да |
| 8443 | подписки и портал клиента через Caddy (HTTPS) | да |
| 80 | Caddy, только для выпуска сертификата | да |
| 8000 | админка панели | **нет**, только через SSH-туннель |
| 8080 | публичный слушатель панели, за Caddy | нет |

Порт 443 отдаём под VPN: так трафик выглядит как обычный HTTPS. Подписки живут на 8443.

---

## Шаг 1. Получить бинарник

Есть два способа. Если не уверены — берите **способ А**.

### Способ А: готовый бинарник из релиза

```bash
apt update && apt install -y curl
cd /tmp
ARCH=$(uname -m)            # x86_64 или aarch64
VER=0.1.0                   # версия панели
REL=v0.2.16                 # релиз, в котором она лежит
curl -LO https://github.com/crystalmasta/unbihex/releases/download/$REL/unbihex-panel-$VER-linux-$ARCH.tar.gz
curl -LO https://github.com/crystalmasta/unbihex/releases/download/$REL/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt     # должно быть: OK
tar xzf unbihex-panel-$VER-linux-$ARCH.tar.gz
install -m 755 unbihex-panel-$VER-linux-$ARCH/unbihex-panel /usr/local/bin/
install -m 755 unbihex-panel-$VER-linux-$ARCH/unbihex-node  /usr/local/bin/
```

Бинарники статические (musl), никаких библиотек на сервере не требуют. Дальше — к [шагу 2](#шаг-2-пользователь-и-каталоги).

### Способ Б: собрать из исходников

Нужен, если хотите собрать сами или взять версию свежее релиза.

**1. Инструменты сборки:**

```bash
apt update
apt install -y build-essential pkg-config git curl
```

**2. Подкачка, если памяти меньше 2 ГБ.** Без неё сборка может оборваться со словом `Killed`:

```bash
fallocate -l 2G /swapfile
chmod 600 /swapfile
mkswap /swapfile
swapon /swapfile
```

После сборки подкачку можно выключить: `swapoff /swapfile && rm /swapfile`.

**3. Rust.** Ставится официальным установщиком rustup в домашний каталог, системные пакеты не трогает:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
. "$HOME/.cargo/env"
rustc --version
```

Нужен Rust **1.99 или новее**. Если версия старше: `rustup update stable`.

**4. Исходники и сборка.** Клонируется весь репозиторий: панель собирается вместе с ядром из соседнего
каталога `unbihex-engine`.

```bash
git clone https://github.com/crystalmasta/unbihex.git /opt/unbihex-src
cd /opt/unbihex-src/unbihex-panel
cargo build --release --locked
install -m 755 target/release/unbihex-panel /usr/local/bin/
install -m 755 target/release/unbihex-node  /usr/local/bin/
```

Сборка на 1–2 ядрах занимает от 10 до 30 минут и требует около **3 ГБ свободного места** (`df -h /`).
Собирайте только с `--release`: отладочная сборка (`cargo build` без флага, `cargo run`, `cargo test`) занимает
больше 6 ГБ и на маленьком диске упадёт с `No space left on device`.

После установки промежуточные файлы сборки можно удалить: `cargo clean`. Rust можно оставить для обновлений или
удалить: `rustup self uninstall`.

---

## Шаг 2. Пользователь и каталоги

Панель работает от отдельного системного пользователя без входа в систему:

```bash
useradd --system --home /var/lib/unbihex-panel --shell /usr/sbin/nologin unbihex
mkdir -p /var/lib/unbihex-panel/backups
chown -R unbihex:unbihex /var/lib/unbihex-panel
```

## Шаг 3. Настройки

Создайте файл `/etc/unbihex-panel.env`:

```bash
cat > /etc/unbihex-panel.env <<'EOF'
DATABASE_PATH=/var/lib/unbihex-panel/panel.sqlite3
ADMIN_LISTEN=127.0.0.1:8000
PUBLIC_LISTEN=127.0.0.1:8080
PUBLIC_TRUST_PROXY=true
BACKUP_DIR=/var/lib/unbihex-panel/backups
OWNER_USERNAME=admin
OWNER_PASSWORD=замените-на-длинный-пароль
EOF
chmod 600 /etc/unbihex-panel.env
nano /etc/unbihex-panel.env      # поменяйте пароль
```

`OWNER_USERNAME` и `OWNER_PASSWORD` нужны только при первом запуске: по ним создаётся владелец. После первого
запуска эти две строки удалите. Остальные настройки описаны в [README](README.md#настройки-переменные-окружения).

## Шаг 4. Сервис systemd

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

`CAP_NET_BIND_SERVICE` разрешает панели занять порт 443, не работая от root.

Когда панель запустилась, уберите пароль владельца из файла настроек:

```bash
sed -i '/^OWNER_/d' /etc/unbihex-panel.env
systemctl restart unbihex-panel
```

Логи: `journalctl -u unbihex-panel -f`.

## Шаг 5. HTTPS для подписок (Caddy)

Caddy сам получит и будет продлевать сертификат Let's Encrypt.

```bash
apt install -y caddy
cat > /etc/caddy/Caddyfile <<'EOF'
sub.example.com:8443 {
    reverse_proxy 127.0.0.1:8080
}
EOF
nano /etc/caddy/Caddyfile        # замените sub.example.com на свой домен
systemctl reload caddy
```

Сертификат выпускается через порт 80, поэтому он должен быть открыт (шаг 6), а A-запись домена — уже
указывать на сервер. Порт 443 Caddy не занимает: он остаётся для VPN.

## Шаг 6. Файрвол

```bash
apt install -y ufw
ufw allow 22/tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw allow 8443/tcp
ufw enable
```

Порты 8000 и 8080 **не открывайте**: админка доступна только через SSH-туннель.

## Шаг 7. Войти в админку

На своём компьютере откройте туннель (в Windows — в PowerShell, в Linux и macOS — в терминале):

```sh
ssh -L 8000:127.0.0.1:8000 root@IP_СЕРВЕРА
```

Пока это окно открыто, админка доступна в браузере: <http://localhost:8000>. Войдите под владельцем и сразу
включите двухфакторный вход в разделе «Мой аккаунт».

## Шаг 8. Настроить панель

1. **«Настройки» → «Адрес подписок»:** `https://sub.example.com:8443`.
2. **«Inbound-ы и хосты» → новый inbound:**
   - протокол **VLESS**, адрес `0.0.0.0`, порт `443`, тип **REALITY**;
   - **REALITY dest** — чужой сайт, под который маскируется сервер, в виде `сайт:443`. Он должен поддерживать
     TLS 1.3 и HTTP/2, лучше — географически рядом с VPS. Проверка с сервера:
     `curl -sI --tlsv1.3 --http2 https://сайт | head -1` — в ответе должно быть `HTTP/2`;
   - **имена серверов** — доменное имя этого сайта;
   - **приватный ключ** оставьте пустым: панель создаст его сама.
3. **Хост** для этого inbound-а, на той же странице (то, что увидит клиент в ссылке):
   - адрес — IP сервера или ваш домен;
   - SNI — то же имя, что в «именах серверов»;
   - отпечаток — `chrome`.
4. **«Тарифы»** (по желанию) и **«Пользователи»** → новый пользователь. В карточке пользователя — ссылка
   подписки и QR-код. Их вставляют в клиент Unbihex, Happ, v2rayN, Hiddify и другие.

Проверка: добавьте подписку в клиент и подключитесь. В админке пользователь появится в «онлайн», а трафик
начнёт считаться в течение 10 секунд.

---

## Обслуживание

Консольные команды панели работают с той же базой, поэтому запускайте их с файлом настроек:

```bash
set -a; . /etc/unbihex-panel.env; set +a
sudo -E -u unbihex unbihex-panel admin list
sudo -E -u unbihex unbihex-panel admin passwd admin      # новый пароль
sudo -E -u unbihex unbihex-panel admin reset2fa admin    # потерян телефон с 2FA
sudo -E -u unbihex unbihex-panel user-links vera         # ссылки пользователя
```

**Резервные копии** делаются сами раз в сутки в `/var/lib/unbihex-panel/backups` (хранятся последние 7).
Копию вручную можно сделать и на работающей панели:

```bash
sudo -E -u unbihex unbihex-panel backup /var/lib/unbihex-panel/backups/manual.sqlite3
```

Копируйте бэкапы и на другую машину: при потере сервера база — единственное, что нужно для восстановления.

### Обновление

1. Сделайте копию базы (команда выше).
2. Получите новый бинарник: способ А с новыми `VER` и `REL` или способ Б:
   `cd /opt/unbihex-src && git pull && cd unbihex-panel && cargo build --release --locked`
   и снова `install -m 755 ...`.
3. `systemctl restart unbihex-panel`.

Миграции базы применяются сами при запуске.

### Переезд с Marzban

На том же сервере сначала остановите Marzban: он занимает порт 443.

```bash
set -a; . /etc/unbihex-panel.env; set +a
sudo -E -u unbihex unbihex-panel import-marzban /var/lib/marzban/db.sqlite3
systemctl restart unbihex-panel
```

Переносятся админы с паролями, шаблоны (как тарифы) и пользователи с трафиком, сроками и ключами. Старые ссылки
подписки Marzban продолжают работать. Подробнее — в [README](README.md#переезд-с-marzban).

---

## Дополнительные серверы (узлы)

Узел — это ядро Unbihex на отдельном VPS, которым управляет панель. На каждом узле:

1. Поставьте `unbihex-node` (шаг 1, способ А или Б — в архиве и сборке он лежит рядом с панелью).
2. Возьмите отпечаток панели на странице «Узлы» и создайте сервис:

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
Environment=NODE_PANEL_CERT_SHA256=ОТПЕЧАТОК_ПАНЕЛИ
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
journalctl -u unbihex-node -n 20 --no-pager     # здесь отпечаток узла
```

3. Откройте API узла только для IP панели и порт VPN для всех:

```bash
ufw allow 22/tcp
ufw allow from IP_ПАНЕЛИ to any port 62050 proto tcp
ufw allow 443/tcp
ufw enable
```

4. В панели: «Узлы» → «Новый узел» — IP узла, порт `62050` и отпечаток узла из журнала.

---

## Частые проблемы

| Что видно | Причина и решение |
|---|---|
| `Address already in use` в логах, порт 443 | Порт занят другой программой (Marzban, nginx, Xray). Посмотреть: `ss -ltnp \| grep :443`. |
| Caddy не выпускает сертификат | A-запись домена не указывает на сервер или закрыт порт 80. Проверка: `journalctl -u caddy -n 50`. |
| Сборка обрывается со словом `Killed` | Не хватило памяти: добавьте подкачку (способ Б, пункт 2). |
| `No space left on device` при сборке | Кончился диск. Чаще всего собирали без `--release`: отладочная сборка весит больше 6 ГБ. `cargo clean`, затем `cargo build --release --locked`. Нужно около 3 ГБ свободного места. |
| `error: package requires rustc 1.99` | Старый Rust: `rustup update stable`. |
| Клиент не подключается | Проверьте, что порт 443 открыт (`ufw status`), dest отвечает по HTTP/2, а SNI хоста совпадает с «именами серверов» inbound-а. |
| Забыли пароль владельца | `admin passwd` из раздела «Обслуживание». |
