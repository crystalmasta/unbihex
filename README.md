# Unbihex

**Русский** · [English](README.en.md) · [中文](README.zh.md)

VPN-клиент для подписок на собственном сетевом ядре на Rust. Совместим с серверами Xray:
VLESS (TLS, REALITY, XTLS Vision, XHTTP, WebSocket, HTTPUpgrade, gRPC), VMess (TCP, TLS, WebSocket, HTTPUpgrade,
gRPC), Trojan (TLS, REALITY, WebSocket, HTTPUpgrade, gRPC), Shadowsocks, SOCKS5,
Hysteria2 (TCP/UDP, Salamander), а также TrustTunnel (HTTP/2) и NaiveProxy (HTTP/2, TCP).
Один код для Windows, Linux, macOS, Android и iOS.

## Скачать

Готовые сборки — на странице [последнего релиза](https://github.com/crystalmasta/unbihex/releases/latest):

| Файл | Для чего |
|---|---|
| `Unbihex-<версия>-windows-setup.exe` | Windows 10/11 x64, установщик |
| `Unbihex-<версия>-windows-portable.zip` | Windows 10/11 x64 без установки: распакуйте и запустите `Unbihex.exe` |
| `Unbihex-<версия>-android-arm64.apk` | Android 7+ (arm64) |
| `unbihex-cli-<версия>-linux-x86_64.tar.gz`, `…-aarch64`, `…-armv7`, `…-mipsel` | консольный клиент для Linux без меню: роутеры, NAS, скрипты (статический бинарник, любой дистрибутив) |
| `unbihex-cli-tui-<версия>-linux-x86_64.tar.gz`, `…-aarch64`, `…-armv7`, `…-mipsel` | тот же клиент с меню на весь экран, как у btop: серверы и работа в консоли |

Для macOS (Apple Silicon) готовых файлов нет: есть неофициальная сборка скриптом, см.
[`unbihex-client/README.md`](unbihex-client/README.md#сборка-для-macos-apple-silicon).
Windows SmartScreen может предупредить о неизвестном издателе: «Подробнее» → «Выполнить в любом случае».
Контрольные суммы файлов — в `SHA256SUMS.txt` того же релиза.

## Исходный код

| Папка | Что это |
|---|---|
| [`unbihex-client`](unbihex-client) | приложение на Tauri 2: подписки, серверы, системный прокси, TUN, Android VpnService, iOS Packet Tunnel; консольный клиент `unbihex-cli` |
| [`unbihex-engine`](unbihex-engine) | ядро: TUN, маршрутизация, DNS с fake-IP, протоколы; описано в `SPEC.md` |
| [`unbihex-panel`](unbihex-panel) | панель управления VPN-сервисом на этом ядре: пользователи, тарифы, подписки, узлы, трафик, уведомления; серверы VLESS, Trojan, VMess и Shadowsocks 2022. Описана в [`unbihex-panel/README.md`](unbihex-panel/README.md) |
| [`test_server`](test_server) | тестовый VLESS / REALITY-сервер на том же ядре: своя пара «клиент ↔ сервер» для тестов и замеров прохождения трафика. Не для обслуживания пользователей |

Клиент, панель и тестовый сервер подключают ядро по относительному пути `../unbihex-engine`, поэтому папки лежат рядом:
для сборки любой из них нужен весь репозиторий.
Сборка, тесты и готовые установщики описаны в [`unbihex-client/README.md`](unbihex-client/README.md),
устройство ядра — в [`unbihex-engine/SPEC.md`](unbihex-engine/SPEC.md), планы — в [`unbihex-client/ROADMAP.md`](unbihex-client/ROADMAP.md).

## Участники

Спасибо всем, кто помог проекту кодом, идеями и сообщениями об ошибках:

- [Павел Шахмин (pshakhmin)](https://github.com/pshakhmin) — производительность (окна TCP в TUN, буферы сокетов,
  REALITY; #18, #20, #25), отпечатки TLS (#41), пул соединений XHTTP (#42), MTU 16 КиБ для TUN на Linux (#45),
  UDP через Mux.Cool (#53), стенд xray-bench;
- [dubr1k](https://github.com/dubr1k) — XHTTP для CDN (#32), Hysteria2 (#33), DNS физической сети на Android (#36),
  VMess (#37), TrustTunnel (#38);
- [emiliya-central-uni](https://github.com/emiliya-central-uni) — разбор hosts-списков (#31);
- [Finorion](https://github.com/Finorion) — значки трея (#43), плашка сохранения настроек (#58);
- [akurach](https://github.com/akurach) — сборка для macOS (#50), плитка быстрых настроек Android (#51), идеи: VMess (#5),
  Trojan (#6), отключение серверов подписки (#7), автовыбор сервера (#9);
- [fenIXCoRp30](https://github.com/fenIXCoRp30) — идеи и сообщения об ошибках (#14, #15, #16, #27, #28, #30, #48, #57,
  #72, #76), проверка тестовых сборок;
- [steppovver](https://github.com/steppovver) — идеи: сборка для Linux ARM (#26), автозапуск в Windows (#39),
  раздельное туннелирование на Android (#40), шифрованный DNS (#44); PR #63, #65, #71;
- [Lezvix](https://github.com/Lezvix) — конфигурация в JSON (#12), PR #10, #11;
- [poikilometis](https://github.com/poikilometis) — исправления клиента и автообновление (PR #75);
- [kreeplambor](https://github.com/kreeplambor) — фоновая работа и уведомления на Android (#21, #22), обновление
  из приложения (#54);
- [Relax5180](https://github.com/Relax5180) — балансировщики (#46), имя устройства для провайдера (#47), ошибка правил
  на Windows (#2);
- [Bfirex](https://github.com/Bfirex) — приоритет правил (#24), именованные профили маршрутизации (#56);
- [yujin1st](https://github.com/yujin1st) (#3), [bondarenko43391-png](https://github.com/bondarenko43391-png) (#8),
  [Pepsicola96](https://github.com/Pepsicola96) (#13), [ikingmakers](https://github.com/ikingmakers) (#35) — идеи
  и сообщения об ошибках.

## Автор и лицензия

© 2026 Crystalmasta — https://github.com/crystalmasta.
Лицензия — Business Source License 1.1, текст в [`LICENSE`](LICENSE), пересказ на русском —
[`LICENSE.ru.md`](LICENSE.ru.md). Бесплатно для физических лиц и организаций без выручки;
любой организации с выручкой для использования в своей инфраструктуре или продуктах нужна платная лицензия.
Лицензия распространяется и на панель. Каждая версия через четыре года после выхода переходит на Mozilla Public License 2.0; версии до клиента 0.2.6,
ядра 0.1.6 и test_server 0.0.2 включительно уже выпущены под ней.
Об уязвимостях сообщайте приватно, как описано в [`SECURITY.md`](SECURITY.md).
Как прислать изменения — [`CONTRIBUTING.md`](CONTRIBUTING.md); авторы PR один раз принимают [CLA](CLA.md).
