# Безопасность / Security

[Русский](#русский) · [English](#english) · [中文](#中文)

## Русский

### Поддерживаемые версии

Исправления безопасности выходят для последних версий:

| Компонент | Версия |
|---|---|
| Клиент Unbihex (Windows, Android, `unbihex-cli`) | 0.2.x (последняя 0.2.16) |
| Неофициальная сборка для macOS | не поддерживается |
| Ядро `unbihex-engine` | 0.1.x (последняя 0.1.14) |
| Панель `unbihex-panel` и узел `unbihex-node` | 0.1.x (релизов пока нет: исправления — в `main`) |
| `test_server` | не поддерживается: только для тестов |

Более старые версии не исправляются: обновитесь до последнего [релиза](https://github.com/crystalmasta/unbihex/releases/latest).

### Как сообщить об уязвимости

**Не открывайте публичный issue.** Напишите в личные сообщения в Telegram, указанный в
[профиле автора](https://github.com/crystalmasta): https://t.me/tamerlansakhibgareev

Опишите, что затронуто (клиент, ядро или панель, версия, ОС), как воспроизвести и к чему это приводит.
Подойдут, например, обход проверки TLS или REALITY, утечка трафика или DNS мимо туннеля, раскрытие ключей
и UUID, удалённое выполнение кода или падение от присланных по сети данных, доступ к API или прокси без пароля.

Ответ придёт в течение нескольких дней. Пожалуйста, не публикуйте подробности, пока не выйдет исправление;
после релиза вас упомянут в заметках к нему, если вы не против.

## English

### Supported versions

Security fixes are released for the latest versions:

| Component | Version |
|---|---|
| Unbihex client (Windows, Android, `unbihex-cli`) | 0.2.x (latest 0.2.16) |
| Unofficial macOS build | not supported |
| `unbihex-engine` | 0.1.x (latest 0.1.14) |
| `unbihex-panel` and `unbihex-node` | 0.1.x (no releases yet: fixes go to `main`) |
| `test_server` | not supported: for tests only |

Older versions are not patched: please update to the latest [release](https://github.com/crystalmasta/unbihex/releases/latest).

### Reporting a vulnerability

**Please do not open a public issue.** Send a direct message on Telegram, as listed in the
[author's profile](https://github.com/crystalmasta): https://t.me/tamerlansakhibgareev

Describe what is affected (client, engine or panel, version, OS), how to reproduce it and what it leads to.
Examples: bypassing TLS or REALITY verification, traffic or DNS leaking past the tunnel, exposure of keys or
UUIDs, remote code execution or crashes from data received over the network, access to the API or proxy
without a password.

You will get a reply within a few days. Please keep the details private until a fix is released; after the
release you will be credited in its notes if you wish.

## 中文

### 支持的版本

安全修复只针对最新版本发布：

| 组件 | 版本 |
|---|---|
| Unbihex 客户端（Windows、Android、`unbihex-cli`） | 0.2.x（最新 0.2.16） |
| 非官方 macOS 构建 | 不支持 |
| `unbihex-engine` | 0.1.x（最新 0.1.14） |
| `unbihex-panel` 和 `unbihex-node` | 0.1.x（尚无发布版本：修复直接进入 `main`） |
| `test_server` | 不支持：仅用于测试 |

旧版本不会再修复：请更新到最新的[发布版本](https://github.com/crystalmasta/unbihex/releases/latest)。

### 报告漏洞

**请不要公开提交 issue。** 请通过 Telegram 私信联系，地址见[作者主页](https://github.com/crystalmasta)：
https://t.me/tamerlansakhibgareev

请说明受影响的部分（客户端、内核或面板，版本，操作系统）、复现方法以及造成的后果。例如：绕过 TLS 或 REALITY
校验，流量或 DNS 绕过隧道泄露，密钥或 UUID 泄露，通过网络收到的数据导致远程代码执行或崩溃，无需密码即可访问
API 或代理。

几天内会收到回复。在修复发布之前请不要公开细节；如果你愿意，发布说明中会致谢你。
