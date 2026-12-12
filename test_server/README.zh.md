# test_server

[Русский](README.md) · [English](README.en.md) · **中文**

Unbihex 测试服务器：一个与客户端使用同一内核的 VLESS 服务器。它让你运行自己的“客户端 ↔ 服务器”组合，观察流量
如何通过：握手延迟、长链路上的速度，以及 REALITY、Vision、Mux 和 XUDP 的表现。它是在两端尝试改进并加以测量的
地方，例如 [issue #17](https://github.com/crystalmasta/unbihex/issues/17)。

**这不是给用户使用的服务器。** 它没有管理 API，不能在运行中修改用户，没有按用户的流量统计，也不支持面板的配置
格式。它不会收到安全修复。需要为用户提供服务，请使用 [`unbihex-panel`](../unbihex-panel/README.zh.md)。

## 功能
- 基于 TLS 的 VLESS（证书来自 PEM 文件），服务器端支持 X25519MLKEM768。
- REALITY：通过 ClientHello 中的密钥识别我们的客户端；其他所有连接都被转发到真实网站（`dest`）。握手记录复制
  `dest` 应答的大小；应答按 ClientHello 的形态缓存。
- XTLS Vision（`flow: xtls-rprx-vision`）：Vision 用户必须使用它。
- UDP：VLESS 的 UDP 命令以及 Mux.Cool / XUDP。
- 路由、DNS 和出站：内核能做的一切。

## 命令
```text
test_server run -c <config.json | stdin:>   运行；收到 Ctrl-C 或 SIGTERM 时停止
test_server check -c <config.json>          检查配置
test_server uuid [-i text]                  随机 UUID，或文本的 UUIDv5（与 Xray 相同）
test_server x25519 [-i key]                 REALITY 密钥对，或由私钥得出公钥
test_server version
```

配置是内核的 JSON（[`../unbihex-engine/SPEC.zh.md`](../unbihex-engine/SPEC.zh.md)，§5 和 §16），其中包含一个
`vless` 入站。示例：[`config.example.json`](config.example.json)（TLS）和
[`config.reality.example.json`](config.reality.example.json)（REALITY）。

## REALITY 快速上手
```sh
cargo build --release
./target/release/test_server x25519          # Private key 写入配置，Public key 交给客户端
./target/release/test_server uuid            # 用户 id 写入配置（示例中是服务器会拒绝的占位符）
./target/release/test_server run -c config.reality.example.json
```
客户端链接（Unbihex 或任何 Xray 客户端）：
```text
vless://<uuid>@<服务器地址>:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=<Public key>&sid=<short ID>&flow=xtls-rprx-vision&type=tcp#test
```

## 测试
```sh
cargo test        # 在回环接口上测试我们的客户端 ↔ 我们的服务器：TLS、Vision、UDP、Mux、REALITY 和陌生连接
```

要在同一环境中与 Xray 和 sing-box 对比测量，可以使用第三方测试平台
[pshakhmin/xray-bench](https://github.com/pshakhmin/xray-bench)。

## 许可证
Business Source License 1.1，见 [`LICENSE`](LICENSE)：个人和没有收入的组织可免费使用；每个版本在发布四年后转为
MPL-2.0。© 2026 Crystalmasta。
