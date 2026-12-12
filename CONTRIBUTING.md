# Как прислать изменения / Contributing / 贡献指南

**Русский**

Pull request-ы приветствуются: исправления, ускорения, новые протоколы, переводы.

- Перед слиянием каждый автор PR один раз принимает [соглашение участника (CLA)](CLA.md). Бот напишет в PR,
  что сделать: ответить комментарием с фразой `I have read the CLA Document and I hereby sign the CLA`.
  Подпись действует на все будущие PR с этого аккаунта.
- Коротко, что даёт CLA: авторские права остаются у вас, ваш вклад выходит под лицензией проекта
  (Business Source License 1.1, через четыре года — MPL-2.0), а проект может выпускать код и под другой
  лицензией.
- Почта в коммитах должна быть привязана к вашему аккаунту GitHub, иначе бот не поймёт, кто автор.
- Изменения поведения ядра описывайте в `unbihex-engine/SPEC.md` и `SPEC.en.md`, панели — в
  `unbihex-panel/SPEC.md` и `SPEC.en.md`; добавляйте тесты;
  `cargo test` и `cargo clippy --all-targets` должны проходить.
- Уязвимости — не в issues, а приватно: см. [SECURITY.md](SECURITY.md).

**English**

Pull requests are welcome: fixes, speedups, new protocols, translations.

- Before merging, every author of a PR accepts the [Contributor License Agreement](CLA.md) once. The bot
  explains it in the PR: reply with the comment `I have read the CLA Document and I hereby sign the CLA`.
  The signature covers all future PRs from that account.
- In short: you keep the copyright, your contribution is released under the project's license (Business
  Source License 1.1, MPL-2.0 four years later), and the project may also release the code under other
  licenses.
- The email of your commits must be linked to your GitHub account, or the bot cannot tell who wrote them.
- Describe behaviour changes of the engine in `unbihex-engine/SPEC.md` and `SPEC.en.md`, of the panel in
  `unbihex-panel/SPEC.md` and `SPEC.en.md`; add tests, and keep
  `cargo test` and `cargo clippy --all-targets` passing.
- Report vulnerabilities privately, not in issues: see [SECURITY.md](SECURITY.md).

**中文**

欢迎提交 pull request：修复、性能改进、新协议、翻译。

- 合并之前，每位 PR 作者需要接受一次[贡献者许可协议（CLA）](CLA.md)。机器人会在 PR 中说明做法：回复评论
  `I have read the CLA Document and I hereby sign the CLA`。签署对该账号之后的所有 PR 有效。
- 简而言之：版权仍归你所有，你的贡献以项目的许可证发布（Business Source License 1.1，四年后转为 MPL-2.0），
  项目也可以用其他许可证发布这些代码。
- 提交中的邮箱必须与你的 GitHub 账号关联，否则机器人无法识别作者。
- 内核行为的变化请写入 `unbihex-engine/SPEC.md` 和 `SPEC.en.md`，面板的写入 `unbihex-panel/SPEC.md` 和
  `SPEC.en.md`；请添加测试，并保证 `cargo test` 和 `cargo clippy --all-targets` 通过。
- 漏洞请私下报告，不要提交 issue：见 [SECURITY.md](SECURITY.md)。
