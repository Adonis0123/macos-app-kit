# macos-app-kit

[English](README.md)

最后核验：2026-12-15

一套可复用的黄金路径（Golden Path）Agent 技能与零外部依赖脚本，用于脱离 Xcode 开发、签名、预览与直发原生 macOS 应用（支持 `SwiftPM + Command Line Tools`、`Cargo` 以及混合多二进制 / 嵌套 `.app` 结构）。

## 安装

安装全部三个技能（`macos-app-dev`、`macos-app-release` 和 `macos-hotkey-conflict`）：

```sh
npx skills add Adonis0123/macos-app-kit
```

- 只装其中一项：`npx skills add Adonis0123/macos-app-kit --skill macos-app-dev`（或 `--skill macos-app-release`、`--skill macos-hotkey-conflict`）（`F-16`）
- Claude Code 插件安装：

```text
/plugin marketplace add Adonis0123/macos-app-kit
/plugin install macos-app-kit@macos-app-kit
```

- 如果你的仓库本身已有 `skills/` 目录，`npx skills add` 可能会往里面生成链接；在 `.gitignore` 中加上无尾斜杠的 `skills/macos-app-dev`、`skills/macos-app-release` 和 `skills/macos-hotkey-conflict` 即可忽略。

## 本地打包与发版关系总览

2 分 40 秒中文配音讲解视频（涵盖 `preview`、`bundle`、`install-dev`、三套凭证、双轨发版与人机边界）：

https://github.com/user-attachments/assets/b745883c-4fff-4bb4-9136-e0f20380225e

日常开发和对外发版都从 `bundle` 起步。它把源码编成签好名的 `.app`，再分成「装给自己用」和「封包发给别人」两条路：

```mermaid
flowchart LR
    Code["源码改动"] --> Preview["preview（隔离看 UI）"]
    Code --> Bundle["bundle（本地打包 .app）"]
    Bundle --> Install["install-dev（装进本机 /Applications）"]
    Bundle --> Release["package-dmg → prepare-release（备齐 DMG + ZIP + appcast）"]
    Release --> Publish["人工确认后推 tag 并发布 GitHub Release"]
```

| 阶段 | 命令 | 产出放哪 | 做什么与影响范围 |
| --- | --- | --- | --- |
| 隔离预览 | `macos-dev.py preview` | `build/.preview-cache.noindex/` | 打独立 `.preview` 包看界面和截图。不动本机正式版（`F-07`、`F-20`） |
| 本地打包 | `macos-dev.py bundle` | `build/app.noindex/<App>.app` | 编译、清本机路径并由内向外签名（`F-06`、`F-09`）。是后续安装和发版的共同上游 |
| 本机安装 | `macos-dev.py install-dev` | `/Applications/<App>.app` | 默认只编本机架构并原子替换。保留 TCC 隐私权限和 Sparkle 配置（`F-03`、`F-22`） |
| 发行打包与备料 | `bundle --require-universal` + `macos-release.py` | `build/`（DMG、ZIP、`appcast.xml`、`SHA256SUMS.txt`、Cask） | 编齐全部架构，打给新用户的 `.dmg` 和给老用户更新的 `.zip`（`F-11`）。只写进本机 `build/`，**不自动上传发布** |

发版日志里常见的三件事各自独立，互不替代：

- 代码签名证书：证明应用出自同一开发者，并绑定 TCC 隐私权限（`F-03`）。本机开发与免费社区版共用登录钥匙串里的长期自签证书（`F-02`）；付费轨道换 `Developer ID Application:`。
- Apple 公证（Notarization）：只用于付费 Developer ID 轨道。社区版跳过公证，体检报告写「未经 Apple 公证」属于正常结果（`F-12`）。
- Sparkle 更新密钥（Ed25519）：独立给自动更新 ZIP 和 `appcast.xml` 验签（`F-14`）。不依赖 Apple 付费账号，社区版也能跑安全自动更新。

完整双轨图、产物用途与人机停顿点，见 [开发、本地打包与发版全流程](docs/zh-CN/release-lifecycle.md)。

## 技能分工

| 技能 | 适用阶段 | 核心能力 |
| --- | --- | --- |
| [macos-app-dev](skills/macos-app-dev/SKILL.md) | 日常构建与本机安装 | 推断项目配置、初始化长期自签证书（`F-02`、`F-03`）、CLT 与 `AppTranslocation` 运行时守卫模板（`F-01`、`F-04`、`F-10`）、清洗 `LC_RPATH` 与 `$HOME`/`CARGO_HOME` 路径泄露（`F-09`、`F-17`）、由内向外签名（`F-05`、`F-06`）、隔离 `.preview` 快照对比（`F-07`、`F-08`）、多进程事务化 `install-dev` 与只读 `TCC.db` 检查 |
| [macos-app-release](skills/macos-app-release/SKILL.md) | 打包与双轨发版 | 锁哈希 `dmgbuild` 制作无 Finder 干扰的 DMG 与 `ditto` 校验 ZIP（`F-11`）、严格 `syspolicy_check` 与 Gatekeeper 判定（`F-12`）、洁净机摘要绑定 `evidence.plist` 取证（`F-13`）、Apple 公证、Sparkle EdDSA 签名与 Curve25519 验签（`F-14`）、线上旧版渠道连续性校验、Homebrew Cask 渲染（`F-15`） |
| [macos-hotkey-conflict](skills/macos-hotkey-conflict/SKILL.md) | 快捷键冲突提示，用 `/macos-hotkey-conflict` 手动调用 | 提供 Swift 模板，查独占快捷键的软件和 macOS 自己的快捷键（`F-24`、`F-25`），写明哪些冲突查不到（`F-26`），并用第二个进程验证提示真的会出现 |

## 每项目配置（`.agents/macos-app.json`）

每个接入应用在自己仓库保留一份配置，对应 [macos-app.v1.schema.json](schemas/macos-app.v1.schema.json)。7 个字段同时覆盖单二进制 SwiftPM 应用和多进程 / 嵌套 `.app` 应用：

- `app` — 包名、Bundle ID、最低 macOS 版本、架构、GitHub 仓库
- `build` — `swiftpm`、`cargo`（自动注入 `--remap-path-prefix`）或 `custom` 适配器、`mainExecutable`、`extraExecutables`、`nestedApps`（例如 `Contents/Helpers/<Panel>.app`）、`frameworks`、`licenses`、`buildNumberOffset`
- `signing` — 固定证书名、环境变量前缀、`disable-library-validation` 策略（`F-05`）、防路径泄露门禁（`F-17`）
- `permissions` — 需核查的 TCC 权限列表（支持 `optional` 与归属组件）
- `preview` — 隔离 `.preview` 场景与调试环境变量
- `updates` — Sparkle 开关、钥匙串账号、更新源模板与[可选增量更新](docs/zh-CN/sparkle-and-continuity.md)（`deltaUpdates` 默认关闭）
- `packaging` — DMG 布局和离线安装帮助、Homebrew Cask 配置

配置示例见 [docs/examples/](docs/examples/)。

## 人机交接底线

导入 `.p12` 证书到登录钥匙串、在系统设置授予 TCC 权限（退出码 `2`）、配置 Apple 公证凭证、生成或更换 Sparkle 密钥、推标签和正式发布 GitHub Release 等对外或高敏动作，一律不自动替人执行，而是停下或通过 `handoff.sh` 交给真人在自己的终端确认。

## 事实依据与参考文档

- 全流程与概念对照：[开发、本地打包与发版全流程](docs/zh-CN/release-lifecycle.md)
- 每条平台约束均登记在 [docs/facts.md](docs/facts.md)。
- 技能参考页中文镜像见 [docs/zh-CN/](docs/zh-CN/)。
- 术语表：[GLOSSARY.md](GLOSSARY.md) · 架构快照：[docs/architecture/2026-12-15-overview.md](docs/architecture/2026-12-15-overview.md)

## 许可证

MIT
