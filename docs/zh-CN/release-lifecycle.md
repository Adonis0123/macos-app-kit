# macOS 应用开发、本地打包与发版全流程

[English](../release-lifecycle.md)

本文按 5 个独立小节梳理无 Xcode 开发到发版的整条链路，可按需跳读：本地打包与发版的关系看第 1、2 节；证书、公证与更新密钥的区别看第 3 节；`build/` 产物清单看第 4 节；Agent 中途停下的原因看第 5 节。

## 1. 全链路一张图

2 分 40 秒中文配音讲解视频：

https://github.com/user-attachments/assets/b745883c-4fff-4bb4-9136-e0f20380225e

所有路径都先经过 `bundle`，产出签好名的 `.app`。从这里分两条路：装给自己用，或者封成安装包发给别人。

```mermaid
flowchart TD
    Code["源码改动"] --> Preview["preview / screenshots（隔离预览）"]
    Code --> Bundle["bundle（编译、清路径、由内向外签名）"]
    Bundle --> App["build/app.noindex/App.app（签好名的本体）"]

    App --> DevInstall["install-dev（原子替换 /Applications，保 TCC 与更新配置）"]

    App --> Track{"发版轨道"}
    Track -->|"社区自签版（默认）"| Pkg["package-dmg（产出 DMG + ZIP）"]
    Track -->|"Developer ID 公证版"| NotarizeApp["notarize App.app（Apple 公证钉票）"]
    NotarizeApp --> PkgNotary["package-dmg（产出 DMG + ZIP）"]
    PkgNotary --> NotarizeDmg["notarize DMG（Apple 公证钉票）"]

    Pkg --> Check["check-distribution（验签名、权限、Gatekeeper）"]
    NotarizeDmg --> Check
    Check --> Appcast["make-appcast（可选，Ed25519 签发 appcast.xml）"]
    Appcast --> Prep["prepare-release vX.Y.Z（查旧版连续性，备齐 build/）"]
    Prep --> Human["人工确认后发布（publish-community 或推 tag）"]
    Human --> NewUser["新用户：下载 DMG 拖进 /Applications"]
    Human --> OldUser["老用户：Sparkle 按 appcast.xml 拉取 ZIP 自动更新"]
```

## 2. 四个容易混的动作：预览、本地打包、本机安装、发版打包

| 动作 | 对应命令 | 它做什么 | 产物位置 | 影响范围 |
| --- | --- | --- | --- | --- |
| 界面预览 | `macos-dev.py preview` / `screenshots` | 打隔离的 `<bundleId>.preview` 包。无菜单栏图标，关窗即退（`F-07`、`F-20`） | `build/.preview-cache.noindex/` | 不动正式版，也不联网发布 |
| 本地打包 | `macos-dev.py bundle` | 编译并清洗本机路径与 `LC_RPATH`（`F-09`、`F-17`）。由内向外签好全部组件（`F-06`） | `build/app.noindex/<App>.app` | 只留在本地 `build/` |
| 本机安装 | `macos-dev.py install-dev` | 默认只编本机架构并继承 Sparkle 配置（`F-22`）。验签后原子替换，不丢 TCC 权限（`F-03`） | `/Applications/<App>.app` | 只替换本机 `/Applications` |
| 发版打包与备料 | `bundle --require-universal` + `macos-release.py`（`package-dmg` → `check-distribution` → `make-appcast` → `prepare-release`） | 编齐全部架构，打 `.dmg` 与 `.zip`。跑完签名体检与旧版连续性校验，汇总发版文件 | `build/` | **不上传、不推 tag、不发 Release**，等人工确认 |
| 社区版一键发布（确认后） | `macos-release.py publish-community vX.Y.Z --notes-file /tmp/whats-new.md [--title "..."] [--dry-run]` | 查干净工作树、已推送 `HEAD` 与本地 `SHA256SUMS.txt`；合并说明到 `build/release-notes-final.md`；建 draft 上传资产、核对 GitHub `digest`、切 `--latest` 并复查 `releases/latest` | `build/release-notes-final.md` + GitHub Release | `--dry-run` 只做本地预检；正式发布**必须先获主人明确授权** |

三条衔接关系最容易理顺整条链路：

- `bundle` 是共同上游。`install-dev` 为了快，默认只编当前电脑的架构。正式发版跑 `bundle --require-universal`，要求配好的架构（如 `arm64` 和 `x86_64`）全编齐。
- **通过发行检查不等于已经发布**。`prepare-release` 跑完后，所有文件都在本地 `build/` 里。只有你明确授权运行 `publish-community` 或推 tag 发 Release，外部用户才看得到新版本。
- **社区版本地测完即可直接发，不等托管 CI 排队**。在当前发布提交上跑完完整本地测试套件并通过 `prepare-release` 后，可直接用 `publish-community` 发布，不必苦等 GitHub Actions 的 macOS 托管构建机；若后续 CI 检出真实故障，再发更高版本修复。变更说明文件请放在仓库外（例如 `/tmp/whats-new.md`），避免触发干净工作树拦截。

## 3. 三套凭证与两条发版轨道

发版日志里常同时出现签名证书、Apple 公证和更新包验签。它们是**三套彼此独立的机制**：

1. 代码签名证书（Code Signing Certificate）：证明新版 `.app` 仍由同一开发者签发。macOS 的 TCC 隐私权限（辅助功能、录屏、输入监控）绑在证书决定的身份规则（`Designated Requirement`）上（`F-03`）。
   - 本机开发和社区版发版共用登录钥匙串里的**同一张长期自签证书**（`F-02`、`F-03`）。主程序、嵌套面板（`Contents/Helpers/*.app`）、内嵌框架全部用它由内向外签（`F-06`）。社区版 DMG 不签名，因为 macOS 会在打开自签 DMG 时直接拦截（`F-23`）。
   - 换证书会让旧权限失效，因此脚本禁止静默切换证书。
2. Apple 公证（Notarization）：Apple 的云端扫描服务（`xcrun notarytool` + `xcrun stapler`），通过后把回执钉进 `.app` 和 `.dmg`。**只有付费 Developer ID 轨道才做公证**（`F-12`）。社区自签版跳过这一步，日志提示「未经 Apple 公证」属于正常结果。
3. Sparkle 更新密钥（Ed25519 公私钥）：专门防止自动更新包被篡改（`F-14`）。公钥写进 `.app` 的 `Info.plist`（`SUPublicEDKey`）。私钥保存在发版机钥匙串或 CI 密钥里，用来签 `.zip`、`.delta` 和 `appcast.xml`。**它与代码签名证书无关**，免费的社区自签版照样能安全自动更新。

两条发版轨道的差异如下（细则见 [社区自签版与 Developer ID 公证版双轨对比](community-vs-notarized.md)）：

| 对比项 | 社区自签版（Community Track） | Developer ID 公证版（Developer ID Track） |
| --- | --- | --- |
| 付费 Apple Developer 账号 | 不需要 | 需要（每年 $99） |
| 签名证书 | 登录钥匙串长期自签证书（`F-02`） | `Developer ID Application: ...` |
| Apple 公证与钉票 | 跳过 | `.app` 和 `.dmg` 都要公证并钉票（`F-12`） |
| Library Validation（`F-05`） | 仅给链接内嵌框架的无 Team ID 程序加 `disable-library-validation` | 严禁加该项（同 Team ID 可直接加载） |
| 发行体检标准（`F-12`） | 只放行 `syspolicy_check` 的 `Notary Ticket Missing`（退出 `70`）和 `spctl` 常规拒签（退出 `3`）；其余错误一律拦下 | `syspolicy_check` 与 `spctl` 都必须返回 `0` 并验证已钉票 |
| 新用户首次打开 | Gatekeeper 会拦截，按 DMG 内离线指引放行 | 双击直接打开 |
| Sparkle 自动更新 | 支持（独立 Ed25519 验签，`F-14`） | 支持 |
| Homebrew Cask（`F-15`） | 自有 tap 或 Release 资产 Cask，带 Gatekeeper 说明 | 可进官方 `homebrew-cask` |
| 打包位置 | 维护者本机打包，确认后发布 | 本机或 GitHub Actions（`templates/release.yml`） |

前期可先走社区自签版。以后买了 Developer ID 账号，再按 [证书迁移与坏版恢复指引](certificate-migration.md) 切换。切换期间保持同一 `CFBundleIdentifier` 和 Sparkle 密钥对，老用户就能收到升级提示。

## 4. `build/` 产物对照表

| 文件或目录 | 谁生成 | 用途与读者 |
| --- | --- | --- |
| `build/.preview-cache.noindex/` | `preview` / `screenshots` | 隔离预览包。`.noindex` 避免 Spotlight 索引（`F-08`、`F-20`） |
| `build/app.noindex/<App>.app` | `bundle` | 签好名的应用本体，供 `install-dev` 和 `package-dmg` 复用（`F-08`） |
| `build/<App>-X.Y.Z.dmg` | `package-dmg` | 带版本号的候选镜像，含 `.app`、`/Applications` 链接和离线安装指引（`F-11`） |
| `build/<App>.dmg` | `prepare-release` | 验收后提升出的稳定文件名 DMG。发到 Release 给**新用户**下载，并供 Cask 引用 |
| `build/<App>-X.Y.Z.zip` | `package-dmg` | `ditto` 打包保留框架软链（`F-11`）。发到 Release 给**老用户**自动更新 |
| `build/<App><Build>-<PrevBuild>.delta` | `make-appcast`（可选） | 开启 `updates.deltaUpdates` 时的增量补丁。应用失败自动回退完整 ZIP（`F-19`） |
| `build/appcast.xml` | `make-appcast` | Sparkle 更新清单，含最新版本号、下载地址和 Ed25519 签名（`F-14`） |
| `build/SHA256SUMS.txt` | `prepare-release` | 全部发行资产的 SHA-256 校验和 |
| `build/<token>.rb` | `prepare-release` | 已过语法检查的 Homebrew Cask 配方（`F-15`） |
| `build/release-notes.md` | `prepare-release` | 中英双语 Release Notes 模板（下载链接与安装说明） |
| `build/release-notes-final.md` | `publish-community` | 将 `--notes-file` 变更说明插入社区版安装说明前的最终发布文案 |
| `evidence.plist`（按需） | `collect-distribution-evidence.sh` | 发版机改过 SIP 或 Gatekeeper 导致 XProtect 误报时，在洁净 Mac 采的只读证明（`F-13`） |

## 5. 人机边界：为什么 Agent 会中途停下来

碰到钥匙串私钥、系统隐私授权或对外发布时，Agent 会主动停下。这是刻意留出的人工安全边界：

- Agent 自动做：推导配置、编译、清路径，并调用 `codesign` 签名。它还负责预览截图、事务化安装与回滚、打 DMG 和 ZIP、查签名与连续性，并把产物备齐到 `build/`。
- 必须本人动手：
  1. 导入 `.p12` 到登录钥匙串：首次建证书后通过 `handoff.sh` 交一行终端命令给你执行。证书密码不经 Agent。
  2. 批准 macOS 钥匙串签名弹窗：`codesign` 签名时系统可能弹出安全输入。核对是 `codesign` 访问你的应用证书后在本机点允许，别把密码发进对话。
  3. 在系统设置开 TCC 权限：必选权限缺失或 `csreq` 不匹配时，`install-dev` 打印 `ACTION NEEDED:` 并以退出码 `2` 结束，等你手动勾选（`F-03`）。
  4. 管理高敏发版凭证：生成或轮换 Sparkle Ed25519 私钥、保存 Apple 公证 API Key。
  5. 推 tag 与发布 GitHub Release：`prepare-release` 只做本地验收与备料；`publish-community` 可先用 `--dry-run` 做本地预检，真正上传和公开必须先获主人明确授权（若 GitHub 返回的任一资产 `digest` 缺失或不一致，立即中止并保持 draft 不公开）。

## 相关参考

- [签名分层与 TCC 权限连续性](signing-and-tcc.md)
- [社区自签版与 Developer ID 公证版双轨对比](community-vs-notarized.md)
- [Sparkle EdDSA 签名与渠道连续性校验](sparkle-and-continuity.md)
- [洁净机摘要绑定策略取证](clean-mac-attestation.md)
- [证书迁移与坏版恢复指引](certificate-migration.md)
- [术语表](../../GLOSSARY.md) · [已核验平台事实](../facts.md)
