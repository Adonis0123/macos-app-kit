# 社区自签版与 Developer ID 公证版双轨对比

本文对应 `skills/macos-app-release/references/community-vs-notarized.md`。

## 1. 社区自签版（Community Track）

- 使用登录钥匙串内长期自签证书，保持 `MACOS_APP_NOTARIZE` 未开启。
- **Library Validation 例外（`F-05`）**：无 Team ID 的二进制若链接了内嵌 `@rpath` 框架（如 `Sparkle.framework`），会在 SIP 下启动崩溃；工具仅在这类程序上注入 `com.apple.security.cs.disable-library-validation`。
- **分发策略判定（`F-12`）**：仅允许 `syspolicy_check` 退出 `70` 且唯一错误为 `Notary Ticket Missing`，以及 `spctl` 退出 `3`（`flags=0`）。XProtect 内部报错或本地覆写一律阻断发版。
- **DMG 不签名（`F-23`）**：`.app` 由 `macos-dev.py bundle` 签名；`package-dmg` 只校验这个签名，磁盘映像保持不签名。`check-distribution`、`prepare-release` 和 `publish-community` 会拦下带签名的社区版 DMG，并给出重新打包的命令。DMG 上没有证书可比，所以前两个命令改为核对应用的叶子证书与配置的签名身份是否一致，该身份必须在钥匙串里且只对应一张证书（重名时改填 SHA-1）。macOS 会在打开自签 DMG 时直接拦截，用户就要在应用首次启动那次之外多放行一次。
- **Homebrew Cask（`F-15`）**：自动渲染指向自有 tap / GitHub Release 资产的 Cask，附带明确的 Gatekeeper 校验引导。

## 2. Developer ID 公证版（Developer ID Track）

- 使用 `Developer ID Application:` 证书和 App Store Connect API 密钥，用同一证书签 `.app` 与 `.dmg`，再分别完成公证和钉票（`xcrun notarytool` + `xcrun stapler`）。
- 严格禁止携带 `com.apple.security.cs.disable-library-validation`（`F-05`）。
- `syspolicy_check` 与 `spctl` 均必须返回退出码 `0`（`F-12`）。
