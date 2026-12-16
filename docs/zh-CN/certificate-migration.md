# 证书迁移与坏版恢复指引

本文对应 `skills/macos-app-release/references/certificate-migration.md`。

## 从社区自签切到 Developer ID 的风险

更换签名证书会改变二进制的 `Designated Requirement`（`F-03`）：
1. 已授权的 TCC 权限（辅助功能、录屏、输入监控）在新版替换后会失效，用户需重新打开授权。
2. 依赖单哈希 ACL 的钥匙串条目在更新后会重复弹窗；至少提前一个版本迁移到 `0700`/`0600` 私有文件存储（`F-04`）。
3. 切证书期间保持 **同一份** `CFBundleIdentifier` 与 Sparkle Ed25519 密钥对，并显式传入 `--allow-cert-migration` 与双语迁移提示，让老用户能识别更新包。

## 坏版恢复策略

若已推送存在严重问题的版本，停止推广该版本，用**同一套可信签名与 Sparkle 密钥**将上一个正常源码打出更高版本号和更高 `CFBundleVersion` 发布；不要篡改或删改既有历史版本资产链接（`F-14`）。
