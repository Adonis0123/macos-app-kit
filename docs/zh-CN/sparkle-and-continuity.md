# Sparkle EdDSA 签名与渠道连续性校验

本文对应 `skills/macos-app-release/references/sparkle-and-continuity.md`（`F-14`）。

## 1. 密钥与签名原则

- 每个更新渠道只执行一次 `generate_keys --account <account>` 并离线备份私钥，严禁对现有渠道重新生成密钥。
- 私钥只走 Keychain `--account` 或标准输入 `stdin`（`--ed-key-file -`），绝不作为命令行参数传递以免暴露给进程列表。
- `Info.plist` 必须写入 `SUPublicEDKey`、`SURequireSignedFeed = true`、`SUVerifyUpdateBeforeExtraction = true` 和与仓库一致的 `https://` `SUFeedURL`。

## 2. Curve25519 独立验签（`verify-update.swift`）

`make-appcast` 先逐字节核对 `.zip` 内的 `Info.plist`、主可执行文件和 `CodeResources` 与构建目录 `.app` 完全一致，再用 Swift `CryptoKit` 解析 `appcast.xml` 中的 `sparkle:edSignature`、文件长度、版本号和地址并验签 ZIP 归档。

## 3. 线上旧版连续性校验（`prepare-release`）

对比线上最新非草稿 GitHub Release：
- 新标签 `vX.Y.Z` 必须严格大于上一版，整型 `CFBundleVersion` 必须严格递增；
- `CFBundleIdentifier`、`SUFeedURL`、`SUPublicEDKey` 与二进制 `Designated Requirement` 必须连续一致（计划迁移证书时需显式传 `--allow-cert-migration`）；
- 使用硬链接 `ExitStack` 原子提升构建产物，任意一步失败都不污染 `build/` 下的正式输出文件。

## 4. 可选的增量更新（`F-19`）

`updates.deltaUpdates` 默认关闭。要为单个应用开启，请同时启用 `updates.enabled`。Sparkle 工具需支持 `generate_appcast --versions` 和 `BinaryDelta apply`。上一公开版本必须提供签名清单和带版本号的 ZIP。打包工具先验证旧 ZIP，再交给 Sparkle。首次发布、计划迁移证书或跳过 GitHub 连续性检查后现场签名时，只提供完整 ZIP。签名校验失败会中止准备。

更新清单保留当前版本和完整 ZIP。Sparkle 可以附带一个从上一构建升级的小补丁。打包工具核对补丁的来源构建号、地址、长度和签名，在本机还原应用，再与签名候选版本比对。复用清单时，引用的补丁须在清单同一目录。获得授权后创建草稿时，附上 `SHA256SUMS.txt` 和其中列出的所有文件。发布后检查补丁和完整 ZIP 的下载链接。
