# 洁净机摘要绑定策略取证（`evidence.plist`）

本文对应 `skills/macos-app-release/references/clean-mac-attestation.md`。

如果发布机修改过 SIP 或 Gatekeeper 设置，系统对任何未公证程序（甚至系统命令）都可能报 `Internal Xprotect Error`，无法反映真实安装包质量（`F-13`）。

## 操作步骤

1. 在发布机完成打包：`package-dmg` 生成候选 `<App>-X.Y.Z.dmg`。
2. 把该 DMG 与 `collect-distribution-evidence.sh` 复制到另一台默认开启 SIP 和 Gatekeeper 的洁净 Mac 或虚拟机。
3. 在洁净机运行只读采集（不启动应用）：

```sh
bash collect-distribution-evidence.sh "<AppName>.app" "<AppName>-X.Y.Z.dmg" evidence.plist
```

4. 把 `evidence.plist` 拷回发布机，传 `--evidence /abs/path/evidence.plist` 给 `check-distribution` 或 `prepare-release`。

## 校验约束

检查器仅在以下条件全部满足时才采信证据：
- `evidence.plist` 记录的 `sha256` 与候选 DMG 完全一致（重新打包会令证据失效）；
- 采集机处于默认安全状态（`System Integrity Protection status: enabled.` 且 `assessments enabled`）；
- 记录的原始 `syspolicy_check` 与 `spctl` 结果符合当前发布轨道（社区版或公证版）判定矩阵（`F-12`）。
