# 签名分层与 TCC 权限连续性

本文对应 `skills/macos-app-dev/references/signing-and-tcc.md`。macOS 的 TCC 权限库（辅助功能、录屏、输入监控）把授权绑定在应用的 `Designated Requirement`（`csreq`，`F-03`），而不只看 Bundle ID。

## 1. 四层签名身份隔离

| 层级 | Bundle ID | 证书 | 可否接更新 | 可否替换本机已装应用 |
| --- | --- | --- | --- | --- |
| Ad-hoc | `<bundleId>.adhoc` | `-` | 否 | 否（`install-dev` 拒绝） |
| Preview | `<bundleId>.preview` | 本地自签或 `-` | 否 | 否（固定放 `.preview-cache.noindex`） |
| Local Dev | `<bundleId>` | 登录钥匙串长期自签证书 | 否（除非配了 feed） | 是（需匹配 `Designated Requirement`） |
| Release | `<bundleId>` | 社区长期自签或 `Developer ID Application:` | 是（若开启更新） | 是 |

## 2. 长期自签证书初始化（`F-02`、`F-03`）

- 只跑一次 `create-signing-cert.sh` 在仓库外生成 RSA 2048 `.p12` 并离线备份，由用户自己在终端通过 `handoff.sh` 导进登录钥匙串。
- `security find-identity -v -p codesigning` 会过滤掉本地自签证书，`macos-dev.py` 探测时必须省略 `-v`（`F-02`）。

## 3. 事务化 `install-dev` 与退出码 `2`

1. 先核对非 ad-hoc 且新旧包 `Designated Requirement` 一致（除非显式传 `--new-cert` 切证书），并守护 Sparkle 更新连续性（`F-22`：构建前自动从已装旧版继承 `SUPublicEDKey` 与仓库名，构建后若缺失或非预期变更则直接拦截，除非显式传 `--allow-disable-updates` / `--new-cert`）。
2. 检查全部核心和辅助进程状态，确认没有目录外残留副本在运行，且主进程属于 Launch Services。
3. 在同卷临时目录暂存并验签，先停主进程防拉起新面板，再清理残留辅助进程，原子替换并拉起新包观察 2 秒存活。若启动失败，先停掉刚刚拉起的新版进程，再恢复旧包。
4. 只读查询 `TCC.db` 比对 `auth_value == 2` 与 `csreq`。必选权限缺失或签名不匹配时打印 `ACTION NEEDED:` 并退出 `2`；`optional: true` 权限仅报告状态不报错；读不到数据库时报告 `unknown`，不伪造已授权。
