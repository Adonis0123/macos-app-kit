# 隔离预览与场景矩阵快照

本文对应 `skills/macos-app-dev/references/preview-and-snapshots.md`。界面验证通过独立 `.preview` 应用包完成（`<bundleId>.preview`，`F-07`、`F-08`、`F-20`），不污染正式应用偏好设置、菜单栏、剪贴板与 TCC 授权。

## 1. 单实例临时预览与无感快照

- 在 `.agents/macos-app.json` 配置 `preview`（`enabled: true`、`stubEnv`、场景与输出环境变量、`scenes` 列表）。
- **正式版独占菜单栏 + 关窗即退（`F-20`）**：
  - 预览进程定位为临时 UI 画布，不创建第二个 `NSStatusItem`（菜单栏图标），详见 `templates/RuntimeGuards.swift` 与 `templates/runtime_guards.rs` 中的 `PreviewSessionGuard`。
  - 用户关闭最后一个预览窗/浮窗时，预览进程立即退出，并在租约仍有效时写入 `<lease>.closed`，让后台监听脚本同步退出，不留常驻残留。
- **跨 worktree 全局单实例（`F-20`）与正式版单实例守卫（`F-21`）**：
  - `watch_live_preview` 按 `previewBundleId` 抢占机器级唯一槽位（`~/Library/Caches/macos-app-preview/<previewBundleId>/live.slot.json` + `live.lock`，可通过 `MACOS_APP_PREVIEW_SLOT_DIR` 覆盖），即使在多个并行 worktree 中启动预览，也会撤销旧租约并按精确 PID 停掉旧监听与旧预览进程。
  - 正式版菜单栏应用同时集成 `SingleInstanceGuard`（`F-21`），避免 `open -n` 或误开 `build/app.noindex/<App>.app` 产生第二个菜单栏图标。
  - 交付前运行 `python3 <skill-dir>/scripts/macos-dev.py --repo <dir> diagnose --strict`，自动校验源码守卫与当前运行进程数。
- `--snapshot /abs/prefix`：构建缓存中的 `.preview` 包并经 `open -n -g -W` 启动，后台无焦点截出一张 PNG 后自动退出。

## 2. `--before <git-ref>` 亮暗对照

- 传入 `--before <git-ref>` 时，脚本把目标提交通过 `git archive` 解压到临时目录，分别以浅色与深色模式渲染全部场景的改前图和当前工作区改后图，写入 `build/screenshots/` 并排核对。
