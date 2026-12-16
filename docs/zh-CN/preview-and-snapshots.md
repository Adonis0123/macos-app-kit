# 隔离预览与场景矩阵快照

本文对应 `skills/macos-app-dev/references/preview-and-snapshots.md`。界面验证通过独立 `.preview` 应用包完成（`<bundleId>.preview`，`F-07`、`F-08`），不污染正式应用偏好设置、剪贴板与 TCC 授权。

## 1. 后台快照与实时预览

- 在 `.agents/macos-app.json` 配置 `preview`（`enabled: true`、`stubEnv`、场景与输出环境变量、`scenes` 列表）。
- `--snapshot /abs/prefix`：构建缓存中的 `.preview` 包并经 `open -n -g -W` 启动，后台无焦点截出一张 PNG 后自动退出。
- 不传 `--snapshot` 时启动租约心跳监听文件，退出 `preview` 命令即自动关闭预览进程。

## 2. `--before <git-ref>` 亮暗对照

- 传入 `--before <git-ref>` 时，脚本把目标提交通过 `git archive` 解压到临时目录，分别以浅色与深色模式渲染全部场景的改前图和当前工作区改后图，写入 `build/screenshots/` 并排核对。
