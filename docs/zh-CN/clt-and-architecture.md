# 无 Xcode 构建与运行时约束

本文对应 `skills/macos-app-dev/references/clt-and-architecture.md`，约束使用 Apple Command Line Tools（CLT）或自定义/Rust 工具链构建原生 macOS 应用的写法。

## 1. 无 Xcode 下的 CLT 边界（`F-01`）

- **SwiftUI 状态**：`@State` 宏依赖完整 Xcode 的宏插件，纯 CLT 编译目标需改用 `ViewState`（`SwiftUICore.State`）。
- **测试框架**：CLT 不附带 `XCTest` 与 `@Test` 宏插件，需从源码引入 `Testing`（`swift-testing`）；纯样式或布局改动不新增单测，改用隔离 `.preview` 截图验证。
- **最低系统版本**：`.agents/macos-app.json` 的 `minMacOS`（同步到 `Info.plist` 的 `LSMinimumSystemVersion`）必须不低于所用系统 API 的最低要求。

## 2. 禁止裸跑命令行 GUI 二进制（`F-07`）

- 直接执行 `.build/debug/<App>` 或 `swift run` 会让 GUI 进程成为终端或 IDE 的子进程（`ppid != 1`），把 TCC 权限申请算在终端名下。
- 界面验证与权限检查必须在 `.noindex` 目录中组装完整 `.app`（`F-08`），再经 Launch Services（`/usr/bin/open -n -g`）独立拉起。

## 3. 运行时守卫（`F-04`、`F-10`）

- **App Translocation 与只读挂载（`F-10`）**：用户从下载目录或 DMG 内直接打开未移动的应用时，系统会将其挂在只读卷或随机 `AppTranslocation` 路径。启动时参考 `RuntimeGuards.swift` 或 `runtime_guards.rs` 检查，并暂缓弹出 TCC 引导、登录自启和自动更新。
- **无 Team ID 下的机密存储（`F-04`）**：没有 Apple Team ID 时，钥匙串条目的访问控制会绑定单次构建的哈希，更新后反复弹登录密码框。API Key 等机密统一写入 `0700` 目录下的 `0600` 原子临时替换文件。

## 4. 多二进制与嵌套应用

- 当应用拆分为常驻核心（`Contents/MacOS/<Main>`）与按需辅助程序或嵌套面板（`Contents/Helpers/<Panel>.app`）时，需全部编译就绪后统一组装，逐个清洗编译机 `LC_RPATH` 与调试路径，再由内向外完成签名（`F-06`）。
