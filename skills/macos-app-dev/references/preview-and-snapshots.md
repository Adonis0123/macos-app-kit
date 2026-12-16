# Isolated Previews & Scene Matrix Snapshots

Visual verification runs through an isolated `.preview` app bundle (`<bundleId>.preview`, `F-07`, `F-08`, `F-20`) so preferences, pasteboard state, menu-bar ownership, and TCC grants remain untouched.

## 1. Ephemeral Single-Instance Live Preview & Snapshot Mode

- Configure `preview` in `.agents/macos-app.json` (`enabled: true`, `stubEnv`, `sceneEnvVar`, `darkEnvVar`, `outputEnvVar`, `leaseEnvVar`, `scenes`).
- **Menu-bar exclusivity & close-to-exit (`F-20`)**:
  - The installed app owns the macOS menu bar. Preview processes MUST NOT create a duplicate `NSStatusItem` (see `PreviewSessionGuard` in `templates/RuntimeGuards.swift` and `templates/runtime_guards.rs`).
  - Closing the last visible preview window/panel terminates the preview app and writes `<lease>.closed` (when the lease is still active) so the watcher exits cleanly instead of lingering in the background.
- **Cross-worktree single instance (`F-20`) & production single instance (`F-21`)**:
  - `watch_live_preview` claims a machine-wide per-bundle-ID slot (`~/Library/Caches/macos-app-preview/<previewBundleId>/live.slot.json` under `live.lock`, overridable via `MACOS_APP_PREVIEW_SLOT_DIR`), revoking any earlier lease and stopping the prior watcher and preview executable by exact PID even across parallel worktrees.
  - Production menu-bar apps also include `SingleInstanceGuard` (`F-21`) so `open -n` or opening `build/app.noindex/<App>.app` activates the running installed app instead of creating a second menu-bar icon.
  - Run `python3 <skill-dir>/scripts/macos-dev.py --repo <dir> diagnose --strict` to mechanically verify both source guards and zero duplicate running instances.
- `--snapshot <absolute-prefix>`: compiles and stages the cached `.preview` app (`build/.preview-cache.noindex/`), passes the snapshot output path and scene variables, launches via Launch Services without stealing focus (`/usr/bin/open -n -g`), waits for the rendered PNG, and exits.

## 2. `--before <git-ref>` Light & Dark Matrix

When verifying a UI diff:
1. Extract `<git-ref>` safely to a temporary archive directory (`git archive <ref> | tar -x`).
2. Build and render all configured (or selected) `scenes` in both light (`0`) and dark (`1`) appearances against `<git-ref>`, then against the current workspace.
3. Inspect the paired outputs under `build/screenshots/` before reporting the UI change complete.
