# Isolated Previews & Scene Matrix Snapshots

Visual verification runs through an isolated `.preview` app bundle (`<bundleId>.preview`, `F-07`, `F-08`) so preferences, pasteboard state, and TCC grants remain untouched.

## 1. Live Background Preview & Snapshot Mode

- Configure `preview` in `.agents/macos-app.json` (`enabled: true`, `stubEnv`, `sceneEnvVar`, `darkEnvVar`, `outputEnvVar`, `leaseEnvVar`, `scenes`).
- `--snapshot <absolute-prefix>`: compiles and stages the cached `.preview` app (`build/.preview-cache.noindex/`), passes the snapshot output path and scene variables, launches via Launch Services without stealing focus (`/usr/bin/open -n -g`), waits for the rendered PNG, and exits.
- Interactive live preview watches source changes and touches the lease file (`leaseEnvVar`); when the watcher exits, the preview app terminates cleanly.

## 2. `--before <git-ref>` Light & Dark Matrix

When verifying a UI diff:
1. Extract `<git-ref>` safely to a temporary archive directory (`git archive <ref> | tar -x`).
2. Build and render all configured (or selected) `scenes` in both light (`0`) and dark (`1`) appearances against `<git-ref>`, then against the current workspace.
3. Inspect the paired outputs under `build/screenshots/` before reporting the UI change complete.
