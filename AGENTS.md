# AGENTS.md

Rules for AI agents and maintainers working on `macos-app-kit`. Terminology is defined in [GLOSSARY.md](GLOSSARY.md), platform claims in [docs/facts.md](docs/facts.md), and the design snapshot in [docs/architecture/2026-12-15-overview.md](docs/architecture/2026-12-15-overview.md).

## Layout

- `shared/macos_app_kit/` — zero-dependency Python 3.11+ standard-library core shared by both skills.
- `scripts/sync-shared.py` — copies `shared/macos_app_kit/` into `skills/*/scripts/_lib/macos_app_kit/` so each skill works standalone when installed individually via `npx skills add`. Run `--check` in CI.
- `skills/macos-app-dev/` — daily Xcode-less macOS build, signing cert init, Launch Services preview/snapshots, and transactional `install-dev` skill.
- `skills/macos-app-release/` — inside-out signing, Finder-free DMG packaging, distribution assessment, clean-Mac attestation, notarization, Sparkle EdDSA appcast, and Homebrew Cask release skill.
- `skills/macos-hotkey-conflict/` — manual-only skill (`disable-model-invocation: true`) that adds or repairs a global shortcut conflict warning; a Swift template and a second-process probe, no shared Python.
- `schemas/macos-app.v1.schema.json` — JSON Schema for consumer `.agents/macos-app.json` files. A breaking schema change gets a new `v2` file, never an incompatible in-place mutation.
- `.claude-plugin/marketplace.json` — Claude Code plugin marketplace listing all three skills (`"strict": false`). Never add `.claude-plugin/plugin.json`: with `"strict": false` and entry-level `skills`, Claude Code fails to load.
- `docs/facts.md` — single source of truth for macOS, Apple Security, Sparkle, and Homebrew rules (`F-xx`).
- `docs/release-lifecycle.md` & `docs/zh-CN/release-lifecycle.md` — bilingual end-to-end overview mapping preview, local bundling, local install, dual-track release packaging, credentials, artifacts, and human handoffs.
- `docs/zh-CN/` — Chinese mirror of `skills/*/references/` and Chinese guides.
- `docs/examples/` — validated example configs (`swiftpm-sparkle.macos-app.json`, `rust-multi-binary.macos-app.json`).
- `tests/` — unit, fault-injection, and policy-matrix tests using `unittest`.

## Rules

- Keep zero symlinks in the repository. External installers (`npx skills add`) copy `skills/<slug>/` verbatim without following repository-root relatives and security scanners reject symlinks inside skill trees.
- Never embed machine-local paths (such as user home directories under `HOME`), credentials, Keychain items, or personal hostnames in tracked files.
- Keep `shared/macos_app_kit/` zero-dependency (Python 3.11+ stdlib + macOS stock CLI tools). Only optional DMG artwork packaging creates an isolated hash-pinned `dmgbuild` venv inside the consumer's `build/cache.noindex/`.
- No platform claim without an `F-xx` entry in `docs/facts.md`. When macOS, Sparkle, or Homebrew behavior changes, update `docs/facts.md` first, then update skills/references and bump the `Verified` date.
- Keep `README.md` and `README.zh-CN.md` synchronized and mutually linked directly under the H1 heading.
- Never execute human-owned side effects automatically from skills: importing `.p12` certificates into the login keychain, granting TCC permissions in System Settings, uploading notarization API keys, rotating Sparkle keys, switching certificates (`--new-cert`), or publishing a GitHub Release must go through explicit confirmation or `handoff.sh`.
- Always run `python3 scripts/sync-shared.py --check` and `python3 -m unittest discover -s tests -v` before concluding work.
