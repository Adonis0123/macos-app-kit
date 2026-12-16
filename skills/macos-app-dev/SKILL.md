---
name: macos-app-dev
description: "Xcode-less macOS app development workflow (SwiftPM CLT, Cargo, or multi-binary bundles): infer .agents/macos-app.json, create stable self-signed certificates, scrub leaked build paths, sign inside-out, capture isolated .preview snapshots, and run TCC-preserving transactional install-dev. Use when developing, previewing, signing, or locally installing native macOS apps outside Xcode."
license: MIT
metadata:
  author: Adonis0123
  version: "0.1.0"
---

# macOS App Dev

Daily build, signing, preview, and local installation skill for Xcode-less macOS apps (`SwiftPM + Command Line Tools`, `Cargo`, or custom multi-binary/nested-`.app` builds). All claims cite `F-xx` entries in the repository's `docs/facts.md`.

Run scripts directly using this skill's directory (`<skill-dir>/scripts/...`). Never run raw unbundled GUI binaries (`swift run` or `.build/release/<App>`) directly (`F-07`).

## Sibling & Standalone Compatibility

- If you also need distribution (`DMG`, notarization, Sparkle `appcast.xml`, Homebrew Cask), check whether `<skill-dir>/../macos-app-release/SKILL.md` exists and hand off release tasks there.
- Every script and schema check bundled in `<skill-dir>/scripts/_lib/` is self-contained so `macos-app-dev` works standalone when installed via `npx skills add --skill macos-app-dev`.

## Hard Rules

1. **Human handoff for keychain & system grants**: Never import `.p12` certificates into the user's login keychain, create/modify Keychain passwords, or grant TCC permissions yourself. Generate scripts/files and pass a one-line Terminal command via `sh <skill-dir>/scripts/handoff.sh`, or pass exit-status-2 `ACTION NEEDED:` lines to the user (`F-03`).
2. **Never run `install-dev` against `/Applications` during automated tests**: In tests or prototypes, pass `--install-dir <temp-dir> --build-dir <temp-dir> --no-launch`.
3. **Never change signing certificate or strip Sparkle updates silently**: Switching certificates invalidates `Designated Requirement` (`csreq`) in `TCC.db` (`F-03`), and omitting `SPARKLE_PUBLIC_KEY` disables in-app updates (`F-22`). `install-dev` auto-inherits installed Sparkle config and blocks silent removal; pass `--new-cert` or `--allow-disable-updates` only after explicit user confirmation.
4. **CLT & Runtime Invariants (`F-01`, `F-04`, `F-10`, `F-20`, `F-21`)**:
   - Without Xcode, use `SwiftUICore.State` (`ViewState`) and source-compiled `Testing` (no `@State` / `@Test` macro plugins or `XCTest`).
   - Store app secrets in owner-only `0700`/`0600` files (`templates/RuntimeGuards.swift` / `templates/runtime_guards.rs`), never Keychain without a Team ID (`F-04`).
   - Guard app startup against `AppTranslocation` and read-only DMG mounts before requesting TCC or checking updates (`F-10`).
   - Menu-bar apps (`LSUIElement`) must enforce `PreviewSessionGuard` (`F-20`: zero menu-bar icon in `.preview`, close-to-exit via `<lease>.closed`, cross-worktree single-instance slot) and `SingleInstanceGuard` (`F-21`: production app refuses duplicate launches). Verify with `diagnose --strict` before finishing.

## Workflow

| Step | Command | Purpose |
| --- | --- | --- |
| 1. Diagnose | `python3 <skill-dir>/scripts/macos-dev.py --repo <dir> diagnose --strict` | Check `.agents/macos-app.json`, signing identity (`F-02`: omits `-v`), and `F-20`/`F-21` single-instance/menu-bar boundaries |
| 2. Infer config (first run) | `python3 <skill-dir>/scripts/macos-dev.py --repo <dir> init-config` | Show inferred `.agents/macos-app.json`; write only after user confirms |
| 3. Init local cert (once) | `bash <skill-dir>/scripts/create-signing-cert.sh --name "<CN>" --slug "<slug>"` | Create RSA 2048 `.p12` outside git; hand off keychain import via `handoff.sh` |
| 4. Build & sign `.app` | `python3 <skill-dir>/scripts/macos-dev.py --repo <dir> bundle` | Compile, scrub RPATHs/paths (`F-09`, `F-17`), inside-out sign (`F-05`, `F-06`) |
| 5. Preview / snapshots | `python3 <skill-dir>/scripts/macos-dev.py --repo <dir> preview --scene <s> --snapshot /abs/prefix` | Launch Services `.preview` isolation without stealing focus; live preview is single-instance, hides menu-bar icon, and exits on window close (`F-07`, `F-08`, `F-20`) |
| 6. Scene matrix diff | `python3 <skill-dir>/scripts/macos-dev.py --repo <dir> screenshots --before HEAD` | Compare Light & Dark renders against a Git commit |
| 7. Local install | `python3 <skill-dir>/scripts/macos-dev.py --repo <dir> install-dev` | Multi-process transaction + rollback + `TCC.db` `csreq` check (exit `2` = user grant needed) |

## References & Templates

- [clt-and-architecture.md](references/clt-and-architecture.md) — CLT rules, raw CLI bans, multi-binary nesting, runtime guards
- [signing-and-tcc.md](references/signing-and-tcc.md) — 4-tier signing isolation, TCC `csreq`, exit status `2` handling
- [preview-and-snapshots.md](references/preview-and-snapshots.md) — `.preview` isolation, `--snapshot`, and `--before` workflows
- Templates: `templates/community.entitlements`, `templates/RuntimeGuards.swift`, `templates/runtime_guards.rs`
