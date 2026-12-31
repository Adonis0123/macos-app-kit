# macos-app-kit

[简体中文](README.zh-CN.md)

Last verified: 2026-12-15

Reusable Golden Path skills and zero-dependency scripts for building, signing, previewing, and directly distributing native macOS applications outside Xcode (`SwiftPM + Command Line Tools`, `Cargo`, or custom multi-binary and nested-`.app` bundles).

## Install

Install all three skills (`macos-app-dev`, `macos-app-release` and `macos-hotkey-conflict`) into a project or globally:

```sh
npx skills add Adonis0123/macos-app-kit
```

- Install one skill only: `npx skills add Adonis0123/macos-app-kit --skill macos-app-dev` (or `--skill macos-app-release`, `--skill macos-hotkey-conflict`) (`F-16`)
- Claude Code plugin marketplace:

```text
/plugin marketplace add Adonis0123/macos-app-kit
/plugin install macos-app-kit@macos-app-kit
```

- Already have a `skills/` folder in your project? Add `skills/macos-app-dev`, `skills/macos-app-release` and `skills/macos-hotkey-conflict` (no trailing `/`) to `.gitignore` if `npx skills add` places links there.

## Workflow Overview: Dev, Local Packaging, and Release

2m40s walkthrough video (Chinese narration & captions, covering `preview`, `bundle`, `install-dev`, the three independent credentials, dual-track releases, and human handoffs):

https://github.com/user-attachments/assets/b745883c-4fff-4bb4-9136-e0f20380225e

Local development and public releases share the same upstream step: `bundle` compiles, scrubs, and signs the `.app`. From there the path splits into installing for yourself vs. packaging for users:

```mermaid
flowchart LR
    Code["Source changes"] --> Preview["preview (isolated UI canvas)"]
    Code --> Bundle["bundle (local .app build)"]
    Bundle --> Install["install-dev (swap into local /Applications)"]
    Bundle --> Release["package-dmg → prepare-release (stage DMG + ZIP + appcast)"]
    Release --> Publish["Human approves tag push and GitHub Release"]
```

| Stage | Command | Output location | Purpose & side effects |
| --- | --- | --- | --- |
| UI preview | `macos-dev.py preview` | `build/.preview-cache.noindex/` | Isolated `.preview` bundle for UI checks and screenshots; never touches the installed app (`F-07`, `F-20`) |
| Local bundle | `macos-dev.py bundle` | `build/app.noindex/<App>.app` | Compiles, scrubs local paths, and signs inside-out (`F-06`, `F-09`); upstream input for both local install and release |
| Local install | `macos-dev.py install-dev` | `/Applications/<App>.app` | Defaults to host arch, atomically swaps your local copy, and preserves TCC grants and Sparkle config (`F-03`, `F-22`) |
| Release prep | `bundle --require-universal` + `macos-release.py` | `build/` (DMG, ZIP, `appcast.xml`, `SHA256SUMS.txt`, Cask) | Builds all configured archs into a `.dmg` for new users and a `.zip` for Sparkle updates (`F-11`); stages locally in `build/` and **never publishes automatically** |

Three mechanisms often mentioned together in release logs are independent:

- Code signing certificate: proves app continuity and anchors macOS TCC permissions (`F-03`). Local dev and free Community Track share one long-lived self-signed cert in the login keychain (`F-02`); the paid track uses `Developer ID Application:`.
- Apple notarization: cloud scanning and ticket stapling used only on the paid Developer ID Track; Community Track skips it by design, so "unnotarized" is expected (`F-12`).
- Sparkle Ed25519 keys: independently sign update ZIPs and `appcast.xml` (`F-14`), so Community Track apps still ship verified in-app updates without a paid Apple account.

For the full dual-track diagram, every `build/` artifact's role, and every human-handoff stop point, see [macOS App Development, Local Packaging, and Release Lifecycle](docs/release-lifecycle.md).

## Skills

| Skill | Scope | Key Capabilities |
| --- | --- | --- |
| [macos-app-dev](skills/macos-app-dev/SKILL.md) | Daily build & local install | Project config inference, long-lived self-signed cert init (`F-02`, `F-03`), CLT & `AppTranslocation` runtime templates (`F-01`, `F-04`, `F-10`), `LC_RPATH` & `$HOME`/`CARGO_HOME` leak scrubbing (`F-09`, `F-17`), inside-out signing (`F-05`, `F-06`), isolated `.preview` snapshots (`F-07`, `F-08`), transactional multi-process `install-dev` + `TCC.db` check |
| [macos-app-release](skills/macos-app-release/SKILL.md) | Packaging & direct release | Hash-pinned `dmgbuild` DMG + `ditto` ZIP (`F-11`), fail-closed `syspolicy_check` & Gatekeeper matrix (`F-12`), clean-Mac `evidence.plist` attestation (`F-13`), Apple notarization, Sparkle EdDSA `appcast.xml` + Curve25519 verification (`F-14`), previous release continuity checks, Homebrew Cask (`F-15`) |
| [macos-hotkey-conflict](skills/macos-hotkey-conflict/SKILL.md) | Shortcut conflict warning, run manually with `/macos-hotkey-conflict` | Exclusive-owner probe and macOS shortcut lookup as a Swift template (`F-24`, `F-25`), limits of what an app can see (`F-26`), second-process probe to prove the warning appears |

## Project Configuration (`.agents/macos-app.json`)

Each consumer repository keeps one declarative config validated against [macos-app.v1.schema.json](schemas/macos-app.v1.schema.json). Seven sections cover both single-binary SwiftPM+Sparkle apps and multi-binary / nested-`.app` apps:

- `app` — bundle name, bundle identifier, minimum macOS, architectures, repository
- `build` — `swiftpm`, `cargo` (with `--remap-path-prefix`), or `custom` adapter, `mainExecutable`, `extraExecutables`, `nestedApps` (such as `Contents/Helpers/<Panel>.app`), `frameworks`, `licenses`, `buildNumberOffset`
- `signing` — stable local identity, optional env prefix, `disable-library-validation` policy (`F-05`), path-leak gate (`F-17`)
- `permissions` — `TCC.db` services (`optional` flag and component mapping)
- `preview` — isolated `.preview` scenes and stub env variables
- `updates` — Sparkle toggle, keychain account, feed URL template and [optional delta updates](skills/macos-app-release/references/sparkle-and-continuity.md) (`deltaUpdates` defaults to `false`)
- `packaging` — `dmgbuild` layout & offline install guide, Homebrew Cask options

See examples in [docs/examples/](docs/examples/).

## Human Handoff Rule

Importing `.p12` certificates into your login keychain, granting TCC permissions in System Settings (exit code `2`), storing Apple notary credentials, rotating Sparkle keys, or publishing GitHub Releases always stops or hands over a one-line Terminal script via `handoff.sh` for human approval.

## References & Verified Facts

- Lifecycle & concept map: [docs/release-lifecycle.md](docs/release-lifecycle.md)
- Every platform constraint cites an entry in [docs/facts.md](docs/facts.md).
- Chinese mirrors of skill reference pages live in [docs/zh-CN/](docs/zh-CN/).
- Terminology: [GLOSSARY.md](GLOSSARY.md) · Architecture snapshot: [docs/architecture/2026-12-15-overview.md](docs/architecture/2026-12-15-overview.md)

## License

MIT
