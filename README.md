# macos-app-kit

[简体中文](README.zh-CN.md)

Last verified: 2026-12-15

Reusable Golden Path skills and zero-dependency scripts for building, signing, previewing, and directly distributing native macOS applications outside Xcode (`SwiftPM + Command Line Tools`, `Cargo`, or custom multi-binary and nested-`.app` bundles).

## Install

Install both skills (`macos-app-dev` and `macos-app-release`) into a project or globally:

```sh
npx skills add Adonis0123/macos-app-kit
```

- Install one skill only: `npx skills add Adonis0123/macos-app-kit --skill macos-app-dev` (or `--skill macos-app-release`) (`F-16`)
- Claude Code plugin marketplace:

```text
/plugin marketplace add Adonis0123/macos-app-kit
/plugin install macos-app-kit@macos-app-kit
```

- Already have a `skills/` folder in your project? Add `skills/macos-app-dev` and `skills/macos-app-release` (no trailing `/`) to `.gitignore` if `npx skills add` places links there.

## Skills

| Skill | Scope | Key Capabilities |
| --- | --- | --- |
| [macos-app-dev](skills/macos-app-dev/SKILL.md) | Daily build & local install | Project config inference, long-lived self-signed cert init (`F-02`, `F-03`), CLT & `AppTranslocation` runtime templates (`F-01`, `F-04`, `F-10`), `LC_RPATH` & `$HOME`/`CARGO_HOME` leak scrubbing (`F-09`, `F-17`), inside-out signing (`F-05`, `F-06`), isolated `.preview` snapshots (`F-07`, `F-08`), transactional multi-process `install-dev` + `TCC.db` check |
| [macos-app-release](skills/macos-app-release/SKILL.md) | Packaging & direct release | Hash-pinned `dmgbuild` DMG + `ditto` ZIP (`F-11`), fail-closed `syspolicy_check` & Gatekeeper matrix (`F-12`), clean-Mac `evidence.plist` attestation (`F-13`), Apple notarization, Sparkle EdDSA `appcast.xml` + Curve25519 verification (`F-14`), previous release continuity checks, Homebrew Cask (`F-15`) |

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

- Every platform constraint cites an entry in [docs/facts.md](docs/facts.md).
- Chinese mirrors of skill reference pages live in [docs/zh-CN/](docs/zh-CN/).
- Terminology: [GLOSSARY.md](GLOSSARY.md) · Architecture snapshot: [docs/architecture/2026-12-15-overview.md](docs/architecture/2026-12-15-overview.md)

## License

MIT
