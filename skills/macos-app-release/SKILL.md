---
name: macos-app-release
description: "Direct macOS app distribution workflow outside the Mac App Store: Finder-free dmgbuild DMG & ditto ZIP packaging, syspolicy_check & Gatekeeper assessment, clean-Mac digest-bound attestation, Apple notarization, Sparkle EdDSA appcast continuity checks, and Homebrew Cask rendering. Use when packaging, verifying, notarizing, or preparing a macOS app release."
license: MIT
disable-model-invocation: true
metadata:
  author: Adonis0123
  version: "0.1.0"
---

# macOS App Release

Direct-distribution packaging and release-verification skill supporting both self-signed **Community Track** builds and Apple-notarized **Developer ID Track** builds.

Run scripts from `<skill-dir>/scripts/`. Keep all publishing, tagging, notarization secret creation, and Sparkle key generation gated by explicit user confirmation.

## Sibling & Standalone Compatibility

- To rebuild `.app` from source before packaging, check if `<skill-dir>/../macos-app-dev/SKILL.md` exists and run `python3 <skill-dir>/../macos-app-dev/scripts/macos-dev.py --repo <dir> bundle --require-universal`.
- If `macos-app-dev` is not installed alongside this skill, verify/package the existing staged `build/app.noindex/<AppName>.app` directly—all verification, DMG, notarization, and release scripts inside `<skill-dir>/scripts/_lib/` are standalone.

## Hard Rules

1. **Never publish, push tags, or modify remote releases without explicit user approval**: `prepare-release` stages verified assets locally in `build/` and prints what would be published. `publish-community` uploads a draft, checks GitHub-computed SHA-256 digests, and publishes `--latest` — run it (without `--dry-run`) or hand off release/tag commands via `handoff.sh` only after explicit user approval.
2. **Never silently downgrade architectures on release builds**: Require all configured `app.archs` (`--require-universal` when building).
3. **Never pass Sparkle private keys on CLI arguments**: Pass `--account <name>` for Keychain signing or pipe the Ed25519 key via `stdin` (`F-14`).
4. **Fail closed on XProtect errors or Gatekeeper overrides (`F-12`, `F-13`)**:
   - Community Track expects ONLY `syspolicy_check` exit `70` (`Notary Ticket Missing`) and `spctl` exit `3` generic `flags=0`.
   - Developer ID Track requires exit `0` + validated stapled tickets on BOTH `.app` and `.dmg`, and strictly forbids `com.apple.security.cs.disable-library-validation` (`F-05`).
   - If the build Mac has modified SIP/Gatekeeper and hits `Internal Xprotect Error`, run `collect-distribution-evidence.sh` on a clean Mac and pass `--evidence <evidence.plist>` (`F-13`).

## Workflow

| Step | Command | Purpose |
| --- | --- | --- |
| 1. Diagnose track | `python3 <skill-dir>/scripts/macos-release.py --repo <dir> diagnose` | Verify signing identity, track (`community` vs `developer-id`), and config |
| 2. Notarize `.app` (Developer ID only) | `python3 <skill-dir>/scripts/macos-release.py --repo <dir> notarize <App.app>` | Submit app ZIP via `notarytool`, wait, and staple |
| 3. Package DMG & ZIP | `python3 <skill-dir>/scripts/macos-release.py --repo <dir> package-dmg` | Build hash-pinned `dmgbuild` DMG, read-only byte verify, `ditto` ZIP round-trip (`F-11`); the DMG is signed only with Developer ID (`F-23`) |
| 4. Notarize `.dmg` (Developer ID only) | `python3 <skill-dir>/scripts/macos-release.py --repo <dir> notarize <App-X.Y.Z.dmg>` | Notarize and staple the installer disk image |
| 5. Assess distribution | `python3 <skill-dir>/scripts/macos-release.py --repo <dir> check-distribution <App-X.Y.Z.dmg>` | Verify the DMG signature state (unsigned on Community Track, same leaf cert as the app on Developer ID), the Community app's leaf cert against the configured identity, library validation across all executables, `syspolicy_check`, and `spctl` |
| 6. Sign update feed (if `updates.enabled`) | `python3 <skill-dir>/scripts/macos-release.py --repo <dir> make-appcast --account <name>` | Generate & Curve25519-verify `appcast.xml` via `verify-update.swift` (`F-14`) |
| 7. Stage & check continuity | `python3 <skill-dir>/scripts/macos-release.py --repo <dir> prepare-release vX.Y.Z` | Verify monotonic version/build, previous release compatibility, ZIP leak rescan, Cask, SHA256SUMS, and bilingual notes |
| 8. Publish Community release (after approval) | `python3 <skill-dir>/scripts/macos-release.py --repo <dir> publish-community vX.Y.Z --notes-file /tmp/whats-new.md [--title "..."] [--dry-run]` | Check clean tree & pushed `HEAD`, verify local `SHA256SUMS.txt`, merge notes into `build/release-notes-final.md`, upload draft, verify GitHub asset `digest` values, publish `--latest`, and confirm `releases/latest` |

### Community One-Command Publish (`publish-community`)

- **Authorization boundary**: Hard Rule #1 still applies. Preview the plan with `--dry-run` anytime, and run `publish-community` without `--dry-run` only after explicit user approval.
- **No waiting for hosted macOS CI**: For Community Track releases, once the full local test suite passes on the released commit and `prepare-release` succeeds, publish directly instead of waiting in the GitHub Actions hosted macOS runner queue. If CI later catches a real failure, publish a fix with a higher version.
- **Keep `--notes-file` outside the repo**: Pass a non-empty changelog file stored outside the repository (such as `/tmp/whats-new.md`) so it does not trigger the clean working tree check.
- **Fail-closed remote verification**: If any uploaded asset's GitHub `digest` (`sha256:<hex>`) is missing or differs from the local build, `publish-community` exits non-zero and keeps the release as a private draft without calling `gh release edit`.

For apps that opt in with `updates.deltaUpdates`, follow the [delta release checks](references/sparkle-and-continuity.md) (`F-19`). When preparing an authorized release handoff, include `SHA256SUMS.txt` and every asset listed in it. A signed feed may reference a `.delta` file alongside the full ZIP. Never collect patches by globbing previous builds.

## References & Templates

- [community-vs-notarized.md](references/community-vs-notarized.md) — Track policy differences and entitlements boundaries
- [clean-mac-attestation.md](references/clean-mac-attestation.md) — Using `collect-distribution-evidence.sh` and digest-bound `evidence.plist`
- [sparkle-and-continuity.md](references/sparkle-and-continuity.md) — Curve25519 verification & previous release checks
- [certificate-migration.md](references/certificate-migration.md) — Safe transition from self-signed to Developer ID and bad-release recovery
- Templates: `templates/release.yml`, `templates/dmg-settings.py`, `templates/dmg-requirements.txt`, `templates/homebrew-cask.rb.tmpl`
