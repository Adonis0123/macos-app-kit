# macOS App Development, Local Packaging, and Release Lifecycle

[简体中文](zh-CN/release-lifecycle.md)

This guide breaks the Xcode-less macOS build-to-release pipeline into five standalone sections. Read Sections 1–2 to see how previewing, local bundling, local installation, and release packaging connect; Section 3 to separate code signing, Apple notarization, and Sparkle keys; Section 4 to look up every file under `build/`; and Section 5 to see where the agent pauses for human approval.

## 1. End-to-End Flow

2m40s walkthrough video (Chinese narration & captions):

https://github.com/user-attachments/assets/b745883c-4fff-4bb4-9136-e0f20380225e

Every path shares one upstream step: `bundle`, which compiles, scrubs, and signs the `.app`. From there the flow splits into two destinations: installing locally for yourself, or packaging for everyone else.

```mermaid
flowchart TD
    Code["Source changes"] --> Preview["preview / screenshots (isolated preview)"]
    Code --> Bundle["bundle (compile, scrub paths, inside-out sign)"]
    Bundle --> App["build/app.noindex/App.app (signed bundle)"]

    App --> DevInstall["install-dev (atomic swap into /Applications, keeps TCC)"]

    App --> Track{"Release track"}
    Track -->|"Community Track (default)"| Pkg["package-dmg (build DMG + ZIP)"]
    Track -->|"Developer ID Track"| NotarizeApp["notarize App.app (Apple scan and staple)"]
    NotarizeApp --> PkgNotary["package-dmg (build DMG + ZIP)"]
    PkgNotary --> NotarizeDmg["notarize DMG (Apple scan and staple)"]

    Pkg --> Check["check-distribution (verify certs, perms, Gatekeeper)"]
    NotarizeDmg --> Check
    Check --> Appcast["make-appcast (optional, sign appcast.xml with Ed25519)"]
    Appcast --> Prep["prepare-release vX.Y.Z (continuity check, stage build/)"]
    Prep --> Human["Human approves release (publish-community or tag push)"]
    Human --> NewUser["New users: download DMG and drag to /Applications"]
    Human --> OldUser["Existing users: Sparkle downloads ZIP via appcast.xml"]
```

## 2. Four Actions That Are Easy to Mix Up

| Action | Command | What it does | Output location | Touches `/Applications` or publishes online? |
| --- | --- | --- | --- | --- |
| UI preview | `macos-dev.py preview` / `screenshots` | Builds an isolated `<bundleId>.preview` bundle with no menu-bar icon that exits when closed (`F-07`, `F-20`) | `build/.preview-cache.noindex/` | Neither |
| Local bundle | `macos-dev.py bundle` | Compiles, strips machine `LC_RPATH` and source paths (`F-09`, `F-17`), and signs every component inside-out (`F-06`) | `build/app.noindex/<App>.app` | Neither; local staged bundle only |
| Local install | `macos-dev.py install-dev` | Defaults to host CPU arch and inherits installed Sparkle config (`F-22`), then atomically swaps the app while preserving TCC grants (`F-03`) | `/Applications/<App>.app` | Replaces local `/Applications` only |
| Release packaging & prep | `bundle --require-universal` + `macos-release.py` (`package-dmg` → `check-distribution` → `make-appcast` → `prepare-release`) | Builds all configured archs, packages `.dmg` and `.zip`, validates signing and previous-release continuity, and stages release files locally | `build/` | **Does not upload, push tags, or publish**; waits for human approval |
| Community publish (after approval) | `macos-release.py publish-community vX.Y.Z --notes-file /tmp/whats-new.md [--title "..."] [--dry-run]` | Verifies clean tree, pushed `HEAD`, and local `SHA256SUMS.txt`; merges notes into `build/release-notes-final.md`; uploads draft, checks GitHub `digest` fields, publishes `--latest`, and confirms `releases/latest` | `build/release-notes-final.md` + GitHub Release | `--dry-run` stays local; real run publishes to GitHub **only after explicit human approval** |

Three relationships explain most of the pipeline:

- `bundle` feeds both tracks: `install-dev` builds host-arch only by default for speed; formal releases run `bundle --require-universal` so every configured architecture (such as `arm64` and `x86_64`) is present before handing the `.app` to `macos-app-release`.
- **Passing release checks does not publish anything**: when `prepare-release` succeeds, every verified artifact still sits locally in `build/`. Nothing becomes public until a human explicitly approves running `publish-community` (for Community Track) or pushing the release tag.
- **Community releases do not wait for hosted macOS CI**: once the full local test suite passes on the released commit and `prepare-release` succeeds, `publish-community` can publish immediately instead of waiting in the GitHub Actions macOS runner queue. If CI later uncovers a real failure, ship a fix under a higher version. Keep `--notes-file` outside the repository (e.g. `/tmp/whats-new.md`) so the clean-working-tree guard stays green.

## 3. Three Separate Credentials and Two Release Tracks

Release logs often mention a signing certificate, Apple notarization, and update verification in the same run. Those are **three independent mechanisms**:

1. Code signing certificate: tells macOS that an updated `.app` still belongs to the same developer. macOS TCC privacy grants (Accessibility, Screen Recording, Input Monitoring) bind to the `Designated Requirement` derived from this certificate (`F-03`).
   - Daily local dev and Community Track releases share the **same long-lived self-signed certificate** in the login keychain (`F-02`, `F-03`). The main executable, nested helper `.app`s (`Contents/Helpers/*.app`), and embedded frameworks are all signed inside-out with that same certificate (`F-06`). The Community Track DMG stays unsigned, because macOS blocks a self-signed disk image on open (`F-23`).
   - Switching certificates breaks existing TCC grants, so scripts block silent certificate changes.
2. Apple notarization: Apple's cloud malware scan (`xcrun notarytool` + `xcrun stapler`), which staples an approval ticket onto `.app` and `.dmg`. **Only the paid Developer ID Track uses notarization** (`F-12`). Community Track skips it by design, so logs explicitly state that the build is unnotarized yet passes Community Track checks.
3. Sparkle Ed25519 update keys: protects in-app auto-updates against tampering (`F-14`). The public key lives in `Info.plist` (`SUPublicEDKey`); the private key stays in the release machine's Keychain or CI secrets to sign `.zip` / `.delta` files and `appcast.xml`. **It is independent of code signing**, so self-signed Community Track apps still ship cryptographically verified auto-updates.

Comparison of the two release tracks (details in [community-vs-notarized.md](../skills/macos-app-release/references/community-vs-notarized.md)):

| Dimension | Community Track (Self-Signed) | Developer ID Track (Notarized) |
| --- | --- | --- |
| Paid Apple Developer account | Not required | Required ($99/year) |
| Signing certificate | Long-lived self-signed cert in login keychain (`F-02`) | `Developer ID Application: ...` |
| Apple notarization & stapling | Skipped | Required on both `.app` and `.dmg` (`F-12`) |
| Library Validation (`F-05`) | Adds `disable-library-validation` only for Team-ID-less binaries linking bundled frameworks | Strictly forbidden (same Team ID loads embedded frameworks directly) |
| Distribution gate (`F-12`) | Accepts only `syspolicy_check` exit `70` (`Notary Ticket Missing`) and `spctl` exit `3` (`flags=0`); blocks all other errors | Requires `exit 0` from both `syspolicy_check` and `spctl` plus valid stapled tickets |
| First launch for new users | Gatekeeper blocks until the user follows the offline install guide inside the DMG | Opens directly on double-click |
| Sparkle auto-updates | Supported (verified via Ed25519, `F-14`) | Supported |
| Homebrew Cask (`F-15`) | Self-hosted tap / Release asset cask with Gatekeeper caveats | Eligible for official `homebrew-cask` |
| Where packaging runs | Usually on the maintainer's Mac with login keychain | Local Mac or GitHub Actions (`templates/release.yml`) |

You can start on Community Track and migrate to Developer ID later using [certificate-migration.md](../skills/macos-app-release/references/certificate-migration.md); keeping the same `CFBundleIdentifier` and Sparkle Ed25519 key pair ensures existing users still receive the migration update.

## 4. Artifact Map (`build/` Outputs)

| File or directory | Produced by | Audience & purpose |
| --- | --- | --- |
| `build/.preview-cache.noindex/` | `preview` / `screenshots` | Isolated preview bundle; `.noindex` keeps Spotlight away (`F-08`, `F-20`) |
| `build/app.noindex/<App>.app` | `bundle` | Signed app bundle shared by `install-dev` and `package-dmg` (`F-08`) |
| `build/<App>-X.Y.Z.dmg` | `package-dmg` | Versioned candidate disk image containing `.app`, `/Applications` link, and offline install guide (`F-11`) |
| `build/<App>.dmg` | `prepare-release` | Stable-named DMG promoted after verification for **new users** and Homebrew Cask URLs |
| `build/<App>-X.Y.Z.zip` | `package-dmg` | `ditto` archive preserving framework symlinks (`F-11`), downloaded by **existing users** via Sparkle |
| `build/<App><Build>-<PrevBuild>.delta` | `make-appcast` (optional) | Binary delta patch when `updates.deltaUpdates` is enabled; falls back to full ZIP if applying fails (`F-19`) |
| `build/appcast.xml` | `make-appcast` | Signed Sparkle update feed listing latest version, archive URLs, and Ed25519 signature (`F-14`) |
| `build/SHA256SUMS.txt` | `prepare-release` | SHA-256 digests for every staged release asset |
| `build/<token>.rb` | `prepare-release` | Syntax-checked Homebrew Cask formula (`F-15`) |
| `build/release-notes.md` | `prepare-release` | Bilingual release notes template (download link + installation instructions) |
| `build/release-notes-final.md` | `publish-community` | Final release notes with `--notes-file` changelog inserted ahead of Community Track installation instructions |
| `evidence.plist` (optional) | `collect-distribution-evidence.sh` | Digest-bound clean-Mac attestation when a modified host Mac triggers `Internal Xprotect Error` (`F-13`) |

## 5. Human-Agent Boundary

The agent pauses whenever a step touches keychain secrets, system privacy grants, or public distribution:

- Automated by the agent: config inference, compilation, build-path scrubbing, invoking `codesign`, isolated previews and light/dark diffs, transactional local install with rollback, DMG/ZIP packaging, signing and continuity verification, and staging all release files under `build/`.
- Always human-owned:
  1. Importing `.p12` into the login keychain: handed over as a one-line Terminal script via `handoff.sh`; passwords never go through the agent.
  2. Approving macOS Keychain prompts during `codesign`: verify the system dialog names `codesign` and your app's certificate, then authenticate directly on the Mac.
  3. Granting TCC permissions in System Settings: `install-dev` prints `ACTION NEEDED:` and exits `2` when a required grant is missing or mismatched (`F-03`).
  4. Managing release secrets: generating/rotating Sparkle Ed25519 keys or storing Apple notarization API keys.
  5. Pushing tags and publishing GitHub Releases: `prepare-release` only stages and verifies locally; `publish-community` supports `--dry-run` for local preflight and only uploads/publishes after explicit user approval (keeping the draft private if any GitHub-computed asset `digest` mismatches).

## Further Reading

- [Signing Identity Tiering & TCC Continuity](../skills/macos-app-dev/references/signing-and-tcc.md)
- [Community Track vs Developer ID Track](../skills/macos-app-release/references/community-vs-notarized.md)
- [Sparkle EdDSA Signing & Channel Continuity](../skills/macos-app-release/references/sparkle-and-continuity.md)
- [Clean-Mac Digest-Bound Policy Attestation](../skills/macos-app-release/references/clean-mac-attestation.md)
- [Certificate Migration & Bad-Release Recovery](../skills/macos-app-release/references/certificate-migration.md)
- [Glossary](../GLOSSARY.md) · [Verified Platform Facts](facts.md)
