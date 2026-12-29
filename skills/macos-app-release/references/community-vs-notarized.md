# Community Track vs Developer ID Track

`macos-app-release` supports two direct-distribution tracks outside the Mac App Store.

## 1. Community Track (Self-Signed)

- Uses the project's stable self-signed certificate in the login keychain (`signing.defaultIdentity`).
- Leaves `MACOS_APP_NOTARIZE` unset and `SPARKLE_PUBLIC_ED_KEY` unset in GitHub Actions so automated Developer ID workflows do not fire.
- **Disable Library Validation (`F-05`)**: When `TeamIdentifier=not set` and an executable links bundled `@rpath` frameworks (e.g., `Sparkle.framework`), `macho_signing` applies `com.apple.security.cs.disable-library-validation` so macOS SIP does not crash the app at launch.
- **`syspolicy_check` & Gatekeeper (`F-12`)**: Expects `syspolicy_check distribution -j` exit `70` with ONLY `[("Fatal", "Notary Ticket Missing")]` and `spctl --assess` exit `3` generic `flags=0`. Any XProtect internal error or local override blocks the release.
- **Unsigned DMG (`F-23`)**: `macos-dev.py bundle` signs the `.app`; `package-dmg` only verifies that signature and leaves the disk image unsigned. `check-distribution`, `prepare-release`, and `publish-community` block a signed Community Track DMG and print the rebuild command. Because the DMG carries no certificate, the first two compare the app's leaf certificate with the configured signing identity, which must match exactly one certificate in the keychain (use its SHA-1 if names collide). macOS blocks a self-signed DMG on open, which adds a second approval before the one the app needs at first launch.
- **Homebrew Cask (`F-15`)**: Generates a self-hosted cask with explicit Gatekeeper caveats (official `homebrew-cask` rejects unnotarized builds).

## 2. Developer ID Track (Notarized)

- Requires `Developer ID Application: ...` certificate + App Store Connect notarization API key (`NOTARY_KEY_BASE64`, `NOTARY_KEY_ID`, `NOTARY_ISSUER`).
- **Strictly omits `disable-library-validation` (`F-05`)**: Embedded frameworks share the Apple Team ID, so library validation remains enforced.
- Signs the `.dmg` with the same certificate as the `.app`, then notarizes and staples BOTH the `.app` and the final `.dmg` (`notarize` subcommand).
- **`syspolicy_check` & Gatekeeper (`F-12`)**: Both MUST return exit `0` with stapled tickets validated (`xcrun stapler validate`).
- Release notes and Homebrew Cask omit Community Track Gatekeeper bypass instructions.
