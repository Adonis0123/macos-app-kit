# macos-app-kit Glossary

Canonical terms shared across `.agents/macos-app.json`, `macos-app-dev`, `macos-app-release`, and the runtime templates. Use these names consistently; avoid mixing the listed synonyms.

## Signing & Permissions

**Designated Requirement**:
The cryptographic identity rule embedded in a signed Mach-O binary (`codesign -d -r-`) and recorded in `TCC.db` (`csreq`). Replacing an app with a build whose Designated Requirement changed invalidates Accessibility, Screen Recording, and Input Monitoring grants.
_Avoid_: app signature hash (alone), cert string

**Signing Identity Tiering**:
Strict separation of bundle IDs, preferences, and signing identities across four build tiers:
1. Ad-hoc (`-`): `<bundleId>.adhoc`, cannot subscribe to Sparkle updates or replace installed copies.
2. Preview: `<bundleId>.preview`, isolated preferences/clipboard for Launch Services snapshot checks.
3. Local Dev: stable self-signed certificate in the login keychain, installed to `/Applications` (or configured install dir) preserving TCC grants.
4. Release: either the project's Community Track self-signed certificate or `Developer ID Application: ...`.
_Avoid_: mixing preview and release identifiers

**Inside-Out Code Signing**:
Signing nested Mach-O executables, XPC services, helper apps, and frameworks from deepest nesting level outward before sealing the outer `.app` (and the `.dmg` on the Developer ID Track, `F-23`), without passing `codesign --deep` (which overwrites component-specific entitlements).
_Avoid_: `--deep` signing

**Disable Library Validation**:
The entitlement `com.apple.security.cs.disable-library-validation`, required ONLY on Hardened Runtime executables that lack an Apple Team ID (`TeamIdentifier=not set`) yet link embedded `@rpath` / `@executable_path` frameworks (such as `Sparkle.framework`). Developer ID builds share a Team ID and MUST omit it.
_Avoid_: turning off Hardened Runtime

## Packaging & Runtime Safety

**Build-Path Scrubbing**:
Removing build-machine toolchain `LC_RPATH` entries (`/Library/Developer/*`, `/Applications/Xcode*`), stripping local debug symbols (`xcrun strip -S`), and scanning the staged executable to verify no repository source path remains before signing.
_Avoid_: unstripped release copy

**App Translocation**:
macOS Gatekeeper Path Randomization, which runs a quarantined downloaded app from a read-only randomized `/private/var/folders/.../AppTranslocation/...` path if launched before moving it to `/Applications`. Apps must detect read-only / translocated volumes and defer TCC prompts, login-item registration, and self-update checks.
_Avoid_: silent update failures from DMG launches

**Transactional Staged Swap**:
Copying a verified `.app` onto a same-volume `.noindex` staging directory, verifying signature and Designated Requirement match, stopping running bundle executables cleanly by PID, atomically renaming old and next bundles, verifying independent Launch Services launch (`ppid == 1`) survival, and automatically restoring the backup on failure.
_Avoid_: `cp -r` overwrite in `/Applications`

## Distribution & Updates

**Community Track**:
Direct GitHub Releases distribution signed with a maintainer's stable self-signed certificate (without Apple notarization), paired with explicit SHA-256 verification and Apple security guidance.
_Avoid_: unsigned release

**Developer ID Track**:
Automated or maintainer-driven GitHub Releases signed with `Developer ID Application`, notarized via `xcrun notarytool`, stapled via `xcrun stapler`, and verified to pass `syspolicy_check` and Gatekeeper without policy exceptions.
_Avoid_: ad-hoc release

**Digest-Bound Policy Attestation**:
A plist (`evidence.plist`) recording `syspolicy_check` and `spctl` raw outputs alongside `csrutil status`, `spctl --status`, OS version, and the candidate DMG's SHA-256 collected on a separate clean Mac with default SIP and Gatekeeper enabled.
_Avoid_: disabling Gatekeeper to pass checks

**Update Channel Continuity**:
Pre-release verification against the live latest GitHub Release archive confirming strictly increasing integer `CFBundleVersion`, matching `CFBundleIdentifier`, `SUFeedURL`, `SUPublicEDKey`, and matching Designated Requirement (unless an explicit migration is planned).
_Avoid_: manual version guessing
