# Certificate Migration Guide (Community Track → Developer ID Track)

Switching a shipped app from a self-signed certificate to `Developer ID Application` changes the app's `Designated Requirement` (`F-03`).

## What Breaks Without Planning

1. **TCC grants (`Accessibility`, `Screen Recording`, `Input Monitoring`)** become mismatched; users must re-enable or re-grant permissions in System Settings.
2. **Sparkle updates**: If you also rotate the EdDSA key or switch signing requirement unexpectedly, Sparkle or macOS signature validation blocks seamless replacement.
3. **Keychain items** created under a hash-pinned self-signed identity fail silent access unless migrated to owner-only file storage (`F-04`) beforehand.

## Safe Migration Checklist

1. Ensure secrets are already migrated to owner-only `0700`/`0600` files (`F-04`) at least one release prior.
2. Keep the **same** Sparkle Ed25519 key pair (`SUPublicEDKey`) and `CFBundleIdentifier` so existing Community users can verify the upgrade feed.
3. Run `prepare-release` with `--allow-cert-migration` only after confirming the previous release compatibility and preparing clear bilingual migration notes telling existing users to:
   - Quit the app, drag the new notarized `.app` over the old one (`Replace`), and re-confirm TCC grants once.
4. For bad release recovery: stop promoting the broken release and publish the last good source with higher `vX.Y.Z` and `CFBundleVersion` signed by the **same** trusted keys (`F-14`).
