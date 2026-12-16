# Clean-Mac Digest-Bound Policy Attestation (`F-13`)

A developer machine with SIP disabled or altered security settings can fail `syspolicy_check` with `Internal Xprotect Error` on every unnotarized executable. That result reflects the host, not the build.

## Workflow

1. Build and stage the candidate DMG on the release Mac (`package-dmg`).
2. Copy ONLY `<AppName>-X.Y.Z.dmg` and `scripts/collect-distribution-evidence.sh` to a separate clean Mac (or fresh macOS VM) with SIP and Gatekeeper enabled.
3. On the clean Mac, run (without launching the app):
   ```sh
   bash collect-distribution-evidence.sh "<AppName>.app" "<AppName>-X.Y.Z.dmg" evidence.plist
   ```
4. Copy `evidence.plist` back to the release Mac and pass `--evidence /abs/path/to/evidence.plist` (or `MACOS_APP_DISTRIBUTION_EVIDENCE=...`) to `check-distribution` / `prepare-release`.

## Validation Rules (`distribution_check.py`)

The checker rejects `evidence.plist` unless ALL hold:
- `sha256` inside the plist matches the exact SHA-256 digest of the candidate DMG (a rebuild invalidates the attestation).
- `sip == "System Integrity Protection status: enabled."`
- `gatekeeper == "assessments enabled"`
- Recorded `policy` and `gate` outputs pass the exact Community or Developer ID policy rules (`F-12`).
