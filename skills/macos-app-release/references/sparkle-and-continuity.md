# Sparkle EdDSA & Update Channel Continuity (`F-14`)

When `updates.enabled` is `true`, broken keys or non-monotonic build numbers strand installed users on an un-updatable release.

## 1. Key Handling & Signing Rules

- Generate Ed25519 keys **once** per channel (`generate_keys --account <account>`) and keep an offline backup. Never regenerate keys for an existing channel.
- Never pass `SPARKLE_ED_PRIVATE_KEY` as a CLI argument (which leaks into `ps`); pass `--account <name>` for Keychain signing or pipe the key via `stdin` (`--ed-key-file -`).
- Verify `Info.plist` embeds `SUPublicEDKey`, `SURequireSignedFeed = true`, `SUVerifyUpdateBeforeExtraction = true`, and `SUFeedURL = https://github.com/<owner>/<repo>/releases/latest/download/appcast.xml`.

## 2. Independent Verification (`verify-update.swift`)

Before promoting `appcast.xml`, `make-appcast` compares the sealed `Info.plist`, main executable, and `CodeResources` inside the versioned `.zip` against `build/app.noindex/<App>.app`, then runs `verify-update.swift` (`CryptoKit.Curve25519`) to verify:
- ZIP filename, byte length, download URL, `CFBundleVersion`, `CFBundleShortVersionString`, and `LSMinimumSystemVersion` match `Info.plist`.
- The EdDSA signature on the archive validates against `Info.plist`'s embedded `SUPublicEDKey`.

## 3. Channel Continuity (`prepare-release`)

Against the latest non-draft GitHub Release (`gh release view`):
- New tag `vX.Y.Z` must be strictly greater than previous tag.
- New integer `CFBundleVersion` must be strictly greater than previous `CFBundleVersion`.
- `CFBundleIdentifier`, `SUFeedURL`, `SUPublicEDKey` (when updates enabled), and `Designated Requirement` must match (unless `--allow-cert-migration` is explicitly supplied during a planned transition).
- Atomic promotion (`ExitStack` hardlinks) prevents partial release output promotion on failure.

## 4. Optional delta updates (`F-19`)

`updates.deltaUpdates` defaults to `false`. Enable it per application with `updates.enabled` and Sparkle tools supporting `generate_appcast --versions` and `BinaryDelta apply`. The previous public release must have a signed appcast and a versioned ZIP. The signer verifies the old ZIP before offering it to Sparkle. A missing predecessor on the first release, a planned certificate migration, or signing without GitHub continuity checks yields only the full ZIP. Invalid signatures stop release preparation.

The feed contains the current release and its full ZIP. Sparkle may include one smaller patch from the preceding build. Preparation verifies its source build, URL, length and signature, applies it locally and checks the restored application against the signed candidate. A prebuilt feed must have its referenced patch beside it. When creating an approved draft, include the checksum file and every asset it names. Check both URLs after publishing.
