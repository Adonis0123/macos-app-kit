# Signing Identity Tiering & TCC Continuity

macOS TCC (`Accessibility`, `Screen Recording`, `Input Monitoring`) binds grants to the signed app's `Designated Requirement` (`csreq`, `F-03`), not merely its bundle identifier.

## 1. Four-Tier Identity Isolation

| Tier | Bundle ID | Identity | Can Subscribe Updates | Can Replace `/Applications` |
| --- | --- | --- | --- | --- |
| Ad-hoc | `<bundleId>.adhoc` | `-` | No | No (`install-dev` refuses) |
| Preview | `<bundleId>.preview` | Local cert (or `-` when explicitly previewing) | No | No (lives in `build/.preview-cache.noindex`) |
| Local Dev | `<bundleId>` | Stable self-signed cert in login keychain | No (unless feed configured) | Yes (same `Designated Requirement`) |
| Release | `<bundleId>` | Community self-signed OR `Developer ID Application:` | Yes (if `updates.enabled`) | Yes (user / Sparkle) |

## 2. Creating and Importing a Stable Local Certificate (`F-02`, `F-03`)

- Run `create-signing-cert.sh --name "<Cert CN>" --out "$HOME/<slug>-signing" --slug "<slug>"` **once**.
- Store that directory outside any repository. Never commit `.p12`, `.key`, `.p12.base64`, or `p12-password.txt`.
- Import the `.p12` into the login keychain via human handoff (`handoff.sh`).
- Remember `F-02`: `security find-identity -v -p codesigning` hides local self-signed certificates; `macos-dev.py` omits `-v` when verifying availability.

## 3. Transactional `install-dev` & Exit Status `2`

Before stopping any running copy, `macos-dev.py install-dev`:
1. Verifies the staged bundle is NOT ad-hoc signed and matches the existing installed app's `designated => ...` requirement (`--new-cert` overrides intentionally), and preserves Sparkle `SUPublicEDKey`/`SUFeedURL` continuity (`F-22`: auto-inherited before building and refused if stripped unless `--allow-disable-updates` is passed).
2. Inspects `ps` across ALL bundle executables (`Contents/MacOS/*` and `Contents/Helpers/*`); aborts if another copy outside the install target is running, or if the installed main app does not have `ppid == 1`.
3. Stages on the target volume (`.<slug>-XXXXXXXX`), stops running bundle processes by PID (`SIGTERM`), swaps atomically, launches via `/usr/bin/open -n -g`, and verifies 2-second survival (automatically restoring the backup on launch failure).
4. Checks `TCC.db` read-only (`sqlite3 -readonly`) for `auth_value == 2` and `csreq` match:
   - Missing or mismatched required permissions print `ACTION NEEDED: ...` and exit **`2`**. Pass that line to the user so they grant permission in System Settings.
   - `optional: true` permissions report status without failing exit code `0`.
