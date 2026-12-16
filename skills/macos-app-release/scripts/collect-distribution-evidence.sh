#!/bin/bash
# Collect digest-bound policy attestation (F-13) on a clean Mac with stock security settings.
# Usage: bash collect-distribution-evidence.sh <AppName>.app <Versioned.dmg> <evidence.plist>
set -euo pipefail

if [[ $# != 3 || ! -f "$2" || "$2" != *.dmg ]]; then
  echo "usage: collect-distribution-evidence.sh <AppName.app> <App-X.Y.Z.dmg> <evidence.plist>" >&2
  exit 64
fi

app_bundle_name="$1"
dmg="$2"
out="$3"
[[ "$app_bundle_name" == *.app && "$app_bundle_name" != */* ]] || {
  echo "error: first argument must be bundle directory name like MyApp.app" >&2
  exit 64
}
[[ ! -L "$dmg" ]] || { echo "error: refusing symlinked disk image: $dmg" >&2; exit 64; }
[[ ! -L "$out" && ! -d "$out" ]] || { echo "error: invalid output path (symlink or directory): $out" >&2; exit 64; }
out_dir="$(dirname "$out")"
[[ -d "$out_dir" ]] || { echo "error: output directory does not exist: $out_dir" >&2; exit 64; }
dmg_real="$(cd "$(dirname "$dmg")" && pwd -P)/$(basename "$dmg")"
out_real="$(cd "$out_dir" && pwd -P)/$(basename "$out")"
if [[ "$dmg_real" == "$out_real" ]] || { [[ -e "$out" ]] && [[ "$dmg" -ef "$out" ]]; }; then
  echo "error: output path must not overwrite the input disk image." >&2
  exit 64
fi

digest() { shasum -a 256 "$dmg" | cut -d' ' -f1; }
sha="$(digest)"
mount="$(mktemp -d -t macos-app-evidence)"
work="$(mktemp -d -t macos-app-evidence)"
cleanup() {
  diskutil eject "$mount" >/dev/null 2>&1 || true
  rmdir "$mount" 2>/dev/null || true
  rm -rf "${work:?}"
}
trap cleanup EXIT

diskutil image attach --readOnly --mountOptions nobrowse --mountPoint "$mount" "$dmg" >/dev/null
app="$mount/$app_bundle_name"
[[ -d "$app" && ! -L "$app" ]] || { echo "error: no $app_bundle_name in the disk image." >&2; exit 1; }
app_cr="$app/Contents/_CodeSignature/CodeResources"
app_plist="$app/Contents/Info.plist"
[[ -f "$app_cr" && ! -L "$app_cr" ]] || { echo "error: missing code signature resources in $app_bundle_name." >&2; exit 1; }
[[ -f "$app_plist" && ! -L "$app_plist" ]] || { echo "error: missing Info.plist in $app_bundle_name." >&2; exit 1; }
app_cr_sha="$(shasum -a 256 "$app_cr" | cut -d' ' -f1)"
app_bundle_id="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$app_plist" 2>/dev/null || true)"
[[ -n "$app_bundle_id" ]] || { echo "error: missing CFBundleIdentifier in $app_bundle_name." >&2; exit 1; }

policy=0
syspolicy_check distribution -j "$app" > "$work/policy" 2>/dev/null || policy=$?
gate=0
spctl --assess --type execute --raw "$app" > "$work/gate" 2>/dev/null || gate=$?
diskutil eject "$mount" >/dev/null

# The attestation must describe the exact file that was hashed.
[[ -n "$sha" && "$(digest)" == "$sha" ]] || { echo "error: the disk image changed during the check." >&2; exit 1; }

final="$out"
staged="$work/evidence.plist"
plutil -create xml1 "$staged"
plutil -insert sha256 -string "$sha" "$staged"
plutil -insert appName -string "$app_bundle_name" "$staged"
plutil -insert bundleId -string "$app_bundle_id" "$staged"
plutil -insert appCodeResourcesSha256 -string "$app_cr_sha" "$staged"
plutil -insert sip -string "$(csrutil status)" "$staged"
plutil -insert gatekeeper -string "$(spctl --status 2>&1 || true)" "$staged"
plutil -insert system -string "$(sw_vers -productVersion) ($(sw_vers -buildVersion))" "$staged"
plutil -insert policy -data "$(base64 -i "$work/policy")" "$staged"
plutil -insert policyStatus -integer "$policy" "$staged"
plutil -insert gate -data "$(base64 -i "$work/gate")" "$staged"
plutil -insert gateStatus -integer "$gate" "$staged"
mv "$staged" "$final"
echo "Wrote $final. Copy it back to the release Mac. Nothing was launched or published."
