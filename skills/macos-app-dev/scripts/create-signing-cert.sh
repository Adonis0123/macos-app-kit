#!/usr/bin/env bash
# Generate a long-lived RSA 2048 self-signed code-signing certificate outside the repository.
# Citation: F-03 (keep a single stable certificate so TCC permissions survive updates).
# Usage: bash create-signing-cert.sh --name "<Cert CN>" [--out <output-dir>] [--slug <file-prefix>]
set -euo pipefail

COMMON_NAME=""
OUT=""
SLUG="app-signing"

while (( $# > 0 )); do
  case "$1" in
    --name) COMMON_NAME="${2:?Missing --name value}"; shift 2 ;;
    --out) OUT="${2:?Missing --out value}"; shift 2 ;;
    --slug) SLUG="${2:?Missing --slug value}"; shift 2 ;;
    -h|--help)
      echo "usage: create-signing-cert.sh --name <Common Name> [--out <dir>] [--slug <prefix>]"
      exit 0 ;;
    *) echo "error: unknown argument $1" >&2; exit 64 ;;
  esac
done

[[ -n "$COMMON_NAME" ]] || { echo "error: --name is required" >&2; exit 64; }
if [[ "$COMMON_NAME" == *$'\n'* || "$COMMON_NAME" == *$'\r'* ]]; then
  echo "error: --name must be a single line" >&2
  exit 64
fi
[[ "$SLUG" =~ ^[a-z0-9][a-z0-9._-]*$ ]] || { echo "error: invalid --slug '$SLUG'" >&2; exit 64; }

if [[ -z "$OUT" ]]; then
  OUT="$HOME/$SLUG"
fi

# Reject '..' path traversal segments so pre-checks cannot be bypassed via nonexistent parent + '..'.
case "/$OUT/" in
  */../*)
    echo "error: --out must not contain '..' path segments ($OUT)." >&2
    exit 64
    ;;
esac

_is_inside_git_dir() {
  local dir="$1"
  if git -C "$dir" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    return 0
  fi
  local cur
  cur="$(cd "$dir" && pwd -P)"
  while [[ -n "$cur" ]]; do
    if [[ -e "$cur/.git" ]]; then
      return 0
    fi
    [[ "$cur" == "/" ]] && break
    cur="$(dirname "$cur")"
  done
  return 1
}

# Refuse generating private keys inside any git repository (pre-check on physical path of nearest existing ancestor).
PROBE="$OUT"
while [[ ! -e "$PROBE" && ! -L "$PROBE" && "$PROBE" != "/" && "$PROBE" != "." ]]; do
  PROBE="$(dirname "$PROBE")"
done
if [[ -d "$PROBE" ]]; then
  PROBE_REAL="$(cd "$PROBE" && pwd -P)"
  if _is_inside_git_dir "$PROBE_REAL"; then
    echo "error: refusing to generate private signing keys inside a git repository ($OUT -> $PROBE_REAL)." >&2
    exit 1
  fi
elif [[ -L "$PROBE" ]]; then
  echo "error: refusing broken or non-directory symlinked output ancestor ($PROBE)." >&2
  exit 1
fi

umask 077
if [[ -L "$OUT" || -e "$OUT" ]]; then
  echo "error: $OUT already exists. Refusing to overwrite the existing certificate." >&2
  exit 1
fi
mkdir -p "$(dirname "$OUT")"
mkdir -m 700 "$OUT"

# Re-check the resolved physical path after creation to guarantee no symlink/ancestor landed inside a git repo.
OUT_REAL="$(cd "$OUT" && pwd -P)"
if _is_inside_git_dir "$OUT_REAL"; then
  rmdir "$OUT" 2>/dev/null || true
  echo "error: refusing to generate private signing keys inside a git repository ($OUT_REAL)." >&2
  exit 1
fi

cat > "$OUT/openssl.cnf" <<'EOF'
[ req ]
distinguished_name = dn
x509_extensions    = ext

[ dn ]

[ ext ]
basicConstraints       = critical, CA:false
keyUsage               = critical, digitalSignature
extendedKeyUsage       = critical, codeSigning
subjectKeyIdentifier   = hash
EOF

ESC_CN="${COMMON_NAME//\\/\\\\}"
ESC_CN="${ESC_CN//\//\\/}"

echo "==> Creating a 3650-day RSA 2048 code-signing certificate: $COMMON_NAME"
openssl req -x509 -newkey rsa:2048 -sha256 -days 3650 -nodes \
  -config "$OUT/openssl.cnf" \
  -subj "/CN=$ESC_CN" \
  -keyout "$OUT/$SLUG.key" -out "$OUT/$SLUG.crt"

P12_PASSWORD="$(openssl rand -base64 24)"
# Legacy SHA1/3DES PBE ensures compatibility with macOS `security import`.
openssl pkcs12 -export \
  -inkey "$OUT/$SLUG.key" -in "$OUT/$SLUG.crt" \
  -name "$COMMON_NAME" \
  -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 \
  -passout stdin \
  -out "$OUT/$SLUG.p12" <<< "$P12_PASSWORD"
printf '%s\n' "$P12_PASSWORD" > "$OUT/p12-password.txt"
base64 < "$OUT/$SLUG.p12" | tr -d '\n' > "$OUT/$SLUG.p12.base64"
rm -f "$OUT/openssl.cnf"

SHA1="$(openssl x509 -in "$OUT/$SLUG.crt" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g')"

cat <<EOF

Created in $OUT/:
  $SLUG.key          private key (secret)
  $SLUG.crt          certificate (public)
  $SLUG.p12          key + certificate (secret)
  $SLUG.p12.base64   base64 one-line .p12 (secret)
  p12-password.txt   password for the .p12 (secret)

Certificate SHA-1: $SHA1

Next steps (owner action required):
  1. Open "$OUT/$SLUG.p12" (or double-click in Finder) to import into your login keychain
     using the password in "$OUT/p12-password.txt".
  2. Back up "$OUT" securely offline outside any git repository. Reuse this exact
     certificate for all local dev and Community Track builds so TCC permissions persist.
EOF
