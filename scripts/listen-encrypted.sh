#!/usr/bin/env bash
# Encrypted equivalent of ropnop method 2's listener:
#   socat file:`tty`,raw,echo=0 tcp-listen:4444
#
# Instead of plaintext TCP, this exposes TLS with mutual certificate
# authentication and requires the client's common name to match.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CERT_DIR="${CERT_DIR:-$SCRIPT_DIR/../certs}"
PORT="${PORT:-4444}"
BIND="${BIND:-0.0.0.0}"
EXPECTED_CLIENT_CN="${EXPECTED_CLIENT_CN:-}"
MIN_TLS="${MIN_TLS:-TLS1.2}"
CIPHERS="${CIPHERS:-HIGH:!aNULL:!eNULL:!MD5:!RC4:!3DES}"
SOCAT_BIN="${SOCAT_BIN:-socat}"

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  cat <<'EOF'
Usage: listen-encrypted.sh

Listens for one mutually-authenticated TLS reverse shell and attaches it to
the current terminal. Same role as method 2's `socat file:tty,raw,echo=0
tcp-listen:4444`, but encrypted with TLS.

Environment: CERT_DIR, PORT (4444), BIND (0.0.0.0), EXPECTED_CLIENT_CN,
             MIN_TLS (TLS1.2), CIPHERS, SOCAT_BIN, SOCAT_VERBOSE (0/1).
EOF
  exit 0
fi

if ! command -v "$SOCAT_BIN" >/dev/null 2>&1; then
  echo "ERROR: socat not found (set SOCAT_BIN)" >&2
  exit 127
fi
if [[ ! -t 0 ]]; then
  echo "ERROR: stdin must be an interactive terminal (run this from your TTY)" >&2
  exit 1
fi
if [[ ! "$PORT" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then
  echo "ERROR: PORT must be an integer from 1 to 65535" >&2
  exit 2
fi
if [[ "$BIND" == *,* || "$BIND" =~ [[:space:]] ]]; then
  echo "ERROR: BIND must not contain whitespace or commas" >&2
  exit 2
fi

TTY_DEV="$(tty 2>/dev/null || true)"
if [[ -z "$TTY_DEV" || "$TTY_DEV" == "not a tty" ]]; then
  echo "ERROR: could not determine the current TTY" >&2
  exit 1
fi

CA_CERT="$CERT_DIR/ca.crt"
SERVER_CERT="$CERT_DIR/server.crt"
SERVER_KEY="$CERT_DIR/server.key"
for required in "$CA_CERT" "$SERVER_CERT" "$SERVER_KEY"; do
  if [[ ! -r "$required" ]]; then
    echo "ERROR: missing or unreadable cert file: $required" >&2
    exit 1
  fi
done

for path in "$CA_CERT" "$SERVER_CERT" "$SERVER_KEY"; do
  if [[ "$path" == *,* ]]; then
    echo "ERROR: certificate paths must not contain commas: $path" >&2
    exit 2
  fi
done

# Derive the expected client CN from client.crt when it is present; otherwise
# require the caller to set EXPECTED_CLIENT_CN (e.g. for a target that only
# carries ca.crt/client.crt/client.key).
if [[ -z "$EXPECTED_CLIENT_CN" ]]; then
  CLIENT_CERT_REF="$CERT_DIR/client.crt"
  if [[ -r "$CLIENT_CERT_REF" ]] && command -v openssl >/dev/null 2>&1; then
    EXPECTED_CLIENT_CN="$(openssl x509 -in "$CLIENT_CERT_REF" -noout -subject -nameopt multiline \
      | sed -n 's/^[[:space:]]*commonName[[:space:]]*=[[:space:]]*//p' | head -n 1)"
  fi
fi
EXPECTED_CLIENT_CN="${EXPECTED_CLIENT_CN:-socat-client}"
if [[ "$EXPECTED_CLIENT_CN" == *,* || "$EXPECTED_CLIENT_CN" == *$'\n'* ]]; then
  echo "ERROR: EXPECTED_CLIENT_CN must not contain commas or newlines" >&2
  exit 2
fi

# socat's TERMIOS raw/echo=0 settings are not guaranteed to be undone when it
# exits, so save and restore the local terminal explicitly.
SAVED_STTY="$(stty -g < "$TTY_DEV")"
restore_tty() {
  stty "$SAVED_STTY" < "$TTY_DEV" 2>/dev/null || true
}
trap restore_tty EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

ADDRESS="OPENSSL-LISTEN:${PORT},bind=${BIND},reuseaddr,cert=${SERVER_CERT},key=${SERVER_KEY},cafile=${CA_CERT},verify=1,commonname=${EXPECTED_CLIENT_CN},min-version=${MIN_TLS},ciphers=${CIPHERS}"
if [[ "${SOCAT_VERBOSE:-0}" == "1" ]]; then
  "$SOCAT_BIN" -d -d "$ADDRESS" "file:${TTY_DEV},raw,echo=0"
else
  "$SOCAT_BIN" "$ADDRESS" "file:${TTY_DEV},raw,echo=0"
fi
