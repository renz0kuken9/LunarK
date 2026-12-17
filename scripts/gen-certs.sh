#!/usr/bin/env bash
# Generate a private CA, TLS server cert/key, and TLS client cert/key for
# socat's OPENSSL / OPENSSL-LISTEN addresses.
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CERT_DIR="${1:-$SCRIPT_DIR/../certs}"
SERVER_HOST="${2:-127.0.0.1}"
CLIENT_NAME="${3:-socat-client}"
CERT_DAYS="${CERT_DAYS:-825}"
CA_DAYS="${CA_DAYS:-3650}"
CA_CN="${CA_CN:-socat-enc local CA}"
OPENSSL_BIN="${OPENSSL_BIN:-openssl}"

usage() {
  cat <<'EOF'
Usage: gen-certs.sh [CERT_DIR] [SERVER_HOST] [CLIENT_NAME]

  CERT_DIR      Output directory (default: ../certs next to this script)
  SERVER_HOST   Hostname or IPv4 address the client will connect to;
                placed in the server cert CN and SAN (default: 127.0.0.1)
  CLIENT_NAME   Common name placed in the client cert (default: socat-client)

Environment overrides: CERT_DAYS (825), CA_DAYS (3650), CA_CN, OPENSSL_BIN.
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi
if [[ -z "${1:-${SCRIPT_DIR}/../certs}" ]]; then
  echo "ERROR: CERT_DIR must not be empty" >&2
  exit 2
fi

if ! command -v "$OPENSSL_BIN" >/dev/null 2>&1; then
  echo "ERROR: openssl not found (set OPENSSL_BIN)" >&2
  exit 127
fi

if [[ ! "$SERVER_HOST" =~ ^[A-Za-z0-9._:-]+$ ]]; then
  echo "ERROR: SERVER_HOST must be a hostname or IP address without spaces or shell metacharacters" >&2
  exit 2
fi
if [[ ! "$CLIENT_NAME" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "ERROR: CLIENT_NAME must contain only letters, digits, dot, underscore, or hyphen" >&2
  exit 2
fi
if [[ -e "$CERT_DIR" && ! -d "$CERT_DIR" ]]; then
  echo "ERROR: $CERT_DIR exists and is not a directory" >&2
  exit 1
fi
if [[ -d "$CERT_DIR" && -n "$(ls -A -- "$CERT_DIR")" ]]; then
  echo "ERROR: $CERT_DIR is not empty; remove it or choose a new directory" >&2
  exit 1
fi
if ! [[ "$CERT_DAYS" =~ ^[0-9]+$ && "$CA_DAYS" =~ ^[0-9]+$ ]]; then
  echo "ERROR: CERT_DAYS and CA_DAYS must be integers" >&2
  exit 2
fi

mkdir -p -- "$CERT_DIR"

CA_KEY="$CERT_DIR/ca.key"
CA_CERT="$CERT_DIR/ca.crt"
SERVER_KEY="$CERT_DIR/server.key"
SERVER_CSR="$CERT_DIR/server.csr"
SERVER_CERT="$CERT_DIR/server.crt"
SERVER_EXT="$CERT_DIR/server.ext"
CLIENT_KEY="$CERT_DIR/client.key"
CLIENT_CSR="$CERT_DIR/client.csr"
CLIENT_CERT="$CERT_DIR/client.crt"
CLIENT_EXT="$CERT_DIR/client.ext"

cleanup_temps() {
  rm -f -- "$SERVER_CSR" "$SERVER_EXT" "$CLIENT_CSR" "$CLIENT_EXT"
}
trap cleanup_temps EXIT

# RFC 1123 / RFC 3696-ish host detection: treat dotted-quad IPv4 as an IP SAN;
# everything else is a DNS SAN.
if [[ "$SERVER_HOST" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  SAN="IP:$SERVER_HOST"
else
  SAN="DNS:$SERVER_HOST"
fi

"$OPENSSL_BIN" req -x509 -newkey rsa:3072 -nodes \
  -keyout "$CA_KEY" -out "$CA_CERT" \
  -days "$CA_DAYS" -sha256 -subj "/CN=$CA_CN" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1

"$OPENSSL_BIN" req -new -newkey rsa:3072 -nodes \
  -keyout "$SERVER_KEY" -out "$SERVER_CSR" \
  -subj "/CN=$SERVER_HOST" >/dev/null 2>&1

cat >"$SERVER_EXT" <<EOF
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = $SAN
EOF

"$OPENSSL_BIN" x509 -req -in "$SERVER_CSR" \
  -CA "$CA_CERT" -CAkey "$CA_KEY" \
  -set_serial "0x$("$OPENSSL_BIN" rand -hex 16)" \
  -days "$CERT_DAYS" -sha256 -extfile "$SERVER_EXT" \
  -out "$SERVER_CERT" >/dev/null 2>&1

"$OPENSSL_BIN" req -new -newkey rsa:3072 -nodes \
  -keyout "$CLIENT_KEY" -out "$CLIENT_CSR" \
  -subj "/CN=$CLIENT_NAME" >/dev/null 2>&1

cat >"$CLIENT_EXT" <<EOF
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
EOF

"$OPENSSL_BIN" x509 -req -in "$CLIENT_CSR" \
  -CA "$CA_CERT" -CAkey "$CA_KEY" \
  -set_serial "0x$("$OPENSSL_BIN" rand -hex 16)" \
  -days "$CERT_DAYS" -sha256 -extfile "$CLIENT_EXT" \
  -out "$CLIENT_CERT" >/dev/null 2>&1

"$OPENSSL_BIN" verify -CAfile "$CA_CERT" "$SERVER_CERT" >/dev/null
"$OPENSSL_BIN" verify -CAfile "$CA_CERT" "$CLIENT_CERT" >/dev/null

chmod 700 "$CERT_DIR"
chmod 600 "$CA_KEY" "$SERVER_KEY" "$CLIENT_KEY"
chmod 644 "$CA_CERT" "$SERVER_CERT" "$CLIENT_CERT"

echo "Generated TLS material in $CERT_DIR"
echo "  server identity: $SERVER_HOST ($SAN)"
echo "  client common name: $CLIENT_NAME"
echo "  CA private key: $CA_KEY (keep private; remove it after issuing certs if not needed)"
