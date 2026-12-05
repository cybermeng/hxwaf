#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERT_DIR="${SCRIPT_DIR}/certs"

mkdir -p "${CERT_DIR}"

if [[ -f "${CERT_DIR}/server.crt" && -f "${CERT_DIR}/server.key" ]]; then
  echo "TLS certificates already exist in ${CERT_DIR}"
  exit 0
fi

cat > "${CERT_DIR}/openssl.cnf" <<'EOF'
[req]
distinguished_name = req_distinguished_name
x509_extensions = v3_req
prompt = no

[req_distinguished_name]
CN = api.example.com

[v3_req]
subjectAltName = @alt_names
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth

[alt_names]
DNS.1 = api.example.com
DNS.2 = www.example.com
DNS.3 = strict.example.com
DNS.4 = cloaked.example.com
DNS.5 = localhost
IP.1 = 127.0.0.1
EOF

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout "${CERT_DIR}/server.key" \
  -out "${CERT_DIR}/server.crt" \
  -days 30 -nodes \
  -config "${CERT_DIR}/openssl.cnf" 2>/dev/null

rm -f "${CERT_DIR}/openssl.cnf"
echo "Generated ECDSA P-256 dev cert in ${CERT_DIR}"
