#!/usr/bin/env bash
set -euo pipefail

# Generate a local X.509 v3 root CA, Hub server cert, and node client cert for dev and tests.
# Do not use generated keys outside local development.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${1:-${ROOT_DIR}/.dev-certs}"
NODE_ID="${2:-node-01}"

if [[ ! "${NODE_ID}" =~ ^[a-zA-Z0-9._-]{1,128}$ ]]; then
  echo "[-] Invalid NODE_ID '${NODE_ID}'." >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
chmod 700 "${OUT_DIR}"

# rustls/webpki requires explicit X.509 v3 CA basicConstraints and keyCertSign extensions.
cat > "${OUT_DIR}/ca.cnf" <<'EOF'
[req]
distinguished_name = req_dn
x509_extensions = v3_ca
prompt = no

[req_dn]
O = Honjo Dev
CN = Honjo Dev Root CA

[v3_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
EOF

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out "${OUT_DIR}/ca.key" >/dev/null 2>&1
openssl req -x509 -new -nodes \
  -key "${OUT_DIR}/ca.key" \
  -sha256 -days 365 \
  -config "${OUT_DIR}/ca.cnf" \
  -extensions v3_ca \
  -out "${OUT_DIR}/ca.crt"

cat > "${OUT_DIR}/hub.ext" <<'EOF'
authorityKeyIdentifier = keyid,issuer
subjectKeyIdentifier = hash
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,DNS:hub.honjo.local,IP:127.0.0.1
EOF

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${OUT_DIR}/hub.key" >/dev/null 2>&1
openssl req -new \
  -key "${OUT_DIR}/hub.key" \
  -subj "/O=Honjo Dev/CN=localhost" \
  -out "${OUT_DIR}/hub.csr"
openssl x509 -req \
  -in "${OUT_DIR}/hub.csr" \
  -CA "${OUT_DIR}/ca.crt" \
  -CAkey "${OUT_DIR}/ca.key" \
  -CAcreateserial \
  -out "${OUT_DIR}/hub.crt" \
  -days 90 -sha256 \
  -extfile "${OUT_DIR}/hub.ext" >/dev/null 2>&1

# Hub extracts node_id from the client certificate CN and DNS SAN.
cat > "${OUT_DIR}/${NODE_ID}.ext" <<EOF
authorityKeyIdentifier = keyid,issuer
subjectKeyIdentifier = hash
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
subjectAltName = DNS:${NODE_ID}
EOF

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${OUT_DIR}/${NODE_ID}.key" >/dev/null 2>&1
openssl req -new \
  -key "${OUT_DIR}/${NODE_ID}.key" \
  -subj "/O=Honjo Dev Nodes/CN=${NODE_ID}" \
  -out "${OUT_DIR}/${NODE_ID}.csr"
openssl x509 -req \
  -in "${OUT_DIR}/${NODE_ID}.csr" \
  -CA "${OUT_DIR}/ca.crt" \
  -CAkey "${OUT_DIR}/ca.key" \
  -CAcreateserial \
  -out "${OUT_DIR}/${NODE_ID}.crt" \
  -days 90 -sha256 \
  -extfile "${OUT_DIR}/${NODE_ID}.ext" >/dev/null 2>&1

# rustls Identity::from_pem expects the client cert and PKCS#8 key in one PEM file.
cat "${OUT_DIR}/${NODE_ID}.crt" "${OUT_DIR}/${NODE_ID}.key" > "${OUT_DIR}/${NODE_ID}.bundle.pem"

rm -f "${OUT_DIR}"/*.csr "${OUT_DIR}"/*.ext "${OUT_DIR}"/*.cnf "${OUT_DIR}/ca.srl"
chmod 600 "${OUT_DIR}"/*.key "${OUT_DIR}"/*.bundle.pem
chmod 644 "${OUT_DIR}"/*.crt

echo "[+] Generated dev mTLS certificates in ${OUT_DIR}:"
echo "    - CA:     ${OUT_DIR}/ca.crt"
echo "    - Hub:    ${OUT_DIR}/hub.crt, ${OUT_DIR}/hub.key"
echo "    - Agent:  ${OUT_DIR}/${NODE_ID}.crt, ${OUT_DIR}/${NODE_ID}.key, ${OUT_DIR}/${NODE_ID}.bundle.pem (CN=${NODE_ID}, SAN=DNS:${NODE_ID})"
