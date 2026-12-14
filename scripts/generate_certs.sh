#!/usr/bin/env bash
set -euo pipefail

# SOVEREIGN-ID Local Sandbox PKI Generator (Linux / macOS / Git Bash)
# Simulasi PSrE Induk BSSN (LOCAL_PSRE_SIMULATION) & Local TSA (LOCAL_TSA_SIMULATION)
# Menghasilkan rantai sertifikat X.509 v3 ES256 (ECDSA P-256) kompatibel C2PA:
#   - certs/psre_root_ca.crt   & certs/psre_root_ca.key
#   - certs/trusted_camera.crt & certs/trusted_camera.key (+ trusted_camera_chain.pem)
#   - certs/ai_provider.crt    & certs/ai_provider.key    (+ ai_provider_chain.pem)
#   - certs/local_tsa.crt      & certs/local_tsa.key

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CERTS_DIR="${REPO_ROOT}/certs"

mkdir -p "${CERTS_DIR}"
cd "${CERTS_DIR}"

echo "[SOVEREIGN-ID] Generating LOCAL_PSRE_SIMULATION Root CA (ECDSA P-256)..."
openssl ecparam -name prime256v1 -genkey -noout -out psre_root_ca_ec.key
openssl pkcs8 -topk8 -nocrypt -in psre_root_ca_ec.key -out psre_root_ca.key
rm -f psre_root_ca_ec.key

cat > psre_root_ca.cnf <<'EOF'
[req]
default_bits = 256
prompt = no
default_md = sha256
distinguished_name = dn
x509_extensions = v3_ca

[dn]
C = ID
ST = DKI Jakarta
L = Jakarta
O = SOVEREIGN-ID LOCAL_PSRE_SIMULATION
OU = PSrE Induk BSSN Sandbox Root CA
CN = SOVEREIGN-ID PSrE Root CA [LOCAL_PSRE_SIMULATION]

[v3_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:TRUE, pathlen:1
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
EOF

openssl req -x509 -new -nodes -key psre_root_ca.key -sha256 -days 1825 \
  -config psre_root_ca.cnf -out psre_root_ca.crt

generate_leaf() {
  local NAME="$1"
  local OU="$2"
  local CN="$3"
  local EKU="$4"

  echo "[SOVEREIGN-ID] Generating leaf certificate: ${NAME}.crt (${CN})..."
  openssl ecparam -name prime256v1 -genkey -noout -out "${NAME}_ec.key"
  openssl pkcs8 -topk8 -nocrypt -in "${NAME}_ec.key" -out "${NAME}.key"
  rm -f "${NAME}_ec.key"

  cat > "${NAME}.cnf" <<EOF
[req]
prompt = no
default_md = sha256
distinguished_name = dn

[dn]
C = ID
ST = DKI Jakarta
L = Jakarta
O = SOVEREIGN-ID LOCAL_PSRE_SIMULATION
OU = ${OU}
CN = ${CN}

[v3_ext]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = ${EKU}
EOF

  openssl req -new -key "${NAME}.key" -config "${NAME}.cnf" -out "${NAME}.csr"
  openssl x509 -req -in "${NAME}.csr" -CA psre_root_ca.crt -CAkey psre_root_ca.key -CAcreateserial \
    -out "${NAME}.crt" -days 730 -sha256 -extfile "${NAME}.cnf" -extensions v3_ext

  cat "${NAME}.crt" psre_root_ca.crt > "${NAME}_chain.pem"
  rm -f "${NAME}.csr" "${NAME}.cnf"
}

# 1. Perangkat perekam organik tepercaya (C2PA membutuhkan emailProtection EKU)
generate_leaf "trusted_camera" "TrustedCaptureDevice" "Trusted Organic Camera 01 [LOCAL_PSRE_SIMULATION]" "emailProtection"

# 2. Penyedia sistem KA generatif
generate_leaf "ai_provider" "GenerativeAIProvider" "SovereignAI Provider v1.0 [LOCAL_PSRE_SIMULATION]" "emailProtection"

# 3. Simulasi Local RFC 3161 TSA
generate_leaf "local_tsa" "LocalTimestampAuthority" "Sovereign Local TSA [LOCAL_TSA_SIMULATION]" "critical,timeStamping"

rm -f psre_root_ca.cnf

echo "[SOVEREIGN-ID] Verifying X.509 certificate chains against psre_root_ca.crt..."
openssl verify -CAfile psre_root_ca.crt trusted_camera.crt ai_provider.crt local_tsa.crt

echo "[SOVEREIGN-ID] Certificates generated successfully in ${CERTS_DIR}"
ls -la "${CERTS_DIR}"
