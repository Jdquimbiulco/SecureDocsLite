#!/usr/bin/env bash
# Genera un certificado autofirmado X.509 con SAN para localhost y 127.0.0.1 en keys/.
# Uso: bash scripts/gen_cert.sh
# Requiere OpenSSL. El certificado es solo para el entorno académico local.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
KEYS_DIR="${KEYS_DIR:-${ROOT_DIR}/keys}"

CERT_FILE="${KEYS_DIR}/cert.pem"
KEY_FILE="${KEYS_DIR}/key.pem"

show_cert_info() {
  echo "[INFO] Certificado: ${CERT_FILE}"
  openssl x509 -in "${CERT_FILE}" -noout -subject -issuer -dates
  openssl x509 -in "${CERT_FILE}" -noout -fingerprint -sha256
  openssl x509 -in "${CERT_FILE}" -noout -ext subjectAltName || true
}

if ! command -v openssl >/dev/null 2>&1; then
  echo "[ERROR] openssl no está instalado o no se encuentra en PATH." >&2
  exit 1
fi

mkdir -p "${KEYS_DIR}"

if [[ -f "${CERT_FILE}" && -f "${KEY_FILE}" ]]; then
  echo "[SKIP] Certificado TLS ya existe: ${CERT_FILE}, ${KEY_FILE}"
  show_cert_info
  exit 0
fi

TMP_CFG="$(mktemp)"
trap 'rm -f "${TMP_CFG}"' EXIT

cat > "${TMP_CFG}" <<'EOF'
[req]
default_bits       = 2048
prompt             = no
default_md         = sha256
x509_extensions    = v3_req
distinguished_name = dn

[dn]
C  = EC
ST = Academic
L  = Local
O  = SecureDocs Lite
OU = Seguridad Informatica
CN = localhost

[v3_req]
subjectAltName = @alt_names
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash

[alt_names]
DNS.1 = localhost
IP.1  = 127.0.0.1
EOF

openssl req -x509 -nodes -days 365 -sha256 -newkey rsa:2048 \
  -keyout "${KEY_FILE}" \
  -out "${CERT_FILE}" \
  -config "${TMP_CFG}"

chmod 600 "${KEY_FILE}"
chmod 644 "${CERT_FILE}"

echo "[OK] Certificado TLS generado en: ${CERT_FILE}"
echo "[OK] Clave privada TLS generada en: ${KEY_FILE}"
show_cert_info
echo
echo "[INFO] Prueba rápida (con la app ejecutándose en https://127.0.0.1:5000):"
echo "       curl -k -I https://127.0.0.1:5000/"
