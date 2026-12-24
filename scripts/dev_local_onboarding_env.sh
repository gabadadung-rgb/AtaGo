#!/usr/bin/env bash
# Generate a local dev TLS certificate (with SAN for LAN IP) + 2 real SHA-256
# SPKI pins (primary + backup) inside /tmp/atago-dev-tls, and write
# atago.serverUrl / atago.spkiPins / atago.caPemBase64 into apps/android/local.properties.
#
# Never commits certificates, private keys, passwords, or local.properties into git.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ATAGO_DEV_TLS_DIR:-/tmp/atago-dev-tls}"
PORT="${ATAGO_DEV_PORT:-8443}"
LOCAL_PROPS="${REPO_ROOT}/apps/android/local.properties"

LAN_IP="${1:-}"
if [[ -z "${LAN_IP}" ]]; then
  LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
fi
if [[ -z "${LAN_IP}" ]]; then
  LAN_IP="127.0.0.1"
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "error: openssl is required" >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
chmod 700 "${OUT_DIR}"

CERT_PRIMARY="${OUT_DIR}/server-primary.crt.pem"
KEY_PRIMARY="${OUT_DIR}/server-primary.key.pem"
KEY_BACKUP="${OUT_DIR}/server-backup.key.pem"
EXT_FILE="${OUT_DIR}/server-san.ext"

cat > "${EXT_FILE}" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:${LAN_IP},IP:127.0.0.1,DNS:localhost
EOF

openssl ecparam -name prime256v1 -genkey -noout -out "${KEY_PRIMARY}"
chmod 600 "${KEY_PRIMARY}"
openssl req -new -x509 -sha256 -days 30 \
  -key "${KEY_PRIMARY}" \
  -subj "/CN=atago-dev-${LAN_IP}" \
  -out "${CERT_PRIMARY}" \
  -addext "basicConstraints=CA:FALSE" \
  -addext "keyUsage=digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "subjectAltName=IP:${LAN_IP},IP:127.0.0.1,DNS:localhost" >/dev/null 2>&1

openssl ecparam -name prime256v1 -genkey -noout -out "${KEY_BACKUP}"
chmod 600 "${KEY_BACKUP}"

PIN_PRIMARY="$(openssl pkey -in "${KEY_PRIMARY}" -pubout -outform DER 2>/dev/null | openssl dgst -sha256 -binary | openssl base64 -A)"
PIN_BACKUP="$(openssl pkey -in "${KEY_BACKUP}" -pubout -outform DER 2>/dev/null | openssl dgst -sha256 -binary | openssl base64 -A)"
CA_PEM_BASE64="$(openssl base64 -A -in "${CERT_PRIMARY}")"

SERVER_URL="https://${LAN_IP}:${PORT}"
SPKI_PINS="${PIN_PRIMARY},${PIN_BACKUP}"

API_DB_PASS_FILE="${OUT_DIR}/atago_api_user.password"
AUTH_DB_PASS_FILE="${OUT_DIR}/atago_auth_user.password"

# Update apps/android/local.properties preserving existing keys (e.g. sdk.dir).
mkdir -p "$(dirname "${LOCAL_PROPS}")"
TMP_PROPS="${LOCAL_PROPS}.tmp.$$"
if [[ -f "${LOCAL_PROPS}" ]]; then
  grep -vE '^(atago\.serverUrl|atago\.spkiPins|atago\.caPemBase64)=' "${LOCAL_PROPS}" > "${TMP_PROPS}" || true
else
  : > "${TMP_PROPS}"
fi
{
  echo "atago.serverUrl=${SERVER_URL}"
  echo "atago.spkiPins=${SPKI_PINS}"
  echo "atago.caPemBase64=${CA_PEM_BASE64}"
} >> "${TMP_PROPS}"
mv "${TMP_PROPS}" "${LOCAL_PROPS}"

cat <<EOF
Dev TLS + SPKI provisioning ready (outside git):
  Output dir : ${OUT_DIR}
  Server URL : ${SERVER_URL}
  Primary pin: ${PIN_PRIMARY}
  Backup pin : ${PIN_BACKUP}
  CA PEM b64 : embedded in ${LOCAL_PROPS} (redacted)
  Updated    : ${LOCAL_PROPS}

Next steps:
  1. Create local PostgreSQL database 'atago_dev' and apply all migrations (0001..0057) as atago_migrator:
     sudo -u postgres psql -v ON_ERROR_STOP=1 -d postgres -f db/bootstrap_roles.sql
     sudo -u postgres psql -v ON_ERROR_STOP=1 -d postgres -c "CREATE DATABASE atago_dev OWNER atago_migrator;"
     for mig in \$(find db/migrations -maxdepth 1 -type f -name '*.sql' | sort -V); do
       sudo -u postgres psql -v ON_ERROR_STOP=1 -d atago_dev -f "\${mig}"
     done

     # Note: ensure your local password files exist outside git with mode 0600:
     #   printf '%s' '<password_api>' > ${API_DB_PASS_FILE} && chmod 600 ${API_DB_PASS_FILE}
     #   printf '%s' '<password_auth>' > ${AUTH_DB_PASS_FILE} && chmod 600 ${AUTH_DB_PASS_FILE}

  2. Start local atago-server (loopback DB uses --db-ssl-mode disable; Jalur B requires --auth-db-user):
     cargo run -p atago-server -- \\
       --bind-host 0.0.0.0 \\
       --bind-port ${PORT} \\
       --tls-cert ${CERT_PRIMARY} \\
       --tls-key ${KEY_PRIMARY} \\
       --db-host 127.0.0.1 \\
       --db-port 5432 \\
       --db-name atago_dev \\
       --db-user atago_api_user \\
       --db-password-file ${API_DB_PASS_FILE} \\
       --db-ssl-mode disable \\
       --auth-db-user atago_auth_user \\
       --auth-db-password-file ${AUTH_DB_PASS_FILE}

  3. Rebuild & install Android debug APK so BuildConfig embeds the URL + pins + CA PEM:
     ANDROID_HOME=/home/galang/Android/Sdk apps/android/gradlew -p apps/android :app:assembleDebug --no-daemon --console=plain
EOF
