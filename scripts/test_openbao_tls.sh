#!/usr/bin/env bash
# OpenBao https:// integration test (Step 6G-5b-2, ADR-0103 item 4).
# Isolated temporary OpenBao server with TLS on 127.0.0.1; never uses a real server.
set -Eeuo pipefail
export LC_ALL=C
umask 077

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ "$(id -u)" -eq 0 ]]; then
    echo "ABORT: this test must not run as root" >&2
    exit 1
fi
command -v bao >/dev/null || { echo "ABORT: bao (OpenBao) is required" >&2; exit 1; }
command -v openssl >/dev/null || { echo "ABORT: openssl is required" >&2; exit 1; }

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/atago-bao-tls.XXXXXX")"
BAO_PID=""
cleanup() {
    local status=$?
    trap - EXIT
    if [[ -n "$BAO_PID" ]]; then
        kill "$BAO_PID" 2>/dev/null || true
        wait "$BAO_PID" 2>/dev/null || true
    fi
    if [[ "$status" -ne 0 && -f "$TMP_ROOT/bao.log" ]]; then
        printf '\n=== TEMPORARY OPENBAO LOG (LAST 60 LINES) ===\n' >&2
        tail -n 60 "$TMP_ROOT/bao.log" >&2 || true
    fi
    rm -rf -- "$TMP_ROOT"
    exit "$status"
}
trap cleanup EXIT

CERT_DIR="$TMP_ROOT/certs"
mkdir -m 700 "$CERT_DIR"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$CERT_DIR/ca.key" -out "$CERT_DIR/ca.pem" \
    -subj "/CN=atago-test-ca" -days 2 >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$CERT_DIR/ca_wrong.key" -out "$CERT_DIR/ca_wrong.pem" \
    -subj "/CN=atago-wrong-ca" -days 2 >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "$CERT_DIR/server.key" -out "$CERT_DIR/server.csr" \
    -subj "/CN=localhost" >/dev/null 2>&1
printf 'subjectAltName=DNS:localhost\n' > "$CERT_DIR/server.ext"
openssl x509 -req -in "$CERT_DIR/server.csr" -CA "$CERT_DIR/ca.pem" -CAkey "$CERT_DIR/ca.key" \
    -CAcreateserial -out "$CERT_DIR/server.pem" -days 2 -extfile "$CERT_DIR/server.ext" >/dev/null 2>&1

PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
AUDIT_FILE="$TMP_ROOT/audit.log"
cat > "$TMP_ROOT/bao.hcl" <<HCL_EOF
disable_mlock = true
storage "inmem" {}
listener "tcp" {
  address = "127.0.0.1:${PORT}"
  tls_cert_file = "$CERT_DIR/server.pem"
  tls_key_file = "$CERT_DIR/server.key"
}
api_addr = "https://localhost:${PORT}"
audit "file" "local_audit" {
  options {
    file_path = "$AUDIT_FILE"
  }
}
HCL_EOF

bao server -config="$TMP_ROOT/bao.hcl" >"$TMP_ROOT/bao.log" 2>&1 &
BAO_PID=$!

export BAO_ADDR="https://localhost:${PORT}"
export BAO_CACERT="$CERT_DIR/ca.pem"
CODE=1
for _ in $(seq 1 50); do
    set +e; bao status >/dev/null 2>&1; CODE=$?; set -e
    if [[ "$CODE" -ne 1 ]]; then break; fi
    sleep 0.2
done
[[ "$CODE" -eq 2 ]] || { echo "ABORT: OpenBao did not start sealed" >&2; exit 1; }

bao operator init -key-shares=1 -key-threshold=1 -format=json > "$TMP_ROOT/init.json"
UNSEAL_KEY="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["unseal_keys_b64"][0])' "$TMP_ROOT/init.json")"
ROOT_TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["root_token"])' "$TMP_ROOT/init.json")"
bao operator unseal "$UNSEAL_KEY" >/dev/null
TOKEN_FILE="$TMP_ROOT/bao.token"
printf '%s\n' "$ROOT_TOKEN" > "$TOKEN_FILE"
chmod 600 "$TOKEN_FILE"
export BAO_TOKEN="$ROOT_TOKEN"
bao status >/dev/null
bao secrets enable transit >/dev/null
bao write -f transit/keys/seal-prod-v1 type=ed25519 >/dev/null

export ATAGO_TLS_OB_URL_NAME="https://localhost:${PORT}"
export ATAGO_TLS_OB_URL_IP="https://127.0.0.1:${PORT}"
export ATAGO_TLS_OB_CA_GOOD="$CERT_DIR/ca.pem"
export ATAGO_TLS_OB_CA_WRONG="$CERT_DIR/ca_wrong.pem"
export ATAGO_TLS_OB_TOKEN_FILE="$TOKEN_FILE"

sign_lines() {
    if [[ -f "$AUDIT_FILE" ]]; then
        grep -c 'transit/sign' "$AUDIT_FILE" || true
    else
        echo 0
    fi
}

run_one() { # run_one <test name>
    cargo test -p atago-admit --test openbao_tls_live --locked -- --ignored --nocapture --exact "$1"
}

# Phase 1: valid certificate chain.
BEFORE_VALID="$(sign_lines)"
run_one a_valid_certificate_and_matching_name_is_accepted
AFTER_VALID="$(sign_lines)"
if [[ "$AFTER_VALID" -le "$BEFORE_VALID" ]]; then
    echo "ABORT: the accepted request did not reach the audit log ($BEFORE_VALID -> $AFTER_VALID)" >&2
    exit 1
fi

run_one a_wrong_ca_is_refused
run_one an_address_not_in_the_certificate_is_refused
AFTER_REFUSED="$(sign_lines)"
if [[ "$AFTER_REFUSED" -ne "$AFTER_VALID" ]]; then
    echo "FAIL: a refused certificate still reached OpenBao ($AFTER_VALID -> $AFTER_REFUSED)" >&2
    exit 1
fi

# Phase 2: swap in a certificate that is already expired (same key, same CA), then reload.
openssl x509 -req -in "$CERT_DIR/server.csr" -CA "$CERT_DIR/ca.pem" -CAkey "$CERT_DIR/ca.key" \
    -CAcreateserial -out "$CERT_DIR/server_expired.pem" -days 0 -extfile "$CERT_DIR/server.ext" >/dev/null 2>&1
if openssl verify -CAfile "$CERT_DIR/ca.pem" "$CERT_DIR/server_expired.pem" >/dev/null 2>&1; then
    echo "ABORT: the expired certificate was not expired" >&2
    exit 1
fi
cp "$CERT_DIR/server_expired.pem" "$CERT_DIR/server.pem"
kill -HUP "$BAO_PID"
SERVING_EXPIRED=0
for _ in $(seq 1 100); do
    if openssl s_client -connect "127.0.0.1:${PORT}" -servername localhost \
        -CAfile "$CERT_DIR/ca.pem" </dev/null 2>&1 | grep -q 'certificate has expired'; then
        SERVING_EXPIRED=1
        break
    fi
    sleep 0.1
done
if [[ "$SERVING_EXPIRED" -ne 1 ]]; then
    echo "ABORT: OpenBao did not start serving the expired certificate after reload" >&2
    exit 1
fi

run_one an_expired_server_certificate_is_refused
AFTER_EXPIRED="$(sign_lines)"
if [[ "$AFTER_EXPIRED" -ne "$AFTER_VALID" ]]; then
    echo "FAIL: an expired certificate still reached OpenBao ($AFTER_VALID -> $AFTER_EXPIRED)" >&2
    exit 1
fi

echo "OPENBAO TLS TEST PASSED"
