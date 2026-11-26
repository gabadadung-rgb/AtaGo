#!/usr/bin/env bash
set -euo pipefail

# Live verification harness for OpenBaoSealSigner (Step 6G-5a, ADR-0098, ADR-0102).
# Starts a temporary OpenBao instance with declarative HCL audit logging and runs
# `openbao_live` WITHOUT `insecure-test-seal-key`.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if ! command -v bao >/dev/null 2>&1; then
  echo "GALAT: biner 'bao' (OpenBao) tidak ditemukan di PATH." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
BAO_PID=""
cleanup() {
  if [ -n "$BAO_PID" ]; then
    kill "$BAO_PID" 2>/dev/null || true
    wait "$BAO_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
export VAULT_ADDR="http://127.0.0.1:${PORT}"
export VAULT_TOKEN="atago-live-seal-token"

TOKEN_FILE="$TMP_DIR/bao.token"
printf '%s\n' "$VAULT_TOKEN" > "$TOKEN_FILE"
chmod 600 "$TOKEN_FILE"

AUDIT_FILE="$TMP_DIR/audit.log"
printf 'audit "file" "local_audit" {\n  description = "Audit log operasi segel AtaGO (ADR-0098 / ADR-0102)"\n  options {\n    file_path = "%s"\n  }\n}\n' "$AUDIT_FILE" > "$TMP_DIR/bao.hcl"

bao server \
  -dev \
  -dev-root-token-id="$VAULT_TOKEN" \
  -dev-listen-address="127.0.0.1:${PORT}" \
  -config="$TMP_DIR/bao.hcl" \
  >"$TMP_DIR/bao.log" 2>&1 &
BAO_PID=$!

for _ in $(seq 1 40); do
  if bao status >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

bao status >/dev/null
bao secrets enable transit >/dev/null
bao write -f transit/keys/seal-prod-v1 type=ed25519 >/dev/null

PUBKEY_B64="$(bao read -format=json transit/keys/seal-prod-v1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["keys"]["1"]["public_key"])')"

export ATAGO_TEST_OPENBAO_URL="$VAULT_ADDR"
export ATAGO_TEST_OPENBAO_TOKEN_FILE="$TOKEN_FILE"
export ATAGO_TEST_OPENBAO_KEY_ID="seal-prod-v1"
export ATAGO_TEST_OPENBAO_PUBKEY_B64="$PUBKEY_B64"

cargo test -p atago-admit --test openbao_live --locked -- --ignored --nocapture

grep -q "transit/sign/seal-prod-v1" "$AUDIT_FILE"
echo "OK: OpenBaoSealSigner produksi terverifikasi langsung (Ed25519 64-byte + audit log deklaratif)."
