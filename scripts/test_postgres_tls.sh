#!/usr/bin/env bash
# PostgreSQL verify-full integration test (Step 6G-5b-1, ADR-0103).
# Isolated temporary cluster with TLS on 127.0.0.1; never uses the system database.
set -Eeuo pipefail
export LC_ALL=C
umask 077

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ "$(id -u)" -eq 0 ]]; then
    echo "ABORT: this test must not run as root" >&2
    exit 1
fi
OS_USER="$(id -un)"

PG_BIN="${ATAGO_PG_BIN:-}"
if [[ -z "$PG_BIN" ]]; then
    while IFS= read -r candidate; do
        if [[ -x "$candidate/initdb" && -x "$candidate/pg_ctl" && -x "$candidate/postgres" ]]; then
            PG_BIN="$candidate"
        fi
    done < <(printf '%s\n' /usr/lib/postgresql/*/bin | sort -V)
fi
if [[ -z "$PG_BIN" ]]; then
    echo "ABORT: PostgreSQL binaries were not found" >&2
    exit 1
fi
command -v openssl >/dev/null || { echo "ABORT: openssl is required" >&2; exit 1; }

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/atago-pg-tls.XXXXXX")"
DATA_DIR="$TMP_ROOT/data"
SOCKET_DIR="$TMP_ROOT/s"
LOG_FILE="$TMP_ROOT/postgres.log"
PORT="$(shuf -i 20000-45000 -n 1)"
mkdir -m 700 "$SOCKET_DIR"

cleanup() {
    local status=$?
    trap - EXIT
    if [[ -d "$DATA_DIR" ]]; then
        "$PG_BIN/pg_ctl" -D "$DATA_DIR" -m fast -w stop >/dev/null 2>&1 || true
    fi
    if [[ "$status" -ne 0 && -f "$LOG_FILE" ]]; then
        printf '\n=== TEMPORARY POSTGRESQL LOG (LAST 60 LINES) ===\n' >&2
        tail -n 60 "$LOG_FILE" >&2 || true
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

"$PG_BIN/initdb" -D "$DATA_DIR" --username="$OS_USER" --no-locale --encoding=UTF8 \
    --auth-local=trust --auth-host=reject --no-instructions >/dev/null
printf 'local all all trust\nhostssl all all 127.0.0.1/32 trust\n' > "$DATA_DIR/pg_hba.conf"

"$PG_BIN/pg_ctl" -D "$DATA_DIR" -l "$LOG_FILE" \
    -o "-F -p $PORT -k $SOCKET_DIR -c listen_addresses=127.0.0.1 -c ssl=on -c ssl_cert_file=$CERT_DIR/server.pem -c ssl_key_file=$CERT_DIR/server.key -c unix_socket_permissions=0700" \
    -w start >/dev/null

export ATAGO_TLS_TEST_PORT="$PORT"
export ATAGO_TLS_TEST_USER="$OS_USER"
export ATAGO_TLS_TEST_CA_GOOD="$CERT_DIR/ca.pem"
export ATAGO_TLS_TEST_CA_WRONG="$CERT_DIR/ca_wrong.pem"

EXPIRED_TEST="an_expired_server_certificate_is_refused"

# Phase 1: valid server certificate (every case except the expiry case).
cargo test -p atago-admit --test db_tls --locked -- --ignored --nocapture --skip "$EXPIRED_TEST"

# Phase 2: swap in a certificate that is already expired (same key, same CA), then reload.
openssl x509 -req -in "$CERT_DIR/server.csr" -CA "$CERT_DIR/ca.pem" -CAkey "$CERT_DIR/ca.key" \
    -CAcreateserial -out "$CERT_DIR/server_expired.pem" -days 0 -extfile "$CERT_DIR/server.ext" >/dev/null 2>&1
if openssl verify -CAfile "$CERT_DIR/ca.pem" "$CERT_DIR/server_expired.pem" >/dev/null 2>&1; then
    echo "ABORT: the expired certificate was not expired" >&2
    exit 1
fi
cp "$CERT_DIR/server_expired.pem" "$CERT_DIR/server.pem"
SIGHUP_BEFORE="$(grep -c 'SIGHUP' "$LOG_FILE" || true)"
"$PG_BIN/pg_ctl" -D "$DATA_DIR" reload >/dev/null
RELOADED=0
for _ in $(seq 1 100); do
    if [[ "$(grep -c 'SIGHUP' "$LOG_FILE" || true)" -gt "$SIGHUP_BEFORE" ]]; then
        RELOADED=1
        break
    fi
    sleep 0.1
done
if [[ "$RELOADED" -ne 1 ]]; then
    echo "ABORT: PostgreSQL did not log the configuration reload" >&2
    exit 1
fi
sleep 1

cargo test -p atago-admit --test db_tls --locked -- --ignored --nocapture --exact "$EXPIRED_TEST"
echo "POSTGRES TLS TEST PASSED"
