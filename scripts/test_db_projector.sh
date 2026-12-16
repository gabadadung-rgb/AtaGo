#!/usr/bin/env bash
# Uji integrasi DB E2E `atago-projector` pada klaster PostgreSQL 18 sementara terisolasi.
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
        if [[ -x "$candidate/initdb" && -x "$candidate/pg_ctl" \
           && -x "$candidate/postgres" && -x "$candidate/psql" \
           && -x "$candidate/pg_config" ]]; then
            PG_BIN="$candidate"
        fi
    done < <(printf '%s\n' /usr/lib/postgresql/*/bin | sort -V)
fi

if [[ -z "$PG_BIN" ]]; then
    echo "ABORT: PostgreSQL binaries were not found" >&2
    exit 1
fi

PG_VERSION="$("$PG_BIN/pg_config" --version)"
if [[ ! "$PG_VERSION" =~ ^PostgreSQL[[:space:]]+([0-9]+)([.]|[[:space:]]|$) ]] || (( BASH_REMATCH[1] < 18 )); then
    echo "ABORT: PostgreSQL 18+ is required (found $PG_VERSION)" >&2
    exit 1
fi

mapfile -t MIGRATIONS < <(
    find "${MIG_DIR:-db/migrations}" -maxdepth 1 -type f -name '*.sql' -print | sort -V
)
if [[ "${#MIGRATIONS[@]}" -eq 0 ]]; then
    echo "ABORT: no SQL migrations found" >&2
    exit 1
fi

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/atago-projector-db.XXXXXX")"
DATA_DIR="$TMP_ROOT/data"
SOCKET_DIR="$TMP_ROOT/s"
LOG_FILE="$TMP_ROOT/postgres.log"
DB_NAME="atago_projector_test"
PORT="$(shuf -i 20000-45000 -n 1)"

mkdir -m 700 "$SOCKET_DIR"

cleanup() {
    local status=$?
    trap - EXIT
    if [[ -d "$DATA_DIR" ]]; then
        "$PG_BIN/pg_ctl" -D "$DATA_DIR" -m fast -w stop >/dev/null 2>&1 || true
    fi
    if [[ "$status" -ne 0 && -f "$LOG_FILE" ]]; then
        printf '\n=== TEMPORARY POSTGRESQL LOG (LAST 100 LINES) ===\n' >&2
        tail -n 100 "$LOG_FILE" >&2 || true
    fi
    rm -rf -- "$TMP_ROOT"
    exit "$status"
}
trap cleanup EXIT

"$PG_BIN/initdb" \
    -D "$DATA_DIR" \
    --username="$OS_USER" \
    --no-locale \
    --encoding=UTF8 \
    --auth-local=trust \
    --auth-host=reject \
    --no-instructions >/dev/null

"$PG_BIN/pg_ctl" \
    -D "$DATA_DIR" \
    -l "$LOG_FILE" \
    -o "-F -p $PORT -k $SOCKET_DIR -c listen_addresses='' -c unix_socket_permissions=0700" \
    -w start >/dev/null

export PGHOST="$SOCKET_DIR"
export PGPORT="$PORT"
export PGUSER="$OS_USER"
export PGDATABASE="postgres"
export ATAGO_TEST_DATABASE_URL="host=$SOCKET_DIR port=$PORT user=$OS_USER dbname=$DB_NAME"

"$PG_BIN/psql" -X -v ON_ERROR_STOP=1 -d postgres -f "$ROOT_DIR/db/bootstrap_roles.sql" >/dev/null
"$PG_BIN/psql" -X -v ON_ERROR_STOP=1 -d postgres -c "CREATE DATABASE $DB_NAME OWNER atago_migrator" >/dev/null

for migration in "${MIGRATIONS[@]}"; do
    "$PG_BIN/psql" -X -v ON_ERROR_STOP=1 -d "$DB_NAME" -f "$ROOT_DIR/$migration" >/dev/null
done

export PGDATABASE="$DB_NAME"

cargo test -p atago-projector --test db_projector -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_master_data -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_stock_balances -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_stock_cost_fefo -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_bom -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_stock_assembly -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_serial_numbers -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_checkpoint_v4 -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_shift_treasury -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_checkpoint_v5 -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_sale_stock -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_sales_return -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_ar_credit_gamma -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_ar_credit_delta -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_ar_credit_epsilon -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_container -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_daily_rollups -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_checkpoint_v6 -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_digital_payment -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_owner_report_projections -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_tender_saga_takeover -- --ignored --nocapture --test-threads=1
cargo test -p atago-projector --test db_ppob -- --ignored --nocapture --test-threads=1

printf '\n=== PROJECTOR DATABASE E2E TEST PASSED ===\n'
