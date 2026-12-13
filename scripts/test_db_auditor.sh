#!/usr/bin/env bash
# Uji integrasi DB E2E `atago-auditor` & WORM S3 anchor pada klaster PostgreSQL 18 sementara terisolasi (ADR-0130).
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

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/atago-auditor-db.XXXXXX")"
DATA_DIR="$TMP_ROOT/data"
SOCKET_DIR="$TMP_ROOT/s"
LOG_FILE="$TMP_ROOT/postgres.log"
DB_NAME="atago_auditor_test"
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

"$PG_BIN/psql" -X -v ON_ERROR_STOP=1 <<'SQL'
DO $$
DECLARE
    v_tbl text;
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_roles
        WHERE rolname = 'atago_auditor'
          AND NOT rolsuper
          AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'atago_auditor has unsafe role attributes';
    END IF;

    FOREACH v_tbl IN ARRAY ARRAY[
        'atago.append_only_ledger',
        'atago.sync_inbox',
        'atago.ledger_entries',
        'atago.server_seal_keys',
        'atago.tenant_chain_heads',
        'atago.tenant_devices',
        'atago.actors',
        'atago.actor_webauthn_credentials',
        'atago.webauthn_assertion_witnesses',
        'atago.pending_causal_events',
        'atago.quarantined_deltas',
        'atago.quarantine_expirations',
        'atago.pending_causal_expirations',
        'atago.quarantine_resolutions',
        'atago.projection_epoch_checkpoints',
        'atago.projection_epoch_checkpoint_items',
        'atago.projection_epoch_checkpoint_sales',
        'atago.projection_epoch_checkpoint_catalog',
        'atago.projection_epoch_checkpoint_costs',
        'atago.projection_epoch_checkpoint_journals',
        'atago.lane_b_quarantine_dismiss_requests',
        'atago.lane_b_quarantine_dismiss_items',
        'atago.daily_account_rollups',
        'atago.projection_epoch_checkpoint_v6_rows',
        'atago.sale_stock_allocations',
        'atago.sales_return_lines',
        'atago.customer_advance_movements',
        'atago.supplier_ap_settlements',
        'atago.ar_settlements',
        'atago.ar_settlement_allocations',
        'atago.container_movements'
    ] LOOP
        IF NOT has_table_privilege('atago_auditor', v_tbl, 'SELECT') THEN
            RAISE EXCEPTION 'atago_auditor lacks SELECT on %', v_tbl;
        END IF;
        IF has_table_privilege('atago_auditor', v_tbl, 'INSERT')
           OR has_table_privilege('atago_auditor', v_tbl, 'UPDATE')
           OR has_table_privilege('atago_auditor', v_tbl, 'DELETE') THEN
            RAISE EXCEPTION 'atago_auditor has forbidden write privilege on %', v_tbl;
        END IF;
    END LOOP;
END
$$;
SELECT 'PASS: atago_auditor read-only privileges & RLS role assertions' AS preflight_result;
SQL

cargo test -p atago-auditor --test fase10a_verifier --locked
cargo test -p atago-auditor --test checkpoint_v6_pure --locked
cargo test -p atago-auditor --test db_auditor --locked -- --ignored --nocapture --test-threads=1
cargo test -p atago-auditor --test db_checkpoint_v6_auditor --locked -- --ignored --nocapture --test-threads=1

printf '\n=== AUDITOR DATABASE E2E TEST PASSED ===\n'
