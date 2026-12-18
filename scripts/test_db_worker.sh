#!/usr/bin/env bash
# Explicit worker PostgreSQL integration test.
# D5/D7: isolated temporary PostgreSQL cluster; never uses the system database.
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

# Prefer an explicit binary directory; otherwise discover the highest installed version.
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

for binary in initdb pg_ctl postgres psql pg_config; do
    if [[ ! -x "$PG_BIN/$binary" ]]; then
        echo "ABORT: missing executable: $PG_BIN/$binary" >&2
        exit 1
    fi
done

PG_VERSION="$("$PG_BIN/pg_config" --version)"

if [[ ! "$PG_VERSION" =~ ^PostgreSQL[[:space:]]+([0-9]+)([.]|[[:space:]]|$) ]]; then
    echo "ABORT: cannot parse PostgreSQL version: $PG_VERSION" >&2
    exit 1
fi

PG_MAJOR="${BASH_REMATCH[1]}"

if (( PG_MAJOR < 18 )); then
    echo "ABORT: PostgreSQL 18+ is required (found $PG_VERSION)" >&2
    exit 1
fi

SHARE_DIR="$("$PG_BIN/pg_config" --sharedir)"
LIB_DIR="$("$PG_BIN/pg_config" --pkglibdir)"

EXT_CONTROL="$SHARE_DIR/extension/atago_ed25519.control"
EXT_SQL="$SHARE_DIR/extension/atago_ed25519--1.0.sql"
EXT_SO="$LIB_DIR/atago_ed25519.so"

for file in "$EXT_CONTROL" "$EXT_SQL" "$EXT_SO"; do
    if [[ ! -r "$file" ]]; then
        echo "ABORT: required extension file is missing: $file" >&2
        exit 1
    fi
done

cmp -s db/ext/atago_ed25519/atago_ed25519.control "$EXT_CONTROL" || {
    echo "ABORT: installed extension control differs from repository source" >&2
    exit 1
}
cmp -s db/ext/atago_ed25519/atago_ed25519--1.0.sql "$EXT_SQL" || {
    echo "ABORT: installed extension SQL differs from repository source" >&2
    exit 1
}

mapfile -t MIGRATIONS < <(
    find "${MIG_DIR:-db/migrations}" -maxdepth 1 -type f -name '*.sql' -print | sort -V
)

if [[ "${#MIGRATIONS[@]}" -eq 0 ]]; then
    echo "ABORT: no SQL migrations found" >&2
    exit 1
fi

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/atago-worker-db.XXXXXX")"
DATA_DIR="$TMP_ROOT/data"
SOCKET_DIR="$TMP_ROOT/s"
LOG_FILE="$TMP_ROOT/postgres.log"
DB_NAME="atago_worker_test"
PORT="$(shuf -i 20000-45000 -n 1)"

mkdir -m 700 "$SOCKET_DIR"

cleanup() {
    local status=$?
    trap - EXIT

    if [[ -d "$DATA_DIR" ]]; then
        "$PG_BIN/pg_ctl" -D "$DATA_DIR" -m fast -w stop \
            >/dev/null 2>&1 || true
    fi

    if [[ "$status" -ne 0 && -f "$LOG_FILE" ]]; then
        printf '\n=== TEMPORARY POSTGRESQL LOG (LAST 100 LINES) ===\n' >&2
        tail -n 100 "$LOG_FILE" >&2 || true
    fi

    rm -rf -- "$TMP_ROOT"
    exit "$status"
}
trap cleanup EXIT

printf '\n=== POSTGRESQL VERSION ===\n'
"$PG_BIN/postgres" --version

printf '\n=== INITIALIZE TEMPORARY CLUSTER ===\n'
"$PG_BIN/initdb" \
    -D "$DATA_DIR" \
    --username="$OS_USER" \
    --no-locale \
    --encoding=UTF8 \
    --auth-local=trust \
    --auth-host=reject \
    --no-instructions

printf '\n=== START TEMPORARY CLUSTER ===\n'
"$PG_BIN/pg_ctl" \
    -D "$DATA_DIR" \
    -l "$LOG_FILE" \
    -o "-F -p $PORT -k $SOCKET_DIR -c listen_addresses='' -c unix_socket_permissions=0700" \
    -w start

export PGHOST="$SOCKET_DIR"
export PGPORT="$PORT"
export PGUSER="$OS_USER"
export PGDATABASE="postgres"

# The Rust postgres client reads this libpq-style connection string.
export ATAGO_TEST_DATABASE_URL="host=$SOCKET_DIR port=$PORT user=$OS_USER dbname=$DB_NAME"

printf '\n=== BOOTSTRAP ROLES ===\n'
"$PG_BIN/psql" -X -v ON_ERROR_STOP=1 \
    -d postgres -f "$ROOT_DIR/db/bootstrap_roles.sql"

printf '\n=== CREATE TEMPORARY TEST DATABASE ===\n'
"$PG_BIN/psql" -X -v ON_ERROR_STOP=1 -d postgres \
    -c "CREATE DATABASE $DB_NAME OWNER atago_migrator"

printf '\n=== APPLY ALL MIGRATIONS ===\n'
for migration in "${MIGRATIONS[@]}"; do
    printf '\n--- %s ---\n' "$(basename "$migration")"
    "$PG_BIN/psql" -X -v ON_ERROR_STOP=1 \
        -d "$DB_NAME" -f "$(case "$migration" in /*) printf '%s' "$migration";; *) printf '%s' "$ROOT_DIR/$migration";; esac)"
done

export PGDATABASE="$DB_NAME"

printf '\n=== VERIFY EXTENSION, ROLE, RLS AND GRANTS ===\n'
"$PG_BIN/psql" -X -v ON_ERROR_STOP=1 <<'SQL'
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_extension
        WHERE extname = 'atago_ed25519'
          AND extnamespace = 'atago'::regnamespace
    ) THEN
        RAISE EXCEPTION 'atago_ed25519 is not installed in schema atago';
    END IF;

    IF NOT has_table_privilege(
        'atago_admit', 'atago.sync_inbox', 'SELECT'
    ) THEN
        RAISE EXCEPTION 'atago_admit lacks SELECT on sync_inbox';
    END IF;

    IF NOT has_column_privilege(
        'atago_admit', 'atago.sync_inbox', 'claimed_at', 'UPDATE'
    ) OR NOT has_column_privilege(
        'atago_admit', 'atago.sync_inbox', 'claimed_by', 'UPDATE'
    ) OR NOT has_column_privilege(
        'atago_admit', 'atago.sync_inbox', 'processed_at', 'UPDATE'
    ) THEN
        RAISE EXCEPTION 'atago_admit lacks an expected claim-column UPDATE grant';
    END IF;

    IF has_column_privilege(
        'atago_admit', 'atago.sync_inbox', 'payload', 'UPDATE'
    ) OR has_column_privilege(
        'atago_admit', 'atago.sync_inbox', 'tenant_id', 'UPDATE'
    ) OR has_column_privilege(
        'atago_admit', 'atago.sync_inbox', 'event_id', 'UPDATE'
    ) THEN
        RAISE EXCEPTION 'atago_admit has an unexpected UPDATE column privilege';
    END IF;

    IF NOT has_table_privilege(
        'atago_admit', 'atago.sync_inbox', 'SELECT'
    ) THEN
        RAISE EXCEPTION 'atago_admit cannot read sync_inbox';
    END IF;

    IF NOT has_function_privilege(
        'atago_admit', 'atago.current_tenant()', 'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'atago_admit cannot execute current_tenant';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'atago'
          AND c.relname = 'sync_inbox'
          AND c.relrowsecurity
          AND c.relforcerowsecurity
    ) THEN
        RAISE EXCEPTION 'sync_inbox RLS is not enabled and forced';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_roles
        WHERE rolname = 'atago_admit'
          AND NOT rolsuper
          AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'atago_admit has unsafe role attributes';
    END IF;
END
$$;

SELECT 'PASS: extension, worker grants, and RLS assertions' AS preflight_result;
SQL

printf '\n=== RUN EXPLICIT WORKER ROLE TEST ===\n'
# ATAGO_DB_TESTS (opsional, dipisah spasi) membatasi berkas uji, misalnya untuk mutasi
# (ADR-0089). Tanpa nilai, seluruh daftar berjalan dengan urutan yang sama seperti biasa.
DEFAULT_DB_TESTS="db_worker db_apply db_lookup db_material db_process db_pending_causal db_pending_sweep db_pending_alarm db_pending_cap_and_stale_horizon db_quarantine_release db_quarantine_collision_empty db_journal_policy db_binary db_server lane_b_enrollment lane_b_sessions lane_b_quarantine_release lane_b_vt_policy lane_b_vt_events fase10a_server db_roster db_owner_report db_owner_report_extra db_digital_payment_gateway db_ppob_server db_heavy_brain_ai"

run_db_test() {
    case "$1" in
        db_worker|db_apply|db_lookup|db_material)
            cargo test -p atago-admit --test "$1" -- --ignored --nocapture
            ;;
        db_process|db_pending_causal|db_pending_sweep|db_pending_alarm|db_pending_cap_and_stale_horizon|db_quarantine_release|db_quarantine_collision_empty|db_journal_policy|db_phase9c_rotation_and_multicert)
            cargo test -p atago-admit --test "$1" -- --ignored --nocapture --test-threads=1
            ;;
        db_binary)
            cargo test -p atago-admit --features insecure-test-seal-key --test db_binary -- --ignored --nocapture --test-threads=1
            ;;
        db_server)
            cargo test -p atago-server --test db_server -- --ignored --nocapture --test-threads=1
            ;;
        lane_b_enrollment|lane_b_sessions|lane_b_quarantine_release|lane_b_vt_policy|lane_b_vt_events|fase10a_server|db_roster|db_owner_report|db_owner_report_extra|db_digital_payment_gateway|db_ppob_server|db_heavy_brain_ai)
            cargo test -p atago-server --test "$1" --locked -- --ignored --nocapture --test-threads=1
            ;;
        *)
            echo "ABORT: berkas uji tidak dikenal di ATAGO_DB_TESTS: $1" >&2
            exit 1
            ;;
    esac
}

for db_test in ${ATAGO_DB_TESTS:-$DEFAULT_DB_TESTS}; do
    run_db_test "$db_test"
done

printf '\n=== WORKER DATABASE TEST PASSED ===\n'
