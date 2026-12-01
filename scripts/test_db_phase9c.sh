#!/usr/bin/env bash
# Uji integrasi DB E2E Phase 9C-3 (ADR-0133): migrasi 0026_owner_key_rotation,
# RBAC, FORCE RLS, trigger lifecycle/immutability, anti-replay rotasi owner key,
# multi-cert deterministic selection, serta E2E Rust db_phase9c_rotation_and_multicert.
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

PKG_LIB_DIR="$("$PG_BIN/pg_config" --pkglibdir)"
SHAREDIR="$("$PG_BIN/pg_config" --sharedir)"
EXT_CONTROL="$SHAREDIR/extension/atago_ed25519.control"
EXT_SQL="$SHAREDIR/extension/atago_ed25519--1.0.sql"
EXT_SO="$PKG_LIB_DIR/atago_ed25519.so"

for f in "$EXT_CONTROL" "$EXT_SQL" "$EXT_SO"; do
    if [[ ! -f "$f" ]]; then
        echo "ABORT: missing PostgreSQL extension artifact: $f" >&2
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

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/atago-phase9c-db.XXXXXX")"
DATA_DIR="$TMP_ROOT/data"
SOCKET_DIR="$TMP_ROOT/s"
LOG_FILE="$TMP_ROOT/postgres.log"
DB_NAME="atago_phase9c_test"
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
    "$PG_BIN/psql" -X -v ON_ERROR_STOP=1 \
        -d "$DB_NAME" -f "$(case "$migration" in /*) printf '%s' "$migration";; *) printf '%s' "$ROOT_DIR/$migration";; esac)" >/dev/null
done

export PGDATABASE="$DB_NAME"

run_expect_fail() {
    local desc=$1 expected_code=$2 expected_msg=$3 sql=$4
    local out rc=0
    out="$("$PG_BIN/psql" -X -v ON_ERROR_STOP=1 -v VERBOSITY=verbose -d "$DB_NAME" -c "$sql" 2>&1)" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        echo "GAGAL: ${desc} seharusnya ditolak tetapi berhasil!" >&2
        exit 1
    fi
    if [[ -n "$expected_code" ]] && ! [[ "$out" =~ ERROR:[[:space:]]+${expected_code}: ]]; then
        echo "GAGAL: ${desc} gagal bukan dengan ERRCODE ${expected_code}; keluaran: ${out}" >&2
        exit 1
    fi
    if [[ -n "$expected_msg" && "$out" != *"$expected_msg"* ]]; then
        echo "GAGAL: ${desc} gagal tanpa pesan '${expected_msg}'; keluaran: ${out}" >&2
        exit 1
    fi
}

printf '\n=== VERIFY 0026 SCHEMA, RLS, RBAC, AND TRIGGERS ===\n'
"$PG_BIN/psql" -X -v ON_ERROR_STOP=1 <<'SQL'
DO $$
DECLARE
    v_fn text;
    v_meta text;
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'atago'
          AND c.relname = 'tenant_owner_keys'
          AND c.relrowsecurity
          AND c.relforcerowsecurity
    ) THEN
        RAISE EXCEPTION 'tenant_owner_keys FORCE ROW LEVEL SECURITY not enabled';
    END IF;

    FOREACH v_fn IN ARRAY ARRAY[
        'admin_register_initial_owner_key',
        'lane_b_rotate_owner_key',
        'lane_b_revoke_owner_key',
        'lane_b_list_owner_keys'
    ] LOOP
        SELECT pg_get_userbyid(p.proowner) || '|' || p.prosecdef::text || '|' || coalesce(array_to_string(p.proconfig, ','), '')
          INTO v_meta
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'atago' AND p.proname = v_fn;

        IF v_meta IS DISTINCT FROM 'atago_rls_resolver|true|search_path=pg_catalog, atago' THEN
            RAISE EXCEPTION 'unsafe security definer metadata on %: %', v_fn, v_meta;
        END IF;
    END LOOP;
END
$$;

INSERT INTO atago.tenants (tenant_id, name) VALUES
    ('019c0001-0000-7000-8000-000000000001', 'Toko 9C Satu'),
    ('019c0001-0000-7000-8000-000000000002', 'Toko 9C Dua');

BEGIN;
SET LOCAL ROLE atago_migrator;
SELECT atago.admin_register_initial_owner_key(
    '019c0001-0000-7000-8000-000000000001',
    '019c0001-0000-7000-8000-000000000101',
    decode('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'hex')
);
COMMIT;
SQL

for role in atago_admit atago_api_user atago_auth_user atago_auditor; do
    run_expect_fail "${role} ditolak admin_register_initial_owner_key" "42501" "permission denied" \
        "BEGIN; SET LOCAL ROLE ${role}; SELECT atago.admin_register_initial_owner_key('019c0001-0000-7000-8000-000000000002', '019c0001-0000-7000-8000-000000000201', decode('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'hex')); COMMIT;"
done

for role in atago_admit atago_api_user atago_auditor; do
    run_expect_fail "${role} ditolak lane_b_rotate_owner_key" "42501" "permission denied" \
        "BEGIN; SET LOCAL ROLE ${role}; SELECT * FROM atago.lane_b_rotate_owner_key('019c0001-0000-7000-8000-000000000001', '019c0001-0000-7000-8000-000000000102', decode(repeat('33', 32), 'hex'), true, decode(repeat('44', 64), 'hex')); COMMIT;"
    run_expect_fail "${role} ditolak lane_b_revoke_owner_key" "42501" "permission denied" \
        "BEGIN; SET LOCAL ROLE ${role}; SELECT * FROM atago.lane_b_revoke_owner_key('019c0001-0000-7000-8000-000000000001', '019c0001-0000-7000-8000-000000000101', decode(repeat('44', 64), 'hex')); COMMIT;"
    run_expect_fail "${role} ditolak lane_b_list_owner_keys" "42501" "permission denied" \
        "BEGIN; SET LOCAL ROLE ${role}; SELECT * FROM atago.lane_b_list_owner_keys('019c0001-0000-7000-8000-000000000001'); COMMIT;"
done

for role in atago_admit atago_auth_user atago_auditor; do
    run_expect_fail "${role} ditolak INSERT langsung tenant_owner_keys" "42501" "permission denied" \
        "BEGIN; SET LOCAL ROLE ${role}; INSERT INTO atago.tenant_owner_keys (tenant_id, key_id, key_version, ed25519_pub, status) VALUES ('019c0001-0000-7000-8000-000000000002', '019c0001-0000-7000-8000-000000000201', 1, decode(repeat('55', 32), 'hex'), 'ACTIVE'); COMMIT;"
    run_expect_fail "${role} ditolak UPDATE langsung tenant_owner_keys" "42501" "permission denied" \
        "BEGIN; SET LOCAL ROLE ${role}; UPDATE atago.tenant_owner_keys SET status = 'REVOKED'; COMMIT;"
    run_expect_fail "${role} ditolak DELETE langsung tenant_owner_keys" "42501" "permission denied" \
        "BEGIN; SET LOCAL ROLE ${role}; DELETE FROM atago.tenant_owner_keys; COMMIT;"
done

run_expect_fail "bootstrap ulang initial owner key ditolak" "23505" "already registered" \
    "BEGIN; SET LOCAL ROLE atago_migrator; SELECT atago.admin_register_initial_owner_key('019c0001-0000-7000-8000-000000000001', '019c0001-0000-7000-8000-000000000109', decode(repeat('66', 32), 'hex')); COMMIT;"

run_expect_fail "dua ACTIVE key pada tenant sama ditolak uq_tenant_owner_keys_single_active" "23505" "uq_tenant_owner_keys_single_active" \
    "INSERT INTO atago.tenant_owner_keys (tenant_id, key_id, key_version, ed25519_pub, status, rotated_by_key_id, rotation_sig_ed25519) VALUES ('019c0001-0000-7000-8000-000000000001', '019c0001-0000-7000-8000-000000000102', 2, decode(repeat('77', 32), 'hex'), 'ACTIVE', '019c0001-0000-7000-8000-000000000101', decode(repeat('88', 64), 'hex'));"

run_expect_fail "DELETE pada tenant_owner_keys ditolak trigger" "55000" "cannot be deleted" \
    "DELETE FROM atago.tenant_owner_keys WHERE tenant_id = '019c0001-0000-7000-8000-000000000001';"

run_expect_fail "ubah kolom immutable ed25519_pub ditolak trigger" "55000" "immutable columns cannot be modified" \
    "UPDATE atago.tenant_owner_keys SET ed25519_pub = decode(repeat('99', 32), 'hex') WHERE tenant_id = '019c0001-0000-7000-8000-000000000001';"

run_expect_fail "transisi REVOKED -> ACTIVE ditolak trigger" "55000" "REVOKED owner key transition is forbidden" \
    "BEGIN; UPDATE atago.tenant_owner_keys SET status = 'REVOKED', revoked_at = now() WHERE key_id = '019c0001-0000-7000-8000-000000000101'; UPDATE atago.tenant_owner_keys SET status = 'ACTIVE', revoked_at = NULL WHERE key_id = '019c0001-0000-7000-8000-000000000101'; COMMIT;"

printf '\n=== RUN RUST E2E DB TESTS (db_phase9c_rotation_and_multicert) ===\n'
cargo test --offline --locked -p atago-admit --test db_phase9c_rotation_and_multicert -- --ignored --nocapture --test-threads=1

printf '\n=== PHASE 9C-3 DATABASE TEST PASSED ===\n'
