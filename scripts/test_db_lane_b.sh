#!/usr/bin/env bash
# Uji integrasi DB Jalur B Fase 9A-1 (migrasi 0021, RLS, RBAC, dan ML-DSA non-degenerate).
set -euo pipefail
export LC_ALL=C

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TEST_DB="atago_lane_b_test_$$"

cleanup() {
  sudo -u postgres psql -v ON_ERROR_STOP=0 -d postgres -c "DROP DATABASE IF EXISTS ${TEST_DB};" >/dev/null 2>&1 || true
}
trap cleanup EXIT

if ! pg_isready -q 2>/dev/null; then
  sudo service postgresql start >/dev/null
fi

sudo -u postgres psql -v ON_ERROR_STOP=1 -d postgres -f db/bootstrap_roles.sql >/dev/null
sudo -u postgres psql -v ON_ERROR_STOP=1 -d postgres -c "CREATE DATABASE ${TEST_DB} OWNER atago_migrator;" >/dev/null

while IFS= read -r mig; do
  sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" -f "$mig" >/dev/null
done < <(find "${MIG_DIR:-db/migrations}" -maxdepth 1 -type f -name '*.sql' | sort -V)

run_expect_fail() {
  local desc=$1 expected_code=$2 expected_msg=$3 sql=$4
  local out rc=0
  out=$(sudo -u postgres psql -v ON_ERROR_STOP=1 -v VERBOSITY=verbose -d "${TEST_DB}" -c "$sql" 2>&1) || rc=$?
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

# Seed Tenant 1 & Tenant 2 beserta perangkat, aktor, dan berbagai status sesi
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<'SQL'
INSERT INTO atago.tenants (tenant_id, name) VALUES
  ('019a2101-0000-7000-8000-000000000001', 'Toko Jalur B Satu'),
  ('019a2101-0000-7000-8000-000000000002', 'Toko Jalur B Dua');

INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at) VALUES
  ('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d1', decode(repeat('11', 32), 'hex'), decode(repeat('11', 32) || repeat('01', 1920), 'hex'), 'ACTIVE', now() + interval '30 days'),
  ('019a2101-0000-7000-8000-000000000002', '019a2101-0000-7000-8000-0000000000d2', decode(repeat('22', 32), 'hex'), decode(repeat('22', 32) || repeat('02', 1920), 'hex'), 'ACTIVE', now() + interval '30 days');

INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) VALUES
  ('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000a1', decode(repeat('31', 32), 'hex'), 'ACTIVE'),
  ('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000a3', decode(repeat('33', 32), 'hex'), 'SUSPENDED'),
  ('019a2101-0000-7000-8000-000000000002', '019a2101-0000-7000-8000-0000000000a2', decode(repeat('32', 32), 'hex'), 'ACTIVE');

INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at, revoked_at, lane_b_frozen_at) VALUES
  ('019a2101-0000-7000-8000-000000000101', '019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d1', '019a2101-0000-7000-8000-0000000000a1', 'OWNER',   now() + interval '15 minutes', NULL, NULL),
  ('019a2101-0000-7000-8000-000000000102', '019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d1', '019a2101-0000-7000-8000-0000000000a1', 'API',     now() + interval '1 hour', NULL, NULL),
  ('019a2101-0000-7000-8000-000000000103', '019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d1', '019a2101-0000-7000-8000-0000000000a1', 'OWNER',   now() - interval '1 minute', NULL, NULL),
  ('019a2101-0000-7000-8000-000000000104', '019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d1', '019a2101-0000-7000-8000-0000000000a1', 'OWNER',   now() + interval '15 minutes', now() - interval '1 second', NULL),
  ('019a2101-0000-7000-8000-000000000105', '019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d1', '019a2101-0000-7000-8000-0000000000a1', 'OWNER',   now() + interval '15 minutes', NULL, now()),
  ('019a2101-0000-7000-8000-000000000201', '019a2101-0000-7000-8000-000000000002', '019a2101-0000-7000-8000-0000000000d2', '019a2101-0000-7000-8000-0000000000a2', 'OWNER',   now() + interval '15 minutes', NULL, NULL);
SQL

# 1. Verifikasi metadata owner current_lane_b_session()
OWNER_META=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT pg_get_userbyid(p.proowner) || '|' || p.prosecdef::text || '|' || coalesce(array_to_string(p.proconfig, ','), '')
   FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
   WHERE n.nspname = 'atago' AND p.proname = 'current_lane_b_session';")
[[ "$OWNER_META" == "atago_rls_resolver|true|search_path=pg_catalog, atago" ]] || {
  echo "GAGAL: metadata current_lane_b_session tidak sesuai ($OWNER_META)" >&2
  exit 1
}

# 2. Tolak ML-DSA-65 degenerate langsung di tabel maupun lewat RPC
run_expect_fail "INSERT langsung ML-DSA-65 degenerate ditolak CHECK" "23514" "chk_tenant_devices_mldsa65_non_degenerate" \
  "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, lease_expires_at) VALUES ('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d9', decode(repeat('44', 32), 'hex'), decode(repeat('aa', 32) || repeat('00', 1920), 'hex'), now() + interval '1 day');"

run_expect_fail "RPC enroll_device menolak ML-DSA-65 degenerate" "23514" "degenerate mldsa65_pub is rejected" \
  "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000101'; SELECT * FROM atago.lane_b_enroll_device('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d9', decode(repeat('44', 32), 'hex'), decode(repeat('aa', 32) || repeat('00', 1920), 'hex'), now() + interval '1 day'); COMMIT;"

# 3. Isolasi RBAC dan larangan unfreeze oleh atago_auth_user
run_expect_fail "atago_api_user ditolak memanggil RPC Jalur B" "42501" "permission denied for function lane_b_enroll_device" \
  "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000102'; SELECT * FROM atago.lane_b_enroll_device('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d9', decode(repeat('44', 32), 'hex'), decode(repeat('aa', 32) || repeat('01', 1920), 'hex'), now() + interval '1 day'); COMMIT;"

run_expect_fail "atago_admit ditolak memanggil RPC Jalur B" "42501" "permission denied for function lane_b_enroll_device" \
  "SET ROLE atago_admit; SELECT * FROM atago.lane_b_enroll_device('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d9', decode(repeat('44', 32), 'hex'), decode(repeat('aa', 32) || repeat('01', 1920), 'hex'), now() + interval '1 day');"

run_expect_fail "atago_auth_user ditolak menghapus lane_b_frozen_at" "42501" "permission denied for table sessions" \
  "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000101'; UPDATE atago.sessions SET lane_b_frozen_at = NULL WHERE session_id = '019a2101-0000-7000-8000-000000000105'; COMMIT;"

# 4. Penegakan sesi OWNER, kadaluwarsa, dicabut, beku, dan lintas tenant
run_expect_fail "tanpa session_id ditolak" "42501" "tenant does not match the active session" \
  "BEGIN; SET LOCAL ROLE atago_auth_user; SELECT * FROM atago.lane_b_enroll_device('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d3', decode(repeat('44', 32), 'hex'), decode(repeat('aa', 32) || repeat('01', 1920), 'hex'), now() + interval '1 day'); COMMIT;"

run_expect_fail "sesi API ditolak pada Jalur B" "42501" "active Jalur B OWNER session required" \
  "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000102'; SELECT * FROM atago.lane_b_enroll_device('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d3', decode(repeat('44', 32), 'hex'), decode(repeat('aa', 32) || repeat('01', 1920), 'hex'), now() + interval '1 day'); COMMIT;"

run_expect_fail "sesi kadaluwarsa ditolak" "42501" "tenant does not match the active session" \
  "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000103'; SELECT * FROM atago.lane_b_enroll_device('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d3', decode(repeat('44', 32), 'hex'), decode(repeat('aa', 32) || repeat('01', 1920), 'hex'), now() + interval '1 day'); COMMIT;"

run_expect_fail "sesi dicabut ditolak" "42501" "tenant does not match the active session" \
  "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000104'; SELECT * FROM atago.lane_b_enroll_device('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d3', decode(repeat('44', 32), 'hex'), decode(repeat('aa', 32) || repeat('01', 1920), 'hex'), now() + interval '1 day'); COMMIT;"

run_expect_fail "sesi Jalur B beku (lane_b_frozen_at) ditolak" "42501" "active Jalur B OWNER session required" \
  "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000105'; SELECT * FROM atago.lane_b_enroll_device('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d3', decode(repeat('44', 32), 'hex'), decode(repeat('aa', 32) || repeat('01', 1920), 'hex'), now() + interval '1 day'); COMMIT;"

run_expect_fail "lintas tenant ditolak" "42501" "tenant does not match the active session" \
  "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000101'; SELECT * FROM atago.lane_b_enroll_device('019a2101-0000-7000-8000-000000000002', '019a2101-0000-7000-8000-0000000000d3', decode(repeat('44', 32), 'hex'), decode(repeat('aa', 32) || repeat('01', 1920), 'hex'), now() + interval '1 day'); COMMIT;"

# Pastikan sesi beku tetap mengembalikan tenant pada current_tenant() untuk Jalur A
FROZEN_TID=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<'SQL'
BEGIN;
SET LOCAL ROLE atago_auth_user;
SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000105';
SELECT atago.current_tenant()::text;
COMMIT;
SQL
)
[[ "$FROZEN_TID" == *"019a2101-0000-7000-8000-000000000001"* ]] || {
  echo "GAGAL: sesi Jalur B beku memutus current_tenant() ($FROZEN_TID)" >&2
  exit 1
}

# 5. Alur sah enroll device + enroll actor + issue cert + revoke cert + revoke actor + revoke device
ENROLLED=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<'SQL'
BEGIN;
SET LOCAL ROLE atago_auth_user;
SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000101';
SELECT device_id::text || '|' || status FROM atago.lane_b_enroll_device(
  '019a2101-0000-7000-8000-000000000001',
  '019a2101-0000-7000-8000-0000000000d3',
  decode(repeat('44', 32), 'hex'),
  decode(repeat('aa', 32) || repeat('01', 1920), 'hex'),
  now() + interval '30 days'
);
SELECT actor_id::text || '|' || status FROM atago.lane_b_enroll_actor(
  '019a2101-0000-7000-8000-000000000001',
  '019a2101-0000-7000-8000-0000000000a4',
  decode(repeat('55', 32), 'hex')
);
SELECT cert_id::text || '|' || subject_actor_id::text FROM atago.lane_b_issue_capability_cert(
  '019a2101-0000-7000-8000-000000000001',
  '019a2101-0000-7000-8000-000000000c01',
  '019a2101-0000-7000-8000-0000000000a4',
  decode('a166736368656d6101', 'hex'),
  decode(repeat('66', 64), 'hex')
);
SELECT cert_id::text || '|' || revoked_by_actor_id::text FROM atago.lane_b_revoke_capability_cert(
  '019a2101-0000-7000-8000-000000000001',
  '019a2101-0000-7000-8000-000000000c01'
);
COMMIT;
SQL
)
[[ "$ENROLLED" == *"019a2101-0000-7000-8000-0000000000d3|ACTIVE"* ]] || { echo "GAGAL enroll device ($ENROLLED)" >&2; exit 1; }
[[ "$ENROLLED" == *"019a2101-0000-7000-8000-0000000000a4|ACTIVE"* ]] || { echo "GAGAL enroll actor ($ENROLLED)" >&2; exit 1; }
[[ "$ENROLLED" == *"019a2101-0000-7000-8000-000000000c01|019a2101-0000-7000-8000-0000000000a1"* ]] || { echo "GAGAL revoke cert ($ENROLLED)" >&2; exit 1; }

# 6. Tolak duplikat, subjek bukan ACTIVE, pencabutan diri sendiri, dan pencabutan ganda sertifikat
run_expect_fail "duplikat device_id ditolak" "23505" "duplicate key value" \
  "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000101'; SELECT * FROM atago.lane_b_enroll_device('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d3', decode(repeat('44', 32), 'hex'), decode(repeat('aa', 32) || repeat('01', 1920), 'hex'), now() + interval '30 days'); COMMIT;"

run_expect_fail "issue cert untuk aktor SUSPENDED ditolak" "P0001" "is not ACTIVE" \
  "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000101'; SELECT * FROM atago.lane_b_issue_capability_cert('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-000000000c02', '019a2101-0000-7000-8000-0000000000a3', decode('a166736368656d6101', 'hex'), decode(repeat('66', 64), 'hex')); COMMIT;"

run_expect_fail "revoke cert ganda ditolak" "23505" "duplicate key value" \
  "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000101'; SELECT * FROM atago.lane_b_revoke_capability_cert('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-000000000c01'); COMMIT;"

run_expect_fail "revoke aktor pemilik sesi aktif sendiri ditolak" "P0001" "cannot revoke actor of active Jalur B session" \
  "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000101'; SELECT * FROM atago.lane_b_revoke_actor('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000a1'); COMMIT;"

# 7. Pencabutan atomik sesi saat perangkat dan aktor dicabut
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<'SQL'
INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES
  ('019a2101-0000-7000-8000-0000000001d3', '019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d3', '019a2101-0000-7000-8000-0000000000a1', 'API', now() + interval '1 hour'),
  ('019a2101-0000-7000-8000-0000000001a4', '019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d1', '019a2101-0000-7000-8000-0000000000a4', 'OWNER', now() + interval '15 minutes');
SQL

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<'SQL'
BEGIN;
SET LOCAL ROLE atago_auth_user;
SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000101';
SELECT * FROM atago.lane_b_revoke_device('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d3');
SELECT * FROM atago.lane_b_revoke_actor('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000a4');
COMMIT;
SQL

OPEN_AFTER_REVOKE=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT count(*) FROM atago.sessions WHERE session_id IN ('019a2101-0000-7000-8000-0000000001d3', '019a2101-0000-7000-8000-0000000001a4') AND revoked_at IS NULL;")
[[ "$OPEN_AFTER_REVOKE" == "0" ]] || {
  echo "GAGAL: masih ada sesi terbuka setelah revoke perangkat/aktor ($OPEN_AFTER_REVOKE)" >&2
  exit 1
}

# 8. Uji E2E Rust (atago-server lane_b_enrollment) terhadap PostgreSQL sementara
ATAGO_DB_TESTS="lane_b_enrollment" bash "$ROOT_DIR/scripts/test_db_worker.sh"

echo "OK test_db_lane_b (0021 ML-DSA non-degenerate, current_lane_b_session, RBAC, RLS, atomic session revocation, & E2E lane_b_enrollment lulus)"
