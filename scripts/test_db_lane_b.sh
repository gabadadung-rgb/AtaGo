#!/usr/bin/env bash
# Uji integrasi DB Jalur B Fase 9A-1..9A-3 (migrasi 0021-0023, RLS, RBAC, sesi, tantangan, lockout, ML-DSA, & antrean rilis karantina).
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
  ('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d8', decode(repeat('18', 32), 'hex'), decode(repeat('18', 32) || repeat('08', 1920), 'hex'), 'ACTIVE', now() - interval '1 minute'),
  ('019a2101-0000-7000-8000-000000000002', '019a2101-0000-7000-8000-0000000000d2', decode(repeat('22', 32), 'hex'), decode(repeat('22', 32) || repeat('02', 1920), 'hex'), 'ACTIVE', now() + interval '30 days');

INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status, role_name) VALUES
  ('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000a1', decode(repeat('31', 32), 'hex'), 'ACTIVE', 'OWNER'),
  ('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000a3', decode(repeat('33', 32), 'hex'), 'SUSPENDED', 'OWNER'),
  ('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000a5', decode(repeat('35', 32), 'hex'), 'ACTIVE', 'CASHIER'),
  ('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000a6', decode(repeat('36', 32), 'hex'), 'ACTIVE', 'OWNER'),
  ('019a2101-0000-7000-8000-000000000002', '019a2101-0000-7000-8000-0000000000a2', decode(repeat('32', 32), 'hex'), 'ACTIVE', 'OWNER');

INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at, revoked_at, lane_b_frozen_at) VALUES
  ('019a2101-0000-7000-8000-000000000101', '019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d1', '019a2101-0000-7000-8000-0000000000a1', 'OWNER',   now() + interval '15 minutes', NULL, NULL),
  ('019a2101-0000-7000-8000-000000000102', '019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d1', '019a2101-0000-7000-8000-0000000000a1', 'API',     now() + interval '1 hour', NULL, NULL),
  ('019a2101-0000-7000-8000-000000000103', '019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d1', '019a2101-0000-7000-8000-0000000000a1', 'OWNER',   now() - interval '1 minute', NULL, NULL),
  ('019a2101-0000-7000-8000-000000000104', '019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d1', '019a2101-0000-7000-8000-0000000000a1', 'OWNER',   now() + interval '15 minutes', now() - interval '1 second', NULL),
  ('019a2101-0000-7000-8000-000000000105', '019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d1', '019a2101-0000-7000-8000-0000000000a1', 'OWNER',   now() + interval '15 minutes', NULL, now()),
  ('019a2101-0000-7000-8000-000000000106', '019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d1', '019a2101-0000-7000-8000-0000000000a5', 'OWNER',   now() + interval '15 minutes', NULL, NULL),
  ('019a2101-0000-7000-8000-000000000107', '019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d8', '019a2101-0000-7000-8000-0000000000a1', 'OWNER',   now() + interval '15 minutes', NULL, NULL),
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

# 8. Verifikasi DB migrasi 0022 (RBAC tantangan/lockout/sesi, role_name, lease perangkat, flood cap 16, revoke current session, & tenant freeze)
run_expect_fail "atago_auth_user ditolak INSERT langsung ke sessions" "42501" "permission denied for table sessions"   "BEGIN; SET LOCAL ROLE atago_auth_user; INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES ('019a2101-0000-7000-8000-0000000001f1', '019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d1', '019a2101-0000-7000-8000-0000000000a1', 'OWNER', now() + interval '15 minutes'); COMMIT;"

run_expect_fail "atago_auth_user ditolak UPDATE langsung ke sessions" "42501" "permission denied for table sessions"   "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000101'; UPDATE atago.sessions SET revoked_at = now() WHERE session_id = '019a2101-0000-7000-8000-000000000101'; COMMIT;"

run_expect_fail "atago_auth_user ditolak SELECT lane_b_challenges" "42501" "permission denied for table lane_b_challenges"   "SET ROLE atago_auth_user; SELECT count(*) FROM atago.lane_b_challenges;"

run_expect_fail "atago_auth_user ditolak INSERT lane_b_challenges" "42501" "permission denied for table lane_b_challenges"   "SET ROLE atago_auth_user; INSERT INTO atago.lane_b_challenges (challenge_id, tenant_id, device_id, actor_id, challenge_bytes, expires_at) VALUES ('019a2101-0000-7000-8000-00000000cf01', '019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d1', '019a2101-0000-7000-8000-0000000000a1', decode(repeat('ab', 32), 'hex'), now() + interval '60 seconds');"

run_expect_fail "atago_auth_user ditolak SELECT lane_b_actor_lockouts" "42501" "permission denied for table lane_b_actor_lockouts"   "SET ROLE atago_auth_user; SELECT count(*) FROM atago.lane_b_actor_lockouts;"

run_expect_fail "atago_auth_user ditolak UPDATE tenants.lane_b_frozen_at" "42501" "permission denied for table tenants"   "SET ROLE atago_auth_user; UPDATE atago.tenants SET lane_b_frozen_at = now() WHERE tenant_id = '019a2101-0000-7000-8000-000000000001';"

run_expect_fail "atago_auth_user ditolak UPDATE actors.role_name" "42501" "permission denied for table actors"   "SET ROLE atago_auth_user; UPDATE atago.actors SET role_name = 'OWNER' WHERE actor_id = '019a2101-0000-7000-8000-0000000000a5';"

for role in atago_api_user atago_admit; do
  run_expect_fail "${role} ditolak lane_b_issue_challenge" "42501" "permission denied for function lane_b_issue_challenge"     "BEGIN; SET LOCAL ROLE ${role}; SELECT * FROM atago.lane_b_issue_challenge('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d1', '019a2101-0000-7000-8000-0000000000a1', '019a2101-0000-7000-8000-00000000cf02', decode(repeat('ab', 32), 'hex'), 60); COMMIT;"
  run_expect_fail "${role} ditolak lane_b_consume_login_challenge" "42501" "permission denied for function lane_b_consume_login_challenge"     "BEGIN; SET LOCAL ROLE ${role}; SELECT * FROM atago.lane_b_consume_login_challenge('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d1', '019a2101-0000-7000-8000-0000000000a1', '019a2101-0000-7000-8000-00000000cf02'); COMMIT;"
  run_expect_fail "${role} ditolak lane_b_record_login_failure" "42501" "permission denied for function lane_b_record_login_failure"     "BEGIN; SET LOCAL ROLE ${role}; SELECT * FROM atago.lane_b_record_login_failure('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000a1', 5, 900); COMMIT;"
  run_expect_fail "${role} ditolak lane_b_create_owner_session" "42501" "permission denied for function lane_b_create_owner_session"     "BEGIN; SET LOCAL ROLE ${role}; SELECT * FROM atago.lane_b_create_owner_session('019a2101-0000-7000-8000-0000000001f2', '019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d1', '019a2101-0000-7000-8000-0000000000a1', 900); COMMIT;"
  run_expect_fail "${role} ditolak lane_b_revoke_current_session" "42501" "permission denied for function lane_b_revoke_current_session"     "BEGIN; SET LOCAL ROLE ${role}; SELECT * FROM atago.lane_b_revoke_current_session('019a2101-0000-7000-8000-000000000001'); COMMIT;"
done

run_expect_fail "sesi OWNER milik aktor CASHIER ditolak Jalur B" "42501" "active Jalur B OWNER session required"   "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000106'; SELECT * FROM atago.lane_b_enroll_device('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d4', decode(repeat('44', 32), 'hex'), decode(repeat('aa', 32) || repeat('01', 1920), 'hex'), now() + interval '1 day'); COMMIT;"

run_expect_fail "sesi OWNER dengan lease perangkat kadaluwarsa ditolak Jalur B" "42501" "active Jalur B OWNER session required"   "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000107'; SELECT * FROM atago.lane_b_enroll_device('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d4', decode(repeat('44', 32), 'hex'), decode(repeat('aa', 32) || repeat('01', 1920), 'hex'), now() + interval '1 day'); COMMIT;"

run_expect_fail "revoke current session ditolak untuk sesi API" "42501" "active Jalur B OWNER session required"   "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000102'; SELECT * FROM atago.lane_b_revoke_current_session('019a2101-0000-7000-8000-000000000001'); COMMIT;"

CASHIER_CHALLENGE_STORED=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<'SQL'
BEGIN;
SET LOCAL ROLE atago_auth_user;
SELECT stored::text FROM atago.lane_b_issue_challenge(
  '019a2101-0000-7000-8000-000000000001',
  '019a2101-0000-7000-8000-0000000000d1',
  '019a2101-0000-7000-8000-0000000000a5',
  '019a2101-0000-7000-8000-00000000ca00',
  decode(repeat('cd', 32), 'hex'),
  60
);
COMMIT;
SQL
)
[[ "$CASHIER_CHALLENGE_STORED" == *"false"* ]] || {
  echo "GAGAL: lane_b_issue_challenge harus mengembalikan stored=false untuk CASHIER ($CASHIER_CHALLENGE_STORED)" >&2
  exit 1
}

FROZEN_ACTOR_CHALLENGE=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<'SQL'
BEGIN;
SET LOCAL ROLE atago_auth_user;
SELECT stored::text FROM atago.lane_b_issue_challenge(
  '019a2101-0000-7000-8000-000000000001',
  '019a2101-0000-7000-8000-0000000000d1',
  '019a2101-0000-7000-8000-0000000000a1',
  '019a2101-0000-7000-8000-00000000caf0',
  decode(repeat('ce', 32), 'hex'),
  60
);
COMMIT;
SQL
)
[[ "$FROZEN_ACTOR_CHALLENGE" == *"false"* ]] || {
  echo "GAGAL: lane_b_issue_challenge harus menolak aktor dengan sesi Jalur B beku ($FROZEN_ACTOR_CHALLENGE)" >&2
  exit 1
}

CAP_COUNTS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<'SQL'
BEGIN;
SET LOCAL ROLE atago_auth_user;
SELECT count(*) FILTER (WHERE stored) || '|' || count(*) FILTER (WHERE NOT stored)
FROM generate_series(1, 17) AS i,
LATERAL atago.lane_b_issue_challenge(
  '019a2101-0000-7000-8000-000000000001'::uuid,
  '019a2101-0000-7000-8000-0000000000d1'::uuid,
  '019a2101-0000-7000-8000-0000000000a6'::uuid,
  ('019a2101-0000-7000-8000-00000000ca' || lpad(to_hex(i), 2, '0'))::uuid,
  decode(repeat(lpad(to_hex(i), 2, '0'), 32), 'hex'),
  60
);
COMMIT;
SQL
)
[[ "$CAP_COUNTS" == *"16|1"* ]] || {
  echo "GAGAL: flood cap 16 tantangan tidak sesuai ($CAP_COUNTS)" >&2
  exit 1
}

REVOKE_CHECK=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<'SQL'
BEGIN;
SET LOCAL ROLE atago_auth_user;
SELECT session_id::text FROM atago.lane_b_create_owner_session(
  '019a2101-0000-7000-8000-000000000199',
  '019a2101-0000-7000-8000-000000000001',
  '019a2101-0000-7000-8000-0000000000d1',
  '019a2101-0000-7000-8000-0000000000a6',
  900
);
SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000199';
SELECT (revoked_at IS NOT NULL)::text || '|' || session_id::text
FROM atago.lane_b_revoke_current_session('019a2101-0000-7000-8000-000000000001');
SELECT 'AFTER:' || count(*)::text FROM atago.current_lane_b_session();
COMMIT;
SQL
)
[[ "$REVOKE_CHECK" == *"true|019a2101-0000-7000-8000-000000000199"* && "$REVOKE_CHECK" == *"AFTER:0"* ]] || {
  echo "GAGAL: create_owner_session + revoke_current_session tidak menutup sesi ($REVOKE_CHECK)" >&2
  exit 1
}

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c   "UPDATE atago.tenants SET lane_b_frozen_at = now() WHERE tenant_id = '019a2101-0000-7000-8000-000000000002';" >/dev/null

run_expect_fail "tenant dengan lane_b_frozen_at menolak sesi Jalur B" "42501" "active Jalur B OWNER session required"   "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000201'; SELECT * FROM atago.lane_b_enroll_device('019a2101-0000-7000-8000-000000000002', '019a2101-0000-7000-8000-0000000000d9', decode(repeat('44', 32), 'hex'), decode(repeat('aa', 32) || repeat('01', 1920), 'hex'), now() + interval '1 day'); COMMIT;"

FROZEN_TENANT_A=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<'SQL'
BEGIN;
SET LOCAL ROLE atago_auth_user;
SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000201';
SELECT atago.current_tenant()::text || '|' || (SELECT count(*) FROM atago.current_lane_b_session())::text;
COMMIT;
SQL
)
[[ "$FROZEN_TENANT_A" == *"019a2101-0000-7000-8000-000000000002|0"* ]] || {
  echo "GAGAL: pembekuan Jalur B tenant memutus current_tenant atau meloloskan current_lane_b_session ($FROZEN_TENANT_A)" >&2
  exit 1
}

# 9. Verifikasi DB migrasi 0023 (RLS/RBAC antrean rilis karantina & release_quarantined_to_ledger 12 arg)
for tbl in lane_b_quarantine_release_requests lane_b_quarantine_release_items; do
  TBL_RLS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
    "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = '${tbl}';")
  [[ "$TBL_RLS" == "true|true" ]] || { echo "GAGAL: ${tbl} tidak ENABLE+FORCE RLS ($TBL_RLS)" >&2; exit 1; }
done

for fn in lane_b_read_actor_release_material lane_b_enqueue_quarantine_release worker_claim_quarantine_releases worker_record_quarantine_release_outcome release_quarantined_to_ledger; do
  FN_META=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
    "SELECT pg_get_userbyid(p.proowner) || '|' || p.prosecdef::text || '|' || coalesce(array_to_string(p.proconfig, ','), '')
     FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname = 'atago' AND p.proname = '${fn}';")
  [[ "$FN_META" == "atago_migrator|true|search_path=pg_catalog, atago" ]] || {
    echo "GAGAL: metadata ${fn} tidak sesuai ($FN_META)" >&2
    exit 1
  }
done

for role in atago_auth_user atago_api_user; do
  run_expect_fail "${role} ditolak SELECT langsung lane_b_quarantine_release_requests" "42501" "permission denied for table lane_b_quarantine_release_requests" \
    "SET ROLE ${role}; SELECT count(*) FROM atago.lane_b_quarantine_release_requests;"
  run_expect_fail "${role} ditolak SELECT langsung lane_b_quarantine_release_items" "42501" "permission denied for table lane_b_quarantine_release_items" \
    "SET ROLE ${role}; SELECT count(*) FROM atago.lane_b_quarantine_release_items;"
done

for role in atago_auth_user atago_api_user; do
  run_expect_fail "${role} ditolak worker_claim_quarantine_releases" "42501" "permission denied for function worker_claim_quarantine_releases" \
    "BEGIN; SET LOCAL ROLE ${role}; SELECT * FROM atago.worker_claim_quarantine_releases('019a2101-0000-7000-8000-000000000001', 'w1'); COMMIT;"
  run_expect_fail "${role} ditolak worker_record_quarantine_release_outcome" "42501" "permission denied for function worker_record_quarantine_release_outcome" \
    "BEGIN; SET LOCAL ROLE ${role}; SELECT atago.worker_record_quarantine_release_outcome('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-000000000901', 'w1', NULL, NULL); COMMIT;"
done

for role in atago_admit atago_api_user; do
  run_expect_fail "${role} ditolak lane_b_read_actor_release_material" "42501" "permission denied for function lane_b_read_actor_release_material" \
    "BEGIN; SET LOCAL ROLE ${role}; SELECT * FROM atago.lane_b_read_actor_release_material('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000a1'); COMMIT;"
  run_expect_fail "${role} ditolak lane_b_enqueue_quarantine_release" "42501" "permission denied for function lane_b_enqueue_quarantine_release" \
    "BEGIN; SET LOCAL ROLE ${role}; SELECT * FROM atago.lane_b_enqueue_quarantine_release('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-000000000901', '019a2101-0000-7000-8000-0000000000a1', 100, ARRAY['019a2101-0000-7000-8000-000000000e01'::uuid], decode(repeat('11', 64), 'hex')); COMMIT;"
done

run_expect_fail "sesi API ditolak lane_b_enqueue_quarantine_release" "42501" "active Jalur B OWNER session required" \
  "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000102'; SELECT * FROM atago.lane_b_enqueue_quarantine_release('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-000000000901', '019a2101-0000-7000-8000-0000000000a1', 100, ARRAY['019a2101-0000-7000-8000-000000000e01'::uuid], decode(repeat('11', 64), 'hex')); COMMIT;"

run_expect_fail "actor mismatch ditolak lane_b_enqueue_quarantine_release" "P0001" "actor_id does not match active Jalur B OWNER session" \
  "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000101'; SELECT * FROM atago.lane_b_enqueue_quarantine_release('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-000000000901', '019a2101-0000-7000-8000-0000000000a6', 100, ARRAY['019a2101-0000-7000-8000-000000000e01'::uuid], decode(repeat('11', 64), 'hex')); COMMIT;"

# 9b. Verifikasi DB migrasi 0024 (device_kind, tenant VT policy, WebAuthn credentials, append-only FIDO2 witnesses, & VT challenge)
for tbl in actor_webauthn_credentials webauthn_assertion_witnesses; do
  TBL_RLS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
    "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = '${tbl}';")
  [[ "$TBL_RLS" == "true|true" ]] || { echo "GAGAL: ${tbl} tidak ENABLE+FORCE RLS ($TBL_RLS)" >&2; exit 1; }
done

for fn in lane_b_set_tenant_vt_policy lane_b_enroll_virtual_terminal lane_b_register_webauthn_credential lane_b_revoke_webauthn_credential; do
  FN_META=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
    "SELECT pg_get_userbyid(p.proowner) || '|' || p.prosecdef::text || '|' || coalesce(array_to_string(p.proconfig, ','), '')
     FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname = 'atago' AND p.proname = '${fn}';")
  [[ "$FN_META" == "atago_migrator|true|search_path=pg_catalog, atago" ]] || {
    echo "GAGAL: metadata ${fn} tidak sesuai ($FN_META)" >&2
    exit 1
  }
done

VT_CH_META=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT pg_get_userbyid(p.proowner) || '|' || p.prosecdef::text || '|' || coalesce(array_to_string(p.proconfig, ','), '')
   FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
   WHERE n.nspname = 'atago' AND p.proname = 'lane_b_issue_vt_fido2_challenge';")
[[ "$VT_CH_META" == "atago_rls_resolver|true|search_path=pg_catalog, atago" ]] || {
  echo "GAGAL: metadata lane_b_issue_vt_fido2_challenge tidak sesuai ($VT_CH_META)" >&2
  exit 1
}

DEFAULTS_0024=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT t.vault_tier_policy || '|' || t.web_virtual_terminal_enabled::text || '|' || td.device_kind
   FROM atago.tenants t JOIN atago.tenant_devices td ON td.tenant_id = t.tenant_id
   WHERE td.device_id = '019a2101-0000-7000-8000-0000000000d1';")
[[ "$DEFAULTS_0024" == "STANDARD|false|OFFLINE_VAULT" ]] || {
  echo "GAGAL: nilai bawaan 0024 tidak sesuai ($DEFAULTS_0024)" >&2
  exit 1
}

run_expect_fail "HIGH_VALUE dengan web_virtual_terminal_enabled=true ditolak CHECK" "23514" "chk_tenants_high_value_vt_disabled" \
  "INSERT INTO atago.tenants (tenant_id, name, vault_tier_policy, web_virtual_terminal_enabled) VALUES ('019a2101-0000-7000-8000-000000000003', 'Toko HV Invalid', 'HIGH_VALUE', true);"

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<'SQL'
INSERT INTO atago.tenants (tenant_id, name, vault_tier_policy) VALUES
  ('019a2101-0000-7000-8000-000000000003', 'Toko High Value', 'HIGH_VALUE');
INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at) VALUES
  ('019a2101-0000-7000-8000-000000000003', '019a2101-0000-7000-8000-0000000000df', decode(repeat('71', 32), 'hex'), decode(repeat('71', 32) || repeat('01', 1920), 'hex'), 'ACTIVE', now() + interval '30 days');
INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status, role_name) VALUES
  ('019a2101-0000-7000-8000-000000000003', '019a2101-0000-7000-8000-0000000000af', decode(repeat('72', 32), 'hex'), 'ACTIVE', 'OWNER');
INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES
  ('019a2101-0000-7000-8000-000000000301', '019a2101-0000-7000-8000-000000000003', '019a2101-0000-7000-8000-0000000000df', '019a2101-0000-7000-8000-0000000000af', 'OWNER', now() + interval '15 minutes');
SQL

AUD_GRANTS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT has_table_privilege('atago_auditor', 'atago.actor_webauthn_credentials', 'SELECT')::text || '|' ||
          has_table_privilege('atago_auditor', 'atago.webauthn_assertion_witnesses', 'SELECT')::text || '|' ||
          has_table_privilege('atago_owner_reader', 'atago.actor_webauthn_credentials', 'SELECT')::text || '|' ||
          has_table_privilege('atago_owner_reader', 'atago.webauthn_assertion_witnesses', 'SELECT')::text;")
[[ "$AUD_GRANTS" == "true|true|true|true" ]] || {
  echo "GAGAL: privilege SELECT auditor/owner_reader pada tabel 0024 tidak sesuai ($AUD_GRANTS)" >&2
  exit 1
}

for role in atago_auth_user atago_api_user atago_admit; do
  run_expect_fail "${role} ditolak SELECT actor_webauthn_credentials" "42501" "permission denied for table actor_webauthn_credentials" \
    "SET ROLE ${role}; SELECT count(*) FROM atago.actor_webauthn_credentials;"
  run_expect_fail "${role} ditolak SELECT webauthn_assertion_witnesses" "42501" "permission denied for table webauthn_assertion_witnesses" \
    "SET ROLE ${role}; SELECT count(*) FROM atago.webauthn_assertion_witnesses;"
done

for role in atago_api_user atago_admit; do
  run_expect_fail "${role} ditolak lane_b_set_tenant_vt_policy" "42501" "permission denied for function lane_b_set_tenant_vt_policy" \
    "BEGIN; SET LOCAL ROLE ${role}; SELECT * FROM atago.lane_b_set_tenant_vt_policy('019a2101-0000-7000-8000-000000000001', true); COMMIT;"
  run_expect_fail "${role} ditolak lane_b_issue_vt_fido2_challenge" "42501" "permission denied for function lane_b_issue_vt_fido2_challenge" \
    "BEGIN; SET LOCAL ROLE ${role}; SELECT * FROM atago.lane_b_issue_vt_fido2_challenge('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d1', '019a2101-0000-7000-8000-0000000000a1', '019a2101-0000-7000-8000-00000000cf91', decode(repeat('ab', 32), 'hex'), 60); COMMIT;"
done

run_expect_fail "sesi API ditolak lane_b_set_tenant_vt_policy" "42501" "active Jalur B OWNER session required" \
  "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000102'; SELECT * FROM atago.lane_b_set_tenant_vt_policy('019a2101-0000-7000-8000-000000000001', true); COMMIT;"

run_expect_fail "tenant HIGH_VALUE ditolak mengaktifkan WEB_VIRTUAL_TERMINAL" "P0001" "cannot be enabled for HIGH_VALUE tenant" \
  "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000301'; SELECT * FROM atago.lane_b_set_tenant_vt_policy('019a2101-0000-7000-8000-000000000003', true); COMMIT;"

run_expect_fail "enroll VT ditolak sebelum web_virtual_terminal_enabled=true" "P0001" "WEB_VIRTUAL_TERMINAL is disabled" \
  "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000101'; SELECT * FROM atago.lane_b_enroll_virtual_terminal('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d5', decode(repeat('81', 32), 'hex'), decode(repeat('81', 32) || repeat('01', 1920), 'hex'), now() + interval '30 days'); COMMIT;"

VT_FLOW=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<'SQL'
BEGIN;
SET LOCAL ROLE atago_auth_user;
SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000101';
SELECT vault_tier_policy || '|' || web_virtual_terminal_enabled::text
FROM atago.lane_b_set_tenant_vt_policy('019a2101-0000-7000-8000-000000000001', true);
SELECT device_kind || '|' || status
FROM atago.lane_b_enroll_virtual_terminal(
  '019a2101-0000-7000-8000-000000000001',
  '019a2101-0000-7000-8000-0000000000d5',
  decode(repeat('81', 32), 'hex'),
  decode(repeat('81', 32) || repeat('01', 1920), 'hex'),
  now() + interval '30 days'
);
SELECT cose_alg::text || '|' || rp_id
FROM atago.lane_b_register_webauthn_credential(
  '019a2101-0000-7000-8000-000000000001',
  '019a2101-0000-7000-8000-0000000000a6',
  decode(repeat('91', 24), 'hex'),
  'pos.atago.example',
  decode(repeat('92', 42), 'hex'),
  -8
);
COMMIT;
SQL
)
[[ "$VT_FLOW" == *"STANDARD|true"* && "$VT_FLOW" == *"WEB_VIRTUAL_TERMINAL|ACTIVE"* && "$VT_FLOW" == *"-8|pos.atago.example"* ]] || {
  echo "GAGAL: alur VT policy/enroll/webauthn register tidak sesuai ($VT_FLOW)" >&2
  exit 1
}

VT_OFFLINE_CH=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<'SQL'
BEGIN;
SET LOCAL ROLE atago_auth_user;
SELECT stored::text FROM atago.lane_b_issue_vt_fido2_challenge(
  '019a2101-0000-7000-8000-000000000001',
  '019a2101-0000-7000-8000-0000000000d1',
  '019a2101-0000-7000-8000-0000000000a6',
  '019a2101-0000-7000-8000-00000000cf92',
  decode(repeat('e1', 32), 'hex'),
  60
);
COMMIT;
SQL
)
[[ "$VT_OFFLINE_CH" == *"false"* ]] || {
  echo "GAGAL: OFFLINE_VAULT harus mengembalikan stored=false pada VT challenge ($VT_OFFLINE_CH)" >&2
  exit 1
}

VT_CAP=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<'SQL'
BEGIN;
SET LOCAL ROLE atago_auth_user;
SELECT count(*) FILTER (WHERE stored) || '|' || count(*) FILTER (WHERE NOT stored)
FROM generate_series(1, 17) AS i,
LATERAL atago.lane_b_issue_vt_fido2_challenge(
  '019a2101-0000-7000-8000-000000000001'::uuid,
  '019a2101-0000-7000-8000-0000000000d5'::uuid,
  '019a2101-0000-7000-8000-0000000000a6'::uuid,
  ('019a2101-0000-7000-8000-00000000cf' || lpad(to_hex(i), 2, '0'))::uuid,
  decode(repeat(lpad(to_hex(i), 2, '0'), 32), 'hex'),
  60
);
COMMIT;
SQL
)
[[ "$VT_CAP" == *"16|1"* ]] || {
  echo "GAGAL: flood cap 16 VT challenge tidak sesuai ($VT_CAP)" >&2
  exit 1
}

VT_REVOKE_CH=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<'SQL'
BEGIN;
SET LOCAL ROLE atago_auth_user;
SET LOCAL app.current_session_id = '019a2101-0000-7000-8000-000000000101';
SELECT (revoked_at IS NOT NULL)::text
FROM atago.lane_b_revoke_webauthn_credential(
  '019a2101-0000-7000-8000-000000000001',
  decode(repeat('91', 24), 'hex')
);
COMMIT;
BEGIN;
SET LOCAL ROLE atago_auth_user;
SELECT stored::text FROM atago.lane_b_issue_vt_fido2_challenge(
  '019a2101-0000-7000-8000-000000000001',
  '019a2101-0000-7000-8000-0000000000d5',
  '019a2101-0000-7000-8000-0000000000a6',
  '019a2101-0000-7000-8000-00000000cf93',
  decode(repeat('e2', 32), 'hex'),
  60
);
COMMIT;
SQL
)
[[ "$VT_REVOKE_CH" == *"true"* && "$VT_REVOKE_CH" == *"false"* ]] || {
  echo "GAGAL: pencabutan WebAuthn tidak menghentikan VT challenge ($VT_REVOKE_CH)" >&2
  exit 1
}

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<'SQL'
INSERT INTO atago.webauthn_assertion_witnesses (
  tenant_id, witness_id, event_id, device_id, actor_id, witness_role,
  credential_id, rp_id, challenge_id, challenge_bytes,
  authenticator_data, client_data_json, signature, sign_count_after, user_verified
) VALUES (
  '019a2101-0000-7000-8000-000000000001',
  '019a2101-0000-7000-8000-00000000f001'::uuid,
  '019a2101-0000-7000-8000-00000000e001'::uuid,
  '019a2101-0000-7000-8000-0000000000d5',
  '019a2101-0000-7000-8000-0000000000a6',
  'ACTOR',
  decode(repeat('91', 24), 'hex'),
  'pos.atago.example',
  '019a2101-0000-7000-8000-00000000cf01',
  decode(repeat('01', 32), 'hex'),
  decode(repeat('02', 37), 'hex'),
  '{"type":"webauthn.get"}'::bytea,
  decode(repeat('03', 64), 'hex'),
  1,
  true
);
SQL

run_expect_fail "UPDATE webauthn_assertion_witnesses ditolak trigger append-only" "42501" "webauthn_assertion_witnesses is append-only" \
  "UPDATE atago.webauthn_assertion_witnesses SET sign_count_after = 9 WHERE witness_id = '019a2101-0000-7000-8000-00000000f001'::uuid;"

run_expect_fail "DELETE webauthn_assertion_witnesses ditolak trigger append-only" "42501" "webauthn_assertion_witnesses is append-only" \
  "DELETE FROM atago.webauthn_assertion_witnesses WHERE witness_id = '019a2101-0000-7000-8000-00000000f001'::uuid;"

# 10. Uji E2E Rust (atago-server lane_b_enrollment, lane_b_sessions, lane_b_quarantine_release) terhadap PostgreSQL sementara
# 9B-2: verifikasi migrasi 0025 (vt_queued_head_hash CHECK & RBAC lane_b_consume/commit_vt_event)
run_expect_fail "vt_queued_head_hash non-32-byte ditolak CHECK" "23514" "chk_tenant_devices_vt_queued_head_hash" \
  "UPDATE atago.tenant_devices SET vt_queued_head_hash = E'\\\\x0102' WHERE tenant_id = '019a2101-0000-7000-8000-000000000001' AND device_id = '019a2101-0000-7000-8000-0000000000d5';"

for role in atago_api_user atago_admit; do
  run_expect_fail "${role} ditolak lane_b_consume_vt_fido2_assertions" "42501" "permission denied for function lane_b_consume_vt_fido2_assertions" \
    "BEGIN; SET LOCAL ROLE ${role}; SELECT * FROM atago.lane_b_consume_vt_fido2_assertions('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d5', '019a2101-0000-7000-8000-00000000e002', '019a2101-0000-7000-8000-0000000000a6', '019a2101-0000-7000-8000-00000000cf99', E'\\\\x01'); COMMIT;"
  run_expect_fail "${role} ditolak lane_b_commit_vt_event" "42501" "permission denied for function lane_b_commit_vt_event" \
    "BEGIN; SET LOCAL ROLE ${role}; SELECT atago.lane_b_commit_vt_event('019a2101-0000-7000-8000-000000000001', '019a2101-0000-7000-8000-0000000000d5', '019a2101-0000-7000-8000-00000000e002', decode(repeat('00', 32), 'hex'), decode(repeat('01', 32), 'hex'), 1000, E'\\\\x01', decode(repeat('02', 64), 'hex'), decode(repeat('03', 3309), 'hex'), decode(repeat('04', 64), 'hex'), '019a2101-0000-7000-8000-0000000000a6', '019a2101-0000-7000-8000-00000000f002', E'\\\\x01', 'pos.atago.example', '019a2101-0000-7000-8000-00000000cf99', decode(repeat('05', 32), 'hex'), decode(repeat('06', 37), 'hex'), E'\\\\x7b7d', decode(repeat('07', 64), 'hex'), 1); COMMIT;"
done

ATAGO_DB_TESTS="lane_b_enrollment lane_b_sessions lane_b_quarantine_release lane_b_vt_policy lane_b_vt_events" bash "$ROOT_DIR/scripts/test_db_worker.sh"

echo "OK test_db_lane_b (0021-0023 ML-DSA non-degenerate, current_lane_b_session, RBAC, RLS, tantangan/lockout/sesi OWNER, antrean rilis karantina & E2E lulus)"
