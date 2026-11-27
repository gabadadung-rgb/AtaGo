#!/usr/bin/env bash
# Uji mutasi Paket B: pemulihan rantai pasca-REJECT, batas DB 0015, atago-vault-sql, dan atago-server (ADR-0112).
set -euo pipefail
export LC_ALL=C

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/atago-mut-b.XXXXXX")"
export CARGO_TARGET_DIR="$TMP_DIR/target"

cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

tar --exclude='.git' --exclude='target' -cf - -C "$REPO_ROOT" . | tar -xf - -C "$TMP_DIR"
chmod -R a+rX "$TMP_DIR"
cd "$TMP_DIR"

echo "=== Baseline Paket B (tanpa mutasi) ==="
bash "$TMP_DIR/scripts/test_db_roles.sh" >/dev/null
cargo test -p atago-vault-sql --test recovery --test guarded_db --quiet
ATAGO_DB_TESTS="db_server" bash "$TMP_DIR/scripts/test_db_worker.sh" >/dev/null

KILLED=0
TOTAL=0

mutate_file() {
  local target_file="$1"
  local py_code="$2"
  cp "$REPO_ROOT/$target_file" "$TMP_DIR/$target_file"
  chmod a+r "$TMP_DIR/$target_file"
  python3 - "$TMP_DIR/$target_file" "$py_code" <<'PY'
import sys
path, code = sys.argv[1], sys.argv[2]
with open(path, "r", encoding="utf-8") as f:
    s = f.read()
ns = {"s": s}
exec(code, ns)
with open(path, "w", encoding="utf-8") as f:
    f.write(ns["s"])
PY
}

restore_file() {
  local target_file="$1"
  cp "$REPO_ROOT/$target_file" "$TMP_DIR/$target_file"
  chmod a+r "$TMP_DIR/$target_file"
}

run_db_roles_mutant() {
  local name="$1" py_code="$2" target_file="$3"
  TOTAL=$((TOTAL + 1))
  mutate_file "$target_file" "$py_code"
  if bash "$TMP_DIR/scripts/test_db_roles.sh" >/dev/null 2>&1; then
    echo "GAGAL MUTASI (bertahan): $name" >&2
    exit 1
  fi
  KILLED=$((KILLED + 1))
  echo "  TERBUNUH mutan DB roles: $name"
  restore_file "$target_file"
}

run_vault_mutant() {
  local name="$1" py_code="$2" target_file="$3"
  TOTAL=$((TOTAL + 1))
  mutate_file "$target_file" "$py_code"
  if cargo test -p atago-vault-sql --test recovery --test guarded_db --quiet >/dev/null 2>&1; then
    echo "GAGAL MUTASI (bertahan): $name" >&2
    exit 1
  fi
  KILLED=$((KILLED + 1))
  echo "  TERBUNUH mutan vault: $name"
  restore_file "$target_file"
}

run_server_mutant() {
  local name="$1" py_code="$2" target_file="$3"
  TOTAL=$((TOTAL + 1))
  mutate_file "$target_file" "$py_code"
  if ATAGO_DB_TESTS="db_server" bash "$TMP_DIR/scripts/test_db_worker.sh" >/dev/null 2>&1; then
    echo "GAGAL MUTASI (bertahan): $name" >&2
    exit 1
  fi
  KILLED=$((KILLED + 1))
  echo "  TERBUNUH mutan server: $name"
  restore_file "$target_file"
}

echo "=== Menjalankan 10 mutan Paket B ==="
run_db_roles_mutant \
  "M1 bypass gerbang sesi tenant pada record_inbox_reject" \
  'old = "IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN"; assert old in s; s = s.replace(old, "IF false THEN", 1)' \
  "db/migrations/0015_post_reject_device_recovery.sql"

run_db_roles_mutant \
  "M2 matikan cek role_name = API di current_api_session" \
  'old = "AND s.role_name = '\''API'\'';"; assert s.count(old) == 1; s = s.replace(old, ";", 1)' \
  "db/migrations/0015_post_reject_device_recovery.sql"

run_db_roles_mutant \
  "M3 matikan cek device_id di read_device_horizon" \
  'old = "IF v_sess_tenant IS DISTINCT FROM p_tenant_id OR v_sess_device IS DISTINCT FROM p_device_id THEN"; assert old in s; s = s.replace(old, "IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN", 1)' \
  "db/migrations/0015_post_reject_device_recovery.sql"

run_db_roles_mutant \
  "M4 matikan FORCE ROW LEVEL SECURITY pada inbox_rejections" \
  'old = "ALTER TABLE atago.inbox_rejections FORCE ROW LEVEL SECURITY;"; assert s.count(old) == 1; s = s.replace(old, "-- disabled", 1)' \
  "db/migrations/0015_post_reject_device_recovery.sql"

run_vault_mutant \
  "M5 izinkan record() saat ada baris NEEDS_RECOVERY / DEVICE_CHAIN_GAP" \
  'old = "if has_blocking_recovery_rows(&tx)? {"; assert s.count(old) == 1; s = s.replace(old, "if false {", 1)' \
  "crates/atago-vault-sql/src/record.rs"

run_vault_mutant \
  "M6 matikan proteksi anti-rollback pada event ACKED di reconcile_sync_status" \
  'old = "if node.status == OutboxStatus::Acked {"; assert s.count(old) == 1; s = s.replace(old, "if false {", 1)' \
  "crates/atago-vault-sql/src/recovery.rs"

run_vault_mutant \
  "M7 izinkan resign pembalikan terhadap induk REJECTED/SUPERSEDED" \
  'old = "if matches!(st, OutboxStatus::Rejected | OutboxStatus::Superseded) {"; assert s.count(old) == 1; s = s.replace(old, "if false {", 1)' \
  "crates/atago-vault-sql/src/recovery.rs"

run_vault_mutant \
  "M8 matikan verifikasi pencocokan approver step-up di resign_after_reject" \
  'old = "if provided.approver_signer.actor_id() != expected {"; assert s.count(old) == 1; s = s.replace(old, "if false {", 1)' \
  "crates/atago-vault-sql/src/recovery.rs"

run_server_mutant \
  "M9 matikan cek device_id sesi di ingest_sync_batch" \
  'old = "if &event.device_id != expected_device_id {"; assert s.count(old) == 1; s = s.replace(old, "if false {", 1)' \
  "crates/atago-server/src/sync_ingest.rs"

run_server_mutant \
  "M10 matikan cek tenant sesi di begin_api_tx" \
  'old = "if actual_tenant != session.tenant_id {"; assert s.count(old) == 1; s = s.replace(old, "if false {", 1)' \
  "crates/atago-server/src/session.rs"

echo "OK mut_b_recovery (${KILLED}/${TOTAL} mutan terbunuh)"
