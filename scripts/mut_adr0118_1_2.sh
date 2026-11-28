#!/usr/bin/env bash
# Uji mutasi ADR-0118 Butir 1.2: horizon 90 hari STALE->REVOKED, batas keras PENDING_CAUSAL per tenant, dan alarm U3.
set -euo pipefail
export LC_ALL=C

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/atago-mut-0118-1-2.XXXXXX")"
export CARGO_TARGET_DIR="$TMP_DIR/target"

cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

tar --exclude='.git' --exclude='target' -cf - -C "$REPO_ROOT" . | tar -xf - -C "$TMP_DIR"
chmod -R a+rX "$TMP_DIR"
cd "$TMP_DIR"

echo "=== Baseline ADR-0118 Butir 1.2 (tanpa mutasi) ==="
cargo test -p atago-admit --test pending_cap_and_stuck_alarm_pure --test worker_config_pure --test worker_config_edge_pure --test round_log_pure --quiet
bash "$TMP_DIR/scripts/test_db_roles.sh" >/dev/null
ATAGO_DB_TESTS="db_pending_cap_and_stale_horizon db_quarantine_release" bash "$TMP_DIR/scripts/test_db_worker.sh" >/dev/null

KILLED=0
TOTAL=0

mutate_file() {
  local target_file="$1" py_code="$2"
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

run_mutant() {
  local label="$1" kind="$2" target_file="$3" py_code="$4"
  TOTAL=$((TOTAL + 1))
  mutate_file "$target_file" "$py_code"
  local survived=0
  case "$kind" in
    admit_pure)
      cargo test -p atago-admit --test pending_cap_and_stuck_alarm_pure --test worker_config_pure --test worker_config_edge_pure --test round_log_pure --quiet >/dev/null 2>&1 && survived=1 || true
      ;;
    db_roles)
      bash "$TMP_DIR/scripts/test_db_roles.sh" >/dev/null 2>&1 && survived=1 || true
      ;;
    db_worker)
      ATAGO_DB_TESTS="db_pending_cap_and_stale_horizon db_quarantine_release" bash "$TMP_DIR/scripts/test_db_worker.sh" >/dev/null 2>&1 && survived=1 || true
      ;;
    *)
      echo "GAGAL: kind mutan tidak dikenal: $kind" >&2
      exit 2
      ;;
  esac
  if ((survived == 1)); then
    echo "GAGAL MUTASI (bertahan): $label" >&2
    exit 1
  fi
  KILLED=$((KILLED + 1))
  echo "  TERBUNUH [$kind]: $label"
  restore_file "$target_file"
}

echo "=== Menjalankan 10 mutan ADR-0118 Butir 1.2 ==="

run_mutant "M1 matikan konversi PENDING_CAUSAL ke QUARANTINE di plan_pending_as_quarantine" admit_pure \
  "crates/atago-admit/src/apply_plan.rs" \
  'anchor = "pub fn plan_pending_as_quarantine("; idx = s.index(anchor); tail = s[idx:]; old = "decision: Decision::Quarantine,"; assert old in tail; s = s[:idx] + tail.replace(old, "decision: Decision::PendingCausal,", 1)'

run_mutant "M2 ubah operator >= menjadi > pada evaluate_stuck_alarm_state" admit_pure \
  "crates/atago-admit/src/stuck_alarm.rs" \
  'old = "stats.oldest_age_secs() >= thresholds.max_age_secs"; assert s.count(old) == 1; s = s.replace(old, "stats.oldest_age_secs() > thresholds.max_age_secs", 1)'

run_mutant "M3 matikan transisi Normal -> Alarm pada StuckAlarmTracker::observe_tenant" admit_pure \
  "crates/atago-admit/src/stuck_alarm.rs" \
  'old = "if current == previous {"; assert s.count(old) == 1; s = s.replace(old, "if true {", 1)'

run_mutant "M4 terima max_pending_per_tenant = 0 di worker_config.rs" admit_pure \
  "crates/atago-admit/src/worker_config.rs" \
  'old = "set_once_positive_u64(&mut builder.max_pending_per_tenant, line, value)"; assert s.count(old) == 1; s = s.replace(old, "builder.max_pending_per_tenant = Some(value.trim().parse().unwrap_or(0)); Ok(())", 1)'

run_mutant "M5 matikan verifikasi sesi tenant di expire_stale_devices_beyond_horizon (migrasi 0018)" db_roles \
  "db/migrations/0018_pending_cap_and_stale_horizon.sql" \
  'anchor = "tenant_id and non-negative now_us are required"; idx = s.index(anchor); tail = s[idx:]; old = "IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN"; assert old in tail; s = s[:idx] + tail.replace(old, "IF false THEN", 1)'

run_mutant "M6 ubah horizon 90 hari menjadi 120 hari di expire_stale_devices_beyond_horizon (migrasi 0018)" db_roles \
  "db/migrations/0018_pending_cap_and_stale_horizon.sql" \
  'old = "interval '\''90 days'\''"; assert s.count(old) == 1; s = s.replace(old, "interval '\''120 days'\''", 1)'

run_mutant "M7 buka hak EXECUTE PUBLIC pada expire_stale_devices_beyond_horizon (migrasi 0018)" db_roles \
  "db/migrations/0018_pending_cap_and_stale_horizon.sql" \
  'old = "REVOKE ALL ON FUNCTION atago.expire_stale_devices_beyond_horizon(uuid, bigint) FROM PUBLIC;"; assert s.count(old) == 1; s = s.replace(old, "GRANT EXECUTE ON FUNCTION atago.expire_stale_devices_beyond_horizon(uuid, bigint) TO PUBLIC;", 1)'

run_mutant "M8 matikan expire_stale_devices pada awal process_batch" db_worker \
  "crates/atago-admit/src/process_batch.rs" \
  'old = "expire_stale_devices(client, session, now_start)?;"; assert s.count(old) == 1; s = s.replace(old, "// disabled", 1)'

run_mutant "M9 ubah >= menjadi > pada enforce_pending_capacity di process_batch" db_worker \
  "crates/atago-admit/src/process_batch.rs" \
  'old = "if stats.count >= deps.max_pending_per_tenant {"; assert s.count(old) == 1; s = s.replace(old, "if stats.count > deps.max_pending_per_tenant {", 1)'

run_mutant "M10 matikan pagar 10.000 baris pending di apply_admitted (migrasi 0018)" db_worker \
  "db/migrations/0018_pending_cap_and_stale_horizon.sql" \
  'old = "IF v_pending_count >= 10000 THEN"; assert s.count(old) == 1; s = s.replace(old, "IF false THEN", 1)'

echo "OK mut_adr0118_1_2 (${KILLED}/${TOTAL} mutan terbunuh)"
