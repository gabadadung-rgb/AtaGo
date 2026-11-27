#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/atago-mut-a4.XXXXXX")"
export CARGO_TARGET_DIR="$TMP_DIR/target"

cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

tar --exclude='.git' --exclude='target' -cf - -C "$REPO_ROOT" . | tar -xf - -C "$TMP_DIR"
cd "$TMP_DIR"

echo "=== Baseline A4 (tanpa mutasi) ==="
cargo test -p atago-core --features foundation-ed25519 --test quarantine_offline_window --quiet
cargo test -p atago-vault-sql --test guarded_db --quiet

run_mutant() {
  local name="$1"
  local py_code="$2"
  local target_file="$3"

  cp "$REPO_ROOT/$target_file" "$TMP_DIR/$target_file"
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

  if cargo test -p atago-core --features foundation-ed25519 --test quarantine_offline_window --quiet >/dev/null 2>&1 \
     && cargo test -p atago-vault-sql --test guarded_db --quiet >/dev/null 2>&1; then
    echo "LOLOS (mutan bertahan!): $name"
    exit 1
  else
    echo "  TERBUNUH mutan: $name"
  fi
  cp "$REPO_ROOT/$target_file" "$TMP_DIR/$target_file"
}

echo "=== Menjalankan 5 mutan A4 ==="
run_mutant "M1 izinkan physical_micros < 0 di resolve_local_occurred_at" \
  'old = "if physical_micros < 0 {"; assert s.count(old) == 1; s = s.replace(old, "if false {", 1)' \
  "crates/atago-core/src/clock_drift_check.rs"

run_mutant "M2 matikan batas rollback > MAX_CLOCK_DRIFT_MICROS" \
  'old = "if last.abs_diff(physical_micros) > MAX_CLOCK_DRIFT_MICROS {"; assert s.count(old) == 1; s = s.replace(old, "if false {", 1)' \
  "crates/atago-core/src/clock_drift_check.rs"

run_mutant "M3 jangan majukan HLC +1 saat rollback <= 15m" \
  'old = "last.checked_add(1).ok_or(DomainError::InvalidTimestamp)?"; assert s.count(old) == 1; s = s.replace(old, "physical_micros", 1)' \
  "crates/atago-core/src/clock_drift_check.rs"

run_mutant "M4 matikan cek cert_window.contains" \
  'old = "if !cert_window.contains(effective) {"; assert s.count(old) == 1; s = s.replace(old, "if false {", 1)' \
  "crates/atago-core/src/clock_drift_check.rs"

run_mutant "M5 jangan simpan last_local_occurred_at di commit_records" \
  'old = "upsert_meta(tx, META_KEY_LAST_LOCAL_OCCURRED_AT, &hwm)?;"; assert s.count(old) == 1; s = s.replace(old, "", 1)' \
  "crates/atago-vault-sql/src/record.rs"

echo "OK mut_a4_client_clock (5/5 mutan terbunuh)"
