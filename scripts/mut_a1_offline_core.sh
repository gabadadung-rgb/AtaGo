#!/usr/bin/env bash
# Manual mutation check for ADR-0111 Irisan A1 (atago-core).
set -uo pipefail
export LC_ALL=C

readonly SRC_CLK="crates/atago-core/src/clock_drift_check.rs"
readonly SRC_DEC="crates/atago-core/src/admit_stages_decide.rs"
readonly SRC_REL="crates/atago-core/src/quarantine_release.rs"
readonly TEST_CMD=(
  cargo test -p atago-core --features foundation-ed25519
  --test quarantine_offline_window
  --test quarantine_release
  --test admit_check_09
  --test admit_stages_authorize
  --test admit_stages_decide
)
readonly TEST_TIMEOUT_SECS=300
readonly EXIT_TIMEOUT=124
readonly EXIT_FAILED=1

cd "$(dirname "${BASH_SOURCE[0]}")/.."
TMP=$(mktemp -d)
cp "$SRC_CLK" "$TMP/clock_drift_check.rs"
cp "$SRC_DEC" "$TMP/admit_stages_decide.rs"
cp "$SRC_REL" "$TMP/quarantine_release.rs"

restore() {
  cp "$TMP/clock_drift_check.rs" "$SRC_CLK"
  cp "$TMP/admit_stages_decide.rs" "$SRC_DEC"
  cp "$TMP/quarantine_release.rs" "$SRC_REL"
}
trap 'restore; rm -rf "$TMP"' EXIT

total=0
killed=0
survived=0
unsound=0

mutate() {
  OLD="$2" NEW="$3" python3 - "$1" <<'PY'
import os, pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
old, new = os.environ["OLD"], os.environ["NEW"]
if text.count(old) != 1:
    print("  jangkar ditemukan", text.count(old), "kali, harus tepat 1")
    sys.exit(1)
path.write_text(text.replace(old, new))
PY
}

run_tests() {
  timeout "$TEST_TIMEOUT_SECS" "${TEST_CMD[@]}" > "$TMP/out.log" 2>&1
}

run_mutant() {
  local label=$1 code
  total=$((total + 1))
  echo "=== $label ==="
  if ! mutate "$2" "$3" "$4"; then
    echo "  [$label] JANGKAR TIDAK COCOK (mutan tidak sah)"
    unsound=$((unsound + 1))
    restore
    return
  fi
  run_tests
  code=$?
  if grep -qE "^error\[|could not compile" "$TMP/out.log"; then
    echo "  [$label] GALAT KOMPILASI (mutan tidak sah)"
    unsound=$((unsound + 1))
  elif [ "$code" -eq "$EXIT_TIMEOUT" ]; then
    echo "  [$label] TERBUNUH (timeout)"
    killed=$((killed + 1))
  elif [ "$code" -eq 0 ]; then
    echo "  [$label] SELAMAT (tidak ada uji merah)"
    survived=$((survived + 1))
  else
    echo "  [$label] TERBUNUH"
    killed=$((killed + 1))
  fi
  restore
}

echo "=== BASE: tanpa mutasi ==="
if ! run_tests; then
  echo "  [BASE] MERAH"
  tail -n 20 "$TMP/out.log"
  exit "$EXIT_FAILED"
fi
echo "  [BASE] hijau"

run_mutant "M1 negative occurred_at not rejected" "$SRC_CLK" \
  'if occurred_at < 0 || future_excess {' 'if future_excess {'
run_mutant "M2 future > 15m not rejected" "$SRC_CLK" \
  'occurred_at > clock_now && occurred_at.abs_diff(clock_now) > MAX_CLOCK_DRIFT_MICROS;' 'false;'
run_mutant "M3 rollback not detected" "$SRC_CLK" \
  'occurred_at < prev && prev.abs_diff(occurred_at) > tolerance_micros.unsigned_abs()' 'false'
run_mutant "M4 PendingReprocess triggers rollback" "$SRC_CLK" \
  '| AdmissionMode::PendingReprocess { .. } => false,' '| AdmissionMode::PendingReprocess { .. } => true,'
run_mutant "M5 PendingReprocess uses clock_now instead of parked_at" "$SRC_CLK" \
  'AdmissionMode::PendingReprocess { parked_at_micros } => parked_at_micros,' 'AdmissionMode::PendingReprocess { .. } => clock_now,'
run_mutant "M6 StrictLww weakened to offline_policy" "$SRC_CLK" \
  'TimePolicy::StrictLww => MIN_OFFLINE_NORMAL_AGE_MICROS,' 'TimePolicy::StrictLww => offline_policy.max_normal_age_micros(),'
run_mutant "M7 OfflinePolicy allows < 15m" "$SRC_CLK" \
  '(MIN_OFFLINE_NORMAL_AGE_MICROS..=MAX_OFFLINE_NORMAL_AGE_MICROS)' '(0..=MAX_OFFLINE_NORMAL_AGE_MICROS)'
run_mutant "M8 #14b/#14c overrides #14a RevokedOrStale" "$SRC_DEC" \
  '    if check_device_status(proof.device_record()) == DeviceStanding::Quarantine {
        return AdmitOutcome {
            decision: Decision::Quarantine,
            quarantine_reason: Some(QuarantineReason::RevokedOrStaleDevice),
        };
    }
    if let Some(reason) = proof.time_quarantine() {
        return AdmitOutcome {
            decision: Decision::Quarantine,
            quarantine_reason: Some(reason),
        };
    }' \
  '    if let Some(reason) = proof.time_quarantine() {
        return AdmitOutcome {
            decision: Decision::Quarantine,
            quarantine_reason: Some(reason),
        };
    }
    if check_device_status(proof.device_record()) == DeviceStanding::Quarantine {
        return AdmitOutcome {
            decision: Decision::Quarantine,
            quarantine_reason: Some(QuarantineReason::RevokedOrStaleDevice),
        };
    }'
run_mutant "M9 empty release event_ids allowed" "$SRC_REL" \
  'if cmd.event_ids.is_empty() {' 'if false {'
run_mutant "M10 release prefix omitted" "$SRC_REL" \
  'out.extend_from_slice(QUARANTINE_RELEASE_PREFIX);' 'let _ = QUARANTINE_RELEASE_PREFIX;'

restore
echo "=== Ringkasan mut_a1_offline_core ==="
echo "  total=$total terbunuh=$killed selamat=$survived tidak_sah=$unsound"
if [ "$survived" -eq 0 ] && [ "$unsound" -eq 0 ] && [ "$killed" -eq "$total" ]; then
  echo "OK mut_a1_offline_core"
  exit 0
fi
exit "$EXIT_FAILED"
