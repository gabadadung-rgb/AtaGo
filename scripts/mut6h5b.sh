#!/usr/bin/env bash
# Manual mutation check for PENDING_CAUSAL alarm thresholds, metrics, state transitions, and
# fail-closed stderr reporting (Step 6H-5b, ADR-0108).
set -uo pipefail
export LC_ALL=C

readonly SRC_CFG="crates/atago-admit/src/worker_config.rs"
readonly SRC_ALARM="crates/atago-admit/src/pending_alarm.rs"
readonly SRC_LOG="crates/atago-admit/src/round_log.rs"
readonly TEST_CMD=(cargo test -p atago-admit --test pending_alarm_pure --test worker_config_pure --test worker_config_edge_pure)
readonly TEST_TIMEOUT_SECS=30
readonly EXIT_TIMEOUT=124
readonly EXIT_FAILED=1

cd "$(dirname "${BASH_SOURCE[0]}")/.."
TMP=$(mktemp -d)
cp "$SRC_CFG" "$TMP/worker_config.rs"
cp "$SRC_ALARM" "$TMP/pending_alarm.rs"
cp "$SRC_LOG" "$TMP/round_log.rs"

restore() {
  cp "$TMP/worker_config.rs" "$SRC_CFG"
  cp "$TMP/pending_alarm.rs" "$SRC_ALARM"
  cp "$TMP/round_log.rs" "$SRC_LOG"
}
trap 'restore; rm -rf "$TMP"' EXIT

total=0
killed=0
survived=0
unsound=0

mutate() {
  OLD="$2" NEW="$3" python3 - "$1" <<'PY'
import os
import pathlib
import sys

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
    echo "  [$label] JANGKAR TIDAK COCOK, tidak dijalankan (mutan tidak sah)"
    unsound=$((unsound + 1))
    restore
    return
  fi
  run_tests
  code=$?
  if grep -qE "^error\[|could not compile" "$TMP/out.log"; then
    echo "  [$label] GALAT KOMPILASI (mutan tidak sah)"
    grep -m3 -E "^error" "$TMP/out.log"
    unsound=$((unsound + 1))
  elif [ "$code" -eq "$EXIT_TIMEOUT" ]; then
    echo "  [$label] TERBUNUH (waktu habis)"
    killed=$((killed + 1))
  elif [ "$code" -eq 0 ]; then
    echo "  [$label] SELAMAT (tidak ada uji merah)"
    survived=$((survived + 1))
  else
    echo "  [$label] TERBUNUH oleh:"
    grep -E "^test .* FAILED" "$TMP/out.log" | sed 's/^/    /'
    killed=$((killed + 1))
  fi
  restore
}

echo "=== BASE: tanpa mutasi (harus hijau) ==="
if run_tests; then
  echo "  [BASE] hijau"
else
  echo "  [BASE] MERAH: hentikan, mutasi tidak berarti"
  tail -n 15 "$TMP/out.log"
  exit "$EXIT_FAILED"
fi

run_mutant "M1 pending_alarm_max_count diberi nilai bawaan" "$SRC_CFG"   '.ok_or(ConfigError::MissingPendingAlarmMaxCount)?;' '.unwrap_or(10);'
run_mutant "M2 pending_alarm_max_age_secs diberi nilai bawaan" "$SRC_CFG"   '.ok_or(ConfigError::MissingPendingAlarmMaxAgeSecs)?;' '.unwrap_or(60);'
run_mutant "M3 ambang batas nol diterima" "$SRC_CFG"   'if parsed < MIN_PENDING_ALARM_THRESHOLD {' 'if false {'
run_mutant "M4 duplikasi pending_alarm_max_age_secs diabaikan" "$SRC_CFG"   'if slot.is_some() {
        return Err(ConfigError::DuplicateKey { line });
    }
    let mut candidate = None;' 'let mut candidate = None;'
run_mutant "M5 perkalian umur meluap tidak ditolak" "$SRC_CFG"   'if secs.checked_mul(MICROS_PER_SEC).is_none() {' 'if false {'
run_mutant "M6 perbandingan count diubah dari >= menjadi >" "$SRC_ALARM"   'let count_exceeded = stats.count >= thresholds.max_count;' 'let count_exceeded = stats.count > thresholds.max_count;'
run_mutant "M7 perbandingan age diubah dari >= menjadi >" "$SRC_ALARM"   'let age_exceeded = stats.oldest_age_secs() >= thresholds.max_age_secs;' 'let age_exceeded = stats.oldest_age_secs() > thresholds.max_age_secs;'
run_mutant "M8 jam mundur menghasilkan umur besar" "$SRC_ALARM"   'if diff <= 0 {' 'if false {'
run_mutant "M9 pengulangan status alarm yang sama tidak ditekan" "$SRC_ALARM"   'if current == previous {' 'if false {'
run_mutant "M10 galat baca statistik memalsukan pemulihan normal" "$SRC_ALARM" \
  'if let Ok(stats) = &outcome.report.pending_stats {' \
  'let fallback = PendingStats { count: 0, oldest_age_micros: None }; let stats = outcome.report.pending_stats.as_ref().unwrap_or(&fallback); {'
run_mutant "M11 kegagalan flush pada baris alarm diabaikan" "$SRC_LOG"   'out.flush().map_err(write_failed)' 'Ok(())'
run_mutant "M12 baris transisi alarm tidak ditulis ke stderr" "$SRC_LOG" \
  '        for transition in self.alarm_tracker.observe_round(round) {
            let line = format_alarm_transition(&transition);
            write_line_flushed(&mut self.out, &line)?;
        }' \
  '        for transition in self.alarm_tracker.observe_round(round) {
            let _ = format_alarm_transition(&transition);
        }'

echo "=== Verifikasi pemulihan ==="
restore
echo "  total=$total terbunuh=$killed selamat=$survived tidak_sah=$unsound"
if [ "$survived" -eq 0 ] && [ "$unsound" -eq 0 ] && [ "$killed" -eq "$total" ]; then
  echo "OK mut6h5b"
  exit 0
fi
echo "GAGAL mut6h5b"
exit "$EXIT_FAILED"
