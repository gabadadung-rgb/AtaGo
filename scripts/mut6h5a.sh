#!/usr/bin/env bash
# Manual mutation check for the round log (Step 6H-5a, ADR-0107). Each mutant changes one rule
# of round_log.rs or tenant_loop.rs and must turn at least one test red. Both sources are
# restored from private copies on every exit.
#
# Usage: scripts/mut6h5a.sh
# Exit codes: 0 every mutant was killed and the files are restored, 1 a mutant survived, an
# anchor did not match, the baseline was red, or the restore failed.
set -uo pipefail
export LC_ALL=C

readonly SRC_LOG="crates/atago-admit/src/round_log.rs"
readonly SRC_LOOP="crates/atago-admit/src/tenant_loop.rs"
readonly TEST_CMD=(cargo test -p atago-admit --test round_log_pure --test tenant_loop_pure)
readonly TEST_TIMEOUT_SECS=900
readonly EXIT_TIMEOUT=124
readonly EXIT_FAILED=1

cd "$(dirname "${BASH_SOURCE[0]}")/.."
TMP=$(mktemp -d)
cp "$SRC_LOG" "$TMP/round_log.rs"
cp "$SRC_LOOP" "$TMP/tenant_loop.rs"

restore() {
  cp "$TMP/round_log.rs" "$SRC_LOG"
  cp "$TMP/tenant_loop.rs" "$SRC_LOOP"
}
trap 'restore; rm -rf "$TMP"' EXIT

total=0
killed=0
survived=0
unsound=0

mutate() { # mutate <src> <old> <new>: exactly one occurrence, or nothing changes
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

run_tests() { # log in $TMP/out.log, returns the test exit code
  timeout "$TEST_TIMEOUT_SECS" "${TEST_CMD[@]}" > "$TMP/out.log" 2>&1
}

run_mutant() { # run_mutant <label> <src> <old> <new>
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
    echo "  [$label] TERBUNUH (waktu habis, loop tidak berhenti)"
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

run_mutant "M1 sweep berisi dianggap sepi" "$SRC_LOG" \
  '&& report.sweep.reports.is_empty()' '&& true'
run_mutant "M2 galat sweep saja dianggap sepi" "$SRC_LOG" \
  '&& report.sweep.sweep_error.is_none()' '&& true'
run_mutant "M3 baris diklaim tanpa event dianggap sepi" "$SRC_LOG" \
  'report.claimed == 0' 'true'
run_mutant "M4 eviction tidak ditulis" "$SRC_LOG" \
  'out.push(format_eviction(eviction));' 'let _ = format_eviction(eviction);'
run_mutant "M5 flush dihapus" "$SRC_LOG" \
  'out.flush().map_err(write_failed)?;' 'let _ = &out;'
run_mutant "M6 galat tulis dibuang" "$SRC_LOG" \
  'writeln!(out, "{line}").map_err(write_failed)?;' 'let _ = writeln!(out, "{line}");'
run_mutant "M7 cascade tidak ditelusuri" "$SRC_LOG" \
  'for nested in &pending.cascaded {' 'for nested in pending.cascaded.iter().take(0) {'
run_mutant "M8 label mark tertukar" "$SRC_LOG" \
  '"mark:{}"' '"cascade:{}"'
run_mutant "M9 label cascade tertukar" "$SRC_LOG" \
  '"cascade:{}"' '"mark:{}"'
run_mutant "M10 panjang SQLSTATE tidak diperiksa" "$SRC_LOG" \
  'sqlstate.len() == SQLSTATE_LEN' 'true'
run_mutant "M11 huruf besar SQLSTATE tidak diterima" "$SRC_LOG" \
  'byte.is_ascii_uppercase() || byte.is_ascii_digit()' 'byte.is_ascii_digit()'
run_mutant "M12 putaran eviction --once tidak ditulis" "$SRC_LOG" \
  'write_round_log(out, &round).map_err(LoopStopError::from)?;' 'let _ = &round;'
run_mutant "M13 putaran sukses --once tidak ditulis" "$SRC_LOG" \
  'Ok(round) => write_round_log(out, &round).map_err(LoopStopError::from),' 'Ok(_) => Ok(()),'
run_mutant "M14 galat observer diabaikan oleh run_loop" "$SRC_LOOP" \
  'return LoopStopError::from(error);' 'let _ = error;'

echo "=== Verifikasi pemulihan ==="
restore
echo "  total=$total terbunuh=$killed selamat=$survived tidak_sah=$unsound"
if [ "$survived" -eq 0 ] && [ "$unsound" -eq 0 ] && [ "$killed" -eq "$total" ]; then
  echo "OK mut6h5a"
  exit 0
fi
echo "GAGAL mut6h5a"
exit "$EXIT_FAILED"
