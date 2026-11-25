#!/usr/bin/env bash
# Manual mutation check for the worker configuration parser (Step 6G-1, ADR-0100).
# Each mutant changes one rule of crates/atago-admit/src/worker_config.rs and must turn at
# least one test red. The source is restored from a private copy on every exit.
#
# Usage: scripts/mut6g1.sh
# Exit codes: 0 every mutant was killed and the file is restored, 1 a mutant survived, an anchor
# did not match, the baseline was red, or the restore failed.
set -uo pipefail
export LC_ALL=C

readonly SRC="crates/atago-admit/src/worker_config.rs"
readonly TEST_CMD=(cargo test -p atago-admit --test worker_config_pure --test worker_config_edge_pure)
readonly EXIT_FAILED=1

cd "$(dirname "${BASH_SOURCE[0]}")/.."
TMP=$(mktemp -d)
cp "$SRC" "$TMP/original.rs"
trap 'cp "$TMP/original.rs" "$SRC"; rm -rf "$TMP"' EXIT

total=0
killed=0
survived=0
unsound=0

restore() { cp "$TMP/original.rs" "$SRC"; }

mutate() { # mutate <old> <new>: exactly one occurrence, or nothing changes
  OLD="$1" NEW="$2" python3 - "$SRC" <<'PY'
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

run_tests() { # run_tests: log in $TMP/out.log, returns the test exit code
  "${TEST_CMD[@]}" > "$TMP/out.log" 2>&1
}

run_mutant() { # run_mutant <label> <old> <new>
  local label=$1 code
  total=$((total + 1))
  echo "=== $label ==="
  if ! mutate "$2" "$3"; then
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

run_mutant "M1 tenant_id ganda diterima" \
  'return Err(ConfigError::DuplicateTenant { line });' 'let _ = line;'
run_mutant "M2 nama tipe ganda diterima" \
  'return Err(ConfigError::DuplicateEventType { line });' 'let _ = line;'
run_mutant "M3 nama approve diterima" \
  'if name == RESERVED_TYPE_NAME {' 'if false && name == RESERVED_TYPE_NAME {'
run_mutant "M4 versi skema 0 diterima" \
  'if version < MIN_SCHEMA_VERSION {' 'if false && version < MIN_SCHEMA_VERSION {'
run_mutant "M5 step_up salah nilai dianggap no" \
  '_ => None,' '_ => Some(false),'
run_mutant "M6 baris komentar tidak dilewati" \
  'if trimmed.is_empty() || trimmed.starts_with(COMMENT_PREFIX) {' 'if trimmed.is_empty() {'
run_mutant "M7 pengaturan tunggal boleh ganda" \
  'if slot.is_some() {' 'if false && slot.is_some() {'
run_mutant "M8 panjang heks tidak diperiksa" \
  'if text.len() != ID_HEX_LEN {' 'if false && text.len() != ID_HEX_LEN {'
run_mutant "M9 kolom ketiga di tenant diterima" \
  'let (Some(tenant), Some(session), None) = (tenant, session, extra) else {' \
  'let (Some(tenant), Some(session), _) = (tenant, session, extra) else {'
run_mutant "M10 daftar tipe kosong diterima" \
  'if self.event_types.is_empty() {' 'if false && self.event_types.is_empty() {'
run_mutant "M11 daftar tenant kosong diterima" \
  'if self.tenants.is_empty() {' 'if false && self.tenants.is_empty() {'
run_mutant "M12 nilai berspasi diterima" \
  'if value.is_empty() || value.chars().any(char::is_whitespace) {' 'if value.is_empty() {'

echo "=== Verifikasi pemulihan ==="
restored=1
if cmp -s "$SRC" "$TMP/original.rs"; then
  echo "OK: worker_config.rs sama dengan salinan awal"
else
  echo "GAGAL pulih: $SRC"
  restored=0
fi

echo "=== Ringkasan: $total mutan, $killed terbunuh, $survived selamat, $unsound tidak sah ==="
if [ "$survived" -gt 0 ] || [ "$unsound" -gt 0 ] || [ "$restored" -eq 0 ]; then
  exit "$EXIT_FAILED"
fi
