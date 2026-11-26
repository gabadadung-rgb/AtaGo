#!/usr/bin/env bash
# Manual mutation check for the reserved event type name `approve` (Step 6H-4, ADR-0106).
# Each mutant weakens or widens the guard in crates/atago-core/src/type_registry.rs and must turn
# at least one test red. The source is restored from a private copy on every exit.
#
# Usage: scripts/mut6h4.sh
# Exit codes: 0 every mutant was killed and the file is restored, 1 otherwise.
set -uo pipefail
export LC_ALL=C

readonly SRC="crates/atago-core/src/type_registry.rs"
readonly TEST_CMD=(cargo test -p atago-core --features foundation-ed25519 --test type_registry_reserved)
readonly EXIT_FAILED=1
readonly GUARD='if event_type == APPROVE_ACTION {'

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

run_tests() {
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

run_mutant "M1 pagar dimatikan" \
  "$GUARD" 'if false && event_type == APPROVE_ACTION {'
run_mutant "M2 pagar melebar ke nama yang memuat approve" \
  "$GUARD" 'if event_type.contains(APPROVE_ACTION) {'
run_mutant "M3 pagar mengabaikan huruf besar-kecil" \
  "$GUARD" 'if event_type.eq_ignore_ascii_case(APPROVE_ACTION) {'
run_mutant "M4 pagar memangkas spasi" \
  "$GUARD" 'if event_type.trim() == APPROVE_ACTION {'
run_mutant "M5 pagar kalah oleh daftar skema kosong" \
  "$GUARD" 'if event_type == APPROVE_ACTION && !schema_versions.is_empty() {'
run_mutant "M6 varian galat salah" \
  'return Err(DomainError::ReservedEventType);' 'return Err(DomainError::EmptyEventType);'

echo "=== Verifikasi pemulihan ==="
restored=1
if cmp -s "$SRC" "$TMP/original.rs"; then
  echo "OK: type_registry.rs sama dengan salinan awal"
else
  echo "GAGAL pulih: $SRC"
  restored=0
fi

echo "=== Ringkasan: $total mutan, $killed terbunuh, $survived selamat, $unsound tidak sah ==="
if [ "$survived" -gt 0 ] || [ "$unsound" -gt 0 ] || [ "$restored" -eq 0 ]; then
  exit "$EXIT_FAILED"
fi
