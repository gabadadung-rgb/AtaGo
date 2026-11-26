#!/usr/bin/env bash
# Manual mutation check for the sequential multi-tenant loop (Step 6G-3, ADR-0100).
# Each mutant changes one rule of crates/atago-admit/src/tenant_loop.rs and must turn at
# least one test red. The source is restored from a private copy on every exit.
#
# Usage: scripts/mut6g3.sh
# Exit codes: 0 every mutant was killed and the file is restored, 1 a mutant survived, an anchor
# did not match, the baseline was red, or the restore failed.
set -uo pipefail
export LC_ALL=C

readonly SRC="crates/atago-admit/src/tenant_loop.rs"
readonly TEST_CMD=(cargo test -p atago-admit --test tenant_loop_pure)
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

run_mutant "M1 registry menerima daftar tipe kosong" \
  'if config.event_types.is_empty() {' 'if false && config.event_types.is_empty() {'
run_mutant "M2 registry menerima nama tercadang approve" \
  'DomainError::ReservedEventType => ConfigError::ReservedEventTypeName { line: 0 },' 'DomainError::ReservedEventType => ConfigError::InvalidEventType { line: 0 },'
run_mutant "M3 registry menerima versi skema 0" \
  'version < MIN_SCHEMA_VERSION' 'false && version < MIN_SCHEMA_VERSION'
run_mutant "M4 registry mengabaikan kebijakan step_up" \
  'let policy = if entry.step_up {' 'let policy = if false && entry.step_up {'
run_mutant "M5 runner menerima daftar tenant kosong" \
  'if config.tenants.is_empty() {' 'if false && config.tenants.is_empty() {'
run_mutant "M6 runner menerima tenant_id ganda" \
  'if !seen.insert(tenant.tenant_id) {' 'if false && !seen.insert(tenant.tenant_id) {'
run_mutant "M7 SessionNotActive tidak dianggap evictable" \
  'WorkerError::SessionNotActive' 'WorkerError::InvalidWorkerId'
run_mutant "M8 SessionTenantMismatch tidak dianggap evictable" \
  'WorkerError::SessionTenantMismatch' 'WorkerError::InvalidWorkerId'
run_mutant "M9 InvalidWorkerId tidak dianggap evictable" \
  'WorkerError::InvalidWorkerId' 'WorkerError::SessionNotActive'
run_mutant "M10 DatabaseUnavailable ikut dianggap evictable" \
  'WorkerError::InvalidWorkerId' 'WorkerError::InvalidWorkerId | WorkerError::DatabaseUnavailable'
run_mutant "M11 tenant yang dikeluarkan tetap dicoba ulang pada putaran berikutnya" \
  'evicted.push(TenantEviction {' 'still_active.push(entry.clone()); evicted.push(TenantEviction {'
run_mutant "M12 run_once mengembalikan Ok meski ada tenant dikeluarkan" \
  'if round.evicted.is_empty() {' 'if true || round.evicted.is_empty() {'

echo "=== Verifikasi pemulihan ==="
restored=1
if cmp -s "$SRC" "$TMP/original.rs"; then
  echo "OK: tenant_loop.rs sama dengan salinan awal"
else
  echo "GAGAL pulih: $SRC"
  restored=0
fi

echo "=== Ringkasan: $total mutan, $killed terbunuh, $survived selamat, $unsound tidak sah ==="
if [ "$survived" -gt 0 ] || [ "$unsound" -gt 0 ] || [ "$restored" -eq 0 ]; then
  exit "$EXIT_FAILED"
fi
