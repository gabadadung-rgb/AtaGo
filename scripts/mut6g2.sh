#!/usr/bin/env bash
# Manual mutation check for the trusted owner public key file loader (Step 6G-2, ADR-0099).
# Each mutant changes one fail-closed rule of crates/atago-admit/src/file_owner_keys.rs and must
# turn at least one test red. The source is restored from a private copy on every exit.
#
# Usage: scripts/mut6g2.sh
# Exit codes: 0 every mutant was killed and the file is restored, 1 a mutant survived, an anchor
# did not match, the baseline was red, or the restore failed.
set -uo pipefail
export LC_ALL=C

readonly SRC="crates/atago-admit/src/file_owner_keys.rs"
readonly TEST_CMD=(cargo test -p atago-admit --test file_owner_keys_pure --test file_owner_keys_io)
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
  'return Err(OwnerKeyConfigError::DuplicateTenantKey { line });' 'let _ = line;'
run_mutant "M2 berkas kosong diterima" \
  'if keys.is_empty() {' 'if false && keys.is_empty() {'
run_mutant "M3 pemeriksaan kelengkapan tenant dilewati" \
  'verify_required_tenants(&keys, required_tenants)?;' 'let _ = (&keys, required_tenants);'
run_mutant "M4 tenant hilang di daftar tidak ditolak" \
  'if !keys.contains_key(&tenant.tenant_id) {' 'if false && !keys.contains_key(&tenant.tenant_id) {'
run_mutant "M5 baris komentar tidak dilewati" \
  'if trimmed.is_empty() || trimmed.starts_with(COMMENT_PREFIX) {' 'if trimmed.is_empty() {'
run_mutant "M6 kolom ketiga pada baris diterima" \
  'let (Some(tenant_hex), Some(key_hex), None) = (parts.next(), parts.next(), parts.next()) else {' \
  'let (Some(tenant_hex), Some(key_hex), _) = (parts.next(), parts.next(), parts.next()) else {'
run_mutant "M7 panjang heks tidak diperiksa" \
  'if text.len() != expected_len {' 'if false && text.len() != expected_len {'
run_mutant "M8 owner_pub selalu mengembalikan None" \
  'Ok(self.keys.get(tenant_id).copied())' 'let _ = tenant_id; Ok(None)'
run_mutant "M9 owner_pub mengembalikan kunci nol untuk tenant tak dikenal" \
  'Ok(self.keys.get(tenant_id).copied())' 'let _ = tenant_id; Ok(Some([0u8; PUBLIC_KEY_LEN]))'
run_mutant "M10 Debug membocorkan map kunci mentah" \
  '.field("tenant_count", &self.keys.len())' '.field("keys", &self.keys)'

echo "=== Verifikasi pemulihan ==="
restored=1
if cmp -s "$SRC" "$TMP/original.rs"; then
  echo "OK: file_owner_keys.rs sama dengan salinan awal"
else
  echo "GAGAL pulih: $SRC"
  restored=0
fi

echo "=== Ringkasan: $total mutan, $killed terbunuh, $survived selamat, $unsound tidak sah ==="
if [ "$survived" -gt 0 ] || [ "$unsound" -gt 0 ] || [ "$restored" -eq 0 ]; then
  exit "$EXIT_FAILED"
fi
