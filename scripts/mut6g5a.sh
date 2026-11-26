#!/usr/bin/env bash
# Manual mutation check for the strict OpenBao Transit response reader (Step 6H-2, ADR-0105).
# Each mutant changes one fail-closed rule of crates/atago-admit/src/transit_response.rs and must
# turn at least one test red. The source is restored from a private copy on every exit.
#
# Not mutated on purpose (equivalent mutants, see ADR-0105): the escape check on the signature value
# (a backslash is never valid base64) and the trailing-bits check for a single '=' pad (any input
# reaching it has a length that is not 64 bytes, so the length check refuses it anyway).
#
# Usage: scripts/mut6g5a.sh
# Exit codes: 0 every mutant was killed and the file is restored, 1 a mutant survived, an anchor
# did not match, the baseline was red, or the restore failed.
set -uo pipefail
export LC_ALL=C

readonly SRC="crates/atago-admit/src/transit_response.rs"
readonly TEST_CMD=(cargo test -p atago-admit --test openbao_response_parse_pure --test openbao_signer_pure)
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

run_mutant "M1 kunci errors di akar diabaikan" \
  'KEY_ERRORS => None,' 'KEY_ERRORS => reader.skip_value(ROOT_DEPTH),'
run_mutant "M2 teks setelah objek diterima" \
  'if !self.at_end() {' 'if false && !self.at_end() {'
run_mutant "M3 kunci data ganda diterima" \
  $'KEY_DATA => {\n                    if signature.is_some() {' \
  $'KEY_DATA => {\n                    if false && signature.is_some() {'
run_mutant "M4 kunci signature ganda diterima" \
  $'if signature.is_some() {\n                return None;\n            }\n            let value = reader.parse_string()?;' \
  $'if false && signature.is_some() {\n                return None;\n            }\n            let value = reader.parse_string()?;'
run_mutant "M5 kunci ber-escape di akar diterima" \
  $'if key.escaped {\n                return None;\n            }\n            match key.raw {' \
  $'if false && key.escaped {\n                return None;\n            }\n            match key.raw {'
run_mutant "M6 kunci ber-escape di data diterima" \
  $'if key.escaped {\n                return None;\n            }\n            if key.raw != KEY_SIGNATURE {' \
  $'if false && key.escaped {\n                return None;\n            }\n            if key.raw != KEY_SIGNATURE {'
run_mutant "M7 bit sisa base64 (satu byte) tidak diperiksa" \
  'if v1 & TAIL_BITS_ONE_BYTE != 0 {' 'if false && v1 & TAIL_BITS_ONE_BYTE != 0 {'
run_mutant "M8 versi 0 dan nol di depan diterima" \
  "matches!(bytes.first(), Some(b'1'..=b'9'))" "matches!(bytes.first(), Some(b'0'..=b'9'))"
run_mutant "M9 versi kunci tidak diperiksa" \
  'if !is_key_version(version) {' 'if false && !is_key_version(version) {'
run_mutant "M10 batas kedalaman dilonggarkan" \
  'const MAX_JSON_DEPTH: usize = 16;' 'const MAX_JSON_DEPTH: usize = 1000;'
run_mutant "M11 angka dengan nol di depan diterima" \
  "b'0' => self.bump()," "b'0' => {
                self.bump();
                self.skip_digits();
            }"
run_mutant "M12 tanda tangan lebih panjang dari 64 byte dipotong" \
  '<[u8; SIGNATURE_BYTE_LEN]>::try_from(decoded.as_slice()).ok()' \
  'decoded.get(..SIGNATURE_BYTE_LEN).and_then(|head| <[u8; SIGNATURE_BYTE_LEN]>::try_from(head).ok())'
run_mutant "M13 karakter kontrol mentah dalam string diterima" \
  '0x00..=0x1F => return None,' '0x00..=0x1F => self.bump(),'
run_mutant "M14 digit heks pada escape unicode tidak diperiksa" \
  'if !self.peek()?.is_ascii_hexdigit() {' 'if false && !self.peek()?.is_ascii_hexdigit() {'
run_mutant "M15 titik dua antara kunci dan nilai opsional" \
  'self.eat(b'"'"':'"'"')?;' 'let _ = self.eat(b'"'"':'"'"');'

echo "=== Verifikasi pemulihan ==="
restored=1
if cmp -s "$SRC" "$TMP/original.rs"; then
  echo "OK: transit_response.rs sama dengan salinan awal"
else
  echo "GAGAL pulih: $SRC"
  restored=0
fi

echo "=== Ringkasan: $total mutan, $killed terbunuh, $survived selamat, $unsound tidak sah ==="
if [ "$survived" -gt 0 ] || [ "$unsound" -gt 0 ] || [ "$restored" -eq 0 ]; then
  exit "$EXIT_FAILED"
fi
