#!/usr/bin/env bash
# Manual mutation check for Irisan 6G-4 (test_seal_signer.rs & cli.rs, ADR-0100, ADR-0101).
# Usage: scripts/mut6g4.sh
set -uo pipefail
export LC_ALL=C

readonly SRC_SIGNER="crates/atago-admit/src/test_seal_signer.rs"
readonly SRC_CLI="crates/atago-admit/src/cli.rs"
readonly EXIT_FAILED=1

cd "$(dirname "${BASH_SOURCE[0]}")/.."
TMP=$(mktemp -d)
cp "$SRC_SIGNER" "$TMP/signer.orig.rs"
cp "$SRC_CLI" "$TMP/cli.orig.rs"
trap 'cp "$TMP/signer.orig.rs" "$SRC_SIGNER"; cp "$TMP/cli.orig.rs" "$SRC_CLI"; rm -rf "$TMP"' EXIT

total=0
killed=0
survived=0
unsound=0

restore() {
  cp "$TMP/signer.orig.rs" "$SRC_SIGNER"
  cp "$TMP/cli.orig.rs" "$SRC_CLI"
}

mutate() {
  OLD="$2" NEW="$3" python3 - "$1" <<'PY'
import os, pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
old, new = os.environ["OLD"], os.environ["NEW"]
if text.count(old) != 1:
    print("  jangkar ditemukan", text.count(old), "kali di", path)
    sys.exit(1)
path.write_text(text.replace(old, new))
PY
}

run_mutant() {
  local label=$1 file=$2 old=$3 new=$4 code
  shift 4
  total=$((total + 1))
  echo "=== $label ==="
  if ! mutate "$file" "$old" "$new"; then
    echo "  [$label] JANGKAR TIDAK COCOK (mutan tidak sah)"
    unsound=$((unsound + 1))
    restore
    return
  fi
  "$@" >"$TMP/out.log" 2>&1
  code=$?
  if grep -qE "^error\[|could not compile" "$TMP/out.log"; then
    echo "  [$label] GALAT KOMPILASI (mutan tidak sah)"
    grep -m3 -E "^error" "$TMP/out.log"
    unsound=$((unsound + 1))
  elif [ "$code" -eq 0 ]; then
    echo "  [$label] SELAMAT"
    survived=$((survived + 1))
  else
    echo "  [$label] TERBUNUH oleh:"
    grep -E "^test .* FAILED" "$TMP/out.log" | sed 's/^/    /'
    killed=$((killed + 1))
  fi
  restore
}

echo "=== BASE ==="
cargo test -p atago-admit --test test_seal_signer_pure --test cli_args_pure --test cli_priority_pure --test binary_cli >/dev/null 2>&1 || exit "$EXIT_FAILED"
cargo test -p atago-admit --features insecure-test-seal-key --test test_seal_signer_pure >/dev/null 2>&1 || exit "$EXIT_FAILED"
echo "  [BASE] hijau"

run_mutant "M1 produksi tidak gagal-tertutup" "$SRC_SIGNER" \
  'Err(SealSignerError::ProductionSignerUnavailable)' \
  'Err(SealSignerError::EmptyKeyId)' \
  cargo test -p atago-admit --test test_seal_signer_pure

run_mutant "M2 produksi menerima --test-seal-key-file" "$SRC_SIGNER" \
  'if test_seed_path.is_some() {' \
  'if false && test_seed_path.is_some() {' \
  cargo test -p atago-admit --test test_seal_signer_pure

run_mutant "M3 benih uji menerima semua nol" "$SRC_SIGNER" \
  'if seed.iter().all(|&b| b == 0) {' \
  'if false && seed.iter().all(|&b| b == 0) {' \
  cargo test -p atago-admit --features insecure-test-seal-key --test test_seal_signer_pure

run_mutant "M4 benih uji menerima banyak baris" "$SRC_SIGNER" \
  'if selected.is_some() {' \
  'if false && selected.is_some() {' \
  cargo test -p atago-admit --features insecure-test-seal-key --test test_seal_signer_pure

run_mutant "M5 benih uji menerima panjang salah" "$SRC_SIGNER" \
  'if actual_chars != SEED_HEX_LEN {' \
  'if false && actual_chars != SEED_HEX_LEN {' \
  cargo test -p atago-admit --features insecure-test-seal-key --test test_seal_signer_pure

run_mutant "M6 CLI menerima opsi tidak dikenal" "$SRC_CLI" \
  'other if other.starts_with('\''-'\'') => Err(CliParseError::UnknownFlag {' \
  'other if other.starts_with("--never") => Err(CliParseError::UnknownFlag {' \
  cargo test -p atago-admit --test cli_args_pure

run_mutant "M7a CLI menerima opsi teks ganda" "$SRC_CLI" \
  $'    if slot.is_some() {\n        return Err(CliParseError::DuplicateFlag { flag });\n    }\n    *slot = Some(next_non_empty(flag, iter)?);' \
  $'    if false && slot.is_some() {\n        return Err(CliParseError::DuplicateFlag { flag });\n    }\n    *slot = Some(next_non_empty(flag, iter)?);' \
  cargo test -p atago-admit --test cli_args_pure

run_mutant "M7b CLI menerima opsi jalur ganda" "$SRC_CLI" \
  $'    if slot.is_some() {\n        return Err(CliParseError::DuplicateFlag { flag });\n    }\n    *slot = Some(PathBuf::from(' \
  $'    if false && slot.is_some() {\n        return Err(CliParseError::DuplicateFlag { flag });\n    }\n    *slot = Some(PathBuf::from(' \
  cargo test -p atago-admit --test cli_args_pure

run_mutant "M7c CLI menerima opsi port ganda" "$SRC_CLI" \
  $'    if slot.is_some() {\n        return Err(CliParseError::DuplicateFlag { flag: FLAG_DB_PORT });' \
  $'    if false && slot.is_some() {\n        return Err(CliParseError::DuplicateFlag { flag: FLAG_DB_PORT });' \
  cargo test -p atago-admit --test cli_args_pure

run_mutant "M7d CLI menerima --once ganda" "$SRC_CLI" \
  'if builder.once {' \
  'if false && builder.once {' \
  cargo test -p atago-admit --test cli_args_pure

run_mutant "M8 CLI menerima port 0" "$SRC_CLI" \
  'if port < MIN_DB_PORT {' \
  'if false && port < MIN_DB_PORT {' \
  cargo test -p atago-admit --test cli_args_pure

run_mutant "M9 CLI menerima nilai kosong" "$SRC_CLI" \
  'if val.trim().is_empty() {' \
  'if false && val.trim().is_empty() {' \
  cargo test -p atago-admit --test cli_args_pure

run_mutant "M10 CLI mengabaikan --once" "$SRC_CLI" \
  'let mode = if self.once {' \
  'let mode = if false && self.once {' \
  cargo test -p atago-admit --test cli_args_pure

run_mutant "M11 konflik penanda tangan tidak diperiksa" "$SRC_CLI" \
  'if self.test_seal_key_file.is_some() && has_any_openbao {' \
  'if false && self.test_seal_key_file.is_some() && has_any_openbao {' \
  cargo test -p atago-admit --test cli_priority_pure

run_mutant "M12 --openbao-ca-cert tidak dihitung sebagai opsi OpenBao" "$SRC_CLI" \
  '|| self.openbao_ca_cert.is_some()' \
  '|| false' \
  cargo test -p atago-admit --test cli_priority_pure

run_mutant "M13 OpenBao tidak lengkap tanpa URL diterima" "$SRC_CLI" \
  '(None, None) if mount.is_some() || ca_cert.is_some()' \
  '(None, None) if false' \
  cargo test -p atago-admit --test cli_priority_pure

run_mutant "M14 urutan --db-host dan --db-name tertukar" "$SRC_CLI" \
  $'let host = require(self.db_host, FLAG_DB_HOST)?;\n        let dbname = require(self.db_name, FLAG_DB_NAME)?;' \
  $'let dbname = require(self.db_name, FLAG_DB_NAME)?;\n        let host = require(self.db_host, FLAG_DB_HOST)?;' \
  cargo test -p atago-admit --test cli_priority_pure

echo "=== Verifikasi pemulihan ==="
if cmp -s "$SRC_SIGNER" "$TMP/signer.orig.rs" && cmp -s "$SRC_CLI" "$TMP/cli.orig.rs"; then
  echo "OK: seluruh berkas pulih utuh"
else
  echo "GAGAL pulih"
  exit "$EXIT_FAILED"
fi

echo "=== Ringkasan: $total mutan, $killed terbunuh, $survived selamat, $unsound tidak sah ==="
if [ "$survived" -gt 0 ] || [ "$unsound" -gt 0 ]; then
  exit "$EXIT_FAILED"
fi
