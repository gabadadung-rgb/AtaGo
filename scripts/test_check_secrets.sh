#!/usr/bin/env bash
# Test cases for scripts/check_secrets.sh (ADR-0056). Each case builds a throwaway git repo.
# Hex strings and the PEM marker are built at run time, so this file holds no literal that the
# checker would flag in its own repository.
# Usage: scripts/test_check_secrets.sh
# Exit codes: 0 all cases passed, 1 at least one case failed.
set -uo pipefail
export LC_ALL=C
cd "$(dirname "${BASH_SOURCE[0]}")/.."
readonly SCRIPT="$PWD/scripts/check_secrets.sh"
readonly EXIT_OK=0
readonly EXIT_FOUND=1
readonly EXIT_USAGE=2

pass=0
fail=0
tmp=""

hex() { # hex <length> <digit>
  printf '%0*d' "$1" 0 | tr '0' "$2"
}
pem_begin() { printf '%s' "-----BEGIN ""PRIVATE KEY-----"; }

new_repo() {
  tmp=$(mktemp -d)
  git -C "$tmp" init -q
  printf '# test allowlist\n' >"$tmp/allow.txt"
}

run_check() { # run_check [args...] -> prints exit code
  local code=0
  SECRETS_ROOT="$tmp" SECRETS_ALLOWLIST="$tmp/allow.txt" bash "$SCRIPT" "$@" >"$tmp.out" 2>&1 || code=$?
  echo "$code"
}

stage_all() { git -C "$tmp" add -A; }

expect() { # expect <name> <want> <got>
  if [[ $2 == "$3" ]]; then
    pass=$((pass + 1))
    echo "  LULUS  $1"
  else
    fail=$((fail + 1))
    echo "  GAGAL  $1 (harapan $2, hasil $3)"
  fi
}

cleanup() { rm -rf "$tmp" "$tmp.out" 2>/dev/null || true; }
trap cleanup EXIT

case_clean_repo() {
  new_repo
  printf 'fn main() {}\n' >"$tmp/a.rs"
  stage_all
  expect "repo bersih lolos" "$EXIT_OK" "$(run_check)"
}

case_pem_block_rejected() {
  new_repo
  printf '%s\nabc\n' "$(pem_begin)" >"$tmp/k.txt"
  stage_all
  expect "blok kunci privat ditolak" "$EXIT_FOUND" "$(run_check)"
}

case_pem_block_not_allowlistable() {
  new_repo
  printf '%s\nabc\n' "$(pem_begin)" >"$tmp/k.txt"
  printf 'file|k.txt|alasan uji\n' >>"$tmp/allow.txt"
  stage_all
  expect "blok kunci privat tetap ditolak walau berkasnya diizinkan" "$EXIT_FOUND" "$(run_check)"
}

case_dangerous_names() {
  local name
  for name in .env sub/.env a.key b.pem c.p12 d.keystore e.jks; do
    new_repo
    mkdir -p "$tmp/$(dirname "$name")"
    : >"$tmp/$name"
    stage_all
    expect "nama berkas berbahaya ditolak: $name" "$EXIT_FOUND" "$(run_check)"
  done
}

case_hex64_rejected() {
  new_repo
  printf 'x = "%s"\n' "$(hex 64 a)" >"$tmp/a.txt"
  stage_all
  expect "hex 64 karakter yang tidak diizinkan ditolak" "$EXIT_FOUND" "$(run_check)"
}

case_hex64_uppercase_rejected() {
  new_repo
  printf 'x = "%s"\n' "$(hex 64 A)" >"$tmp/a.txt"
  stage_all
  expect "hex 64 karakter huruf besar ditolak" "$EXIT_FOUND" "$(run_check)"
}

case_hex_length_boundaries() {
  new_repo
  printf '%s\n%s\n' "$(hex 63 a)" "$(hex 65 a)" >"$tmp/a.txt"
  stage_all
  expect "hex 63 dan 65 karakter tidak dianggap 64" "$EXIT_OK" "$(run_check)"
}

case_hex_in_allowed_file() {
  new_repo
  printf '%s\n' "$(hex 64 a)" >"$tmp/vec.txt"
  printf 'file|vec.txt|vektor uji publik\n' >>"$tmp/allow.txt"
  stage_all
  expect "hex 64 karakter di berkas yang diizinkan lolos" "$EXIT_OK" "$(run_check)"
}

case_allowed_hex_value_only() {
  new_repo
  printf '%s\n' "$(hex 64 a)" >"$tmp/a.txt"
  printf '%s\n' "$(hex 64 c)" >"$tmp/b.txt"
  printf 'hex|%s|seed publik uji\n' "$(hex 64 a)" >>"$tmp/allow.txt"
  stage_all
  expect "hex yang diizinkan lolos, hex lain tetap ditolak" "$EXIT_FOUND" "$(run_check)"
  git -C "$tmp" rm -q -f b.txt
  expect "hex yang diizinkan saja lolos" "$EXIT_OK" "$(run_check)"
}

case_allowlist_entry_without_reason() {
  new_repo
  printf 'file|a.txt|\n' >>"$tmp/allow.txt"
  : >"$tmp/a.txt"
  stage_all
  expect "entri daftar izin tanpa alasan ditolak" "$EXIT_USAGE" "$(run_check)"
}

case_allowlist_entry_malformed() {
  new_repo
  printf 'file|a.txt\n' >>"$tmp/allow.txt"
  stage_all
  expect "entri daftar izin cacat ditolak" "$EXIT_USAGE" "$(run_check)"
}

case_allowlist_missing_fails_closed() {
  new_repo
  rm -f "$tmp/allow.txt"
  printf 'ok\n' >"$tmp/a.txt"
  stage_all
  expect "daftar izin hilang gagal tertutup" "$EXIT_USAGE" "$(run_check)"
}

case_filename_with_space() {
  new_repo
  mkdir -p "$tmp/dir with space"
  printf '%s\n' "$(hex 64 a)" >"$tmp/dir with space/data file.txt"
  stage_all
  expect "nama berkas berspasi tetap diperiksa" "$EXIT_FOUND" "$(run_check)"
}

case_binary_file_scanned() {
  new_repo
  { printf '\000\001\002'; hex 64 a; printf '\000'; } >"$tmp/blob.bin"
  stage_all
  expect "berkas biner dipindai sebagai teks" "$EXIT_FOUND" "$(run_check)"
}

case_staged_reads_index_not_worktree() {
  new_repo
  printf '%s\n' "$(hex 64 a)" >"$tmp/a.txt"
  git -C "$tmp" add a.txt
  printf 'clean\n' >"$tmp/a.txt"
  expect "--staged memeriksa isi yang di-stage" "$EXIT_FOUND" "$(run_check --staged)"
}

case_staged_ignores_unstaged() {
  new_repo
  printf 'clean\n' >"$tmp/a.txt"
  git -C "$tmp" add a.txt
  printf '%s\n' "$(hex 64 a)" >"$tmp/b.txt"
  expect "--staged mengabaikan berkas yang tidak di-stage" "$EXIT_OK" "$(run_check --staged)"
}

case_full_mode_ignores_untracked() {
  new_repo
  printf 'clean\n' >"$tmp/a.txt"
  git -C "$tmp" add a.txt
  printf '%s\n' "$(hex 64 a)" >"$tmp/b.txt"
  expect "mode penuh hanya memeriksa berkas terlacak" "$EXIT_OK" "$(run_check)"
}

case_grep_error_fails_closed() {
  new_repo
  printf 'fn main() {}\n' >"$tmp/a.rs"
  stage_all
  local fake
  fake=$(mktemp -d)
  printf '#!/usr/bin/env bash\nexit 2\n' >"$fake/grep"
  chmod +x "$fake/grep"
  local code=0
  PATH="$fake:$PATH" SECRETS_ROOT="$tmp" SECRETS_ALLOWLIST="$tmp/allow.txt" bash "$SCRIPT" >"$tmp.out" 2>&1 || code=$?
  rm -rf "$fake"
  expect "galat grep membuat skrip gagal tertutup" "$EXIT_USAGE" "$code"
}

case_grep_error_on_hex_scan_fails_closed() {
  new_repo
  printf 'fn main() {}\n' >"$tmp/a.rs"
  stage_all
  local fake real_grep code=0
  fake=$(mktemp -d)
  real_grep=$(command -v grep)
  printf '#!/usr/bin/env bash\nfor a in "$@"; do case $a in *"{64}"*) exit 2;; esac; done\nexec %s "$@"\n' "$real_grep" >"$fake/grep"
  chmod +x "$fake/grep"
  PATH="$fake:$PATH" SECRETS_ROOT="$tmp" SECRETS_ALLOWLIST="$tmp/allow.txt" bash "$SCRIPT" >"$tmp.out" 2>&1 || code=$?
  rm -rf "$fake"
  expect "galat grep pada pemindaian hex gagal tertutup" "$EXIT_USAGE" "$code"
}

case_grep_error_on_pem_scan_fails_closed() {
  new_repo
  printf 'fn main() {}\n' >"$tmp/a.rs"
  stage_all
  local fake real_grep code=0
  fake=$(mktemp -d)
  real_grep=$(command -v grep)
  printf '#!/usr/bin/env bash\nfor a in "$@"; do case $a in *PRIVATE*) exit 2;; esac; done\nexec %s "$@"\n' "$real_grep" >"$fake/grep"
  chmod +x "$fake/grep"
  PATH="$fake:$PATH" SECRETS_ROOT="$tmp" SECRETS_ALLOWLIST="$tmp/allow.txt" bash "$SCRIPT" >"$tmp.out" 2>&1 || code=$?
  rm -rf "$fake"
  expect "galat grep pada pemeriksaan PEM gagal tertutup" "$EXIT_USAGE" "$code"
}

case_dotenv_variants_rejected() {
  local name
  for name in .env.local .env.production; do
    new_repo
    : >"$tmp/$name"
    stage_all
    expect "nama berkas berbahaya ditolak: $name" "$EXIT_FOUND" "$(run_check)"
  done
}

case_wrong_usage() {
  new_repo
  expect "argumen salah menghasilkan kode 2" "$EXIT_USAGE" "$(run_check --bogus)"
  expect "dua argumen menghasilkan kode 2" "$EXIT_USAGE" "$(run_check --staged extra)"
}

main() {
  echo "== uji check_secrets.sh"
  case_clean_repo
  case_pem_block_rejected
  case_pem_block_not_allowlistable
  case_dangerous_names
  case_hex64_rejected
  case_hex64_uppercase_rejected
  case_hex_length_boundaries
  case_hex_in_allowed_file
  case_allowed_hex_value_only
  case_allowlist_entry_without_reason
  case_allowlist_entry_malformed
  case_allowlist_missing_fails_closed
  case_filename_with_space
  case_binary_file_scanned
  case_staged_reads_index_not_worktree
  case_staged_ignores_unstaged
  case_full_mode_ignores_untracked
  case_grep_error_fails_closed
  case_grep_error_on_hex_scan_fails_closed
  case_grep_error_on_pem_scan_fails_closed
  case_dotenv_variants_rejected
  case_wrong_usage
  echo "== ringkasan: $pass lulus, $fail gagal"
  ((fail == 0))
}

main "$@"
