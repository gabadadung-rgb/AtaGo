#!/usr/bin/env bash
# Tests for scripts/check_exec_modes.sh (ADR-0049). Every case runs in a throwaway git repository.
# The checker under test can be replaced with CHECKER_UNDER_TEST (used by the mutation check).
# The real repository is never modified. Needs: bash, git.
set -euo pipefail
export LC_ALL=C

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
readonly REPO_ROOT
readonly CHECKER=${CHECKER_UNDER_TEST:-"$REPO_ROOT/scripts/check_exec_modes.sh"}
readonly SHEBANG_LINE='#!/usr/bin/env bash'
WORK_DIR=$(mktemp -d)
readonly WORK_DIR
readonly OUT="$WORK_DIR/stdout.txt"
readonly ERR="$WORK_DIR/stderr.txt"
trap 'rm -rf "$WORK_DIR"' EXIT

if [[ ! -f $CHECKER ]]; then
  echo "GAGAL: pemeriksa tidak ditemukan: $CHECKER" >&2
  exit 2
fi

passed=0
failed=0
CODE=0

record() { # record <name> <ok|bad>
  if [[ $2 == ok ]]; then
    passed=$((passed + 1)); echo "  ok    $1"
  else
    failed=$((failed + 1)); echo "  GAGAL $1"
  fi
}

# Never use "cmd && cmd" followed by $?: under set -e the last failing command aborts the script.
assert() { # assert <name> <command...>
  local name=$1
  shift
  if "$@"; then record "$name" ok; else record "$name" bad; fi
}

code_is() { [[ $CODE == "$1" ]]; }
out_has() { grep -qF -- "$1" "$OUT"; }
out_lacks() { ! grep -qF -- "$1" "$OUT"; }
err_has() { grep -qF -- "$1" "$ERR"; }
err_lacks() { ! grep -qF -- "$1" "$ERR"; }
out_empty() { [[ ! -s $OUT ]]; }
err_empty() { [[ ! -s $ERR ]]; }

new_repo() {
  local d
  d=$(mktemp -d "$WORK_DIR/repo.XXXXXX")
  git -C "$d" init -q
  printf '%s\n' "$d"
}

# add_file <repo> <relative-path> <755|644> <first-line>: the index mode is forced, independent of the filesystem.
add_file() {
  local repo=$1 rel=$2 mode=$3 content=$4 flag=-x
  mkdir -p "$(dirname "$repo/$rel")"
  printf '%s\n' "$content" >"$repo/$rel"
  chmod "$mode" "$repo/$rel"
  git -C "$repo" add -- "$rel"
  if [[ $mode == 755 ]]; then flag=+x; fi
  git -C "$repo" update-index "--chmod=$flag" -- "$rel"
}

run_checker() { # run_checker <dir> [args...]
  local dir=$1
  shift
  CODE=0
  (cd "$dir" && bash "$CHECKER" "$@" >"$OUT" 2>"$ERR" </dev/null) || CODE=$?
}

echo "== lulus"
r=$(new_repo)
add_file "$r" scripts/a.sh 755 "$SHEBANG_LINE"
add_file "$r" scripts/hooks/pre-push 755 "$SHEBANG_LINE"
run_checker "$r"
assert "semua 100755: keluar 0" code_is 0
assert "semua 100755: pesan OK menyebut 2 skrip di stdout" out_has "OK check_exec_modes (2 skrip)"
assert "semua 100755: stderr kosong" err_empty
run_checker "$r/scripts"
assert "dari subdirektori: tetap keluar 0" code_is 0
assert "dari subdirektori: 2 skrip terperiksa" out_has "(2 skrip)"

r=$(new_repo)
add_file "$r" scripts/a.sh 755 "$SHEBANG_LINE"
add_file "$r" scripts/README.md 644 "# catatan"
add_file "$r" scripts/data.txt 644 "isi biasa"
run_checker "$r"
assert "berkas tanpa shebang bermode 100644 diabaikan: keluar 0" code_is 0
assert "berkas tanpa shebang tidak dihitung" out_has "(1 skrip)"

r=$(new_repo)
add_file "$r" scripts/a.sh 755 "$SHEBANG_LINE"
add_file "$r" scripts/plain 755 "bukan skrip"
run_checker "$r"
assert "100755 tanpa shebang tidak dihitung dan tidak dilarang" out_has "(1 skrip)"

r=$(new_repo)
add_file "$r" scripts/a.sh 755 "$SHEBANG_LINE"
add_file "$r" tools/x.sh 644 "$SHEBANG_LINE"
run_checker "$r"
assert "ber-shebang 100644 di luar scripts/ tidak diperiksa (batas terdokumentasi)" code_is 0

echo "== gagal"
r=$(new_repo)
add_file "$r" scripts/a.sh 755 "$SHEBANG_LINE"
add_file "$r" scripts/b.sh 644 "$SHEBANG_LINE"
chmod 755 "$r/scripts/b.sh"
run_checker "$r"
assert "100644 di indeks walau executable di disk: keluar 1" code_is 1
assert "menyebut nama berkas pelanggar di stderr" err_has "scripts/b.sh bermode 100644 di indeks git, harus 100755."
assert "tidak menuduh berkas yang benar" err_lacks "scripts/a.sh bermode"
assert "ringkasan stderr menghitung 1" err_has "GAGAL: 1 skrip tidak bermode 100755."
assert "stdout kosong saat gagal" out_empty
run_checker "$r/scripts"
assert "dari subdirektori: pelanggar tetap ketahuan" code_is 1

r=$(new_repo)
add_file "$r" scripts/a.sh 644 "$SHEBANG_LINE"
chmod 755 "$r/scripts/a.sh"
run_checker "$r"
assert "executable di disk tetapi tidak di-add ulang: indeks yang dinilai, keluar 1" code_is 1

r=$(new_repo)
add_file "$r" scripts/a.sh 755 "$SHEBANG_LINE"
add_file "$r" scripts/hooks/pre-push 644 "$SHEBANG_LINE"
run_checker "$r"
assert "pelanggar di subfolder scripts/hooks terdeteksi" code_is 1
assert "menyebut path lengkap subfolder" err_has "scripts/hooks/pre-push bermode 100644"

r=$(new_repo)
add_file "$r" scripts/b.sh 644 "$SHEBANG_LINE"
add_file "$r" scripts/c.sh 644 "$SHEBANG_LINE"
run_checker "$r"
assert "dua pelanggar: keluar 1" code_is 1
assert "dua pelanggar: keduanya disebut" err_has "scripts/b.sh bermode"
assert "dua pelanggar: kedua nama tampil" err_has "scripts/c.sh bermode"
assert "dua pelanggar: ringkasan menghitung 2" err_has "GAGAL: 2 skrip tidak bermode 100755."

r=$(new_repo)
add_file "$r" scripts/README.md 644 "# catatan"
run_checker "$r"
assert "tanpa skrip ber-shebang: GAGAL, bukan lulus diam-diam" code_is 1
assert "tanpa skrip ber-shebang: pesan menjelaskan" err_has "tidak ada skrip ber-shebang"
assert "tanpa skrip ber-shebang: tanpa OK" out_lacks "OK check_exec_modes"

r=$(new_repo)
run_checker "$r"
assert "tanpa direktori scripts sama sekali: keluar 1" code_is 1

echo "== salah pakai"
r=$(new_repo)
add_file "$r" scripts/a.sh 755 "$SHEBANG_LINE"
run_checker "$r" extra
assert "argumen berlebih: keluar 2" code_is 2
assert "argumen berlebih: stderr memuat pemakaian" err_has "Pemakaian: scripts/check_exec_modes.sh"
assert "argumen berlebih: stdout kosong" out_empty
plain=$(mktemp -d "$WORK_DIR/plain.XXXXXX")
run_checker "$plain"
assert "bukan repositori git: keluar 2, bukan 1" code_is 2
assert "bukan repositori git: pesan menjelaskan" err_has "bukan repositori git"
assert "bukan repositori git: stdout kosong" out_empty

echo "== hasil: $passed lulus, $failed gagal"
if ((failed > 0)); then
  exit 1
fi
echo "OK test_check_exec_modes"
