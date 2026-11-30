#!/usr/bin/env bash
# Strict tests for gates.sh, install_hooks.sh and hooks/pre-push (ADR-0049, ADR-0069).
# Unlike test_gates.sh, the default gate commands are NOT overridden: a fake cargo and a fake
# check_no_foundation.sh record their arguments, and stdout/stderr are checked separately.
set -euo pipefail
export LC_ALL=C

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
readonly REPO_ROOT
WORK_DIR=$(mktemp -d)
readonly WORK_DIR
readonly LOG="$WORK_DIR/calls.log"
readonly OUT="$WORK_DIR/stdout.txt"
readonly ERR="$WORK_DIR/stderr.txt"
readonly BIN="$WORK_DIR/bin"
readonly FAKE_PROD="$WORK_DIR/fake_prod.sh"
mkdir -p "$BIN"
trap 'rm -rf "$WORK_DIR"' EXIT

cat >"$BIN/cargo" <<'FAKE'
#!/usr/bin/env bash
printf 'cargo:%s\n' "$*" >>"$CALLS_LOG"
if [[ -n ${FAKE_CARGO_FAIL:-} && ${FAKE_CARGO_FAIL} == "${1:-}" ]]; then exit 1; fi
exit 0
FAKE
cat >"$FAKE_PROD" <<'FAKE'
#!/usr/bin/env bash
printf 'prod:%s\n' "$*" >>"$CALLS_LOG"
if [[ -n ${FAKE_PROD_FAIL:-} ]]; then exit 1; fi
exit 0
FAKE
chmod +x "$BIN/cargo" "$FAKE_PROD"

readonly EXP_FULL=$'cargo:fmt --check\nsecrets:\nprod:\ncargo:clippy --all-targets --features foundation-ed25519 -- -D warnings\ncargo:test -p atago-core --features foundation-ed25519\ncargo:test --workspace --exclude atago-core\ncng:\ntucng:\ntest_check_secrets:\ntest_gates:\ntest_gates_strict:\ntest_check_deny:\ndeny:'
readonly EXP_FAST=$'cargo:fmt --check\nsecrets:\nprod:--fast'

passed=0
failed=0
CODE=0
CARGO_FAIL=""
PROD_FAIL=""
LEAK=0

record() { # record <name> <ok|bad>
  if [[ $2 == ok ]]; then
    passed=$((passed + 1)); echo "  ok    $1"
  else
    failed=$((failed + 1)); echo "  GAGAL $1"
  fi
}

assert() { # assert <name> <command...>
  local name=$1
  shift
  if "$@"; then record "$name" ok; else record "$name" bad; fi
}

code_is() { [[ $CODE == "$1" ]]; }
log_is() { [[ -f $LOG && $(cat "$LOG") == "$1" ]]; }
log_empty() { [[ ! -s $LOG ]]; }
out_has() { grep -qF -- "$1" "$OUT"; }
out_lacks() { ! grep -qF -- "$1" "$OUT"; }
err_is() { [[ $(cat "$ERR") == "$1" ]]; }
err_has() { grep -qF -- "$1" "$ERR"; }
err_lacks() { ! grep -qF -- "$1" "$ERR"; }
out_empty() { [[ ! -s $OUT ]]; }
err_empty() { [[ ! -s $ERR ]]; }
out_count() { [[ $(grep -cF -- "$1" "$OUT" || true) == "$2" ]]; }
env_log_is() { [[ -f $LOG.env && $(cat "$LOG.env") == "$1" ]]; }

run_in() {
  local repo=$1
  shift
  : >"$LOG"
  CODE=0
  if [[ $LEAK == 1 ]]; then
    (cd "$repo" && env PATH="$BIN:$PATH" CALLS_LOG="$LOG" FAKE_CARGO_FAIL="$CARGO_FAIL" \
      FAKE_PROD_FAIL="$PROD_FAIL" GATE_CMD_FMT=false GATE_CMD_PROD=false GATE_CMD_PROD_FAST=false \
      GATE_CMD_CLIPPY=false GATE_CMD_TEST=false GATE_CMD_TEST_CHECK_DENY=false SKIP_GATE_CASES=1 "$@" >"$OUT" 2>"$ERR" </dev/null) || CODE=$?
  else
    (cd "$repo" && env -u GATE_CMD_FMT -u GATE_CMD_PROD -u GATE_CMD_PROD_FAST -u GATE_CMD_CLIPPY \
      -u GATE_CMD_TEST -u GATE_CMD_TEST_CHECK_DENY -u SKIP_GATE_CASES PATH="$BIN:$PATH" CALLS_LOG="$LOG" FAKE_CARGO_FAIL="$CARGO_FAIL" \
      FAKE_PROD_FAIL="$PROD_FAIL" "$@" >"$OUT" 2>"$ERR" </dev/null) || CODE=$?
  fi
  CARGO_FAIL=""; PROD_FAIL=""; LEAK=0
}

new_repo() {
  local d
  d=$(mktemp -d "$WORK_DIR/repo.XXXXXX")
  mkdir -p "$d/scripts/hooks"
  cp -p "$REPO_ROOT/scripts/gates.sh" "$REPO_ROOT/scripts/install_hooks.sh" "$d/scripts/"
  cp -p "$REPO_ROOT/scripts/hooks/pre-push" "$d/scripts/hooks/"
  cp -p "$FAKE_PROD" "$d/scripts/check_no_foundation.sh"
  cp -p "$REPO_ROOT/scripts/check_exec_modes.sh" "$d/scripts/"
  cp -p "$REPO_ROOT/scripts/hooks/pre-commit" "$d/scripts/hooks/"
  printf '#!/usr/bin/env bash\nprintf "secrets:%%s\\n" "$*" >>"$CALLS_LOG"\nprintf "%%s|%%s\\n" "${SECRETS_ROOT-unset}" "${SECRETS_ALLOWLIST-unset}" >>"$CALLS_LOG.env"\nif [[ -n ${FAKE_SECRETS_FAIL:-} ]]; then exit 1; fi\nexit 0\n' >"$d/scripts/check_secrets.sh"
  local s
  for s in test_check_secrets test_gates test_gates_strict test_check_deny check_core_no_getrandom test_check_core_no_getrandom check_deny; do
    printf '#!/usr/bin/env bash\nprintf "%s:%%s\\n" "$*" >>"$CALLS_LOG"\nexit 0\n' "$s" >"$d/scripts/$s.sh"
  done
  # wait, check_deny di print pakai tag 'deny:' di EXP_FULL, check_core pakai 'cng:'
  printf '#!/usr/bin/env bash\nprintf "cng:%%s\\n" "$*" >>"$CALLS_LOG"\nexit 0\n' >"$d/scripts/check_core_no_getrandom.sh"
  printf '#!/usr/bin/env bash\nprintf "tucng:%%s\\n" "$*" >>"$CALLS_LOG"\nexit 0\n' >"$d/scripts/test_check_core_no_getrandom.sh"
  printf '#!/usr/bin/env bash\nprintf "deny:%%s\\n" "$*" >>"$CALLS_LOG"\nexit 0\n' >"$d/scripts/check_deny.sh"
  printf '#!/usr/bin/env bash\nif [[ -n ${SKIP_GATE_CASES+x} ]]; then echo "SKIP_GATE_CASES leaked" >&2; exit 1; fi\nprintf "test_check_deny:%%s\\n" "$*" >>"$CALLS_LOG"\nexit 0\n' >"$d/scripts/test_check_deny.sh"

  chmod +x "$d/scripts/"*.sh
  git -C "$d" init -q
  git -C "$d" add -A
  git -C "$d" ls-files -z scripts | xargs -0 git -C "$d" update-index --chmod=+x
  git -C "$d" -c user.name=t -c user.email=t@t commit -qm init
  printf '%s\n' "$d"
}

R=$(new_repo)

echo "== gates.sh: perintah nyata lewat cargo tiruan"
run_in "$R" bash scripts/gates.sh
assert "semua lulus: keluar 0" code_is 0
assert "urutan dan argumen persis: 13 gerbang" log_is "$EXP_FULL"
assert "semua lulus: stderr kosong" err_empty
assert "semua lulus: OK gates dan ringkasan di stdout" out_has "OK gates"
assert "semua lulus: ada ringkasan" out_has "== ringkasan"
assert "semua lulus: tiga belas LULUS" out_count "  LULUS  " 13
assert "semua lulus: nol GAGAL" out_count "  GAGAL  " 0
assert "semua lulus: tanpa CEPAT" out_lacks "CEPAT"

for sub in fmt clippy test; do
  CARGO_FAIL=$sub run_in "$R" bash scripts/gates.sh
  assert "cargo $sub gagal: keluar 1" code_is 1
  assert "cargo $sub gagal: semua gerbang tetap jalan, argumen persis" log_is "$EXP_FULL"
  assert "cargo $sub gagal: GAGAL $sub (kode keluar 1) di stdout" out_has "  GAGAL  $sub (kode keluar 1)"
  if [[ $sub == "test" ]]; then
    assert "cargo test gagal: GAGAL test workspace (kode keluar 1) di stdout" out_has "  GAGAL  test workspace (kode keluar 1)"
    assert "cargo test gagal: tepat dua GAGAL" out_count "  GAGAL  " 2
    assert "cargo test gagal: sebelas LULUS" out_count "  LULUS  " 11
    assert "cargo test gagal: stderr menghitung 2" err_is "GAGAL: 2 gerbang tidak lolos."
  else
    assert "cargo $sub gagal: tepat satu GAGAL" out_count "  GAGAL  " 1
    assert "cargo $sub gagal: dua belas LULUS" out_count "  LULUS  " 12
    assert "cargo $sub gagal: stderr persis satu kalimat" err_is "GAGAL: 1 gerbang tidak lolos."
  fi
  assert "cargo $sub gagal: tanpa OK gates" out_lacks "OK gates"
done

PROD_FAIL=1 run_in "$R" bash scripts/gates.sh
assert "produksi gagal: keluar 1" code_is 1
assert "produksi gagal: semua gerbang tetap jalan" log_is "$EXP_FULL"
assert "produksi gagal: GAGAL produksi di stdout" out_has "  GAGAL  produksi (kode keluar 1)"
assert "produksi gagal: stderr persis" err_is "GAGAL: 1 gerbang tidak lolos."

run_in "$R" bash scripts/gates.sh --fast
assert "--fast lulus: keluar 0" code_is 0
assert "--fast: hanya fmt dan produksi --fast, argumen persis" log_is "$EXP_FAST"
assert "--fast: CEPAT di stdout" out_has "CEPAT: gerbang tidak lengkap"
assert "--fast: stderr kosong" err_empty
assert "--fast: OK gates di stdout" out_has "OK gates"

PROD_FAIL=1 run_in "$R" bash scripts/gates.sh --fast
assert "--fast produksi gagal: keluar 1" code_is 1
assert "--fast produksi gagal: argumen persis" log_is "$EXP_FAST"
assert "--fast produksi gagal: nama gerbang di stdout" out_has "  GAGAL  produksi (cepat) (kode keluar 1)"

run_in "$R" bash scripts/gates.sh --bogus
assert "pemakaian salah: keluar 2" code_is 2
assert "pemakaian salah: stdout kosong" out_empty
assert "pemakaian salah: stderr persis" err_is "Pemakaian: scripts/gates.sh [--fast]"
assert "pemakaian salah: tidak ada gerbang jalan" log_empty

echo "== install_hooks.sh: aliran keluaran"
Ri=$(new_repo)
run_in "$Ri" bash scripts/install_hooks.sh
assert "pasang: keluar 0" code_is 0
assert "pasang: pesan OK di stdout" out_has "OK hooks terpasang: core.hooksPath=scripts/hooks"
assert "pasang: stderr kosong" err_empty
git -C "$Ri" config --local core.hooksPath other/place
run_in "$Ri" bash scripts/install_hooks.sh
assert "tolak: keluar 1" code_is 1
assert "tolak: stdout kosong" out_empty
assert "tolak: stderr menyebut path yang ada" err_has "GAGAL: core.hooksPath sudah diset ke 'other/place'"
assert "tolak: stderr menyebut tidak ditimpa" err_has "Tidak ditimpa. Periksa dulu secara manual."
run_in "$Ri" bash scripts/install_hooks.sh extra
assert "pemakaian salah: keluar 2" code_is 2
assert "pemakaian salah: stdout kosong" out_empty
assert "pemakaian salah: stderr persis" err_is "Pemakaian: scripts/install_hooks.sh"

echo "== gates.sh: gerbang secrets"
rm -f "$LOG.env"
CODE=0
(cd "$R" && env CALLS_LOG="$LOG" SECRETS_ROOT=/x SECRETS_ALLOWLIST=/y bash scripts/check_secrets.sh) >/dev/null 2>&1 || CODE=$?
assert "kontrol: tiruan mencatat variabel yang diterimanya" env_log_is "/x|/y"

rm -f "$LOG.env"
run_in "$R" env SECRETS_ROOT=/leak bash scripts/gates.sh
assert "SECRETS_ROOT bocor: keluar 0" code_is 0
assert "SECRETS_ROOT bocor: tidak sampai ke check_secrets" env_log_is "unset|unset"
assert "SECRETS_ROOT bocor: urutan dan argumen persis" log_is "$EXP_FULL"

rm -f "$LOG.env"
run_in "$R" env SECRETS_ALLOWLIST=/leak bash scripts/gates.sh
assert "SECRETS_ALLOWLIST bocor: keluar 0" code_is 0
assert "SECRETS_ALLOWLIST bocor: tidak sampai ke check_secrets" env_log_is "unset|unset"

run_in "$R" env FAKE_SECRETS_FAIL=1 bash scripts/gates.sh
assert "secrets gagal: keluar 1" code_is 1
assert "secrets gagal: semua gerbang tetap jalan, argumen persis" log_is "$EXP_FULL"
assert "secrets gagal: GAGAL secrets (kode keluar 1) di stdout" out_has "  GAGAL  secrets (kode keluar 1)"
assert "secrets gagal: tepat satu GAGAL dan sebelas LULUS" out_count "  GAGAL  " 1
assert "secrets gagal: dua belas LULUS" out_count "  LULUS  " 12
assert "secrets gagal: stderr persis satu kalimat" err_is "GAGAL: 1 gerbang tidak lolos."

echo "== hooks/pre-push dengan gates.sh asli"
Rh=$(new_repo)
run_in "$Rh" bash scripts/hooks/pre-push
assert "bersih dan lulus: keluar 0" code_is 0
assert "bersih dan lulus: urutan dan argumen persis" log_is "$EXP_FULL"
assert "bersih dan lulus: stderr kosong" err_empty
assert "bersih dan lulus: OK gates di stdout" out_has "OK gates"
assert "bersih dan lulus: pemeriksa mode berjalan (14 skrip)" out_has "OK check_exec_modes (14 skrip)"

LEAK=1 run_in "$Rh" bash scripts/hooks/pre-push
assert "enam GATE_CMD_* dan SKIP_GATE_CASES bocor: hook tetap keluar 0" code_is 0
assert "enam GATE_CMD_* dan SKIP_GATE_CASES bocor: perintah nyata tetap dipakai" log_is "$EXP_FULL"

run_in "$R" env SKIP_GATE_CASES=1 bash scripts/gates.sh
assert "SKIP_GATE_CASES=1 dibuang gates.sh: keluar 0" code_is 0
assert "SKIP_GATE_CASES=1 dibuang gates.sh: semua gerbang jalan" log_is "$EXP_FULL"

CARGO_FAIL=clippy run_in "$Rh" bash scripts/hooks/pre-push
assert "clippy gagal: hook keluar 1" code_is 1
assert "clippy gagal: gerbang lain tetap jalan" log_is "$EXP_FULL"
assert "clippy gagal: stdout menunjuk clippy" out_has "  GAGAL  clippy (kode keluar 1)"
assert "clippy gagal: stderr persis" err_is "GAGAL: 1 gerbang tidak lolos."

PROD_FAIL=1 run_in "$Rh" bash scripts/hooks/pre-push
assert "produksi gagal: hook keluar 1" code_is 1

(cd "$Rh/scripts" && : )
: >"$LOG"; CODE=0
(cd "$Rh/scripts" && env PATH="$BIN:$PATH" CALLS_LOG="$LOG" FAKE_CARGO_FAIL="" FAKE_PROD_FAIL="" \
  bash "$Rh/scripts/hooks/pre-push" >"$OUT" 2>"$ERR" </dev/null) || CODE=$?
assert "dari subdirektori: keluar 0" code_is 0
assert "dari subdirektori: argumen persis" log_is "$EXP_FULL"

echo x >"$Rh/dirty.txt"
run_in "$Rh" bash scripts/hooks/pre-push
assert "pohon kotor: keluar 1" code_is 1
assert "pohon kotor: tidak ada gerbang jalan" log_empty
assert "pohon kotor: stdout kosong" out_empty
assert "pohon kotor: stderr menjelaskan belum di-commit" err_has "ada perubahan yang belum di-commit"
assert "pohon kotor: stderr menyuruh commit atau stash" err_has "Commit atau simpan (stash) perubahan dulu."
rm -f "$Rh/dirty.txt"

echo "== hooks/pre-push: pemeriksa mode eksekusi"
mark_not_executable() { # mark_not_executable <repo> <path>: 100644 di indeks dan di disk, lalu commit
  git -C "$1" update-index --chmod=-x -- "$2"
  chmod -x "$1/$2"
  git -C "$1" -c user.name=t -c user.email=t@t commit -qm "mode 644"
}
Rm=$(new_repo)
mark_not_executable "$Rm" scripts/install_hooks.sh
run_in "$Rm" bash scripts/hooks/pre-push
assert "skrip 100644 di indeks: hook keluar 1" code_is 1
assert "skrip 100644: gates.sh tidak dijalankan" log_empty
assert "skrip 100644: stdout kosong" out_empty
assert "skrip 100644: stderr menyebut berkas" err_has "scripts/install_hooks.sh bermode 100644 di indeks git, harus 100755."
assert "skrip 100644: stderr memuat ringkasan" err_has "GAGAL: 1 skrip tidak bermode 100755."
echo x >"$Rm/dirty.txt"
run_in "$Rm" bash scripts/hooks/pre-push
assert "kotor dan 100644: pohon kotor didahulukan, keluar 1" code_is 1
assert "kotor dan 100644: pesan belum di-commit" err_has "ada perubahan yang belum di-commit"
assert "kotor dan 100644: pemeriksa mode belum dijalankan" err_lacks "bermode"
rm -f "$Rm/dirty.txt"

Rq=$(new_repo)
remote=$(mktemp -d "$WORK_DIR/remote.XXXXXX")
git init -q --bare "$remote"
git -C "$Rq" remote add origin "$remote"
(cd "$Rq" && bash scripts/install_hooks.sh >/dev/null)
mark_not_executable "$Rq" scripts/check_no_foundation.sh
: >"$LOG"; CODE=0
env PATH="$BIN:$PATH" CALLS_LOG="$LOG" FAKE_CARGO_FAIL="" FAKE_PROD_FAIL="" \
  git -C "$Rq" push -q origin HEAD:refs/heads/modebad >/dev/null 2>&1 || CODE=$?
assert "push dengan skrip 100644: ditolak" [ "$CODE" != 0 ]
assert "push ditolak karena mode: gerbang tidak jalan" log_empty
assert "push ditolak karena mode: ref tidak sampai ke remote" bash -c '! git -C "$1" rev-parse -q --verify refs/heads/modebad >/dev/null' _ "$remote"

echo "== git push sungguhan dengan gates.sh asli"
Rp=$(new_repo)
remote=$(mktemp -d "$WORK_DIR/remote.XXXXXX")
git init -q --bare "$remote"
git -C "$Rp" remote add origin "$remote"
(cd "$Rp" && bash scripts/install_hooks.sh >/dev/null)
: >"$LOG"; CODE=0
env PATH="$BIN:$PATH" CALLS_LOG="$LOG" FAKE_CARGO_FAIL="" FAKE_PROD_FAIL="" \
  git -C "$Rp" push -q origin HEAD:refs/heads/first >/dev/null 2>&1 || CODE=$?
assert "push dengan gerbang lulus: diterima" code_is 0
assert "push: gerbang nyata berjalan dengan argumen persis" log_is "$EXP_FULL"
assert "push: ref ada di remote" git -C "$remote" rev-parse -q --verify refs/heads/first
: >"$LOG"; CODE=0
env PATH="$BIN:$PATH" CALLS_LOG="$LOG" FAKE_CARGO_FAIL="test" FAKE_PROD_FAIL="" \
  git -C "$Rp" push -q origin HEAD:refs/heads/second >/dev/null 2>&1 || CODE=$?
assert "push dengan test gagal: ditolak" [ "$CODE" != 0 ]
assert "push ditolak: semua gerbang tetap jalan" log_is "$EXP_FULL"
assert "push ditolak: ref tidak sampai ke remote" bash -c '! git -C "$1" rev-parse -q --verify refs/heads/second >/dev/null' _ "$remote"

echo "== hasil: $passed lulus, $failed gagal"
if ((failed > 0)); then
  exit 1
fi
echo "OK test_gates_strict"
