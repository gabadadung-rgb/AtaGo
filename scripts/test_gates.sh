#!/usr/bin/env bash
# Tests for scripts/gates.sh, scripts/install_hooks.sh and scripts/hooks/pre-push (ADR-0049, ADR-0069).
set -euo pipefail
export LC_ALL=C

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
readonly REPO_ROOT
readonly GATES="$REPO_ROOT/scripts/gates.sh"
WORK_DIR=$(mktemp -d)
readonly WORK_DIR
readonly ORDER="$WORK_DIR/order"
readonly RAN="$WORK_DIR/hook_ran"
readonly SECRETS_LOG="$WORK_DIR/secrets_calls"
trap 'rm -rf "$WORK_DIR"' EXIT

passed=0
failed=0
CODE=0
OUT=""
RUN_DIR="$PWD"
XS=true XTS=true XTG=true XTGS=true XTW=true XCNG=true XTUC=true XTCD=true XD=true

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

order() { tr '\n' ' ' <"$ORDER"; }
has() { grep -qF -- "$1" <<<"$OUT"; }
count_of() { grep -cF -- "$1" <<<"$OUT" || true; }

run_case() { # run_case <fmt> <prod> <clippy> <test> [args...]
  : >"$ORDER"
  local f=$1 p=$2 c=$3 t=$4
  shift 4
  CODE=0
  OUT=$(cd "$RUN_DIR" && GATE_CMD_FMT="echo fmt >>$ORDER; $f" GATE_CMD_PROD="echo prod >>$ORDER; $p" \
    GATE_CMD_PROD_FAST="echo prod_fast >>$ORDER; $p" GATE_CMD_CLIPPY="echo clippy >>$ORDER; $c" \
    GATE_CMD_TEST="echo test >>$ORDER; $t" GATE_CMD_SECRETS="echo secrets >>$ORDER; $XS" \
    GATE_CMD_TEST_SECRETS="echo tsec >>$ORDER; $XTS" GATE_CMD_TEST_GATES="echo tg >>$ORDER; $XTG" \
    GATE_CMD_TEST_GATES_STRICT="echo tgs >>$ORDER; $XTGS" GATE_CMD_TEST_CHECK_DENY="echo tcd >>$ORDER; $XTCD" GATE_CMD_DENY="echo deny >>$ORDER; $XD" \
    GATE_CMD_TEST_WORKSPACE="echo tws >>$ORDER; $XTW" GATE_CMD_CORE_NO_GETRANDOM="echo cng >>$ORDER; $XCNG" \
    GATE_CMD_TEST_CORE_NO_GETRANDOM="echo tuc >>$ORDER; $XTUC" bash "$GATES" "$@" 2>&1) || CODE=$?
}

cond_all_pass() {
  [[ $CODE == 0 ]] && has "OK gates" && [[ $(order) == "fmt secrets prod clippy test tws cng tuc tsec tg tgs tcd deny " ]] \
    && [[ $(count_of "  LULUS  ") == 13 ]] && [[ $(count_of "  GAGAL  ") == 0 ]] && ! has "CEPAT"
}
cond_single() { # cond_single <name>
  [[ $CODE == 1 ]] && has "  GAGAL  $1 (kode keluar 1)" && [[ $(order) == "fmt secrets prod clippy test tws cng tuc tsec tg tgs tcd deny " ]] \
    && [[ $(count_of "  GAGAL  ") == 1 ]] && [[ $(count_of "  LULUS  ") == 12 ]] \
    && has "GAGAL: 1 gerbang tidak lolos." && ! has "OK gates"
}
cond_two_fail() {
  [[ $CODE == 1 ]] && [[ $(count_of "  GAGAL  ") == 2 ]] && [[ $(count_of "  LULUS  ") == 11 ]] \
    && has "GAGAL: 2 gerbang tidak lolos." && [[ $(order) == "fmt secrets prod clippy test tws cng tuc tsec tg tgs tcd deny " ]]
}
cond_all_fail() {
  [[ $CODE == 1 ]] && [[ $(count_of "  GAGAL  ") == 4 ]] && [[ $(count_of "  LULUS  ") == 9 ]] \
    && has "GAGAL: 4 gerbang tidak lolos."
}
cond_exit7() { [[ $CODE == 1 ]] && has "  GAGAL  fmt (kode keluar 7)"; }
cond_127() { [[ $CODE == 1 ]] && has "  GAGAL  produksi (kode keluar 127)" && [[ $(order) == "fmt secrets prod clippy test tws cng tuc tsec tg tgs tcd deny " ]]; }
cond_usage() { [[ $CODE == 2 ]] && [[ -z $(order) ]] && has "Pemakaian" && ! has "== gerbang"; }
cond_fast_pass() {
  [[ $CODE == 0 ]] && has "OK gates" && has "CEPAT: gerbang tidak lengkap" \
    && [[ $(order) == "fmt secrets prod_fast " ]] && [[ $(count_of "  LULUS  ") == 3 ]]
}
cond_fast_fmt_fail() {
  [[ $CODE == 1 ]] && has "  GAGAL  fmt (kode keluar 1)" && has "CEPAT" && [[ $(order) == "fmt secrets prod_fast " ]]
}
cond_fast_prod_fail() {
  [[ $CODE == 1 ]] && has "  GAGAL  produksi (cepat) (kode keluar 1)" && has "CEPAT" \
    && [[ $(order) == "fmt secrets prod_fast " ]]
}

echo "== gates.sh: jalur normal"
run_case true true true true
assert "semua lulus: keluar 0, urutan 13 gerbang, 13 LULUS, tanpa CEPAT" cond_all_pass

names=(fmt produksi clippy test)
for i in 0 1 2 3; do
  args=(true true true true)
  args[i]=false
  run_case "${args[@]}"
  assert "hanya gerbang ${names[$i]} gagal: keluar 1, gerbang lain tetap jalan dan LULUS" cond_single "${names[$i]}"
done

run_case true false false true
assert "dua gagal: keduanya tercantum, jumlah dihitung 2" cond_two_fail
run_case false false false false
assert "empat gerbang lama gagal: empat GAGAL, sembilan LULUS" cond_all_fail
run_case "exit 7" true true true
assert "kode keluar gerbang (7) tampil di ringkasan, keluar skrip tetap 1" cond_exit7
run_case true nonexistent_command_xyz true true
assert "perintah tidak ditemukan: GAGAL kode 127, gerbang lain tetap jalan" cond_127

echo "== gates.sh: --fast"
run_case true true true true --fast
assert "--fast lulus: hanya fmt dan produksi cepat, ada CEPAT" cond_fast_pass
run_case true true false false --fast
assert "--fast: kegagalan clippy/test tidak terlihat dan tidak dijalankan" cond_fast_pass
run_case false true true true --fast
assert "--fast: fmt gagal tetap keluar 1 dan tetap ada CEPAT" cond_fast_fmt_fail
run_case true false true true --fast
assert "--fast: produksi cepat gagal keluar 1" cond_fast_prod_fail

echo "== gates.sh: gerbang baru (ADR-0058, ADR-0069)"
cond_new_single() { # cond_new_single <name>
  [[ $CODE == 1 ]] && has "  GAGAL  $1 (kode keluar 1)" && [[ $(order) == "fmt secrets prod clippy test tws cng tuc tsec tg tgs tcd deny " ]] \
    && [[ $(count_of "  GAGAL  ") == 1 ]] && [[ $(count_of "  LULUS  ") == 12 ]] && has "GAGAL: 1 gerbang tidak lolos."
}
cond_fast_secrets_fail() {
  [[ $CODE == 1 ]] && has "  GAGAL  secrets (kode keluar 1)" && [[ $(order) == "fmt secrets prod_fast " ]] && has "CEPAT"
}

XS=false run_case true true true true
assert "secrets gagal: hanya secrets GAGAL, sebelas gerbang lain jalan" cond_new_single secrets

XTS=false run_case true true true true
assert "uji check_secrets gagal: hanya itu GAGAL" cond_new_single "uji check_secrets"

XTG=false run_case true true true true
assert "uji gates gagal: hanya itu GAGAL" cond_new_single "uji gates"

XTGS=false run_case true true true true
assert "uji gates strict gagal: hanya itu GAGAL" cond_new_single "uji gates strict"

XTW=false run_case true true true true
assert "test workspace gagal: hanya itu GAGAL" cond_new_single "test workspace"

XTCD=false run_case true true true true
assert "uji check_deny gagal: hanya itu GAGAL" cond_new_single "uji check_deny"

XCNG=false run_case true true true true
assert "core no getrandom gagal: hanya itu GAGAL" cond_new_single "core no getrandom"

XTUC=false run_case true true true true
assert "uji core no getrandom gagal: hanya itu GAGAL" cond_new_single "uji core no getrandom"

XD=false run_case true true true true
assert "deny gagal: hanya itu GAGAL" cond_new_single deny

XS=false run_case true true true true --fast
assert "--fast: secrets ikut dijalankan dan kegagalannya terlihat" cond_fast_secrets_fail
XTS=false XTG=false XTGS=false XTW=false XCNG=false XTUC=false XTCD=false XD=false run_case true true true true --fast
assert "--fast: suite skrip dan gerbang baru tidak dijalankan" cond_fast_pass

echo "== gates.sh: salah pakai"
for a in --bogus "" -f --FAST --fast=1 fast; do
  run_case true true true true "$a"
  assert "argumen '$a': keluar 2, tidak ada gerbang jalan" cond_usage
done
run_case true true true true --fast --fast
assert "dua argumen sama: keluar 2" cond_usage
run_case true true true true --fast extra
assert "--fast ditambah argumen lain: keluar 2" cond_usage
run_case true true true true extra --fast
assert "argumen lain ditambah --fast: keluar 2" cond_usage

echo "== gates.sh: direktori kerja dan perintah bawaan"
for dir in / "$WORK_DIR"; do
  rm -f "$WORK_DIR/cwd"
  CODE=0
  OUT=$(cd "$dir" && GATE_CMD_FMT="pwd >$WORK_DIR/cwd" GATE_CMD_PROD=true GATE_CMD_CLIPPY=true \
    GATE_CMD_TEST=true GATE_CMD_TEST_WORKSPACE=true GATE_CMD_CORE_NO_GETRANDOM=true \
    GATE_CMD_TEST_CORE_NO_GETRANDOM=true GATE_CMD_SECRETS=true GATE_CMD_TEST_SECRETS=true \
    GATE_CMD_TEST_GATES=true GATE_CMD_TEST_GATES_STRICT=true GATE_CMD_TEST_CHECK_DENY=true GATE_CMD_DENY=true bash "$GATES" 2>&1) || CODE=$?
  assert "dijalankan dari $dir: gerbang berjalan di akar repo" [ "$(cat "$WORK_DIR/cwd")" = "$REPO_ROOT" ]
done

rm -f "$WORK_DIR/skip_val"
CODE=0
OUT=$(cd "$RUN_DIR" && SKIP_GATE_CASES=1 GATE_CMD_FMT=true GATE_CMD_PROD=true GATE_CMD_CLIPPY=true \
  GATE_CMD_TEST=true GATE_CMD_TEST_WORKSPACE=true GATE_CMD_CORE_NO_GETRANDOM=true \
  GATE_CMD_TEST_CORE_NO_GETRANDOM=true GATE_CMD_SECRETS=true GATE_CMD_TEST_SECRETS=true \
  GATE_CMD_TEST_GATES=true GATE_CMD_TEST_GATES_STRICT=true \
  GATE_CMD_TEST_CHECK_DENY="printf '%s' \"\${SKIP_GATE_CASES-unset}\" >$WORK_DIR/skip_val" \
  GATE_CMD_DENY=true bash "$GATES" 2>&1) || CODE=$?
assert "SKIP_GATE_CASES=1 dibuang oleh gates.sh: keluar 0" [ "$CODE" -eq 0 ]
assert "uji check_deny melihat SKIP_GATE_CASES=unset" [ "$(cat "$WORK_DIR/skip_val")" = "unset" ]

defaults=$(env -u GATE_CMD_FMT -u GATE_CMD_PROD -u GATE_CMD_PROD_FAST -u GATE_CMD_CLIPPY -u GATE_CMD_TEST \
  -u GATE_CMD_SECRETS -u GATE_CMD_TEST_SECRETS -u GATE_CMD_TEST_GATES -u GATE_CMD_TEST_GATES_STRICT \
  -u GATE_CMD_TEST_WORKSPACE -u GATE_CMD_CORE_NO_GETRANDOM -u GATE_CMD_TEST_CORE_NO_GETRANDOM -u GATE_CMD_TEST_CHECK_DENY -u GATE_CMD_DENY \
  bash -c 'source "$1"; printf "%s\n" "$CMD_FMT" "$CMD_PROD" "$CMD_PROD_FAST" "$CMD_CLIPPY" "$CMD_TEST" "$CMD_TEST_WORKSPACE" "$CMD_CORE_NO_GETRANDOM" "$CMD_TEST_CORE_NO_GETRANDOM" "$CMD_SECRETS" "$CMD_TEST_SECRETS" "$CMD_TEST_GATES" "$CMD_TEST_GATES_STRICT" "$CMD_TEST_CHECK_DENY" "$CMD_DENY"' _ "$GATES")
expected=$'cargo fmt --check\nscripts/check_no_foundation.sh\nscripts/check_no_foundation.sh --fast\ncargo clippy --all-targets --features foundation-ed25519 -- -D warnings\ncargo test -p atago-core --features foundation-ed25519\ncargo test --workspace --exclude atago-core\nscripts/check_core_no_getrandom.sh\nscripts/test_check_core_no_getrandom.sh\nenv -u SECRETS_ROOT -u SECRETS_ALLOWLIST scripts/check_secrets.sh\nscripts/test_check_secrets.sh\nscripts/test_gates.sh\nscripts/test_gates_strict.sh\nscripts/test_check_deny.sh\nscripts/check_deny.sh'
assert "perintah bawaan persis sama dengan ADR-0047 & ADR-0069" [ "$defaults" = "$expected" ]
assert "skrip gerbang produksi yang dirujuk ada dan dapat dieksekusi" [ -x "$REPO_ROOT/scripts/check_no_foundation.sh" ]

new_repo() {
  local d
  d=$(mktemp -d "$WORK_DIR/repo.XXXXXX")
  mkdir -p "$d/scripts/hooks"
  cp "$REPO_ROOT/scripts/install_hooks.sh" "$d/scripts/"
  cp "$REPO_ROOT/scripts/check_exec_modes.sh" "$d/scripts/"
  cp "$REPO_ROOT/scripts/hooks/pre-push" "$d/scripts/hooks/"
  cp "$REPO_ROOT/scripts/hooks/pre-commit" "$d/scripts/hooks/"
  cat >"$d/scripts/check_secrets.sh" <<FAKE
#!/usr/bin/env bash
echo "\$*" >>"$SECRETS_LOG"
exit 0
FAKE
  chmod +x "$d/scripts/check_secrets.sh"
  git -C "$d" init -q
  printf '%s\n' "$d"
}
commit_all() { # forces 100755 in the index for every tracked script
  git -C "$1" add -A
  git -C "$1" ls-files -z scripts | xargs -0 git -C "$1" update-index --chmod=+x
  git -C "$1" -c user.name=t -c user.email=t@t commit -qm init
}
set_stub_gates() { # set_stub_gates <repo> <exit-code>; the stub fails with 9 if GATE_CMD_FMT leaked in
  cat >"$1/scripts/gates.sh" <<STUB
#!/usr/bin/env bash
: >"$RAN"
if [[ -n \${GATE_CMD_FMT+x} ]]; then exit 9; fi
exit $2
STUB
  chmod +x "$1/scripts/gates.sh"
}
run_hook() { # run_hook <repo> [subdir]; sets CODE, removes RAN first
  rm -f "$RAN"
  CODE=0
  (cd "$1/${2:-.}" && bash "$1/scripts/hooks/pre-push" >/dev/null 2>&1) || CODE=$?
}
ran() { [[ -e $RAN ]]; }
not_ran() { [[ ! -e $RAN ]]; }
ref_exists() { git -C "$1" rev-parse -q --verify "$2" >/dev/null 2>&1; }
ref_missing() { ! ref_exists "$@"; }
code_is() { [[ $CODE == "$1" ]]; }

echo "== install_hooks.sh"
repo=$(new_repo)
chmod -x "$repo/scripts/hooks/pre-push"
CODE=0; (cd "$repo" && bash scripts/install_hooks.sh >/dev/null 2>&1) || CODE=$?
assert "memasang: keluar 0" code_is 0
assert "core.hooksPath = scripts/hooks" [ "$(git -C "$repo" config --local core.hooksPath)" = scripts/hooks ]
assert "berkas hook dijadikan dapat dieksekusi" [ -x "$repo/scripts/hooks/pre-push" ]
CODE=0; (cd "$repo" && bash scripts/install_hooks.sh >/dev/null 2>&1) || CODE=$?
assert "idempoten: kedua kali keluar 0" code_is 0
assert "idempoten: konfigurasi tetap sama" [ "$(git -C "$repo" config --local core.hooksPath)" = scripts/hooks ]
git -C "$repo" config --local core.hooksPath other/place
CODE=0; (cd "$repo" && bash scripts/install_hooks.sh >/dev/null 2>&1) || CODE=$?
assert "menolak menimpa path lain: keluar 1" code_is 1
assert "penolakan tidak mengubah konfigurasi" [ "$(git -C "$repo" config --local core.hooksPath)" = other/place ]
repo2=$(new_repo)
CODE=0; (cd "$repo2" && bash scripts/install_hooks.sh extra >/dev/null 2>&1) || CODE=$?
assert "argumen berlebih: keluar 2" code_is 2
assert "argumen berlebih: tidak ada konfigurasi dipasang" [ -z "$(git -C "$repo2" config --local --get core.hooksPath || true)" ]

echo "== install_hooks.sh: berkas hook"
repo=$(new_repo)
rm -f "$repo/scripts/hooks/pre-commit"
CODE=0; (cd "$repo" && bash scripts/install_hooks.sh >/dev/null 2>&1) || CODE=$?
assert "pre-commit hilang: pemasangan gagal (keluar bukan 0)" [ "$CODE" != 0 ]
assert "pre-commit hilang: core.hooksPath tidak diset" [ -z "$(git -C "$repo" config --local --get core.hooksPath || true)" ]
repo=$(new_repo); set_stub_gates "$repo" 0; commit_all "$repo"
(cd "$repo" && bash scripts/install_hooks.sh >/dev/null)
: >"$SECRETS_LOG"
echo y >"$repo/pc.txt"; git -C "$repo" add pc.txt
CODE=0; git -C "$repo" -c user.name=t -c user.email=t@t commit -qm pc >/dev/null 2>&1 || CODE=$?
assert "hook pre-commit terpasang: commit berhasil" code_is 0
assert "hook pre-commit memanggil check_secrets dengan --staged" grep -qx -- "--staged" "$SECRETS_LOG"

echo "== hooks/pre-push (langsung)"
repo=$(new_repo); set_stub_gates "$repo" 0; commit_all "$repo"
run_hook "$repo"
assert "pohon bersih dan gerbang lulus: keluar 0" code_is 0
assert "gerbang benar-benar dijalankan" ran
GATE_CMD_FMT=true run_hook "$repo"
assert "GATE_CMD_* yang diekspor dibuang hook: tetap keluar 0" code_is 0
run_hook "$repo" scripts
assert "dijalankan dari subdirektori repo: keluar 0" code_is 0
set_stub_gates "$repo" 3; commit_all "$repo"
run_hook "$repo"
assert "gerbang gagal: kode keluar 3 diteruskan" code_is 3
set_stub_gates "$repo" 0
run_hook "$repo"
assert "berkas terlacak berubah: keluar 1" code_is 1
assert "pohon kotor: gerbang tidak dijalankan" not_ran
commit_all "$repo"
echo x >"$repo/untracked.txt"
run_hook "$repo"
assert "berkas untracked dihitung kotor: keluar 1" code_is 1
assert "untracked: gerbang tidak dijalankan" not_ran
rm -f "$repo/untracked.txt"
git -C "$repo" rm -q -f scripts/gates.sh; commit_all "$repo"
run_hook "$repo"
assert "gates.sh hilang: push dibatalkan (keluar bukan 0)" [ "$CODE" != 0 ]

echo "== hooks/pre-push: variabel gerbang baru dibuang"
repo=$(new_repo)
cat >"$repo/scripts/gates.sh" <<'STUB'
#!/usr/bin/env bash
for v in GATE_CMD_SECRETS GATE_CMD_TEST_SECRETS GATE_CMD_TEST_GATES GATE_CMD_TEST_GATES_STRICT SECRETS_ROOT SECRETS_ALLOWLIST GATE_CMD_TEST_WORKSPACE GATE_CMD_CORE_NO_GETRANDOM GATE_CMD_TEST_CORE_NO_GETRANDOM GATE_CMD_TEST_CHECK_DENY GATE_CMD_DENY SKIP_GATE_CASES; do
  if [[ -n ${!v+x} ]]; then exit 9; fi
done
exit 0
STUB
chmod +x "$repo/scripts/gates.sh"
commit_all "$repo"
for v in GATE_CMD_SECRETS GATE_CMD_TEST_SECRETS GATE_CMD_TEST_GATES GATE_CMD_TEST_GATES_STRICT SECRETS_ROOT SECRETS_ALLOWLIST GATE_CMD_TEST_WORKSPACE GATE_CMD_CORE_NO_GETRANDOM GATE_CMD_TEST_CORE_NO_GETRANDOM GATE_CMD_TEST_CHECK_DENY GATE_CMD_DENY SKIP_GATE_CASES; do
  export "$v=leak"
  run_hook "$repo"
  unset "$v"
  assert "$v yang diekspor dibuang hook: keluar 0" code_is 0
done

echo "== hooks/pre-push: pemeriksa mode eksekusi"
mark_not_executable() { # mark_not_executable <repo> <path>: 100644 di indeks dan di disk, lalu commit
  git -C "$1" update-index --chmod=-x -- "$2"
  chmod -x "$1/$2"
  git -C "$1" -c user.name=t -c user.email=t@t commit -qm "mode 644"
}
repo=$(new_repo); set_stub_gates "$repo" 0; commit_all "$repo"
run_hook "$repo"
assert "semua skrip 100755: hook keluar 0" code_is 0
assert "semua skrip 100755: gerbang dijalankan" ran
mark_not_executable "$repo" scripts/gates.sh
run_hook "$repo"
assert "gates.sh 100644 di indeks: hook keluar 1 (bukan 126)" code_is 1
assert "gates.sh 100644: gerbang tidak dijalankan" not_ran
repo=$(new_repo); set_stub_gates "$repo" 0; commit_all "$repo"
mark_not_executable "$repo" scripts/install_hooks.sh
run_hook "$repo"
assert "install_hooks.sh 100644: hook keluar 1" code_is 1
assert "install_hooks.sh 100644: gerbang tidak dijalankan" not_ran
repo=$(new_repo); set_stub_gates "$repo" 0; commit_all "$repo"
git -C "$repo" rm -q -f scripts/check_exec_modes.sh; commit_all "$repo"
run_hook "$repo"
assert "pemeriksa hilang: push dibatalkan (keluar bukan 0)" [ "$CODE" != 0 ]
assert "pemeriksa hilang: gerbang tidak dijalankan" not_ran
repo=$(new_repo); remote=$(mktemp -d "$WORK_DIR/remote.XXXXXX"); git init -q --bare "$remote"
git -C "$repo" remote add origin "$remote"
set_stub_gates "$repo" 0; commit_all "$repo"
(cd "$repo" && bash scripts/install_hooks.sh >/dev/null)
mark_not_executable "$repo" scripts/install_hooks.sh
rm -f "$RAN"
CODE=0; git -C "$repo" push -q origin HEAD:refs/heads/modebad >/dev/null 2>&1 || CODE=$?
assert "push dengan skrip 100644: ditolak" [ "$CODE" != 0 ]
assert "push ditolak karena mode: gerbang tidak dijalankan" not_ran
assert "push ditolak karena mode: ref tidak sampai ke remote" ref_missing "$remote" refs/heads/modebad

echo "== pemasangan hook lewat git push sungguhan"
repo=$(new_repo); remote=$(mktemp -d "$WORK_DIR/remote.XXXXXX"); git init -q --bare "$remote"
git -C "$repo" remote add origin "$remote"
set_stub_gates "$repo" 0; commit_all "$repo"
(cd "$repo" && bash scripts/install_hooks.sh >/dev/null)
CODE=0; git -C "$repo" push -q origin HEAD:refs/heads/first >/dev/null 2>&1 || CODE=$?
assert "gerbang lulus: push diterima" code_is 0
assert "gerbang lulus: ref ada di remote" ref_exists "$remote" refs/heads/first
set_stub_gates "$repo" 3; commit_all "$repo"
CODE=0; git -C "$repo" push -q origin HEAD:refs/heads/second >/dev/null 2>&1 || CODE=$?
assert "gerbang gagal: push ditolak" [ "$CODE" != 0 ]
assert "gerbang gagal: ref tidak sampai ke remote" ref_missing "$remote" refs/heads/second
CODE=0; git -C "$repo" push -q --no-verify origin HEAD:refs/heads/third >/dev/null 2>&1 || CODE=$?
assert "--no-verify melewati hook (batas terdokumentasi)" code_is 0
assert "--no-verify: ref sampai ke remote" ref_exists "$remote" refs/heads/third
repo=$(new_repo); remote=$(mktemp -d "$WORK_DIR/remote.XXXXXX"); git init -q --bare "$remote"
git -C "$repo" remote add origin "$remote"
set_stub_gates "$repo" 3; commit_all "$repo"
CODE=0; git -C "$repo" push -q origin HEAD:refs/heads/fourth >/dev/null 2>&1 || CODE=$?
assert "tanpa install_hooks.sh push tidak dijaga (batas terdokumentasi)" code_is 0

echo "== hasil: $passed lulus, $failed gagal"
if ((failed > 0)); then
  exit 1
fi
echo "OK test_gates"
