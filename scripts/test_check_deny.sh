#!/usr/bin/env bash
# Tests for scripts/check_deny.sh (ADR-0046). Needs network (advisory database fetch), python3, tar.
# Gate cases run in temporary copies. The real repo is never modified.
set -uo pipefail
export LC_ALL=C

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
GATE="${GATE_UNDER_TEST:-$ROOT/scripts/check_deny.sh}"
if [[ ! -f $GATE ]]; then
  echo "GAGAL: $GATE tidak ada." >&2
  exit 1
fi
# shellcheck source=/dev/null
source "$GATE"
set +e

PASS=0
FAILED=0
DEFAULT_GATE_HARD_LIMIT_SECS=300
HARD_LIMIT_KILL_GRACE_SECS=5
HANG_CASE_HARD_LIMIT_SECS=90
HANG_CASE_MAX_SECS=40
BLACKHOLE_PORT=18081
pass() { PASS=$((PASS + 1)); echo "  ok    $1"; }
fail_case() { FAILED=$((FAILED + 1)); echo "  GAGAL $1"; }
expect_true() { local label=$1; shift; if "$@" >/dev/null 2>&1; then pass "$label"; else fail_case "$label"; fi; }
expect_false() { local label=$1; shift; if "$@" >/dev/null 2>&1; then fail_case "$label"; else pass "$label"; fi; }

echo "== versi alat"
expect_true "versi persis diterima" deny_version_ok "cargo-deny 0.21.0"
expect_false "versi lebih baru ditolak" deny_version_ok "cargo-deny 0.21.1"
expect_false "versi lebih lama ditolak" deny_version_ok "cargo-deny 0.20.0"
expect_false "keluaran kosong ditolak" deny_version_ok ""
expect_false "ekor tambahan ditolak" deny_version_ok "cargo-deny 0.21.0 extra"
expect_false "angka mirip ditolak" deny_version_ok "cargo-deny 0.21.00"

echo "== ringkasan cargo deny"
S="advisories ok, bans ok, licenses ok, sources ok"
expect_true "ringkasan lengkap diterima" summary_ok "$S"
expect_true "ringkasan di antara baris lain" summary_ok $'warning: x\n'"$S"$'\nbaris lain'
expect_false "licenses FAILED ditolak" summary_ok "advisories ok, bans ok, licenses FAILED, sources ok"
expect_false "sources FAILED ditolak" summary_ok "advisories ok, bans ok, licenses ok, sources FAILED"
expect_false "tanpa sources ditolak" summary_ok "advisories ok, bans ok, licenses ok"
expect_false "ekor tambahan ditolak" summary_ok "$S extra"
expect_false "kosong ditolak" summary_ok ""

echo "== audit lisensi independen (fixture)"
REG='"source":"registry+https://github.com/rust-lang/crates.io-index"'
audit() { license_audit <<<"$1"; }
GOOD='{"packages":[{"name":"atago-core","version":"0.1.0","source":null,"license":null},{"name":"blake3","version":"1.8.7",'"$REG"',"license":"CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception"},{"name":"zmij","version":"1.0.23",'"$REG"',"license":"MIT"}]}'
expect_true "fixture sah lolos" audit "$GOOD"
expect_false "lisensi tidak dikenal ditolak" audit '{"packages":[{"name":"x","version":"1.0.0",'"$REG"',"license":"GPL-3.0-only"}]}'
expect_false "lisensi kosong pada paket registry ditolak" audit '{"packages":[{"name":"x","version":"1.0.0",'"$REG"',"license":null}]}'
expect_false "huruf kecil ditolak (pencocokan persis)" audit '{"packages":[{"name":"x","version":"1.0.0",'"$REG"',"license":"mit"}]}'
expect_false "ekspresi diperluas ditolak" audit '{"packages":[{"name":"x","version":"1.0.0",'"$REG"',"license":"MIT OR Apache-2.0 OR GPL-3.0-only"}]}'
expect_false "crate lokal baru ditolak" audit '{"packages":[{"name":"atago-unregistered-local","version":"0.1.0","source":null,"license":null}]}'
expect_false "daftar paket kosong ditolak" audit '{"packages":[]}'
expect_false "JSON rusak ditolak" audit 'bukan json'
expect_false "masukan kosong ditolak" audit ''
# shellcheck disable=SC2016
expect_true "repo asli: seluruh paket lolos audit" bash -c 'cd "$1" && cargo metadata --format-version 1 --locked | python3 -c "$2"' _ "$ROOT" "$LICENSE_AUDIT_PY"

echo "== isi deny.toml terkunci"
effective_lines() { sed -e 's/[[:space:]]*#.*$//' -e '/^[[:space:]]*$/d' "$1"; }
EXPECTED_POLICY=$(cat <<'POLICYEOF'
[advisories]
ignore = []
[licenses]
allow = ["MIT", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-1-Clause", "BSD-2-Clause", "BSD-3-Clause", "CC0-1.0", "MIT-0", "Unicode-3.0", "Zlib", "blessing", "WTFPL", "MPL-2.0"]
[licenses.private]
ignore = true
registries = []
[bans]
multiple-versions = "deny"
wildcards = "deny"
skip = [
    { crate = "syn@2.0.119", reason = "ADR-0046/ADR-0124: proc-macro transitive dependency split (syn 2.x vs 3.x across proc-macro crates); compile-time only, not linked into runtime binaries" },
    { crate = "syn@3.0.10", reason = "ADR-0046/ADR-0124: proc-macro transitive dependency split (syn 2.x vs 3.x across proc-macro crates); compile-time only, not linked into runtime binaries" },
    { crate = "getrandom@0.2.17", reason = "ADR-0079a: lockfile has getrandom 0.2.17 (atago-vault-platform) and 0.4.3 (via rand 0.10.4 -> postgres-protocol); both read OS CSPRNG; risk is dependency hygiene, not crypto weakness; postgres path is in atago-admit, outside check_core_no_getrandom.sh scope" },
    { crate = "wasi@0.11.1", reason = "ADR-0079a: wasm-only target; not compiled on Linux; cargo deny checks all targets" },
    { crate = "fallible-iterator@0.3.0", reason = "ADR-0079a: postgres requires 0.2, rusqlite 0.43.0 requires 0.3; no shared call chain" },
    { crate = "winnow@0.7.15", reason = "ADR-0138: proc-macro compile-time dependency split (toml 0.9.12 uses winnow 0.7.15 while toml_parser uses winnow 1.0.5 via uniffi_macros); compile-time only, not linked into runtime binaries" },
]
[sources]
unknown-registry = "deny"
unknown-git = "deny"
allow-registry = ["https://github.com/rust-lang/crates.io-index"]
allow-git = []
POLICYEOF
)
if [[ -f $ROOT/deny.toml && "$(effective_lines "$ROOT/deny.toml")" == "$EXPECTED_POLICY" ]]; then
  pass "isi deny.toml sama dengan kebijakan terkunci"
else
  fail_case "isi deny.toml berbeda dari kebijakan terkunci (ubah hanya lewat ADR baru)"
fi

echo "== batas waktu unduhan terkunci"
expect_true "batas waktu unduhan terkunci pada 60 detik (ubah hanya lewat ADR baru)" grep -qx 'readonly FETCH_TIMEOUT_SECS=60' "$GATE"

if [[ ${SKIP_GATE_CASES:-0} == 1 ]]; then
  echo "(kasus gerbang utuh dilewati: SKIP_GATE_CASES=1)"
  echo "$PASS lolos, $FAILED gagal"
  if ((FAILED > 0)); then
    exit 1
  fi
  exit 0
fi
echo "== gerbang utuh (salinan sementara, butuh jaringan)"
TMP_ROOT=$(mktemp -d /tmp/check_deny_test.XXXXXX)
trap 'rm -rf "$TMP_ROOT"; [[ -n ${BH_PID:-} ]] && kill "$BH_PID" 2>/dev/null' EXIT
BASE="$TMP_ROOT/base"
mkdir -p "$BASE/scripts"
cp "$ROOT/Cargo.toml" "$ROOT/Cargo.lock" "$BASE/"
[[ -f $ROOT/deny.toml ]] && cp "$ROOT/deny.toml" "$BASE/"
cp -r "$ROOT/crates" "$BASE/crates"
cp "$GATE" "$BASE/scripts/check_deny.sh"

REAL_CARGO=$(command -v cargo)
export REAL_CARGO
mkdir -p "$TMP_ROOT/shim"
cat > "$TMP_ROOT/shim/cargo" <<'SHIMEOF'
#!/usr/bin/env bash
# Default: no network. Only SHIM_REAL_FETCH=1 and the fetch_fail / fetch_flaky / fetch_hang_once modes decide fetch behavior.
if [[ " $* " == *" fetch "* && ${SHIM_REAL_FETCH:-} != 1 && ${SHIM_MODE:-} != fetch_fail && ${SHIM_MODE:-} != fetch_flaky && ${SHIM_MODE:-} != fetch_hang_once ]]; then exit 0; fi
case "${SHIM_MODE:-}" in
  version) if [[ ${1:-} == deny && ${2:-} == --version ]]; then echo "cargo-deny 0.99.0"; exit 0; fi ;;
  fetch_fail) if [[ " $* " == *" fetch "* ]]; then echo $(( $(cat "$SHIM_COUNTER" 2>/dev/null || echo 0) + 1 )) > "$SHIM_COUNTER"; echo "boom" >&2; exit 1; fi ;;
  fetch_flaky) if [[ " $* " == *" fetch "* ]]; then n=$(cat "$SHIM_COUNTER" 2>/dev/null || echo 0); echo $((n + 1)) > "$SHIM_COUNTER"; if ((n < 1)); then echo "boom" >&2; exit 1; fi; exit 0; fi ;;
  fetch_hang_once) if [[ " $* " == *" fetch "* ]]; then n=$(cat "$SHIM_COUNTER" 2>/dev/null || echo 0); echo $((n + 1)) > "$SHIM_COUNTER"; if ((n < 1)); then exec sleep 30; fi; exit 0; fi ;;
  fetch_noop) if [[ " $* " == *" fetch "* ]]; then exit 0; fi ;;
  summary) if [[ " $* " == *" check "* ]]; then echo "advisories ok, bans ok, licenses ok"; exit 0; fi ;;
  badlicense) if [[ ${1:-} == metadata ]]; then echo '{"packages":[{"name":"x","version":"1.0.0","source":"registry+https://github.com/rust-lang/crates.io-index","license":"GPL-3.0-only"}]}'; exit 0; fi ;;
  metadata_fail) if [[ ${1:-} == metadata ]]; then exit 1; fi ;;
esac
exec "$REAL_CARGO" "$@"
SHIMEOF
chmod +x "$TMP_ROOT/shim/cargo"

new_case() { rm -rf "${TMP_ROOT:?}/$1"; cp -r "$BASE" "$TMP_ROOT/$1"; echo "$TMP_ROOT/$1"; }
run_gate() { # run_gate <dir> [args...]
  local dir=$1; shift
  GATE_STATUS=0
  GATE_OUT=$(cd "$dir" && PATH="$TMP_ROOT/shim:$PATH" timeout -k "$HARD_LIMIT_KILL_GRACE_SECS" "${GATE_HARD_LIMIT_SECS:-$DEFAULT_GATE_HARD_LIMIT_SECS}" bash scripts/check_deny.sh "$@" 2>&1) || GATE_STATUS=$?
}
expect_gate() { # expect_gate <label> <status> <needle>
  local label=$1 want=$2 needle=$3
  if [[ $GATE_STATUS -eq $want ]] && grep -qF -- "$needle" <<<"$GATE_OUT"; then
    pass "$label"
  else
    fail_case "$label (kode $GATE_STATUS, diharapkan $want, teks '$needle')"
    tail -15 <<<"$GATE_OUT" | sed 's/^/        | /'
  fi
}

expect_out() { # expect_out <label> <needle> (reuses the last gate output)
  if grep -qF -- "$2" <<<"$GATE_OUT"; then pass "$1"; else fail_case "$1 (teks '$2' tidak ada)"; fi
}
expect_counter() { # expect_counter <label> <file> <want>
  local got
  got=$(cat "$2" 2>/dev/null || echo "tidak ada")
  if [[ $got == "$3" ]]; then pass "$1"; else fail_case "$1 (didapat $got, diharapkan $3)"; fi
}

d=$(new_case positive); SHIM_REAL_FETCH=1 run_gate "$d"
expect_gate "repo asli lolos" 0 "OK check_deny"

d=$(new_case args); run_gate "$d" --fast
expect_gate "argumen berlebih adalah salah pemakaian" 2 "Pemakaian"

d=$(new_case noconfig); rm -f "$d/deny.toml"; run_gate "$d"
expect_gate "deny.toml hilang ditolak" 1 "deny.toml tidak ada"

d=$(new_case unused_license); sed -i 's/"MIT", /"MIT", "ISC", /' "$d/deny.toml"; run_gate "$d"
expect_gate "lisensi tidak terpakai (peringatan) menggagalkan" 1 "license-not-encountered"

d=$(new_case rejected_license); sed -i 's/"BSD-3-Clause", //' "$d/deny.toml"; run_gate "$d"
expect_gate "lisensi tidak diizinkan ditolak" 1 "error[rejected]"
expect_out "ditolak lewat kode keluar alat (bukan hanya ringkasan)" "cargo deny check gagal (kode"

d=$(new_case banned); sed -i '/^wildcards = "deny"$/a deny = ["blake3"]' "$d/deny.toml"; run_gate "$d"
expect_gate "crate terlarang ditolak" 1 "error[banned]"

d=$(new_case no_registry); sed -i 's#^allow-registry = .*#allow-registry = []#' "$d/deny.toml"; run_gate "$d"
expect_gate "registry tidak diizinkan ditolak" 1 "sources FAILED"

d=$(new_case multiple_versions); sed -i '/fallible-iterator@0.3.0/d' "$d/deny.toml"; run_gate "$d"
expect_gate "versi ganda tanpa skip ditolak (multiple-versions)" 1 "bans FAILED"
expect_out "versi ganda menyebut crate fallible-iterator" "fallible-iterator"

d=$(new_case wildcards); sed -i 's/^blake3 = "1.8.7"$/blake3 = "*"/' "$d/crates/atago-core/Cargo.toml"; run_gate "$d"
expect_gate "dependensi wildcard ditolak (wildcards)" 1 "bans FAILED"
expect_out "wildcard menyebut crate blake3" "blake3"

GIT_PROBE_REPO="$TMP_ROOT/git_probe_repo"
rm -rf "$GIT_PROBE_REPO" && mkdir -p "$GIT_PROBE_REPO/src"
cat > "$GIT_PROBE_REPO/Cargo.toml" <<'GPEOF'
[package]
name = "atago-git-probe"
version = "0.1.0"
edition = "2021"
license = "MIT"
GPEOF
: > "$GIT_PROBE_REPO/src/lib.rs"
git -C "$GIT_PROBE_REPO" init -q
git -C "$GIT_PROBE_REPO" add -A
git -C "$GIT_PROBE_REPO" -c user.name=t -c user.email=t@t commit -qm probe

d=$(new_case unknown_git)
printf 'atago-git-probe = { git = "file://%s" }\n' "$GIT_PROBE_REPO" >> "$d/crates/atago-core/Cargo.toml"
(cd "$d" && cargo metadata --format-version 1 >/dev/null 2>&1)
run_gate "$d"
expect_gate "sumber git tidak diizinkan ditolak (unknown-git)" 1 "sources FAILED"
expect_out "unknown-git menyebut crate atago-git-probe" "atago-git-probe"

d=$(new_case policy_mv_warn); sed -i 's/^multiple-versions = "deny"$/multiple-versions = "warn"/' "$d/deny.toml"; run_gate "$d"
expect_gate "pelonggaran multiple-versions ditolak sebelum cargo deny" 1 "bans.multiple-versions"

d=$(new_case policy_wc_allow); sed -i 's/^wildcards = "deny"$/wildcards = "allow"/' "$d/deny.toml"; run_gate "$d"
expect_gate "pelonggaran wildcards ditolak sebelum cargo deny" 1 "bans.wildcards"

d=$(new_case policy_git_allow); sed -i 's/^unknown-git = "deny"$/unknown-git = "allow"/' "$d/deny.toml"; run_gate "$d"
expect_gate "pelonggaran unknown-git ditolak sebelum cargo deny" 1 "sources.unknown-git"

d=$(new_case policy_allow_git_nonempty); sed -i 's#^allow-git = \[\]$#allow-git = ["https://example.invalid/x.git"]#' "$d/deny.toml"; run_gate "$d"
expect_gate "allow-git tidak kosong ditolak sebelum cargo deny" 1 "sources.allow-git"

d=$(new_case policy_skip_no_reason); sed -i 's/reason = "ADR-0079a: wasm-only target; not compiled on Linux; cargo deny checks all targets"/note = "x"/' "$d/deny.toml"; run_gate "$d"
expect_gate "bans.skip tanpa reason ditolak" 1 "wajib memiliki reason"

d=$(new_case policy_adv_ignore); sed -i 's/^ignore = \[\]$/ignore = ["RUSTSEC-0000-0000"]/' "$d/deny.toml"; run_gate "$d"
expect_gate "advisories.ignore tidak kosong ditolak" 1 "advisories.ignore"

d=$(new_case version); SHIM_MODE=version PATH="$TMP_ROOT/shim:$PATH" run_gate "$d"
expect_gate "versi alat berbeda ditolak" 1 "versi persis"

d=$(new_case fetch); SHIM_COUNTER="$d/counter" SHIM_MODE=fetch_fail PATH="$TMP_ROOT/shim:$PATH" run_gate "$d"
expect_gate "unduhan advisory gagal menggagalkan gerbang" 1 "tidak dapat diunduh"
expect_out "percobaan terakhir tercatat" "percobaan 3 dari 3 gagal"
expect_counter "unduhan dicoba tepat 3 kali" "$d/counter" 3

d=$(new_case flaky); SHIM_COUNTER="$d/counter" SHIM_MODE=fetch_flaky PATH="$TMP_ROOT/shim:$PATH" run_gate "$d"
expect_gate "kegagalan unduh sesaat dipulihkan percobaan ulang" 0 "OK check_deny"
expect_out "kegagalan pertama tercatat" "percobaan 1 dari 3 gagal"
expect_counter "unduhan dicoba tepat 2 kali" "$d/counter" 2

d=$(new_case summary); SHIM_MODE=summary PATH="$TMP_ROOT/shim:$PATH" run_gate "$d"
expect_gate "ringkasan tidak lengkap menggagalkan walau kode 0" 1 "ringkasan"

d=$(new_case badlicense); SHIM_MODE=badlicense PATH="$TMP_ROOT/shim:$PATH" run_gate "$d"
expect_gate "audit independen menolak walau cargo-deny lolos" 1 "GPL-3.0-only"

d=$(new_case metadata_fail); SHIM_MODE=metadata_fail PATH="$TMP_ROOT/shim:$PATH" run_gate "$d"
expect_gate "cargo metadata gagal menggagalkan gerbang" 1 "cargo metadata"

d=$(new_case stale_lock); sed -i 's/^version = "0.1.0"$/version = "0.1.1"/' "$d/crates/atago-core/Cargo.toml"; run_gate "$d"
expect_gate "Cargo.lock usang ditolak" 1 "cargo metadata gagal"

d=$(new_case offline_check)
SHIM_MODE=fetch_noop HTTPS_PROXY=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 PATH="$TMP_ROOT/shim:$PATH" run_gate "$d"
expect_gate "check memakai basis data hasil unduhan tanpa jaringan sendiri" 0 "OK check_deny"

echo "== advisory sintetis lewat gerbang (basis data salinan, unduhan di-shim)"
shopt -s nullglob
REAL_DB_CANDIDATES=("$HOME"/.cargo/advisory-dbs/advisory-db-*/)
shopt -u nullglob
REAL_DB=${REAL_DB_CANDIDATES[0]:-}
REAL_DB=${REAL_DB%/}
make_fake_db() { # make_fake_db <dest> [package]
  local dest=$1 pkg=${2:-} name
  name=$(basename "$REAL_DB")
  rm -rf "$dest" && mkdir -p "$dest" && cp -r "$REAL_DB" "$dest/" || return 1
  if [[ -n $pkg ]]; then
    mkdir -p "$dest/$name/crates/$pkg" || return 1
    printf '%s\n' '```toml' '[advisory]' 'id = "RUSTSEC-2099-0001"' "package = \"$pkg\"" 'date = "2099-01-01"' 'url = "https://example.invalid/x"' 'categories = ["denial-of-service"]' '' '[versions]' 'patched = [">= 99.0.0"]' '```' '' '# Synthetic advisory for gate test' '' 'Synthetic.' > "$dest/$name/crates/$pkg/RUSTSEC-2099-0001.md" || return 1
    git -C "$dest/$name" add -A && git -C "$dest/$name" -c user.name=t -c user.email=t@t commit -qm fake || return 1
  fi
}
adv_case() { # adv_case <case name> [package]
  local dir
  dir=$(new_case "$1")
  make_fake_db "$TMP_ROOT/fakedb_$1" "${2:-}" || { echo "gagal membuat basis data sintetis" >&2; return 1; }
  sed -i "/^\[advisories\]/a db-path = \"$TMP_ROOT/fakedb_$1\"" "$dir/deny.toml"
  SHIM_MODE=fetch_noop PATH="$TMP_ROOT/shim:$PATH" run_gate "$dir"
}
if [[ -z $REAL_DB || ! -d $REAL_DB/crates ]]; then
  fail_case "basis data advisory asli tidak ditemukan, kasus sintetis tidak bisa dijalankan"
else
  adv_case adv_control
  expect_gate "kontrol: basis data salinan tanpa advisory palsu lolos" 0 "OK check_deny"
  adv_case adv_prod blake3
  expect_gate "advisory terhadap crate produksi menggagalkan gerbang" 1 "error[vulnerability]"
  adv_case adv_dev serde_json
  expect_gate "advisory terhadap crate dev menggagalkan gerbang" 1 "error[vulnerability]"
fi

echo "== unduhan yang menggantung (lubang hitam lokal, batas waktu diperpendek di salinan gerbang)"
# pgrep does not print the full command lines that are compared before and after.
# shellcheck disable=SC2009
proc_snapshot() { ps -eo pid,cmd | grep -E 'git|cargo-deny|remote-https' | grep -v -E 'grep|ps -eo' | sort; }
cat > "$TMP_ROOT/blackhole.py" <<'BHEOF'
import socket
import sys

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))
s.listen(5)
keep = []
while True:
    c, _ = s.accept()
    keep.append(c)
BHEOF
python3 "$TMP_ROOT/blackhole.py" "$BLACKHOLE_PORT" >/dev/null 2>&1 &
BH_PID=$!
sleep 1
if (exec 3<>"/dev/tcp/127.0.0.1/$BLACKHOLE_PORT") 2>/dev/null; then
  pass "lubang hitam lokal siap"
else
  fail_case "lubang hitam lokal tidak siap, kasus menggantung tidak bermakna"
fi
shorten_timeout() { # shorten_timeout <dir>: sets FETCH_TIMEOUT_SECS=3 in the COPY of the gate
  sed -i 's/^readonly FETCH_TIMEOUT_SECS=60$/readonly FETCH_TIMEOUT_SECS=3/' "$1/scripts/check_deny.sh"
  grep -qx 'readonly FETCH_TIMEOUT_SECS=3' "$1/scripts/check_deny.sh"
}
if [[ -z $REAL_DB || ! -d $REAL_DB/crates ]]; then
  fail_case "unduhan yang menggantung dipotong dan menggagalkan gerbang (basis data advisory asli tidak ditemukan)"
else
  d=$(new_case hang)
  if ! shorten_timeout "$d" || ! make_fake_db "$TMP_ROOT/fakedb_hang"; then
    fail_case "unduhan yang menggantung dipotong dan menggagalkan gerbang (persiapan kasus gagal)"
  else
    sed -i "/^\[advisories\]/a db-path = \"$TMP_ROOT/fakedb_hang\"" "$d/deny.toml"
    BEFORE=$(proc_snapshot)
    T0=$SECONDS
    SHIM_REAL_FETCH=1 HTTPS_PROXY="http://127.0.0.1:$BLACKHOLE_PORT" https_proxy="http://127.0.0.1:$BLACKHOLE_PORT" GATE_HARD_LIMIT_SECS=$HANG_CASE_HARD_LIMIT_SECS run_gate "$d"
    ELAPSED=$((SECONDS - T0))
    sleep 1
    AFTER=$(proc_snapshot)
    expect_gate "unduhan yang menggantung dipotong dan menggagalkan gerbang" 1 "tidak dapat diunduh"
    expect_out "waktu habis tercatat per percobaan" "waktu habis setelah 3 detik"
    if ((ELAPSED < HANG_CASE_MAX_SECS)); then
      pass "gerbang selesai dalam batas waktu (${ELAPSED} detik)"
    else
      fail_case "gerbang terlalu lama pada unduhan menggantung (${ELAPSED} detik, batas ${HANG_CASE_MAX_SECS})"
    fi
    LEFTOVER=$(comm -13 <(printf '%s\n' "$BEFORE") <(printf '%s\n' "$AFTER"))
    if [[ -z $LEFTOVER ]]; then
      pass "tidak ada proses sisa setelah unduhan dipotong"
    else
      fail_case "ada proses sisa setelah unduhan dipotong"
      while IFS= read -r line; do echo "        | $line"; done <<<"$LEFTOVER"
    fi
  fi

  d=$(new_case hang_once)
  if ! shorten_timeout "$d"; then
    fail_case "unduhan menggantung sekali lalu pulih pada percobaan ulang (konstanta waktu tidak ditemukan)"
  else
    SHIM_COUNTER="$d/counter" SHIM_MODE=fetch_hang_once run_gate "$d"
    expect_gate "unduhan menggantung sekali lalu pulih pada percobaan ulang" 0 "OK check_deny"
    expect_out "waktu habis pertama tercatat" "percobaan 1 dari 3 gagal: waktu habis setelah 3 detik"
    expect_counter "unduhan dicoba tepat 2 kali setelah menggantung" "$d/counter" 2
  fi
fi
kill "$BH_PID" 2>/dev/null
wait "$BH_PID" 2>/dev/null

echo
echo "$PASS lolos, $FAILED gagal"
if ((FAILED > 0)); then
  exit 1
fi
echo "OK test_check_deny"
