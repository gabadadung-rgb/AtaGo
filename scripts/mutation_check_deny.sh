#!/usr/bin/env bash
# Mutation check for scripts/check_deny.sh (ADR-0046).
# Each mutant breaks one rule of the gate. The test suite must fail on the case that guards that rule.
# Slow (one test run per mutant) and needs network. Exit: 0 all killed, 1 otherwise.
set -uo pipefail
export LC_ALL=C

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
GATE="$ROOT/scripts/check_deny.sh"
TESTS="$ROOT/scripts/test_check_deny.sh"
TMP=$(mktemp -d /tmp/mutants_deny.XXXXXX)
trap 'rm -rf "$TMP"' EXIT
TOTAL=0
KILLED=0
BAD=0

apply_mutation() { # apply_mutation <src> <dst>, uses env MUT_OLD and MUT_NEW
  python3 - "$1" "$2" <<'PYEOF'
import os
import sys

src, dst = sys.argv[1], sys.argv[2]
text = open(src).read()
old, new = os.environ["MUT_OLD"], os.environ["MUT_NEW"]
count = text.count(old)
if count != 1:
    sys.exit(f"mutan tidak berlaku: potongan ditemukan {count} kali")
open(dst, "w").write(text.replace(old, new))
PYEOF
}

run_mutant() { # run_mutant <name> <pure|full> <expected failing case label> <old> <new>
  local name=$1 mode=$2 label=$3 old=$4 new=$5
  local file="$TMP/$name.sh" out status=0 skip=0
  TOTAL=$((TOTAL + 1))
  if ! MUT_OLD=$old MUT_NEW=$new apply_mutation "$GATE" "$file"; then
    echo "  TIDAK VALID  $name"
    BAD=$((BAD + 1))
    return
  fi
  if cmp -s "$GATE" "$file"; then
    echo "  TIDAK VALID  $name (sama dengan aslinya)"
    BAD=$((BAD + 1))
    return
  fi
  if [[ $mode == pure ]]; then
    skip=1
  fi
  out=$(GATE_UNDER_TEST="$file" SKIP_GATE_CASES=$skip bash "$TESTS" 2>&1) || status=$?
  if ((status != 0)) && grep -qF -- "GAGAL $label" <<<"$out"; then
    KILLED=$((KILLED + 1))
    echo "  terbunuh     $name"
  else
    BAD=$((BAD + 1))
    echo "  SELAMAT      $name (kode $status, kasus yang diharapkan gagal: '$label')"
    grep 'GAGAL' <<<"$out" | head -5 | sed 's/^/        | /'
  fi
}

echo "== kontrol: gerbang asli harus hijau pada seluruh tes"
if ! bash "$TESTS" >"$TMP/base.log" 2>&1; then
  tail -20 "$TMP/base.log"
  echo "GAGAL: tes merah pada gerbang asli, mutasi tidak bermakna." >&2
  exit 1
fi
echo "  hijau"

echo "== mutan"
run_mutant M01_version_unchecked pure "versi lebih baru ditolak" \
  $'  [[ $1 == "cargo-deny ${REQUIRED_DENY_VERSION}" ]]' '  true'
run_mutant M02_summary_always_ok pure "licenses FAILED ditolak" \
  $'  grep -qxF -- "$EXPECTED_SUMMARY" <<<"$1"' '  true'
run_mutant M03_summary_substring pure "ekor tambahan ditolak" \
  'grep -qxF --' 'grep -qF --'
run_mutant M04_warnings_not_errors full "lisensi tidak terpakai (peringatan) menggagalkan" \
  'check -D warnings 2>&1' 'check 2>&1'
run_mutant M05_check_status_ignored full "ditolak lewat kode keluar alat" \
  '  if ((status != 0)); then' '  if false; then'
run_mutant M06_independent_audit_skipped full "audit independen menolak walau cargo-deny lolos" \
  $'  check_licenses_independently || return "$EXIT_GATE_FAILED"' '  true'
run_mutant M07_fetch_skipped full "unduhan advisory gagal menggagalkan gerbang" \
  $'  fetch_advisory_db || return "$EXIT_GATE_FAILED"' '  true'
run_mutant M08_fetch_fail_open full "unduhan advisory gagal menggagalkan gerbang" \
  $'      fail "basis data advisory tidak dapat diunduh. Gerbang gagal tertutup."\n      return "$EXIT_GATE_FAILED"' \
  $'      fail "basis data advisory tidak dapat diunduh. Gerbang gagal tertutup."\n      return 0'
run_mutant M09_fetch_single_attempt full "unduhan dicoba tepat 3 kali" \
  'readonly MAX_FETCH_ATTEMPTS=3' 'readonly MAX_FETCH_ATTEMPTS=1'
run_mutant M10_config_unchecked full "deny.toml hilang ditolak" \
  $'  if [[ ! -s $DENY_CONFIG ]]; then' '  if false; then'
run_mutant M11_usage_unchecked full "argumen berlebih adalah salah pemakaian" \
  $'  if (($# > 0)); then' '  if false; then'
run_mutant M12_metadata_unlocked full "Cargo.lock usang ditolak" \
  'cargo metadata --format-version 1 --locked' 'cargo metadata --format-version 1'
run_mutant M13_unknown_license_allowed pure "lisensi tidak dikenal ditolak" \
  '    if lic not in ALLOWED_EXPRESSIONS:' '    if False:'
run_mutant M14_local_crate_unchecked pure "crate lokal baru ditolak" \
  '        if name not in LOCAL_UNLICENSED:' '        if False:'
run_mutant M15_license_set_loosened pure "lisensi tidak dikenal ditolak" \
  '    "MIT/Apache-2.0",' $'    "MIT/Apache-2.0",\n    "GPL-3.0-only",'
run_mutant M16_empty_packages_allowed pure "daftar paket kosong ditolak" \
  'if not isinstance(packages, list) or not packages:' 'if not isinstance(packages, list):'
run_mutant M17_unreadable_json_ok pure "JSON rusak ditolak" \
  $'    print("cargo metadata tidak dapat dibaca.")\n    sys.exit(2)' \
  $'    print("cargo metadata tidak dapat dibaca.")\n    sys.exit(0)'
run_mutant M18_problems_not_fatal pure "lisensi tidak dikenal ditolak" \
  $'        problems.append(f"{name} {version}: lisensi {lic!r} tidak ada di daftar yang dikunci")\nfor line in problems:\n    print(line)\nsys.exit(1 if problems else 0)' \
  $'        problems.append(f"{name} {version}: lisensi {lic!r} tidak ada di daftar yang dikunci")\nfor line in problems:\n    print(line)\nsys.exit(0)'
run_mutant M19_check_not_offline full "check memakai basis data hasil unduhan tanpa jaringan sendiri" \
  '--workspace --offline --config' '--workspace --config'
# shellcheck disable=SC2016
run_mutant M20_fetch_without_timeout full "unduhan yang menggantung dipotong dan menggagalkan gerbang" \
  'out=$(timeout -k "$FETCH_KILL_GRACE_SECS" "$FETCH_TIMEOUT_SECS" cargo deny' 'out=$(cargo deny'
run_mutant M21_timeout_label_dropped full "waktu habis tercatat per percobaan" \
  '    if ((status == EXIT_FETCH_TIMEOUT)); then' '    if false; then'
run_mutant M22_timeout_raised pure "batas waktu unduhan terkunci" \
  'readonly FETCH_TIMEOUT_SECS=60' 'readonly FETCH_TIMEOUT_SECS=100000'
run_mutant M23_policy_audit_skipped full "pelonggaran multiple-versions ditolak sebelum cargo deny" \
  $'  check_policy_config || return "$EXIT_GATE_FAILED"' '  true'
run_mutant M24_policy_mv_relaxed full "pelonggaran multiple-versions ditolak sebelum cargo deny" \
  'if bans.get("multiple-versions") != "deny":' 'if False:'
run_mutant M25_policy_wc_relaxed full "pelonggaran wildcards ditolak sebelum cargo deny" \
  'if bans.get("wildcards") != "deny":' 'if False:'
run_mutant M26_policy_git_relaxed full "pelonggaran unknown-git ditolak sebelum cargo deny" \
  'if sources.get("unknown-git") != "deny":' 'if False:'
run_mutant M27_policy_allow_git_relaxed full "allow-git tidak kosong ditolak sebelum cargo deny" \
  'if sources.get("allow-git") != []:' 'if False:'
run_mutant M28_policy_skip_reason_relaxed full "bans.skip tanpa reason ditolak" \
  'if not isinstance(reason, str) or not reason.strip():' 'if False:'

echo
echo "$TOTAL mutan: $KILLED terbunuh, $BAD selamat atau tidak valid"
if ((BAD > 0)); then
  exit 1
fi
echo "OK mutation_check_deny"
