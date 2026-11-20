#!/usr/bin/env bash
# Secret check (ADR-0056). Rejects private key blocks, dangerous file names, and 64-character
# hex strings that are not on the allowlist.
#
# Usage: scripts/check_secrets.sh [--staged]
#   (no argument)  all tracked files, as stored in the index
#   --staged       only files added, copied, modified, or renamed in the index
# Exit codes: 0 clean, 1 finding, 2 wrong usage or untrustworthy input (fails closed).
# Env (for tests only): SECRETS_ROOT, SECRETS_ALLOWLIST.
#
# Allowlist line format (comments start with #, blank lines ignored):
#   file|<exact path>|<reason>   64-hex strings may appear in that file
#   hex|<64 hex>|<reason>        that exact value may appear anywhere
# A private key block and a dangerous file name are never allowlistable.
#
# Known limits (ADR-0056): git commit --no-verify bypasses the hook. Encoded, split, or computed
# keys are not detected. A new hex string inside an allowlisted file passes. Only CI (SAD step 7)
# can enforce this.
set -euo pipefail
export LC_ALL=C

readonly EXIT_FOUND=1
readonly EXIT_USAGE=2
readonly DEFAULT_ALLOWLIST="scripts/secrets_allowlist.txt"
readonly HEX_RUN_PATTERN='^[0-9A-Fa-f]{64}$'
readonly HEX_VALUE_PATTERN='^[0-9A-Fa-f]{64}$'
# Built in two pieces so that this file does not match its own pattern.
readonly PEM_PATTERN="-----BEGIN ""[A-Z ]*PRIVATE KEY-----"

mode="full"
root=""
allowlist_path=""
findings=0
blob=""
list=""
tokens=""
runs=""
declare -A allow_files=()
declare -A allow_hex=()

usage() {
  echo "Pemakaian: scripts/check_secrets.sh [--staged]" >&2
}

fail() {
  echo "GAGAL: $*" >&2
}

cleanup() {
  rm -f "$blob" "$list" "$tokens" "$runs" 2>/dev/null || true
}

parse_args() {
  if (($# > 1)); then
    usage
    exit "$EXIT_USAGE"
  fi
  if (($# == 1)); then
    if [[ $1 != "--staged" ]]; then
      usage
      exit "$EXIT_USAGE"
    fi
    mode="staged"
  fi
}

bad_allowlist() { # bad_allowlist <line number> <message>
  fail "daftar izin baris $1: $2"
  exit "$EXIT_USAGE"
}

load_allowlist() {
  if [[ ! -f $allowlist_path ]]; then
    fail "daftar izin tidak ditemukan: $allowlist_path"
    exit "$EXIT_USAGE"
  fi
  local kind value reason lineno=0
  while IFS='|' read -r kind value reason || [[ -n $kind ]]; do
    lineno=$((lineno + 1))
    kind=${kind//[[:space:]]/}
    if [[ -z $kind || $kind == \#* ]]; then
      continue
    fi
    if [[ -z $value ]] || [[ -z ${reason//[[:space:]]/} ]]; then
      bad_allowlist "$lineno" "entri harus berbentuk jenis|nilai|alasan, dengan alasan tidak kosong"
    fi
    case $kind in
      file) allow_files["$value"]=1 ;;
      hex)
        if [[ ! $value =~ $HEX_VALUE_PATTERN ]]; then
          bad_allowlist "$lineno" "nilai hex harus tepat 64 karakter hex"
        fi
        allow_hex["${value,,}"]=1
        ;;
      *) bad_allowlist "$lineno" "jenis tidak dikenal: $kind" ;;
    esac
  done <"$allowlist_path"
}

list_files() {
  if [[ $mode == "staged" ]]; then
    git -C "$root" diff --cached --name-only --diff-filter=ACMR -z
  else
    git -C "$root" ls-files -z
  fi
}

fetch_blob() { # fetch_blob <path>: copies the indexed content into $blob
  if ! git -C "$root" show ":$1" >"$blob"; then
    fail "tidak bisa membaca isi berkas: $1"
    exit "$EXIT_USAGE"
  fi
}

report() { # report <path> <message>
  findings=$((findings + 1))
  echo "TEMUAN: $1: $2" >&2
}

name_is_dangerous() {
  local base=${1##*/}
  base=${base,,}
  case $base in
    .env | .env.* | *.key | *.pem | *.p12 | *.keystore | *.jks) return 0 ;;
  esac
  return 1
}

scan_hex_runs() { # scan_hex_runs <path>: writes 64-hex runs of $blob to $runs, fails closed
  local code=0
  if ! tr -c '0-9A-Fa-f' '\n' <"$blob" >"$tokens"; then
    fail "tr gagal saat memindai: $1"
    exit "$EXIT_USAGE"
  fi
  grep -E -e "$HEX_RUN_PATTERN" "$tokens" >"$runs" || code=$?
  case $code in
    0 | 1) ;;
    *)
      fail "grep gagal (kode $code) saat memindai hex: $1"
      exit "$EXIT_USAGE"
      ;;
  esac
}

check_hex() { # check_hex <path>
  if [[ -n ${allow_files["$1"]:-} ]]; then
    return 0
  fi
  scan_hex_runs "$1"
  local run key
  while IFS= read -r run; do
    key=${run,,}
    if [[ -n ${allow_hex["$key"]:-} ]]; then
      continue
    fi
    report "$1" "untai hex 64 karakter yang tidak ada di daftar izin"
    break
  done <"$runs"
}

check_pem() { # check_pem <path>: grep exit 0 = found, 1 = absent, other = error (fails closed)
  local code=0
  grep -a -q -E -e "$PEM_PATTERN" "$blob" || code=$?
  case $code in
    0) report "$1" "blok kunci privat" ;;
    1) ;;
    *)
      fail "grep gagal (kode $code) saat memeriksa: $1"
      exit "$EXIT_USAGE"
      ;;
  esac
}

check_file() { # check_file <path>
  local path=$1
  if name_is_dangerous "$path"; then
    report "$path" "nama berkas berisiko (berkas rahasia)"
  fi
  fetch_blob "$path"
  check_pem "$path"
  check_hex "$path"
}

main() {
  parse_args "$@"
  root=${SECRETS_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
  allowlist_path=${SECRETS_ALLOWLIST:-"$root/$DEFAULT_ALLOWLIST"}
  blob=$(mktemp)
  list=$(mktemp)
  tokens=$(mktemp)
  runs=$(mktemp)
  trap cleanup EXIT
  load_allowlist
  if ! list_files >"$list"; then
    fail "git tidak bisa mendaftar berkas"
    exit "$EXIT_USAGE"
  fi
  local path count=0
  while IFS= read -r -d '' path; do
    count=$((count + 1))
    check_file "$path"
  done <"$list"
  if ((findings > 0)); then
    fail "$findings temuan. Nilainya sengaja tidak dicetak."
    exit "$EXIT_FOUND"
  fi
  echo "OK check_secrets ($count berkas, mode $mode)"
}

main "$@"
