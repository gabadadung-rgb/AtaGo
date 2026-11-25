#!/usr/bin/env bash
# Production build gate (ADR-0036, ADR-0045, ADR-0101).
# Test-only features (foundation-ed25519 on atago-core, insecure-test-seal-key on atago-admit)
# must never appear in a production build graph.
#
# Usage: scripts/check_no_foundation.sh [--fast]
#   (no argument)  matcher self-test, feature-graph check, graph self-test, build, clippy
#   --fast         same, but compiles nothing
# Exit codes: 0 passed, 1 gate failed, 2 wrong usage.
set -euo pipefail
export LC_ALL=C

readonly DEFAULT_FORBIDDEN_FEATURE="foundation-ed25519"
readonly DEFAULT_GUARDED_PACKAGE="atago-core"
readonly ADMIT_FORBIDDEN_FEATURE="insecure-test-seal-key"
readonly ADMIT_GUARDED_PACKAGE="atago-admit"
readonly TREE_FORMAT='{p} {f}'
readonly EXIT_GATE_FAILED=1
readonly EXIT_USAGE=2

usage() {
  echo "Pemakaian: scripts/check_no_foundation.sh [--fast]" >&2
}

fail() {
  echo "GAGAL: $*" >&2
}

graph_has_forbidden() {
  local text=$1
  local pkg=${2:-$DEFAULT_GUARDED_PACKAGE}
  local forbidden=${3:-$DEFAULT_FORBIDDEN_FEATURE}
  local line_pattern="^${pkg} v[^ ]+ \\(.+\\)( [^ ]+)?\$"
  local line features feature
  local seen=0 found=1
  local -a list
  while IFS= read -r line; do
    [[ $line == "$pkg "* ]] || continue
    line=${line%"${line##*[![:space:]]}"}
    line=${line% (\*)}
    line=${line% (proc-macro)}
    [[ $line =~ $line_pattern ]] || return 2
    seen=1
    features=${BASH_REMATCH[1]# }
    IFS=',' read -r -a list <<<"$features"
    for feature in "${list[@]}"; do
      if [[ $feature == "$forbidden" ]]; then
        found=0
      fi
    done
  done <<<"$text"
  if ((seen == 0)); then
    return 2
  fi
  return "$found"
}

expect_matcher() {
  local label=$1 want=$2 text=$3
  local pkg=${4:-$DEFAULT_GUARDED_PACKAGE}
  local feature=${5:-$DEFAULT_FORBIDDEN_FEATURE}
  local got=0
  graph_has_forbidden "$text" "$pkg" "$feature" || got=$?
  if ((got != want)); then
    fail "uji diri pencocok '$label': diharapkan kode $want, didapat $got."
    return 1
  fi
}

self_test_matcher() {
  local base_core="${DEFAULT_GUARDED_PACKAGE} v0.1.0 (/w/crates/${DEFAULT_GUARDED_PACKAGE})"
  expect_matcher "fitur aktif core" 0 "$base_core $DEFAULT_FORBIDDEN_FEATURE" || return 1
  expect_matcher "fitur tidak ada core" 1 "$base_core" || return 1
  expect_matcher "nama mirip core" 1 "$base_core ${DEFAULT_FORBIDDEN_FEATURE}-extra" || return 1
  expect_matcher "keluaran kosong" 2 "" || return 1

  local base_admit="${ADMIT_GUARDED_PACKAGE} v0.1.0 (/w/crates/${ADMIT_GUARDED_PACKAGE})"
  expect_matcher "fitur aktif admit" 0 "$base_admit $ADMIT_FORBIDDEN_FEATURE" \
    "$ADMIT_GUARDED_PACKAGE" "$ADMIT_FORBIDDEN_FEATURE" || return 1
  expect_matcher "fitur tidak ada admit" 1 "$base_admit" \
    "$ADMIT_GUARDED_PACKAGE" "$ADMIT_FORBIDDEN_FEATURE" || return 1
}

resolved_graph() {
  cargo tree --workspace --edges normal,build --prefix none --no-dedupe --locked \
    --format "$TREE_FORMAT"
}

check_one_pair() {
  local text=$1 pkg=$2 feature=$3 adr=$4 status=0
  grep "^${pkg} " <<<"$text" | sort -u || true
  graph_has_forbidden "$text" "$pkg" "$feature" || status=$?
  case $status in
    0)
      fail "$feature aktif pada graf build produksi ($adr). Fitur ini hanya untuk profil uji."
      return "$EXIT_GATE_FAILED"
      ;;
    1) return 0 ;;
    *)
      fail "keluaran cargo tree tidak dapat dipercaya (baris $pkg tidak ada atau formatnya tidak dikenal)."
      return "$EXIT_GATE_FAILED"
      ;;
  esac
}

check_production_graph() {
  local text
  echo "== graf fitur produksi (normal dan build, seluruh workspace)"
  if ! text=$(resolved_graph); then
    fail "cargo tree tidak dapat menghitung graf fitur. Periksa Cargo.toml dan Cargo.lock."
    return "$EXIT_GATE_FAILED"
  fi
  check_one_pair "$text" "$DEFAULT_GUARDED_PACKAGE" "$DEFAULT_FORBIDDEN_FEATURE" "ADR-0036" || return "$EXIT_GATE_FAILED"
  check_one_pair "$text" "$ADMIT_GUARDED_PACKAGE" "$ADMIT_FORBIDDEN_FEATURE" "ADR-0101" || return "$EXIT_GATE_FAILED"
}

self_test_one_graph() {
  local pkg=$1 feature=$2 text status=0
  if ! text=$(cargo tree --package "$pkg" --features "$feature" \
    --edges normal,build --prefix none --no-dedupe --locked --format "$TREE_FORMAT"); then
    fail "uji diri graf ($pkg/$feature): cargo tree tidak dapat dijalankan."
    return "$EXIT_GATE_FAILED"
  fi
  graph_has_forbidden "$text" "$pkg" "$feature" || status=$?
  if ((status != 0)); then
    fail "uji diri graf ($pkg/$feature): pemeriksaan tidak mendeteksi fitur yang sengaja dinyalakan (kode $status)."
    return "$EXIT_GATE_FAILED"
  fi
}

self_test_graph() {
  echo "== uji diri graf: fitur yang sengaja dinyalakan harus terdeteksi"
  self_test_one_graph "$DEFAULT_GUARDED_PACKAGE" "$DEFAULT_FORBIDDEN_FEATURE" || return "$EXIT_GATE_FAILED"
  self_test_one_graph "$ADMIT_GUARDED_PACKAGE" "$ADMIT_FORBIDDEN_FEATURE" || return "$EXIT_GATE_FAILED"
}

run_build_and_lint() {
  echo "== build produksi (workspace, tanpa fitur)"
  if ! cargo build --workspace --locked; then
    fail "build produksi tidak lolos."
    return "$EXIT_GATE_FAILED"
  fi
  echo "== clippy produksi (workspace, tanpa fitur)"
  if ! cargo clippy --workspace --locked -- -D warnings; then
    fail "clippy produksi tidak lolos."
    return "$EXIT_GATE_FAILED"
  fi
}

main() {
  local fast=0
  if (($# > 1)); then
    usage
    return "$EXIT_USAGE"
  fi
  if (($# == 1)); then
    if [[ $1 == "--fast" ]]; then
      fast=1
    else
      usage
      return "$EXIT_USAGE"
    fi
  fi
  cd "$(dirname "${BASH_SOURCE[0]}")/.."
  self_test_matcher || return "$EXIT_GATE_FAILED"
  check_production_graph || return "$EXIT_GATE_FAILED"
  self_test_graph || return "$EXIT_GATE_FAILED"
  if ((fast == 0)); then
    run_build_and_lint || return "$EXIT_GATE_FAILED"
  fi
  echo "OK check_no_foundation"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
