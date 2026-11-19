#!/usr/bin/env bash
# Production build gate (ADR-0036, ADR-0045).
# The Foundation profile (cargo feature foundation-ed25519) must not exist in a production build.
#
# Usage: scripts/check_no_foundation.sh [--fast]
#   (no argument)  matcher self-test, feature-graph check, graph self-test, build, clippy
#   --fast         same, but compiles nothing
# Exit codes: 0 passed, 1 gate failed, 2 wrong usage.
#
# Known limits (ADR-0045): --all-features, RUSTFLAGS, and not running this script bypass the gate.
# Only CI (SAD step 7) can enforce it.
set -euo pipefail
export LC_ALL=C

readonly FORBIDDEN_FEATURE="foundation-ed25519"
readonly GUARDED_PACKAGE="atago-core"
readonly TREE_FORMAT='{p} {f}'
readonly GUARDED_LINE_PATTERN="^${GUARDED_PACKAGE} v[^ ]+ \\(.+\\)( [^ ]+)?\$"
readonly EXIT_GATE_FAILED=1
readonly EXIT_USAGE=2

usage() {
  echo "Pemakaian: scripts/check_no_foundation.sh [--fast]" >&2
}

fail() {
  echo "GAGAL: $*" >&2
}

# Return: 0 = forbidden feature present, 1 = absent, 2 = output cannot be trusted
# (no guarded package line, or a guarded line in an unknown format).
graph_has_forbidden() {
  local text=$1
  local line features feature
  local seen=0 found=1
  local -a list
  while IFS= read -r line; do
    [[ $line == "$GUARDED_PACKAGE "* ]] || continue
    line=${line%"${line##*[![:space:]]}"}
    line=${line% (\*)}
    line=${line% (proc-macro)}
    [[ $line =~ $GUARDED_LINE_PATTERN ]] || return 2
    seen=1
    features=${BASH_REMATCH[1]# }
    IFS=',' read -r -a list <<<"$features"
    for feature in "${list[@]}"; do
      if [[ $feature == "$FORBIDDEN_FEATURE" ]]; then
        found=0
      fi
    done
  done <<<"$text"
  if ((seen == 0)); then
    return 2
  fi
  return "$found"
}

expect_matcher() { # expect_matcher <label> <want-code> <text>
  local label=$1 want=$2 text=$3 got=0
  graph_has_forbidden "$text" || got=$?
  if ((got != want)); then
    fail "uji diri pencocok '$label': diharapkan kode $want, didapat $got."
    return 1
  fi
}

self_test_matcher() {
  local base="${GUARDED_PACKAGE} v0.1.0 (/w/crates/${GUARDED_PACKAGE})"
  expect_matcher "fitur aktif" 0 "$base $FORBIDDEN_FEATURE" || return 1
  expect_matcher "fitur tidak ada" 1 "$base" || return 1
  expect_matcher "nama mirip" 1 "$base ${FORBIDDEN_FEATURE}-extra" || return 1
  expect_matcher "keluaran kosong" 2 "" || return 1
}

resolved_graph() {
  cargo tree --workspace --edges normal,build --prefix none --no-dedupe --locked \
    --format "$TREE_FORMAT"
}

check_production_graph() {
  local text status=0
  echo "== graf fitur produksi (normal dan build, seluruh workspace)"
  if ! text=$(resolved_graph); then
    fail "cargo tree tidak dapat menghitung graf fitur. Periksa Cargo.toml dan Cargo.lock."
    return "$EXIT_GATE_FAILED"
  fi
  grep "^${GUARDED_PACKAGE} " <<<"$text" | sort -u || true
  graph_has_forbidden "$text" || status=$?
  case $status in
    0)
      fail "$FORBIDDEN_FEATURE aktif pada graf build produksi (ADR-0036). Fitur ini hanya untuk profil uji."
      return "$EXIT_GATE_FAILED"
      ;;
    1) return 0 ;;
    *)
      fail "keluaran cargo tree tidak dapat dipercaya (baris $GUARDED_PACKAGE tidak ada atau formatnya tidak dikenal)."
      return "$EXIT_GATE_FAILED"
      ;;
  esac
}

self_test_graph() {
  local text status=0
  echo "== uji diri graf: fitur yang sengaja dinyalakan harus terdeteksi"
  if ! text=$(cargo tree --package "$GUARDED_PACKAGE" --features "$FORBIDDEN_FEATURE" \
    --edges normal,build --prefix none --no-dedupe --locked --format "$TREE_FORMAT"); then
    fail "uji diri graf: cargo tree tidak dapat dijalankan."
    return "$EXIT_GATE_FAILED"
  fi
  graph_has_forbidden "$text" || status=$?
  if ((status != 0)); then
    fail "uji diri graf: pemeriksaan tidak mendeteksi fitur yang sengaja dinyalakan (kode $status)."
    return "$EXIT_GATE_FAILED"
  fi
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

# Run only when executed; sourcing (the tests do this) just defines the functions.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
