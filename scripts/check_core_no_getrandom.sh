#!/usr/bin/env bash
# Core purity gate (SAD 4.1, ADR-0068, ADR-0069): atago-core must not depend on getrandom.
# The core never reads entropy itself; the platform hands bytes in through ports (ADR-0063).
#
# Usage: scripts/check_core_no_getrandom.sh
# Exit codes: 0 passed, 1 gate failed, 2 wrong usage.
#
# Fails closed: if cargo tree fails, prints nothing, or does not list atago-core, the gate fails.
# Reads normal and build edges for every target. Dev edges are not read (tests may use any crate).
# Known limits (ADR-0069): only CI (SAD step 7) can enforce it. It judges the dependency graph,
# not the source: a hand-written entropy read (for example /dev/urandom) is not seen.
set -euo pipefail
export LC_ALL=C

readonly GUARDED_PACKAGE="atago-core"
readonly FORBIDDEN_CRATE="getrandom"
readonly EXIT_GATE_FAILED=1
readonly EXIT_USAGE=2
readonly CRATE_LINE_SUFFIX=' v[0-9]'

usage() {
  echo "Pemakaian: scripts/check_core_no_getrandom.sh (tanpa argumen)" >&2
}

fail() {
  echo "GAGAL: $*" >&2
}

lists_crate() {
  grep -qE -- "^$2${CRATE_LINE_SUFFIX}" <<<"$1"
}

tree_is_readable() {
  lists_crate "$1" "$GUARDED_PACKAGE"
}

main() {
  if (($# > 0)); then
    usage
    return "$EXIT_USAGE"
  fi
  cd "$(dirname "${BASH_SOURCE[0]}")/.."
  local tree
  echo "== grafik dependensi ${GUARDED_PACKAGE} (normal dan build, semua target)"
  if ! tree=$(cargo tree --locked -p "$GUARDED_PACKAGE" -e normal,build --target all --prefix none --format '{p}' 2>&1); then
    echo "$tree" >&2
    fail "cargo tree gagal. Gerbang gagal tertutup."
    return "$EXIT_GATE_FAILED"
  fi
  if ! tree_is_readable "$tree"; then
    fail "keluaran cargo tree tidak memuat ${GUARDED_PACKAGE}. Gerbang gagal tertutup."
    return "$EXIT_GATE_FAILED"
  fi
  if lists_crate "$tree" "$FORBIDDEN_CRATE"; then
    fail "${GUARDED_PACKAGE} bergantung pada ${FORBIDDEN_CRATE} (SAD 4.1: inti tidak membaca entropi sendiri)."
    return "$EXIT_GATE_FAILED"
  fi
  echo "OK check_core_no_getrandom"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
