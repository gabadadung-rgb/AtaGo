#!/usr/bin/env bash
# Single entry point for the machine gates (ADR-0047, ADR-0049).
# Runs every gate, then prints a summary. One failing gate does not stop the others.
#
# Usage: scripts/gates.sh [--fast]
#   (no argument)  fmt, production gate, clippy with foundation-ed25519, tests with foundation-ed25519
#   --fast         fmt and production gate (--fast) only. NOT a complete gate.
# Exit codes: 0 all gates passed, 1 at least one gate failed, 2 wrong usage.
#
# Known limits (ADR-0049): this script enforces nothing by itself. Skipping it, git push --no-verify,
# or GATE_CMD_* overrides bypass it. Tests cover atago-core only (ADR-0047). Only CI (SAD step 7) enforces.
set -euo pipefail
export LC_ALL=C

readonly EXIT_GATE_FAILED=1
readonly EXIT_USAGE=2
# Overridable only so that scripts/test_gates.sh can inject fake commands.
readonly CMD_FMT=${GATE_CMD_FMT:-"cargo fmt --check"}
readonly CMD_PROD=${GATE_CMD_PROD:-"scripts/check_no_foundation.sh"}
readonly CMD_PROD_FAST=${GATE_CMD_PROD_FAST:-"scripts/check_no_foundation.sh --fast"}
readonly CMD_CLIPPY=${GATE_CMD_CLIPPY:-"cargo clippy --all-targets --features foundation-ed25519 -- -D warnings"}
readonly CMD_TEST=${GATE_CMD_TEST:-"cargo test -p atago-core --features foundation-ed25519"}
# ADR-0058: env -u keeps SECRETS_ROOT and SECRETS_ALLOWLIST from redirecting the check.
readonly CMD_SECRETS=${GATE_CMD_SECRETS:-"env -u SECRETS_ROOT -u SECRETS_ALLOWLIST scripts/check_secrets.sh"}
readonly CMD_TEST_SECRETS=${GATE_CMD_TEST_SECRETS:-"scripts/test_check_secrets.sh"}
readonly CMD_TEST_GATES=${GATE_CMD_TEST_GATES:-"scripts/test_gates.sh"}
readonly CMD_TEST_GATES_STRICT=${GATE_CMD_TEST_GATES_STRICT:-"scripts/test_gates_strict.sh"}

results=()
failed=0

usage() {
  echo "Pemakaian: scripts/gates.sh [--fast]" >&2
}

fail() {
  echo "GAGAL: $*" >&2
}

run_gate() { # run_gate <name> <command>
  local name=$1 cmd=$2 code=0
  echo "== gerbang: $name"
  bash -c "$cmd" || code=$?
  if ((code == 0)); then
    results+=("  LULUS  $name")
  else
    results+=("  GAGAL  $name (kode keluar $code)")
    failed=$((failed + 1))
  fi
}

print_summary() { # print_summary <fast 0|1>
  echo "== ringkasan"
  printf '%s\n' "${results[@]}"
  if (($1 == 1)); then
    echo "CEPAT: gerbang tidak lengkap (clippy dan test dilewati)."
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
  run_gate "fmt" "$CMD_FMT"
  run_gate "secrets" "$CMD_SECRETS"
  if ((fast == 1)); then
    run_gate "produksi (cepat)" "$CMD_PROD_FAST"
  else
    run_gate "produksi" "$CMD_PROD"
    run_gate "clippy" "$CMD_CLIPPY"
    run_gate "test" "$CMD_TEST"
    run_gate "uji check_secrets" "$CMD_TEST_SECRETS"
    run_gate "uji gates" "$CMD_TEST_GATES"
    run_gate "uji gates strict" "$CMD_TEST_GATES_STRICT"
  fi
  print_summary "$fast"
  if ((failed > 0)); then
    fail "$failed gerbang tidak lolos."
    return "$EXIT_GATE_FAILED"
  fi
  echo "OK gates"
}

# Run only when executed; sourcing just defines the functions.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
