#!/usr/bin/env bash
# Verifikasi lintas profil & lingkungan 2-P AtaGO (ADR-0132):
# - Phase P1 (Pure Core / Production Graph / Fuzz Smoke): tanpa foundation-ed25519
# - Phase P2 (Full Workspace Gates & Opsional E2E PostgreSQL 18): scripts/gates.sh (+ --with-db)
#
# Pemakaian: scripts/ci_verify_2p.sh [--with-db]
set -euo pipefail
export LC_ALL=C

with_db=0
show_help=0

usage() {
  echo "Pemakaian: scripts/ci_verify_2p.sh [--with-db]" >&2
}

parse_args() {
  while (($# > 0)); do
    case "$1" in
      --with-db)
        with_db=1
        shift
        ;;
      -h|--help)
        show_help=1
        return 0
        ;;
      *)
        echo "GAGAL: argumen tidak dikenal: $1" >&2
        usage
        return 2
        ;;
    esac
  done
  return 0
}

main() {
  local rc=0
  parse_args "$@" || rc=$?
  if ((rc != 0)); then
    return "$rc"
  fi
  if ((show_help == 1)); then
    usage
    return 0
  fi

  cd "$(dirname "${BASH_SOURCE[0]}")/.."

  echo "== [2-P / P1] Pure Core, Fuzz Smoke & Hygiene Checks"
  scripts/check_exec_modes.sh
  env -u SECRETS_ROOT -u SECRETS_ALLOWLIST scripts/check_secrets.sh
  scripts/check_core_no_getrandom.sh
  cargo test --offline --locked -p atago-core --test fuzz_targets_smoke
  if cargo check --offline --manifest-path fuzz/Cargo.toml --bins >/dev/null 2>&1; then
    echo "OK fuzz/ target build (offline)"
  else
    echo "INFO [B]: target fuzz/ memerlukan crates.io (libfuzzer-sys belum ada di cache offline); smoke test lokal sudah lulus."
  fi
  scripts/test_check_chrony_ntp.sh

  echo "== [2-P / P2] Full Workspace Gates (13 Gerbang)"
  scripts/gates.sh

  if ((with_db == 1)); then
    echo "== [2-P / P2-DB] PostgreSQL 18+ E2E Tests"
    scripts/test_db_roles.sh
    scripts/test_db_worker.sh
    scripts/test_db_projector.sh
    scripts/test_db_lane_b.sh
    scripts/test_db_auditor.sh
    if [[ -x scripts/test_db_phase9c.sh ]]; then
      scripts/test_db_phase9c.sh
    fi
  fi

  echo "OK ci_verify_2p"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
