#!/usr/bin/env bash
# Optional local [B] runner for TLA+ (TLC) and Kani harnesses (ADR-0134, Fase 9D-1).
# Never modifies or weakens the 13 local [A] gates in scripts/gates.sh.
set -euo pipefail
export LC_ALL=C

main() {
  cd "$(dirname "${BASH_SOURCE[0]}")/.."
  local ran=0
  if command -v java >/dev/null 2>&1 && [[ -n ${TLA2TOOLS_JAR:-} && -f ${TLA2TOOLS_JAR} ]]; then
    echo "== [B] TLA+ TLC: AdmitConcurrency"
    java -XX:+UseParallelGC -cp "$TLA2TOOLS_JAR" tlc2.TLC -workers auto -config formal/tla/AdmitConcurrency.cfg formal/tla/AdmitConcurrency.tla
    echo "== [B] TLA+ TLC: CausalStabilityCompaction"
    java -XX:+UseParallelGC -cp "$TLA2TOOLS_JAR" tlc2.TLC -workers auto -config formal/tla/CausalStabilityCompaction.cfg formal/tla/CausalStabilityCompaction.tla
    ran=$((ran + 1))
  else
    echo "[B] SKIP TLA+ TLC (java atau TLA2TOOLS_JAR belum terpasang)"
  fi
  if command -v cargo-kani >/dev/null 2>&1; then
    echo "== [B] Kani: atago-core & atago-projector"
    cargo kani -p atago-core
    cargo kani -p atago-projector
    ran=$((ran + 1))
  else
    echo "[B] SKIP Kani (cargo-kani belum terpasang)"
  fi
  echo "OK verify_formal_optional (ran=$ran)"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
