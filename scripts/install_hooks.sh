#!/usr/bin/env bash
# Installs the repository hooks by pointing core.hooksPath at scripts/hooks (ADR-0049).
# Idempotent. Refuses to overwrite a core.hooksPath that points somewhere else.
# Usage: scripts/install_hooks.sh
# Exit codes: 0 installed, 1 refused, 2 wrong usage.
set -euo pipefail
export LC_ALL=C

readonly HOOKS_DIR="scripts/hooks"
readonly EXIT_REFUSED=1
readonly EXIT_USAGE=2

if (($# != 0)); then
  echo "Pemakaian: scripts/install_hooks.sh" >&2
  exit "$EXIT_USAGE"
fi
cd "$(dirname "${BASH_SOURCE[0]}")/.."
current=$(git config --local --get core.hooksPath || true)
if [[ -n $current && $current != "$HOOKS_DIR" ]]; then
  echo "GAGAL: core.hooksPath sudah diset ke '$current'. Tidak ditimpa. Periksa dulu secara manual." >&2
  exit "$EXIT_REFUSED"
fi
chmod +x "$HOOKS_DIR/pre-push" "$HOOKS_DIR/pre-commit"
git config --local core.hooksPath "$HOOKS_DIR"
echo "OK hooks terpasang: core.hooksPath=$HOOKS_DIR"
