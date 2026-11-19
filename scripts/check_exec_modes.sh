#!/usr/bin/env bash
# Checks that every tracked file under scripts/ that starts with a shebang is mode 100755 in the git index (ADR-0049).
# The index is judged, not the local files: a script that is executable on disk but 100644 in the index
# fails on a fresh clone.
#
# Usage: scripts/check_exec_modes.sh
# Exit codes: 0 all good, 1 a violation (or no shebang script at all), 2 wrong usage or not a git repository.
#
# Known limits (ADR-0049): only scripts/ is checked, only a leading shebang is recognised, and only the index
# is inspected, not a real clone.
set -euo pipefail
export LC_ALL=C

readonly SCRIPTS_DIR="scripts"
readonly EXEC_MODE="100755"
readonly PLAIN_MODE="100644"
readonly SHEBANG="#!"
readonly SHEBANG_LEN=2
readonly EXIT_VIOLATION=1
readonly EXIT_USAGE=2

usage() {
  echo "Pemakaian: scripts/check_exec_modes.sh" >&2
}

has_shebang() { # has_shebang <blob-id>
  local first_bytes
  first_bytes=$(git cat-file blob "$1" | head -c "$SHEBANG_LEN" || true)
  [[ $first_bytes == "$SHEBANG" ]]
}

main() {
  if (($# != 0)); then
    usage
    return "$EXIT_USAGE"
  fi
  local root
  if ! root=$(git rev-parse --show-toplevel 2>/dev/null); then
    echo "GAGAL: bukan repositori git." >&2
    return "$EXIT_USAGE"
  fi
  cd "$root"
  local checked=0 bad=0 mode obj stage path
  while read -r mode obj stage path; do
    if [[ $mode != "$EXEC_MODE" && $mode != "$PLAIN_MODE" ]]; then
      continue
    fi
    if ! has_shebang "$obj"; then
      continue
    fi
    checked=$((checked + 1))
    if [[ $mode != "$EXEC_MODE" ]]; then
      echo "GAGAL: $path bermode $mode di indeks git, harus $EXEC_MODE." >&2
      bad=$((bad + 1))
    fi
  done < <(git ls-files -s -- "$SCRIPTS_DIR")
  if ((checked == 0)); then
    echo "GAGAL: tidak ada skrip ber-shebang di $SCRIPTS_DIR/ pada indeks git." >&2
    return "$EXIT_VIOLATION"
  fi
  if ((bad > 0)); then
    echo "GAGAL: $bad skrip tidak bermode $EXEC_MODE." >&2
    return "$EXIT_VIOLATION"
  fi
  echo "OK check_exec_modes ($checked skrip)"
}

# Run only when executed; sourcing just defines the functions.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
