#!/usr/bin/env bash
# Mutation check for scripts/test_gates.sh (ADR-0049). Works on a throwaway copy of scripts/.
# A mutant is KILLED when test_gates.sh fails on it. SURVIVED means a gap in the tests.
# Usage: scripts/mutation_check_gates.sh   Exit: 0 all killed, 1 survivor or setup problem.
set -euo pipefail
export LC_ALL=C
REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
readonly REPO_ROOT
WORK=$(mktemp -d)
readonly WORK
trap 'rm -rf "$WORK"' EXIT
readonly G=scripts/gates.sh H=scripts/hooks/pre-push I=scripts/install_hooks.sh

# name|file|old|new  (old must occur exactly once in the file)
MUTANTS=(
'G01|'$G'|if ((failed > 0)); then|if ((failed > 1)); then'
'G02|'$G'|failed=$((failed + 1))|failed=$((failed + 0))'
'G03|'$G'|bash -c "$cmd" \|\| code=$?|bash -c "$cmd" \|\| code=0'
'G04|'$G'|run_gate "fmt" "$CMD_FMT"|:'
'G05|'$G'|run_gate "produksi" "$CMD_PROD"|:'
'G06|'$G'|run_gate "clippy" "$CMD_CLIPPY"|:'
'G07|'$G'|run_gate "test" "$CMD_TEST"|:'
'G08|'$G'|run_gate "produksi (cepat)" "$CMD_PROD_FAST"|:'
'G09|'$G'|[[ $1 == "--fast" ]]|[[ $1 == "--fastx" ]]'
'G10|'$G'|if ((fast == 1)); then|if ((fast == 0)); then'
'G11|'$G'|if (($# > 1)); then|if (($# > 2)); then'
'G12|'$G'|readonly EXIT_USAGE=2|readonly EXIT_USAGE=1'
'G13|'$G'|readonly EXIT_GATE_FAILED=1|readonly EXIT_GATE_FAILED=3'
'G14|'$G'|cd "$(dirname "${BASH_SOURCE[0]}")/.."|:'
'G15|'$G'|cargo clippy --all-targets --features foundation-ed25519 -- -D warnings|cargo clippy --all-targets -- -D warnings'
'G16|'$G'|-- -D warnings|-- -W warnings'
'G17|'$G'|cargo test -p atago-core --features foundation-ed25519|cargo test -p atago-core'
'G18|'$G'|cargo fmt --check|cargo fmt'
'G19|'$G'|scripts/check_no_foundation.sh --fast|scripts/check_no_foundation.sh'
'G20|'$G'|echo "CEPAT: gerbang tidak lengkap (clippy dan test dilewati)."|:'
'G21|'$G'|results+=("  LULUS  $name")|results+=("  LULUZ  $name")'
'G22|'$G'|echo "OK gates"|:'
'G23|'$G'|if ((code == 0)); then|if ((code != 0)); then'
'G24|'$G'|results+=("  GAGAL  $name (kode keluar $code)")|results+=("  GAGAL  $name")'
'G25|'$G'|fail "$failed gerbang tidak lolos."|:'
'H01|'$H'|unset GATE_CMD_FMT GATE_CMD_PROD GATE_CMD_PROD_FAST GATE_CMD_CLIPPY GATE_CMD_TEST|:'
'H02|'$H'|if [[ -n $(git status --porcelain) ]]; then|if false; then'
'H03|'$H'|exec scripts/gates.sh|scripts/gates.sh \|\| true'
'H04|'$H'|cd "$(git rev-parse --show-toplevel)"|:'
'H05|'$H'|  exit 1|  exit 0'
'I01|'$I'|chmod +x "$HOOKS_DIR/pre-push"|:'
'I02|'$I'|$current != "$HOOKS_DIR"|false'
'I03|'$I'|git config --local core.hooksPath "$HOOKS_DIR"|:'
'I04|'$I'|exit "$EXIT_REFUSED"|exit 0'
'I05|'$I'|readonly EXIT_USAGE=2|readonly EXIT_USAGE=1'
'I06|'$I'|if (($# != 0)); then|if (($# != 5)); then'
'I07|'$I'|current=$(git config --local --get core.hooksPath \|\| true)|current=""'
'I08|'$I'| "$HOOKS_DIR/pre-commit"|'
'I09|'$I'|+x "$HOOKS_DIR/pre-push" |+x '
)

fresh_copy() { rm -rf "$WORK/c"; mkdir -p "$WORK/c"; cp -a "$REPO_ROOT/scripts" "$WORK/c/scripts"; }

apply() { # apply <file> <old> <new>; stops unless old occurs exactly once
  python3 - "$1" "$2" "$3" <<'PY'
import sys
path, old, new = sys.argv[1:4]
old, new = old.replace("\\|", "|"), new.replace("\\|", "|")
text = open(path, encoding="utf-8").read()
if text.count(old) != 1:
    sys.exit("PATTERN_ERROR: %d occurrences" % text.count(old))
open(path, "w", encoding="utf-8").write(text.replace(old, new))
PY
}

fresh_copy
echo "== baseline"
if ! timeout 600 bash "$WORK/c/scripts/test_gates.sh" >"$WORK/base.txt" 2>&1; then
  tail -20 "$WORK/base.txt"; echo "ABORT: baseline tidak hijau"; exit 1
fi
echo "baseline hijau"

killed=0; survived=0; broken=0
for entry in "${MUTANTS[@]}"; do
  IFS='|' read -r name file old new <<<"$(sed 's/\\|/\x01/g' <<<"$entry")"
  old=${old//$'\x01'/\\|}; new=${new//$'\x01'/\\|}
  fresh_copy
  if ! apply "$WORK/c/$file" "$old" "$new" 2>"$WORK/err.txt"; then
    echo "$name: PATTERN_ERROR ($(cat "$WORK/err.txt"))"; broken=$((broken + 1)); continue
  fi
  if ! bash -n "$WORK/c/$file"; then echo "$name: SYNTAX_ERROR (bukan bukti)"; broken=$((broken + 1)); continue; fi
  if timeout 600 bash "$WORK/c/scripts/test_gates.sh" >"$WORK/m.txt" 2>&1; then
    echo "$name: SURVIVED"; survived=$((survived + 1))
  else
    echo "$name: KILLED ($(grep -c '^  GAGAL' "$WORK/m.txt" || true) kasus merah)"; killed=$((killed + 1))
  fi
done
echo "== ringkasan: terbunuh=$killed selamat=$survived rusak=$broken dari ${#MUTANTS[@]}"
if ((survived > 0 || broken > 0)); then exit 1; fi
echo "OK mutation_check_gates"
