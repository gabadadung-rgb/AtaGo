#!/usr/bin/env bash
# Mutation check for scripts/check_exec_modes.sh (ADR-0049). Works on a throwaway copy of scripts/.
# A mutant is KILLED when test_check_exec_modes.sh fails on it. SURVIVED means a gap in the tests.
# PATTERN_ERROR and SYNTAX_ERROR count as broken, never as killed.
# Usage: scripts/mutation_check_exec_modes.sh   Exit: 0 all killed, 1 survivor or setup problem.
set -euo pipefail
export LC_ALL=C
REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
readonly REPO_ROOT
WORK=$(mktemp -d)
readonly WORK
trap 'rm -rf "$WORK"' EXIT
readonly F=scripts/check_exec_modes.sh

# name|file|old|new  (old must occur exactly once in the file; \| stands for a literal |)
MUTANTS=(
'E01|'$F'|if [[ $mode != "$EXEC_MODE" ]]; then|if false; then'
'E02|'$F'|bad=$((bad + 1))|bad=$((bad + 0))'
'E03|'$F'|if ! has_shebang "$obj"; then|if false; then'
'E04|'$F'|[[ $first_bytes == "$SHEBANG" ]]|true'
'E05|'$F'|[[ $first_bytes == "$SHEBANG" ]]|false'
'E06|'$F'|if ((checked == 0)); then|if false; then'
'E07|'$F'|readonly EXIT_USAGE=2|readonly EXIT_USAGE=1'
'E08|'$F'|readonly EXIT_VIOLATION=1|readonly EXIT_VIOLATION=3'
'E09|'$F'|git ls-files -s -- "$SCRIPTS_DIR")|git ls-files -s)'
'E10|'$F'|git ls-files -s -- "$SCRIPTS_DIR")|git ls-files -s -- "$SCRIPTS_DIR" \| sed "s/^100644/100755/")'
'E11|'$F'|cd "$root"|:'
'E12|'$F'|harus $EXEC_MODE." >&2|harus $EXEC_MODE."'
'E13|'$F'|echo "OK check_exec_modes ($checked skrip)"|echo "OK check_exec_modes ($checked skrip)" >\&2'
'E14|'$F'|readonly SHEBANG_LEN=2|readonly SHEBANG_LEN=1'
'E15|'$F'|if ! root=$(git rev-parse --show-toplevel 2>/dev/null); then|root=$PWD; if false; then'
'E16|'$F'|if (($# != 0)); then|if (($# != 5)); then'
'E17|'$F'|&& $mode != "$PLAIN_MODE" ]]|\&\& 1 == 1 ]]'
)

fresh_copy() { rm -rf "$WORK/c"; mkdir -p "$WORK/c"; cp -a "$REPO_ROOT/scripts" "$WORK/c/scripts"; }

run_suite() { # output goes to $1
  CHECKER_UNDER_TEST="$WORK/c/$F" timeout 600 bash "$WORK/c/scripts/test_check_exec_modes.sh" >"$1" 2>&1
}

apply() { # apply <file> <old> <new>; stops unless old occurs exactly once
  python3 - "$1" "$2" "$3" <<'PY'
import sys
path, old, new = sys.argv[1:4]
old, new = old.replace("\\|", "|"), new.replace("\\|", "|")
new = new.replace("\\&", "&")
text = open(path, encoding="utf-8").read()
if text.count(old) != 1:
    sys.exit("PATTERN_ERROR: %d occurrences" % text.count(old))
open(path, "w", encoding="utf-8").write(text.replace(old, new))
PY
}

fresh_copy
echo "== baseline"
if ! run_suite "$WORK/base.txt"; then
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
  if run_suite "$WORK/m.txt"; then
    echo "$name: SURVIVED"; survived=$((survived + 1))
  else
    echo "$name: KILLED ($(grep -c '^  GAGAL' "$WORK/m.txt" || true) kasus merah)"; killed=$((killed + 1))
  fi
done
echo "== ringkasan: terbunuh=$killed selamat=$survived rusak=$broken dari ${#MUTANTS[@]}"
if ((survived > 0 || broken > 0)); then exit 1; fi
echo "OK mutation_check_exec_modes"
