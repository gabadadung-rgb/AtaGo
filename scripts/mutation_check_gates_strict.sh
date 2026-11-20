#!/usr/bin/env bash
# Mutation check, round 2 (ADR-0049). Works on a throwaway copy of scripts/.
# A mutant is KILLED when test_gates.sh OR test_gates_strict.sh fails on it.
# PATTERN_ERROR and SYNTAX_ERROR count as broken, never as killed.
# Usage: scripts/mutation_check_gates_strict.sh   Exit: 0 all killed, 1 survivor or setup problem.
set -euo pipefail
export LC_ALL=C
REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
readonly REPO_ROOT
WORK=$(mktemp -d)
readonly WORK
trap 'rm -rf "$WORK"' EXIT

# name|file|old|new  (old must occur exactly once in the file; \| stands for a literal |)
MUTANTS=(
'S01|scripts/gates.sh|[--fast]" >&2|[--fast]"'
'S02|scripts/gates.sh|echo "GAGAL: $*" >&2|echo "GAGAL: $*"'
'S03|scripts/gates.sh|"${results[@]}"|"${results[@]}" >&2'
'S04|scripts/gates.sh|echo "== gerbang: $name"|echo "== gerbang: $name" >&2'
'S05|scripts/gates.sh|echo "OK gates"|echo "OK gates" >&2'
'S06|scripts/gates.sh|(clippy dan test dilewati)."|(clippy dan test dilewati)." >&2'
'S07|scripts/gates.sh|--all-targets --features foundation-ed25519 -- -D warnings|--features foundation-ed25519 -- -D warnings'
'S08|scripts/gates.sh|cargo test -p atago-core --features|cargo test --features'
'S09|scripts/gates.sh|:-"cargo fmt --check"}|:-"cargo fmt --check --quiet"}'
'S10|scripts/hooks/pre-push|unset GATE_CMD_FMT GATE_CMD_PROD GATE_CMD_PROD_FAST GATE_CMD_CLIPPY GATE_CMD_TEST|unset GATE_CMD_PROD GATE_CMD_PROD_FAST GATE_CMD_CLIPPY GATE_CMD_TEST'
'S11|scripts/hooks/pre-push|unset GATE_CMD_FMT GATE_CMD_PROD GATE_CMD_PROD_FAST GATE_CMD_CLIPPY GATE_CMD_TEST|unset GATE_CMD_FMT GATE_CMD_PROD_FAST GATE_CMD_CLIPPY GATE_CMD_TEST'
'S12|scripts/hooks/pre-push|unset GATE_CMD_FMT GATE_CMD_PROD GATE_CMD_PROD_FAST GATE_CMD_CLIPPY GATE_CMD_TEST|unset GATE_CMD_FMT GATE_CMD_PROD GATE_CMD_PROD_FAST GATE_CMD_TEST'
'S13|scripts/hooks/pre-push|unset GATE_CMD_FMT GATE_CMD_PROD GATE_CMD_PROD_FAST GATE_CMD_CLIPPY GATE_CMD_TEST|unset GATE_CMD_FMT GATE_CMD_PROD GATE_CMD_PROD_FAST GATE_CMD_CLIPPY'
'S14|scripts/hooks/pre-push|exec scripts/gates.sh|bash scripts/gates.sh \|\| exit 0'
'S15|scripts/hooks/pre-push|bukan commit yang di-push." >&2|bukan commit yang di-push."'
'S16|scripts/install_hooks.sh|echo "OK hooks terpasang: core.hooksPath=$HOOKS_DIR"|echo "OK hooks terpasang: core.hooksPath=$HOOKS_DIR" >&2'
'S17|scripts/install_hooks.sh|Periksa dulu secara manual." >&2|Periksa dulu secara manual."'
'S18|scripts/install_hooks.sh|echo "Pemakaian: scripts/install_hooks.sh" >&2|echo "Pemakaian: scripts/install_hooks.sh"'
'S19|scripts/hooks/pre-push|perubahan dulu." >&2|perubahan dulu."'
'S20|scripts/hooks/pre-push|bash scripts/check_exec_modes.sh|:'
'S21|scripts/hooks/pre-push|bash scripts/check_exec_modes.sh|bash scripts/check_exec_modes.sh \|\| true'
'S22|scripts/hooks/pre-push|bash scripts/check_exec_modes.sh|bash scripts/check_exec_modes.sh >/dev/null \|\| true'
'S23|scripts/gates.sh|env -u SECRETS_ROOT -u SECRETS_ALLOWLIST scripts/check_secrets.sh|env -u SECRETS_ALLOWLIST scripts/check_secrets.sh'
'S24|scripts/gates.sh|env -u SECRETS_ROOT -u SECRETS_ALLOWLIST scripts/check_secrets.sh|env -u SECRETS_ROOT scripts/check_secrets.sh'
'S25|scripts/gates.sh|run_gate "secrets" "$CMD_SECRETS"|:'
'S26|scripts/gates.sh|run_gate "uji check_secrets" "$CMD_TEST_SECRETS"|:'
'S27|scripts/gates.sh|run_gate "uji gates" "$CMD_TEST_GATES"|:'
'S28|scripts/gates.sh|run_gate "uji gates strict" "$CMD_TEST_GATES_STRICT"|:'
'S29|scripts/hooks/pre-push|unset SECRETS_ROOT SECRETS_ALLOWLIST|unset SECRETS_ALLOWLIST'
'S30|scripts/hooks/pre-push|unset SECRETS_ROOT SECRETS_ALLOWLIST|unset SECRETS_ROOT'
'S31|scripts/hooks/pre-push|unset GATE_CMD_SECRETS GATE_CMD_TEST_SECRETS GATE_CMD_TEST_GATES GATE_CMD_TEST_GATES_STRICT|unset GATE_CMD_TEST_SECRETS GATE_CMD_TEST_GATES GATE_CMD_TEST_GATES_STRICT'
'S32|scripts/hooks/pre-push|unset GATE_CMD_SECRETS GATE_CMD_TEST_SECRETS GATE_CMD_TEST_GATES GATE_CMD_TEST_GATES_STRICT|unset GATE_CMD_SECRETS GATE_CMD_TEST_SECRETS GATE_CMD_TEST_GATES'
)

fresh_copy() { rm -rf "$WORK/c"; mkdir -p "$WORK/c"; cp -a "$REPO_ROOT/scripts" "$WORK/c/scripts"; }

run_suite() { # both suites must be green; output goes to $1
  { timeout 600 bash "$WORK/c/scripts/test_gates.sh" && timeout 600 bash "$WORK/c/scripts/test_gates_strict.sh"; } >"$1" 2>&1
}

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
echo "OK mutation_check_gates_strict"
