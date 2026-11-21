#!/usr/bin/env bash
# Test suite for scripts/check_core_no_getrandom.sh (ADR-0069).
set -euo pipefail
export LC_ALL=C

readonly SCRIPT="scripts/check_core_no_getrandom.sh"
EXIT_GATE_FAILED=1
EXIT_USAGE=2

passed=0
failed=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

record() {
  local label=$1 want=$2 got=$3
  if [[ $want -eq $got ]]; then
    echo "  ok    $label"
    passed=$((passed + 1))
  else
    echo "  GAGAL $label (harap kode $want, dapat $got)"
    failed=$((failed + 1))
  fi
}

run_case() {
  local label=$1 want=$2 body=$3 exit_code=$4
  local dir="$tmp/case-$(printf '%04d' $RANDOM)"
  mkdir -p "$dir/bin" "$dir/scripts"
  cp "$SCRIPT" "$dir/scripts/"
  cat > "$dir/bin/cargo" <<EOF
#!/usr/bin/env bash
if [[ "\${1:-}" == "tree" ]]; then
  cat <<'TREE_EOF'
$body
TREE_EOF
  exit $exit_code
fi
exit 0
EOF
  chmod +x "$dir/bin/cargo"
  local got=0
  ( cd "$dir" && PATH="$dir/bin:$PATH" bash scripts/check_core_no_getrandom.sh >/dev/null 2>&1 ) || got=$?
  record "$label" "$want" "$got"
}

echo "== uji matcher (lists_crate, tree_is_readable)"
( source "$SCRIPT"
  if lists_crate "atago-core v0.1.0 (path)" "atago-core"; then record "cocok nama persis" 0 0; else record "cocok nama persis" 0 1; fi
  if lists_crate "atago-core-extra v0.1.0" "atago-core"; then record "tolak nama mirip" 1 0; else record "tolak nama mirip" 1 1; fi
  if lists_crate "atago-core v0.1.0" "getrandom"; then record "tolak crate absen" 1 0; else record "tolak crate absen" 1 1; fi
) || failed=$((failed + 1))

echo "== uji perilaku gerbang (fake cargo)"

run_case "cargo tree gagal -> gerbang gagal" "$EXIT_GATE_FAILED" "" "1"
run_case "cargo tree kosong -> gerbang gagal (no atago-core)" "$EXIT_GATE_FAILED" "" "0"
run_case "cargo tree tanpa atago-core -> gerbang gagal" "$EXIT_GATE_FAILED" "getrandom v0.2.15" "0"
run_case "cargo tree atago-core saja -> gerbang lulus" "0" "atago-core v0.1.0 (path)" "0"
run_case "atago-core + getrandom -> gerbang gagal" "$EXIT_GATE_FAILED" "atago-core v0.1.0 (path)
getrandom v0.2.15" "0"
run_case "atago-core + non-getrandom -> gerbang lulus" "0" "atago-core v0.1.0 (path)
zeroize v1.9.1" "0"
run_case "nama mirip tidak dihitung -> lulus" "0" "atago-core v0.1.0 (path)
getrandom-extra v0.1.0" "0"

echo "== uji argumen"

got=0
( cd "$tmp" && bash "$OLDPWD/$SCRIPT" arg1 >/dev/null 2>&1 ) || got=$?
record "argumen berlebih -> exit 2" "$EXIT_USAGE" "$got"

echo "== hasil: $passed lulus, $failed gagal"
if ((failed > 0)); then
  echo "GAGAL: $failed kasus gagal." >&2
  exit 1
fi
echo "OK test_check_core_no_getrandom"
