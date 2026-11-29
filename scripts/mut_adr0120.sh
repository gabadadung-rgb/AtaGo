#!/usr/bin/env bash
# Mutan migrasi 0019 (ADR-0120). Setiap mutan harus membuat test_db_projection.sh gagal.
set -euo pipefail
export LC_ALL=C
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
TMP="$(mktemp -d)"
chmod 755 "$TMP"
LOGDIR=/tmp/mut0120logs
rm -rf "$LOGDIR"; mkdir -p "$LOGDIR"
trap 'cp "$TMP"/*.log "$LOGDIR"/ 2>/dev/null || true; rm -rf "$TMP"' EXIT
FILE="0019_projection_contract.sql"

echo "== baseline (harus lulus) =="
bash scripts/test_db_projection.sh >"$TMP/base.log" 2>&1 || { tail -20 "$TMP/base.log"; echo "GAGAL: baseline merah" >&2; exit 1; }

run_case() { # nama mode old new
  local name=$1 mode=$2 old=$3 new=$4
  rm -rf "$TMP/m" && mkdir "$TMP/m" && cp db/migrations/*.sql "$TMP/m/"
  MODE="$mode" OLD="$old" NEW="$new" TARGET="$TMP/m/$FILE" python3 - <<'PY'
import os, pathlib, sys
p = pathlib.Path(os.environ["TARGET"]); s = p.read_text()
mode, old, new = os.environ["MODE"], os.environ["OLD"], os.environ["NEW"]
if mode == "append":
    p.write_text(s + "\n" + new + "\n")
else:
    if s.count(old) != 1:
        print("POLA TIDAK UNIK:", old, s.count(old)); sys.exit(2)
    p.write_text(s.replace(old, new))
PY
  if MIG_DIR="$TMP/m" bash scripts/test_db_projection.sh >"$TMP/$name.log" 2>&1; then
    echo "SELAMAT  $name"; SURVIVED=$((SURVIVED + 1))
  elif grep -q '^GAGAL:' "$TMP/$name.log" && ! grep -q '^GAGAL: migrasi' "$TMP/$name.log"; then
    echo "TERBUNUH $name"; KILLED=$((KILLED + 1))
  else
    echo "GALAT SETUP $name"; SETUP_ERR=$((SETUP_ERR + 1))
  fi
}
SURVIVED=0
KILLED=0
SETUP_ERR=0
run_case M1_trigger_forbidden_accepts_rows replace "IF v_count <> 0 THEN" "IF v_count < 0 THEN"
run_case M2_required_accepts_empty replace "jsonb_array_length(p_entries) < 2" "jsonb_array_length(p_entries) < 0"
run_case M3_no_policy_validation replace "IF p_journal_policy IS NULL OR p_journal_policy NOT IN ('REQUIRED', 'FORBIDDEN') THEN" "IF false THEN"
run_case M4_projector_can_delete replace "GRANT SELECT, INSERT, UPDATE ON" "GRANT SELECT, INSERT, UPDATE, DELETE ON"
run_case M5_unexpected_reason_removed replace "'UNEXPECTED_JOURNAL_ROWS'" "'NO_JOURNAL_ROWS'"
run_case M6_forbidden_accepts_entries replace "jsonb_array_length(p_entries) <> 0) THEN" "jsonb_array_length(p_entries) < 0) THEN"
run_case M7_default_is_forbidden replace "text DEFAULT 'REQUIRED'" "text DEFAULT 'FORBIDDEN'"
run_case M8_projector_can_insert_ledger append "" "GRANT INSERT ON atago.append_only_ledger TO atago_projector;"
run_case M9_projector_can_execute_apply append "" "GRANT EXECUTE ON FUNCTION atago.apply_admitted(uuid,uuid,uuid,text,bytea,bytea,bytea,bigint,bytea,uuid,text,jsonb,text,bytea,text) TO atago_projector;"
run_case M10_cashier_reads_cost append "" "GRANT SELECT ON atago.item_cost_projections TO atago_cashier_reader;"
echo "== terbunuh: $KILLED; selamat: $SURVIVED; galat setup: $SETUP_ERR =="
[[ "$SURVIVED" -eq 0 ]]
