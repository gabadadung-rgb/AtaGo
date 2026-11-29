#!/usr/bin/env bash
# Mutan badan apply_admitted() di migrasi 0019 (ADR-0120). Kelompok W: tanpa sudo, lewat test_db_worker.sh.
# Pemakaian: bash scripts/mut_adr0120_apply.sh [A1 A3 ...]   (tanpa argumen: semua mutan kelompok W)
set -uo pipefail
export LC_ALL=C
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
FILE="0019_projection_contract.sql"
LOGDIR=/tmp/mut0120alogs
mkdir -p "$LOGDIR"

# nama|berkas uji|lama|baru   (pemisah: tab)
mutants() {
python3 - <<'PYX'
import json
M = {
 "A1": ("db_apply db_process",
        "IF p_occurred_at_us IS NULL OR p_occurred_at_us < 0 THEN",
        "IF FALSE AND (p_occurred_at_us IS NULL OR p_occurred_at_us < 0) THEN"),
 "A3": ("db_apply db_journal_policy",
        "IF p_seal_sig IS NULL OR octet_length(p_seal_sig) <> 64 THEN",
        "IF FALSE THEN"),
 "A4": ("db_apply db_process",
        "RETURN 'ALREADY_APPLIED';",
        "RETURN 'PENDING_RECORDED';"),
 "A5": ("db_pending_causal db_process",
        "IF p_new_device_head IS NULL AND (",
        "IF FALSE AND p_new_device_head IS NULL AND ("),
 "A6": ("db_apply db_pending_causal db_process db_quarantine_release",
        "ELSE GREATEST(",
        "ELSE LEAST("),
 "A7": ("db_apply db_pending_causal db_process db_quarantine_release",
        "        IF v_pending_rows = 1 THEN\n            UPDATE atago.tenant_devices\n            SET device_head_hash = p_new_device_head,\n                last_accepted_occurred_at = GREATEST(",
        "        IF v_pending_rows = 1 THEN\n            UPDATE atago.tenant_devices\n            SET device_head_hash = p_new_device_head,\n                last_accepted_occurred_at = LEAST("),
 "A8": ("db_apply db_pending_causal db_process db_quarantine_release",
        "        IF v_quarantine_rows = 1 AND p_new_device_head IS NOT NULL THEN\n            UPDATE atago.tenant_devices\n            SET device_head_hash = p_new_device_head,\n                last_accepted_occurred_at = GREATEST(",
        "        IF v_quarantine_rows = 1 AND p_new_device_head IS NOT NULL THEN\n            UPDATE atago.tenant_devices\n            SET device_head_hash = p_new_device_head,\n                last_accepted_occurred_at = LEAST("),
 "A9": ("db_pending_cap_and_stale_horizon",
        "IF v_pending_count >= 10000 THEN",
        "IF v_pending_count >= 10001 THEN"),
 "A10": ("db_pending_causal",
        "WHEN p_new_device_head IS NULL THEN last_accepted_occurred_at",
        "WHEN FALSE THEN last_accepted_occurred_at"),
}
print(json.dumps(M))
PYX
}

MJSON="$(mutants)"
ALL="A1 A3 A4 A5 A6 A7 A8 A9 A10"
WANT="${*:-$ALL}"

field() { # nome indeks
  MJ="$MJSON" python3 -c 'import json,os,sys; print(json.loads(os.environ["MJ"])[sys.argv[1]][int(sys.argv[2])], end="")' "$1" "$2"
}

# Pemeriksaan unik dulu: bila satu pola tidak muncul tepat sekali, tidak ada uji berjalan.
for n in $WANT; do
  old="$(field "$n" 1)"
  c="$(OLD="$old" python3 -c 'import os,pathlib; print(pathlib.Path("db/migrations/0019_projection_contract.sql").read_text().count(os.environ["OLD"]))')"
  [[ "$c" == "1" ]] || { echo "POLA TIDAK UNIK ($n): $c; tidak ada yang dijalankan" >&2; exit 2; }
done

KILLED=0; SURVIVED=0; SETUP=0
for n in $WANT; do
  D="$(mktemp -d)"; chmod 755 "$D"; cp db/migrations/*.sql "$D/"
  OLD="$(field "$n" 1)" NEW="$(field "$n" 2)" TARGET="$D/$FILE" python3 -c '
import os,pathlib
p=pathlib.Path(os.environ["TARGET"]); s=p.read_text()
p.write_text(s.replace(os.environ["OLD"], os.environ["NEW"]))'
  tests="$(field "$n" 0)"; [[ "${FULL:-0}" == "1" ]] && tests=""
  MIG_DIR="$D" ATAGO_DB_TESTS="$tests" bash scripts/test_db_worker.sh > "$LOGDIR/$n.log" 2>&1
  rc=$?
  rm -rf "$D"
  if [[ $rc -eq 0 ]] && grep -q "WORKER DATABASE TEST PASSED" "$LOGDIR/$n.log"; then
    echo "SELAMAT  $n ($tests)"; SURVIVED=$((SURVIVED+1))
  elif grep -q "test result: FAILED" "$LOGDIR/$n.log" && ! grep -q -E "psql: error|^ABORT" "$LOGDIR/$n.log"; then
    echo "TERBUNUH $n ($tests): $(grep -m1 -o "thread '[a-z0-9_]*'" "$LOGDIR/$n.log")"; KILLED=$((KILLED+1))
  else
    echo "GALAT SETUP $n ($tests)"; SETUP=$((SETUP+1))
  fi
done
echo "== terbunuh: $KILLED; selamat: $SURVIVED; galat setup: $SETUP =="
[[ "$SURVIVED" -eq 0 && "$SETUP" -eq 0 ]]
