#!/usr/bin/env bash
# Mutasi manual 6E (ADR-0078). Jalankan dari mana saja; repo di ~/atago.
# Berkas asli dicadangkan ke /tmp lalu dipulihkan dengan cp, jadi tidak butuh `git add`.
set -u
cd ~/atago || exit 1
SRC=crates/atago-admit/src
MIG=db/migrations/0011_apply_admitted_nullable_device_head.sql
survived=0

run_pure() { cargo test -p atago-admit --test pending_reprocess_pure >/tmp/mut6e.log 2>&1; }
run_db()   { scripts/test_db_worker.sh >/tmp/mut6e.log 2>&1; }

mutate() {
  local name=$1 file=$2 kind=$3 old=$4 new=$5
  [ -n "${ONLY:-}" ] && [ "$ONLY" != "$name" ] && return
  cp "$file" "/tmp/mut6e-backup.orig"
  python3 - "$file" "$old" "$new" <<'PY'
import sys
path, old, new = sys.argv[1:4]
s = open(path).read()
if s.count(old) != 1:
    sys.exit(f"POLA TIDAK DITEMUKAN TEPAT SEKALI ({s.count(old)}x): " + old[:60])
open(path, "w").write(s.replace(old, new))
PY
  if [ $? -ne 0 ]; then echo "$name: GAGAL MENERAPKAN MUTAN"; cp /tmp/mut6e-backup.orig "$file"; return; fi
  if [ "$kind" = pure ]; then run_pure; else run_db; fi
  if [ $? -ne 0 ]; then
    echo "$name: TERBUNUH ($(grep -m1 -E '^test .*FAILED|panicked at|^error(\[|:)' /tmp/mut6e.log | head -c 140))"
    cp /tmp/mut6e.log "/tmp/mut6e-$name.log"
  else
    echo "$name: SELAMAT  <-- periksa"; survived=1
  fi
  cp /tmp/mut6e-backup.orig "$file"
}

# N1: aturan K1 dihapus, kepala tetap kepala saat ini (maju melewati event).
mutate N1 $SRC/admit_material.rs db \
  "found.head = Hash32::from_bytes(inbox.prev_hash);" \
  "let _ = (&found.head, &inbox.prev_hash);"

# N2: pemrosesan ulang mengirim kepala baru (menulis ulang kepala).
mutate N2 $SRC/apply_plan.rs db \
  "plan_disposition_with_head(decision, inbox, false)" \
  "plan_disposition_with_head(decision, inbox, true)"

# N3: reject saat pemrosesan ulang dicatat sebagai reject final.
mutate N3 $SRC/pending_reprocess.rs db \
  "Ok(Disposition::Reject(code)) => Ok(stuck(StuckReason::ReprocessRejected(code)))," \
  "Ok(Disposition::Reject(code)) => { let _ = deps.log.record_reject(&inbox.tenant_id, &inbox.event_id, code); Ok(stuck(StuckReason::ReprocessRejected(code))) }"

# N4: fallback DUPLICATE_REVERSAL dimatikan.
mutate N4 $SRC/process.rs db \
  "if !is_duplicate {" \
  "if true {"

# N5: batas kedalaman geser satu.
mutate N5 $SRC/constants.rs pure \
  "depth < MAX_REPROCESS_DEPTH" \
  "depth <= MAX_REPROCESS_DEPTH"

# N6: pengetatan D3 di migrasi dimatikan.
mutate N6 $MIG db \
  "    IF p_new_device_head IS NULL AND (" \
  "    IF FALSE AND p_new_device_head IS NULL AND ("

# N7: cabang karantina menulis kepala NULL.
mutate N7 $MIG db \
  "IF v_quarantine_rows = 1 AND p_new_device_head IS NOT NULL THEN" \
  "IF v_quarantine_rows = 1 THEN"

# N8: cabang ADMIT_LEDGER menimpa kepala dengan NULL.
mutate N8 $MIG db \
  "SET device_head_hash = COALESCE(p_new_device_head, device_head_hash)," \
  "SET device_head_hash = p_new_device_head,"

# N9: hasil karantina dilaporkan sebagai Applied.
mutate N9 $SRC/pending_reprocess.rs db \
  "Completion::Quarantined => PendingResult::Quarantined," \
  "Completion::Quarantined => PendingResult::Applied,"

# N10: baris inbox hilang dianggap berhasil.
mutate N10 $SRC/pending_reprocess.rs db \
  $'return Ok(stuck(StuckReason::Lookup(\n            WorkerError::InvalidDatabaseValue,\n        )));' \
  "return Ok(PendingResult::Applied);"

echo "--- git status (harus sama seperti sebelum mutasi) ---"
git status --short
exit $survived
