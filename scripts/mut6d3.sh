#!/usr/bin/env bash
# Mutasi manual 6D-3 (ADR-0085). Jalankan dari mana saja; repo di ~/atago.
# Prasyarat: `git add -A` sudah dijalankan agar `git checkout --` mengembalikan versi baru.
# Berkas baru yang belum di-`git add` TIDAK bisa di-revert; script akan menolak berjalan.
set -u
cd ~/atago || exit 1
SRC=crates/atago-admit/src
MIG=db/migrations/0010_apply_admitted_device_head.sql
survived=0

run_pure() { cargo test -p atago-admit --test process_outcome_pure --test production_fixture_pure >/tmp/mut.log 2>&1; }
run_db()   { scripts/test_db_worker.sh >/tmp/mut.log 2>&1; }

mutate() {
  local name=$1 file=$2 kind=$3 old=$4 new=$5
  python3 - "$file" "$old" "$new" <<'PY'
import sys
path, old, new = sys.argv[1:4]
s = open(path).read()
if s.count(old) != 1:
    sys.exit(f"POLA TIDAK DITEMUKAN TEPAT SEKALI ({s.count(old)}x): " + old[:60])
open(path, "w").write(s.replace(old, new))
PY
  if [ $? -ne 0 ]; then echo "$name: GAGAL MENERAPKAN MUTAN"; git checkout -- "$file"; return; fi
  if [ "$kind" = pure ]; then run_pure; else run_db; fi
  if [ $? -ne 0 ]; then
    echo "$name: TERBUNUH ($(grep -m1 -E '^test .*FAILED|^error(\[|:)|GAGAL|assertion' /tmp/mut.log | head -c 120))"
    cp /tmp/mut.log "/tmp/mut-$name.log"
  else
    echo "$name: SELAMAT  <-- periksa"; survived=1
  fi
  git checkout -- "$file"
}

mutate M1 $SRC/inbox.rs db \
  "ORDER BY i.received_at, i.event_id \\" \
  "ORDER BY i.received_at DESC, i.event_id \\"

mutate M12 $SRC/inbox.rs db \
  "AND p.claimed_at >= timestamptz 'epoch' \\" \
  "AND p.claimed_at >= timestamptz 'epoch' - interval '100 years' \\"

mutate M13 $SRC/inbox.rs db \
  "AND p.device_id = i.device_id \\" \
  "AND p.device_id IS NOT NULL \\"

mutate M14 $SRC/inbox.rs db \
  "AND p.processed_at IS NULL \\" \
  "AND TRUE \\"

mutate M15 $SRC/inbox.rs db \
  "AND (p.received_at, p.event_id) < (i.received_at, i.event_id))" \
  "AND (p.received_at, p.event_id) > (i.received_at, i.event_id))"

mutate M2 $SRC/process_batch.rs db \
  "    if let Err(error) = deps.log.record_reject(&row.tenant_id, &row.event_id, code) {
        return Ok(EventResult::Stuck(StuckReason::LogFailed(error)));
    }" \
  "    let _ = deps.log.record_reject(&row.tenant_id, &row.event_id, code);"

mutate M3 $SRC/process_batch.rs db \
  "halted_devices.insert(row.device_id);" \
  "let _ = &halted_devices; /* MUTANT M3: no halt */"

mutate M4 $SRC/process_batch.rs db \
  "if halted_devices.contains(&row.device_id) {" \
  "if !halted_devices.is_empty() {"

mutate M5 $SRC/process_batch.rs db \
  "    if matches!(result, EventResult::Stuck(_)) {
        halted_devices.insert(row.device_id);
    }" \
  "    if matches!(result, EventResult::Stuck(_)) {
        let _ = mark_done(client, session, worker_id, row, deps.clock)?;
        halted_devices.insert(row.device_id);
    }"

mutate M6 $SRC/process_event.rs pure \
  "Err(ApplyFailure::Unique(UniqueViolationKind::EventAlreadyStored)) => {
            Ok(Completion::AlreadyApplied)
        }" \
  "Err(ApplyFailure::Unique(UniqueViolationKind::EventAlreadyStored)) => {
            Err(StuckReason::AdmissionInconsistent)
        }"

mutate M7 $SRC/process_event.rs pure \
  "Err(ApplyFailure::Unique(UniqueViolationKind::EntryIdCollision)) => {
            Err(StuckReason::EntryIdCollision)
        }" \
  "Err(ApplyFailure::Unique(UniqueViolationKind::EntryIdCollision)) => {
            Ok(Completion::Applied)
        }"

mutate M8 $SRC/process_event.rs pure \
  "if matches!(plan.decision, Decision::AdmitLedger) && plan.rows.is_empty() {" \
  "if false && matches!(plan.decision, Decision::AdmitLedger) && plan.rows.is_empty() {"

mutate M9 $MIG db \
  "IF v_pending_rows = 1 THEN" \
  "IF v_pending_rows >= 0 THEN"

mutate M10 $MIG db \
  "IF v_quarantine_rows = 1 THEN" \
  "IF v_quarantine_rows >= 0 THEN"

mutate M11 $SRC/process_batch.rs db \
  "halted_devices.insert(row.device_id);" \
  "halted_devices.insert(row.event_id);"

echo "--- git status (harus sama seperti sebelum mutasi) ---"
git status --short
exit $survived
