#!/usr/bin/env bash
# Mutasi manual 6E-2 (ADR-0087). Jalankan dari mana saja; repo di ~/atago.
# Berkas asli dicadangkan ke /tmp lalu dipulihkan dengan cp, jadi tidak butuh `git add`.
set -u
cd ~/atago || exit 1
SRC=crates/atago-admit/src
MIG=db/migrations/0012_pending_last_attempt.sql
survived=0

run_pure() {
  cargo test -p atago-admit --test pending_sweep_pure --test pending_sweep_cutoff_pure \
    >/tmp/mut6e2.log 2>&1
}
run_db() { scripts/test_db_worker.sh >/tmp/mut6e2.log 2>&1; }

mutate() {
  local name=$1 file=$2 kind=$3 old=$4 new=$5
  [ -n "${ONLY:-}" ] && [ "$ONLY" != "$name" ] && return
  cp "$file" "/tmp/mut6e2-backup.orig"
  python3 - "$file" "$old" "$new" <<'PY'
import sys
path, old, new = sys.argv[1:4]
s = open(path).read()
if s.count(old) != 1:
    sys.exit(f"POLA TIDAK DITEMUKAN TEPAT SEKALI ({s.count(old)}x): " + old[:60])
open(path, "w").write(s.replace(old, new))
PY
  if [ $? -ne 0 ]; then echo "$name: GAGAL MENERAPKAN MUTAN"; cp /tmp/mut6e2-backup.orig "$file"; return; fi
  if [ "$kind" = pure ]; then run_pure; else run_db; fi
  if [ $? -ne 0 ]; then
    echo "$name: TERBUNUH ($(grep -m1 -E '^test .*FAILED|panicked at|^error(\[|:)' /tmp/mut6e2.log | head -c 140))"
    cp /tmp/mut6e2.log "/tmp/mut6e2-$name.log"
  else
    echo "$name: SELAMAT  <-- periksa"; survived=1
  fi
  cp /tmp/mut6e2-backup.orig "$file"
}

# S1: filter jeda di SQL dihapus (yatim yang baru dicoba ikut disapu lagi).
mutate S1 $SRC/pending_sweep.rs db \
  "AND (p.last_attempt_at_us IS NULL OR p.last_attempt_at_us <= \$2::bigint)" \
  "AND (\$2::bigint IS NOT NULL)"

# S2: yang belum pernah dicoba tidak lagi didahulukan.
mutate S2 $SRC/pending_sweep.rs db \
  "ORDER BY p.last_attempt_at_us NULLS FIRST," \
  "ORDER BY p.last_attempt_at_us NULLS LAST,"

# S3: batas jumlah per sapuan dihapus.
mutate S3 $SRC/pending_sweep.rs db \
  "LIMIT \$3::bigint" \
  "LIMIT (\$3::bigint + 1000)"

# S4a: syarat "induk ada di ledger" dibalik.
mutate S4a $SRC/pending_sweep.rs db \
  "AND EXISTS (SELECT 1 FROM atago.append_only_ledger l" \
  "AND NOT EXISTS (SELECT 1 FROM atago.append_only_ledger l"

# S4b: syarat tidak lagi menunjuk induk ini, cukup ada baris ledger mana pun.
mutate S4b $SRC/pending_sweep.rs db \
  "l.event_id = p.reversal_of" \
  "l.event_id = l.event_id"

# S5: hasil Stuck tidak lagi mencatat waktu percobaan.
mutate S5 $SRC/pending_reprocess.rs db \
  "if !matches!(result, PendingResult::Stuck(_)) {" \
  "if true {"

# S6: process_batch tidak menyapu.
mutate S6 $SRC/process_batch.rs db \
  "let sweep = sweep_orphan_pendings(client, session, deps)?;" \
  "let sweep = SweepReport { reports: Vec::new(), sweep_error: None };"

# S7: batas jeda salah satu mikrodetik (murni).
mutate S7 $SRC/pending_sweep.rs pure \
  "now_us.checked_sub(SWEEP_RETRY_AFTER_MICROS)" \
  "now_us.checked_sub(SWEEP_RETRY_AFTER_MICROS - 1)"

# S8: jeda ulang bergeser dari >= ke > (murni).
mutate S8 $SRC/pending_sweep.rs pure \
  "elapsed >= SWEEP_RETRY_AFTER_MICROS" \
  "elapsed > SWEEP_RETRY_AFTER_MICROS"

# S9: tanda percobaan bisa mundur.
mutate S9 $MIG db \
  "COALESCE(last_attempt_at_us, p_attempted_at_us), p_attempted_at_us)" \
  "p_attempted_at_us)"

# S10: pemeriksaan tenant sesi di prosedur dimatikan.
mutate S10 $MIG db \
  "IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN" \
  "IF FALSE AND p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN"

# S11: hak PUBLIC atas prosedur tidak dicabut.
mutate S11 $MIG db \
  "REVOKE ALL ON FUNCTION atago.note_pending_attempt(uuid, uuid, bigint) FROM PUBLIC;" \
  "-- (mutan: REVOKE dihapus)"

echo "--- git status (harus sama seperti sebelum mutasi) ---"
git status --short
exit $survived
