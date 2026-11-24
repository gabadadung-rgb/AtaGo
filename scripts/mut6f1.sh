#!/usr/bin/env bash
# Mutasi manual 6F-1 (ADR-0088). Berkas asli dicadangkan ke /tmp lalu dipulihkan dengan cp.
# Pakai ONLY=<nama> untuk menjalankan satu mutan saja.
set -u
cd ~/atago || exit 1
SRC=crates/atago-admit/src
survived=0

run_pure() {
  cargo test -p atago-admit --test system_clock_pure --test reject_log_pure \
    >/tmp/mut6f1.log 2>&1
}
run_db() { scripts/test_db_worker.sh >/tmp/mut6f1.log 2>&1; }

mutate() {
  local name=$1 file=$2 kind=$3 old=$4 new=$5
  [ -n "${ONLY:-}" ] && [ "$ONLY" != "$name" ] && return
  cp "$file" "/tmp/mut6f1-backup.orig"
  python3 - "$file" "$old" "$new" <<'PY'
import sys
path, old, new = sys.argv[1:4]
s = open(path).read()
if s.count(old) != 1:
    sys.exit(f"POLA TIDAK DITEMUKAN TEPAT SEKALI ({s.count(old)}x): " + old[:60])
open(path, "w").write(s.replace(old, new))
PY
  if [ $? -ne 0 ]; then echo "$name: GAGAL MENERAPKAN MUTAN"; cp /tmp/mut6f1-backup.orig "$file"; return; fi
  if [ "$kind" = pure ]; then run_pure; else run_db; fi
  if [ $? -ne 0 ]; then
    echo "$name: TERBUNUH ($(grep -m1 -E '^test .*FAILED|panicked at|^error(\[|:)' /tmp/mut6f1.log | head -c 140))"
    cp /tmp/mut6f1.log "/tmp/mut6f1-$name.log"
  else
    echo "$name: SELAMAT  <-- periksa"; survived=1
  fi
  cp /tmp/mut6f1-backup.orig "$file"
}

# C1: luapan i64 dijepit ke i64::MAX, bukan galat.
mutate C1 $SRC/batch_ports.rs pure \
  "i64::try_from(elapsed.as_micros()).map_err(|_| WorkerError::ClockUnavailable)" \
  "Ok(i64::try_from(elapsed.as_micros()).unwrap_or(i64::MAX))"

# C2: jam sebelum epoch menjadi nol, bukan galat.
mutate C2 $SRC/batch_ports.rs pure \
  "let elapsed = since_epoch.map_err(|_| WorkerError::ClockUnavailable)?;" \
  "let elapsed = since_epoch.unwrap_or_default();"

# C3: galat jam tidak lagi menghentikan batch.
mutate C3 $SRC/process_event.rs pure \
  $'            | WorkerError::ClockUnavailable\n' \
  ""

# C4: satuan milidetik, bukan mikrodetik.
mutate C4 $SRC/batch_ports.rs pure \
  "i64::try_from(elapsed.as_micros())" \
  "i64::try_from(elapsed.as_millis())"

# L1: urutan kunci baris log berubah.
mutate L1 $SRC/reject_log.rs pure \
  '"REJECT tenant_id={} event_id={} code={}",' \
  '"REJECT event_id={} tenant_id={} code={}",'

# L2: hex tanpa nol di depan.
mutate L2 $SRC/reject_log.rs pure \
  'format!("{byte:02x}")' \
  'format!("{byte:x}")'

# L3: flush dihapus.
mutate L3 $SRC/reject_log.rs pure \
  "sink.flush().map_err(|_| WorkerError::RejectLogFailed)" \
  "Ok(())"

# L4: galat tulis ditelan.
mutate L4 $SRC/reject_log.rs pure \
  'writeln!(sink, "{line}").map_err(|_| WorkerError::RejectLogFailed)?;' \
  'let _ = writeln!(sink, "{line}");'

# D1 sampai D6: galat jam ditelan di tiap pemanggil. Harus selamat sampai uji loop ada.
mutate D1 $SRC/process_batch.rs db \
  $'    let now = clock.now_micros()?;\n    let stale =' \
  $'    let now = clock.now_micros().unwrap_or(0);\n    let stale ='

mutate D2 $SRC/process_batch.rs db \
  "clock_now_micros: deps.clock.now_micros()?," \
  "clock_now_micros: deps.clock.now_micros().unwrap_or(0),"

mutate D3 $SRC/process_batch.rs db \
  $'    let now = clock.now_micros()?;\n    let mut tx' \
  $'    let now = clock.now_micros().unwrap_or(0);\n    let mut tx'

mutate D4 $SRC/pending_sweep.rs db \
  "let now = deps.clock.now_micros()?;" \
  "let now = deps.clock.now_micros().unwrap_or(0);"

mutate D5 $SRC/pending_reprocess.rs db \
  "clock_now_micros: deps.clock.now_micros()?," \
  "clock_now_micros: deps.clock.now_micros().unwrap_or(0),"

mutate D6 $SRC/pending_reprocess.rs db \
  "let now = deps.clock.now_micros()?;" \
  "let now = deps.clock.now_micros().unwrap_or(0);"

echo "--- git status (harus sama seperti sebelum mutasi) ---"
git status --short
exit $survived
