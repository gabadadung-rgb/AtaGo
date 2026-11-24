#!/usr/bin/env bash
# Mutasi manual 6F-2 (ADR-0089). Berkas asli dicadangkan ke /tmp lalu dipulihkan dengan cp.
# Pakai ONLY=<nama> untuk menjalankan satu mutan saja.
set -u
cd ~/atago || exit 1
ADMIT=crates/atago-admit/src
CORE=crates/atago-core/src
survived=0

run_db() { scripts/test_db_worker.sh >/tmp/mut6f2.log 2>&1; }

failed_tests() {
  awk '/^failures:$/ {f=1; next} f && /^    [a-z_0-9]+$/ {gsub(/ /,""); print}' /tmp/mut6f2.log \
    | sort -u | tr '\n' ' '
}

mutate() {
  local name=$1 file=$2 old=$3 new=$4
  [ -n "${ONLY:-}" ] && [ "$ONLY" != "$name" ] && return
  cp "$file" "/tmp/mut6f2-backup.orig"
  python3 - "$file" "$old" "$new" <<'PY'
import sys
path, old, new = sys.argv[1:4]
s = open(path).read()
if s.count(old) != 1:
    sys.exit(f"POLA TIDAK DITEMUKAN TEPAT SEKALI ({s.count(old)}x): " + old[:60])
open(path, "w").write(s.replace(old, new))
PY
  if [ $? -ne 0 ]; then echo "$name: GAGAL MENERAPKAN MUTAN"; cp /tmp/mut6f2-backup.orig "$file"; return; fi
  if run_db; then
    echo "$name: SELAMAT  <-- periksa"; survived=1
  else
    if grep -q "^error" /tmp/mut6f2.log && [ -z "$(failed_tests)" ]; then
      echo "$name: GALAT KOMPILASI (bukan terbunuh oleh uji): $(grep -m1 '^error' /tmp/mut6f2.log | head -c 120)"
      survived=1
    else
      echo "$name: TERBUNUH oleh: $(failed_tests)"
    fi
    cp /tmp/mut6f2.log "/tmp/mut6f2-$name.log"
  fi
  cp /tmp/mut6f2-backup.orig "$file"
}

# S17-1: batas drift tepat 15 menit ikut ditolak.
mutate S17-1 $CORE/clock_drift_check.rs \
  "occurred_at.abs_diff(clock_now) > MAX_CLOCK_DRIFT_MICROS" \
  "occurred_at.abs_diff(clock_now) >= MAX_CLOCK_DRIFT_MICROS"

# S17-2: batas drift dilonggarkan menjadi 16 menit.
mutate S17-2 $CORE/constants.rs \
  "pub const MAX_CLOCK_DRIFT_MINUTES: u64 = 15;" \
  "pub const MAX_CLOCK_DRIFT_MINUTES: u64 = 16;"

# S10-1: retry rantai dimatikan.
mutate S10-1 $ADMIT/retry.rs \
  "if retry_allowed(kind, retries_done) {" \
  "if false && retry_allowed(kind, retries_done) {"

# S10-2: hitungan retry melompat dua, jatah retry terpakai lebih cepat.
mutate S10-2 $ADMIT/retry.rs \
  "retries_done = retries_done.saturating_add(1);" \
  "retries_done = retries_done.saturating_add(2);"

# S10-3: retry habis dianggap selesai, baris akan ditandai.
mutate S10-3 $ADMIT/process_event.rs \
  "Err(ApplyFailure::RetriesExhausted) => Err(StuckReason::RetriesExhausted)," \
  "Err(ApplyFailure::RetriesExhausted) => Ok(Completion::AlreadyApplied),"

echo "--- git status (harus sama seperti sebelum mutasi) ---"
git status --short
exit $survived
