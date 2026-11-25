#!/usr/bin/env bash
# Mutasi manual Irisan 6F-5 / SystemClock dan WriterRejectLog lewat process_batch (ADR-0095).
# Tiap mutan diharapkan membuat minimal satu uji merah.
set -u
cd "$(dirname "$0")/.."
PORTS=crates/atago-admit/src/batch_ports.rs
RLOG=crates/atago-admit/src/reject_log.rs
BATCH=crates/atago-admit/src/process_batch.rs
FILES=("$PORTS" "$RLOG" "$BATCH")
TMP=$(mktemp -d)
for f in "${FILES[@]}"; do mkdir -p "$TMP/$(dirname "$f")"; cp "$f" "$TMP/$f"; done
cleanup() {
  for f in "${FILES[@]}"; do cp "$TMP/$f" "$f"; done
  rm -rf "$TMP"
}
restore() { for f in "${FILES[@]}"; do cp "$TMP/$f" "$f"; done; }
trap cleanup EXIT

mutate() { # $1=berkas $2=lama $3=baru
  python3 - "$1" "$2" "$3" << 'PY' || return 1
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
if s.count(sys.argv[2]) != 1:
    sys.exit(f"pola ditemukan {s.count(sys.argv[2])}x di {sys.argv[1]}: {sys.argv[2]}")
p.write_text(s.replace(sys.argv[2], sys.argv[3], 1))
PY
}

report() { # $1=label $2=nama $3=kode keluar $4=berkas log
  if grep -qE "^error\[|could not compile" "$4"; then
    echo "  GALAT KOMPILASI (mutan tidak sah)"
    grep -m3 -E "^error" "$4"
  elif [ "$3" -eq 0 ]; then
    echo "  [$2] SELAMAT (tidak ada uji merah)"
  else
    echo "  [$2] TERBUNUH oleh:"
    grep -E "^test .* FAILED|^Error|panicked" "$4" | sed 's/^/    /'
  fi
}

run_db() { # $1=label
  ATAGO_DB_TESTS=db_process scripts/test_db_worker.sh >"$TMP/out.log" 2>&1
  code=$?
  cp "$TMP/out.log" "/tmp/mut6f5_$1_db_process.log"
  report "$1" db_process "$code" "$TMP/out.log"
}

run_pure() { # $1=label
  cargo test -p atago-admit --test reject_log_pure >"$TMP/out.log" 2>&1
  code=$?
  cp "$TMP/out.log" "/tmp/mut6f5_$1_reject_log_pure.log"
  report "$1" reject_log_pure "$code" "$TMP/out.log"
}

echo "=== BASE: tanpa mutasi (harus SELAMAT di kedua suite) ==="
run_db BASE
run_pure BASE

echo "=== W1: SystemClock selalu Ok(0) ==="
if mutate "$PORTS" "micros_from_system_time(SystemTime::now().duration_since(UNIX_EPOCH))" "{ let _ = SystemTime::now().duration_since(UNIX_EPOCH); Ok(0) }"; then run_db W1; fi
restore

echo "=== W2: SystemClock memakai milidetik ==="
if mutate "$PORTS" "i64::try_from(elapsed.as_micros())" "i64::try_from(elapsed.as_millis())"; then run_db W2; fi
restore

echo "=== W3: flush dihapus ==="
if mutate "$RLOG" "sink.flush().map_err(|_| WorkerError::RejectLogFailed)" "Ok(())"; then run_db W3; fi
restore

echo "=== W4: galat tulis ditelan ==="
if mutate "$RLOG" 'writeln!(sink, "{line}").map_err(|_| WorkerError::RejectLogFailed)?;' 'let _ = writeln!(sink, "{line}");'; then run_db W4; fi
restore

echo "=== W5: finish_reject mengabaikan galat log ==="
if mutate "$BATCH" "return Ok(EventResult::Stuck(StuckReason::LogFailed(error)));" "let _ = error;"; then run_db W5; fi
restore

echo "=== W6: kunci beracun diabaikan di record_reject ==="
if mutate "$RLOG" "let mut sink = self.sink.lock().map_err(|_| WorkerError::RejectLogFailed)?;" "let mut sink = self.sink.lock().unwrap_or_else(|poisoned| poisoned.into_inner());"; then run_pure W6; fi
restore

echo "=== W7: kunci beracun diabaikan di into_inner ==="
if mutate "$RLOG" $'.into_inner()\n            .map_err(|_| WorkerError::RejectLogFailed)' $'.into_inner()\n            .or_else(|poisoned| Ok(poisoned.into_inner()))'; then run_pure W7; fi
restore

for f in "${FILES[@]}"; do cmp "$f" "$TMP/$f" || echo "GAGAL pulih: $f"; done
git diff --quiet -- "${FILES[@]}" && echo "OK: berkas produksi sama dengan git; semua berkas pulih seperti sebelum mutasi"
