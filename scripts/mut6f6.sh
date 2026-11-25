#!/usr/bin/env bash
# Mutasi manual Irisan 6F-6 / jalur sukses dengan jam asli dan fixture segar (ADR-0096).
set -u
cd "$(dirname "$0")/.."
PORTS=crates/atago-admit/src/batch_ports.rs
TMP=$(mktemp -d)
cp "$PORTS" "$TMP/batch_ports.rs"
trap 'cp "$TMP/batch_ports.rs" "$PORTS"; rm -rf "$TMP"' EXIT

mutate() { # $1=berkas $2=lama $3=baru
  python3 - "$1" "$2" "$3" <<'PY' || return 1
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
if s.count(sys.argv[2]) != 1:
    sys.exit(f"pola ditemukan {s.count(sys.argv[2])}x di {sys.argv[1]}: {sys.argv[2]}")
p.write_text(s.replace(sys.argv[2], sys.argv[3], 1))
PY
}

restore() { cp "$TMP/batch_ports.rs" "$PORTS"; }

report() { # $1=label $2=kode keluar $3=log
  if grep -qE "^error\[|could not compile" "$3"; then
    echo "  [$1] GALAT KOMPILASI (mutan tidak sah)"
    grep -m3 -E "^error" "$3"
  elif [ "$2" -eq 0 ]; then
    echo "  [$1] SELAMAT (tidak ada uji merah)"
  else
    echo "  [$1] TERBUNUH oleh:"
    grep -E "^test .* FAILED|^Error|panicked" "$3" | sed 's/^/    /'
  fi
}

run_db() { # $1=label
  ATAGO_DB_TESTS=db_process scripts/test_db_worker.sh > "$TMP/out.log" 2>&1
  code=$?
  cp "$TMP/out.log" "/tmp/mut6f6_$1_db_process.log"
  report "$1" "$code" "$TMP/out.log"
}

echo "=== BASE: tanpa mutasi (harus SELAMAT) ==="
run_db BASE

echo "=== M1: SystemClock Ok(0) ==="
if mutate "$PORTS" "micros_from_system_time(SystemTime::now().duration_since(UNIX_EPOCH))" "{ let _ = SystemTime::now().duration_since(UNIX_EPOCH); Ok(0) }"; then run_db M1; fi
restore

echo "=== M2: SystemClock Ok(i64::MAX) ==="
if mutate "$PORTS" "micros_from_system_time(SystemTime::now().duration_since(UNIX_EPOCH))" "{ let _ = SystemTime::now().duration_since(UNIX_EPOCH); Ok(i64::MAX) }"; then run_db M2; fi
restore

echo "=== M3: SystemClock ke tanggal fixture (2026-11-01T00:00:00Z) ==="
if mutate "$PORTS" "micros_from_system_time(SystemTime::now().duration_since(UNIX_EPOCH))" "{ let _ = SystemTime::now().duration_since(UNIX_EPOCH); Ok(1_793_491_200_000_000) }"; then run_db M3; fi
restore

echo "=== Verifikasi pemulihan ==="
cmp "$PORTS" "$TMP/batch_ports.rs" || echo "GAGAL pulih: $PORTS"
git diff --quiet -- "$PORTS" && echo "OK: batch_ports.rs sama dengan git"
