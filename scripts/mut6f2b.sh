#!/usr/bin/env bash
# Mutasi manual Irisan 6F-2b (ADR-0090). Setiap mutan harus membuat minimal satu uji merah.
set -u
cd "$(dirname "$0")/.."
LOOKUP=crates/atago-admit/src/lookup_event.rs
BATCH=crates/atago-admit/src/process_batch.rs
TMP=$(mktemp -d)
cp "$LOOKUP" "$TMP/lookup_event.rs"
cp "$BATCH" "$TMP/process_batch.rs"
restore() { cp "$TMP/lookup_event.rs" "$LOOKUP"; cp "$TMP/process_batch.rs" "$BATCH"; }
trap restore EXIT

run() { # $1=label $2=uji-yang-dituju (ATAGO_DB_TESTS)
  echo "=== $1 ==="
  ATAGO_DB_TESTS="$2" scripts/test_db_worker.sh >"$TMP/out.log" 2>&1
  code=$?
  if grep -q "^error\[" "$TMP/out.log"; then echo "GALAT KOMPILASI (mutan tidak sah)"; grep -m3 "^error" "$TMP/out.log"; return; fi
  if [ $code -eq 0 ]; then echo "SELAMAT (tidak ada uji merah)"; else
    echo "TERBUNUH oleh:"; grep -E "^test .* FAILED" "$TMP/out.log" | sed 's/^/  /'; fi
  restore
}

# M-a: pemeriksaan di loop dimatikan (selalu lanjut ke admit()).
python3 - "$BATCH" << 'PY'
import sys,pathlib
p=pathlib.Path(sys.argv[1]); s=p.read_text()
old="        Ok(true) => {\n            let mark = mark_done("
assert s.count(old)==1
p.write_text(s.replace(old,"        Ok(true) if false => {\n            let mark = mark_done(",1).replace("        Ok(false) => Ok(None),","        Ok(false) | Ok(true) => Ok(None),",1))
PY
run "M-a: pemeriksaan loop dimatikan" db_process

# M-b: filter tenant eksplisit dihapus dari query.
python3 - "$LOOKUP" << 'PY'
import sys,pathlib
p=pathlib.Path(sys.argv[1]); s=p.read_text()
old="WHERE tenant_id = encode($1::bytea, 'hex')::uuid \\\n                   AND event_id"
assert s.count(old)==1, "pola M-b"
p.write_text(s.replace(old,"WHERE $1::bytea IS NOT NULL \\\n                   AND event_id",1))
PY
run "M-b: filter tenant dihapus" db_lookup

# M-c: pembaca selalu false.
python3 - "$LOOKUP" << 'PY'
import sys,pathlib
p=pathlib.Path(sys.argv[1]); s=p.read_text()
old="    row.try_get(0)\n        .map_err(|_| WorkerError::InvalidDatabaseValue)"
assert s.count(old)==1, "pola M-c"
p.write_text(s.replace(old,"    let _: bool = row\n        .try_get(0)\n        .map_err(|_| WorkerError::InvalidDatabaseValue)?;\n    Ok(false)",1))
PY
run "M-c: pembaca selalu false" db_lookup

# M-d: pembaca selalu true.
python3 - "$LOOKUP" << 'PY'
import sys,pathlib
p=pathlib.Path(sys.argv[1]); s=p.read_text()
old="    row.try_get(0)\n        .map_err(|_| WorkerError::InvalidDatabaseValue)"
assert s.count(old)==1, "pola M-d"
p.write_text(s.replace(old,"    let _: bool = row\n        .try_get(0)\n        .map_err(|_| WorkerError::InvalidDatabaseValue)?;\n    Ok(true)",1))
PY
run "M-d: pembaca selalu true" db_lookup

restore
cmp "$LOOKUP" "$TMP/lookup_event.rs" && cmp "$BATCH" "$TMP/process_batch.rs" && echo "OK: berkas dipulihkan"
