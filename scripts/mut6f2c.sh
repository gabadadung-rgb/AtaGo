#!/usr/bin/env bash
# Mutasi manual Irisan 6F-2c. Setiap mutan diuji terhadap suite database terkait.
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
  if grep -q "^error\[" "$TMP/out.log"; then echo "GALAT KOMPILASI (mutan tidak sah)"; grep -m3 "^error" "$TMP/out.log"; restore; return; fi
  if [ $code -eq 0 ]; then echo "SELAMAT (tidak ada uji merah)"; else
    echo "TERBUNUH oleh:"; grep -E "^test .* FAILED|^Error|panicked" "$TMP/out.log" | sed 's/^/  /'; fi
  restore
}

# M1: cabang pending_causal_events dimatikan pada read_event_already_recorded.
python3 - "$LOOKUP" << 'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
old = "WHERE p.tenant_id = encode($1::bytea, 'hex')::uuid"
assert s.count(old) == 1, "pola M1"
p.write_text(s.replace(old, "WHERE false AND p.tenant_id = encode($1::bytea, 'hex')::uuid", 1))
PY
run "M1: cek pending_causal_events dimatikan" "db_lookup db_process"

# M2: cabang quarantined_deltas dimatikan pada read_event_already_recorded.
python3 - "$LOOKUP" << 'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
old = "WHERE q.tenant_id = encode($1::bytea, 'hex')::uuid"
assert s.count(old) == 1, "pola M2"
p.write_text(s.replace(old, "WHERE false AND q.tenant_id = encode($1::bytea, 'hex')::uuid", 1))
PY
run "M2: cek quarantined_deltas dimatikan" "db_lookup db_process"

# M3: read_event_already_recorded selalu mengembalikan true.
python3 - "$LOOKUP" << 'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
old = """    let exists: bool = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    Ok(exists)"""
assert s.count(old) == 1, "pola M3"
p.write_text(s.replace(old, """    let _exists: bool = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    Ok(true)""", 1))
PY
run "M3: read_event_already_recorded selalu true" "db_lookup"

# M4: process_batch kembali memanggil read_event_in_ledger (hanya ledger).
python3 - "$BATCH" << 'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
old_use = "use crate::lookup_event::read_event_already_recorded;"
old_call = "let result = read_event_already_recorded(&mut tx, &row.event_id);"
assert s.count(old_use) == 1 and s.count(old_call) == 1, "pola M4"
s = s.replace(old_use, "use crate::lookup_event::read_event_in_ledger;", 1)
s = s.replace(old_call, "let result = read_event_in_ledger(&mut tx, &row.event_id);", 1)
p.write_text(s)
PY
run "M4: loop hanya memeriksa ledger" "db_process"

# M5: filter tenant eksplisit dihapus pada cabang pending dan karantina.
python3 - "$LOOKUP" << 'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
old_p = "WHERE p.tenant_id = encode($1::bytea, 'hex')::uuid"
old_q = "WHERE q.tenant_id = encode($1::bytea, 'hex')::uuid"
assert s.count(old_p) == 1 and s.count(old_q) == 1, "pola M5"
s = s.replace(old_p, "WHERE $1::bytea IS NOT NULL", 1)
s = s.replace(old_q, "WHERE $1::bytea IS NOT NULL", 1)
p.write_text(s)
PY
run "M5: filter tenant eksplisit pending & karantina dihapus" "db_lookup"

restore
cmp "$LOOKUP" "$TMP/lookup_event.rs" && cmp "$BATCH" "$TMP/process_batch.rs" && echo "OK: berkas dipulihkan"
