#!/usr/bin/env bash
# Mutasi manual Irisan 6F-4 / Skenario 16 penuh (ADR-0094). Tiap mutan diharapkan membuat minimal satu uji merah.
set -u
cd "$(dirname "$0")/.."
CONST=crates/atago-admit/src/constants.rs
UNIQUE=crates/atago-admit/src/unique.rs
INBOX=crates/atago-admit/src/inbox.rs
TEST=crates/atago-admit/tests/db_process.rs
FILES=("$CONST" "$UNIQUE" "$INBOX" "$TEST")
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

run() { # $1=label $2=uji (ATAGO_DB_TESTS)
  ATAGO_DB_TESTS="$2" scripts/test_db_worker.sh >"$TMP/out.log" 2>&1
  code=$?
  cp "$TMP/out.log" "/tmp/mut6f4_$1_$2.log"
  if grep -qE "^error\[|could not compile" "$TMP/out.log"; then
    echo "  GALAT KOMPILASI (mutan tidak sah)"
    grep -m3 -E "^error" "$TMP/out.log"
  elif [ $code -eq 0 ]; then
    echo "  [$2] SELAMAT (tidak ada uji merah)"
  else
    echo "  [$2] TERBUNUH oleh:"
    grep -E "^test .* FAILED|^Error|panicked" "$TMP/out.log" | sed 's/^/    /'
  fi
}

echo "=== M1: MAX_CHAIN_RETRIES 8 -> 0 ==="
if mutate "$CONST" "pub const MAX_CHAIN_RETRIES: u8 = 8;" "pub const MAX_CHAIN_RETRIES: u8 = 0;"; then run M1 db_process; fi
restore

echo "=== M2: retry_allowed menolak ChainFork ==="
if mutate "$UNIQUE" "&& retries_done < MAX_CHAIN_RETRIES" "&& retries_done < MAX_CHAIN_RETRIES && false"; then run M2 db_process; fi
restore

echo "=== M3: gerbang dimatikan (3 putaran, tabrakan bisa terjadi kebetulan) ==="
if mutate "$TEST" "if !self.waited.replace(true) {" "if false && !self.waited.replace(true) {"; then
  for i in 1 2 3; do echo " putaran $i"; run M3 db_process; done
fi
restore

echo "=== M4: claim_batch tanpa SKIP LOCKED ==="
if mutate "$INBOX" "FOR UPDATE OF i SKIP LOCKED" "FOR UPDATE OF i"; then run M4 db_process; run M4 db_worker; fi
restore

for f in "${FILES[@]}"; do cmp "$f" "$TMP/$f" || echo "GAGAL pulih: $f"; done
git diff --quiet -- "$CONST" "$UNIQUE" "$INBOX" && echo "OK: berkas produksi sama dengan git; semua berkas pulih seperti sebelum mutasi"
