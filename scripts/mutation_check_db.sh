#!/usr/bin/env bash
# Uji mutasi skema & RLS Langkah 5: melemahkan satu penjaga harus membunuh mutan (test_db_roles.sh gagal).
set -euo pipefail
export LC_ALL=C

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TMP_DIR="$(mktemp -d /tmp/atago_db_mut.XXXXXX)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

cp -r db scripts "$TMP_DIR/"

assert_mutant_killed() {
  local name=$1
  if bash "$TMP_DIR/scripts/test_db_roles.sh" >/dev/null 2>&1; then
    echo "GAGAL MUTASI: mutan '${name}' lolos tanpa terdeteksi!" >&2
    exit 1
  fi
  echo "  TERBUNUH  mutan: ${name}"
}

# Mutan 1: Bypass verifikasi segel Ed25519 di apply_admitted
cp -r db/migrations "$TMP_DIR/db/"
sed -i 's/IF NOT atago.atago_ed25519_verify(p_seal_sig, v_seal_msg, v_seal_pub) THEN/IF false THEN/' \
  "$TMP_DIR/db/migrations/0007_apply_admitted.sql"
assert_mutant_killed "bypass verifikasi segel Ed25519"

# Mutan 2: Hapus constraint anti-fork UNIQUE (tenant_id, prev_event_hash)
cp -r db/migrations "$TMP_DIR/db/"
sed -i 's/CONSTRAINT uq_append_only_ledger_tenant_prev_hash UNIQUE (tenant_id, prev_event_hash),//' \
  "$TMP_DIR/db/migrations/0004_ledger_and_chain_heads.sql"
assert_mutant_killed "hapus constraint anti-fork prev_event_hash"

# Mutan 3: Bocorkan hak SELECT item_cost_projections ke atago_cashier_reader
cp -r db/migrations "$TMP_DIR/db/"
sed -i 's/GRANT SELECT ON atago.cashier_catalog_projections TO atago_cashier_reader;/GRANT SELECT ON atago.cashier_catalog_projections, atago.item_cost_projections TO atago_cashier_reader;/' \
  "$TMP_DIR/db/migrations/0009_cost_projections_and_views.sql"
assert_mutant_killed "bocor GRANT SELECT HPP ke role kasir"

# Mutan 4: Matikan FORCE ROW LEVEL SECURITY pada item_cost_projections
cp -r db/migrations "$TMP_DIR/db/"
sed -i 's/ALTER TABLE atago.item_cost_projections FORCE ROW LEVEL SECURITY;/-- disabled/' \
  "$TMP_DIR/db/migrations/0009_cost_projections_and_views.sql"
assert_mutant_killed "nonaktifkan FORCE ROW LEVEL SECURITY pada HPP"

echo "OK mutation_check_db (4/4 mutan skema & RLS terbunuh)"
