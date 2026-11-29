#!/usr/bin/env bash
# Uji DB migrasi 0019 (ADR-0120): kebijakan jurnal, trigger saldo per kebijakan, karantina
# UNEXPECTED_JOURNAL_ROWS, role atago_projector, dan kolom proyeksi.
# MIG_DIR dan BOOTSTRAP boleh diganti (dipakai skrip mutan).
set -euo pipefail
export LC_ALL=C

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
MIG_DIR="${MIG_DIR:-db/migrations}"
BOOTSTRAP="${BOOTSTRAP:-db/bootstrap_roles.sql}"
DB="atago_proj_test_$$"

cleanup() {
  sudo -u postgres psql -v ON_ERROR_STOP=0 -d postgres -c "DROP DATABASE IF EXISTS ${DB};" >/dev/null 2>&1 || true
}
trap cleanup EXIT

if ! pg_isready -q 2>/dev/null; then
  sudo service postgresql start >/dev/null
fi

PY_BIN="python3"
if ! python3 -c "import cryptography" 2>/dev/null; then
  if [[ -x /tmp/atago_venv/bin/python3 ]]; then PY_BIN="/tmp/atago_venv/bin/python3"; else
    echo "GAGAL: modul python 'cryptography' tidak tersedia" >&2; exit 1
  fi
fi

VEC_ENV=$("$PY_BIN" - <<'PY'
import hashlib, uuid
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

def h(label): return hashlib.sha256(label.encode()).digest()
def pub(sk): return sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
# Kunci uji sementara, hanya untuk database uji ini.
seal_sk = Ed25519PrivateKey.from_private_bytes(h("atago-projection-test-seal-key"))
dev_sk = Ed25519PrivateKey.from_private_bytes(h("atago-projection-test-device-key"))
act_sk = Ed25519PrivateKey.from_private_bytes(h("atago-projection-test-actor-key"))

def u(n): return uuid.UUID("019a1101-0000-7000-8000-%012x" % n)
t1, d1 = u(0x1), u(0xd1)
zero32 = bytes(32)

def sign_seal(dec, eid, prev, evh):
    msg = b"ATAGO_ADMIT_SEAL_V1:" + dec.encode() + b":" + t1.bytes + d1.bytes + eid.bytes + prev + evh
    return seal_sk.sign(msg).hex()

hf1, hf2, hf3, hf4, hf5, hf7 = (h("hash-f00%d" % i) for i in (1, 2, 3, 4, 5, 7))
ev = {k: u(v) for k, v in dict(F1=0xf001, F2=0xf002, F3=0xf003, F4=0xf004, F5=0xf005, Q=0xf006, F7=0xf007, QB=0xf008).items()}
print("DEV_PUB=" + pub(dev_sk)); print("ACT_PUB=" + pub(act_sk)); print("SEAL_PUB=" + pub(seal_sk))
print("DEVH=" + h("devhead").hex())
for n, x in (("HF1", hf1), ("HF2", hf2), ("HF3", hf3), ("HF4", hf4), ("HF5", hf5), ("HF7", hf7)):
    print(f"{n}={x.hex()}")
print("SIG_F1=" + sign_seal("ADMIT_LEDGER", ev["F1"], zero32, hf1))
print("SIG_F2=" + sign_seal("ADMIT_LEDGER", ev["F2"], hf1, hf2))
print("SIG_F3=" + sign_seal("ADMIT_LEDGER", ev["F3"], hf1, hf3))
print("SIG_F4=" + sign_seal("ADMIT_LEDGER", ev["F4"], hf1, hf4))
print("SIG_F5=" + sign_seal("ADMIT_LEDGER", ev["F5"], hf1, hf5))
print("SIG_F7=" + sign_seal("ADMIT_LEDGER", ev["F7"], hf1, hf7))
print("SIG_Q=" + sign_seal("QUARANTINE", ev["Q"], zero32, zero32))
print("SIG_QB=" + sign_seal("QUARANTINE", ev["QB"], zero32, zero32))
PY
)
[[ -n "${VEC_ENV}" ]] || { echo "GAGAL: pembangkit vektor tidak menghasilkan output" >&2; exit 1; }
eval "${VEC_ENV}"

T1='019a1101-0000-7000-8000-000000000001'
T2='019a1101-0000-7000-8000-000000000002'
D1='019a1101-0000-7000-8000-0000000000d1'
A1='019a1101-0000-7000-8000-0000000000a1'
S_WORKER='019a1101-0000-7000-8000-000000000102'
S_CASHIER='019a1101-0000-7000-8000-000000000103'
ev_id() { printf '019a1101-0000-7000-8000-%012x' "$1"; }
OCC=1793491200000000
PAYLOAD_HEX='a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101'
ENT_A='[{"entry_id":"019a1101-0000-7000-8000-00000000f301","account_code":"1101","side":"DEBIT","amount_minor":100},{"entry_id":"019a1101-0000-7000-8000-00000000f302","account_code":"4101","side":"CREDIT","amount_minor":100}]'
ENT_B='[{"entry_id":"019a1101-0000-7000-8000-00000000f303","account_code":"1101","side":"DEBIT","amount_minor":100},{"entry_id":"019a1101-0000-7000-8000-00000000f304","account_code":"4101","side":"CREDIT","amount_minor":100}]'
ZERO64="decode(repeat('00',64),'hex')"

sudo -u postgres psql -v ON_ERROR_STOP=1 -d postgres -f "$BOOTSTRAP" >/dev/null
sudo -u postgres psql -v ON_ERROR_STOP=1 -d postgres -c "CREATE DATABASE ${DB} OWNER atago_migrator;" >/dev/null
while IFS= read -r mig; do
  sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${DB}" -f "$mig" >/dev/null || { echo "GAGAL: migrasi $(basename "$mig") gagal" >&2; exit 1; }
done < <(find "$MIG_DIR" -maxdepth 1 -type f -name '*.sql' | sort -V)

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${DB}" >/dev/null <<SQL
INSERT INTO atago.tenants (tenant_id, name) VALUES ('${T1}', 'Toko Uji Satu'), ('${T2}', 'Toko Uji Dua');
INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) VALUES
  ('seal-v1-active', decode('${SEAL_PUB}', 'hex'), true);
INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, lease_expires_at) VALUES
  ('${T1}', '${D1}', decode('${DEV_PUB}', 'hex'), 'ACTIVE', now() + interval '30 days');
INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) VALUES
  ('${T1}', '${A1}', decode('${ACT_PUB}', 'hex'), 'ACTIVE');
INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES
  ('${S_WORKER}', '${T1}', '${D1}', '${A1}', 'WORKER', now() + interval '1 hour'),
  ('${S_CASHIER}', '${T1}', '${D1}', '${A1}', 'CASHIER', now() + interval '1 hour');
INSERT INTO atago.cashier_catalog_projections (tenant_id, item_id, sku, item_name, selling_price_minor)
  VALUES ('${T2}', '019a1101-0000-7000-8000-000000000601', 'SKU-T2', 'Barang Tenant Dua', 1000);
SQL

hx() { echo "decode('$1','hex')"; }
psql_su() { sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -v VERBOSITY=verbose -d "${DB}" 2>&1; }

expect_fail() {
  local desc=$1 code=$2 msg=$3 sql=$4 out rc=0
  out=$(printf '%s\n' "$sql" | psql_su) || rc=$?
  [[ "$rc" -ne 0 ]] || { echo "GAGAL: ${desc} seharusnya ditolak tetapi berhasil" >&2; exit 1; }
  [[ "$out" =~ ERROR:[[:space:]]+${code}: ]] || { echo "GAGAL: ${desc} bukan ERRCODE ${code}; keluaran: ${out}" >&2; exit 1; }
  [[ -z "$msg" || "$out" == *"$msg"* ]] || { echo "GAGAL: ${desc} tanpa pesan '${msg}'; keluaran: ${out}" >&2; exit 1; }
  echo "OK: ${desc}"
}
expect_ok_line() {
  local desc=$1 line=$2 sql=$3 out rc=0
  out=$(printf '%s\n' "$sql" | psql_su) || rc=$?
  [[ "$rc" -eq 0 ]] || { echo "GAGAL: ${desc} ditolak; keluaran: ${out}" >&2; exit 1; }
  printf '%s\n' "$out" | grep -qxF -- "$line" || { echo "GAGAL: ${desc}; baris '${line}' tidak ada; keluaran: ${out}" >&2; exit 1; }
  echo "OK: ${desc}"
}
scalar() { printf '%s\n' "$1" | sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${DB}"; }

adm() { # eid decision prev head reason entries sig hash policy
  local eid=$1 dec=$2 prev=$3 head=$4 reason=$5 entries=$6 sig=$7 hash=$8 policy=${9:-}
  cat <<SQL
BEGIN;
SET LOCAL ROLE atago_admit;
SET LOCAL app.current_session_id = '${S_WORKER}';
SELECT atago.apply_admitted('${T1}','${D1}','${eid}','${dec}',${prev},${hash},${head},${OCC},decode('${PAYLOAD_HEX}','hex'),NULL,${reason},${entries},'seal-v1-active',decode('${sig}','hex')${policy});
COMMIT;
SQL
}
as_role() { cat <<SQL
BEGIN;
SET LOCAL ROLE $1;
SET LOCAL app.current_session_id = '$2';
$3
ROLLBACK;
SQL
}

E1=$(ev_id 0xf001); E2=$(ev_id 0xf002); E3=$(ev_id 0xf003); E4=$(ev_id 0xf004)
E5=$(ev_id 0xf005); EQ=$(ev_id 0xf006); E7=$(ev_id 0xf007); EQB=$(ev_id 0xf008)
ZERO_H='atago.zero_hash32()'
DEVH_SQL=$(hx "$DEVH")

# 1. FORBIDDEN tanpa baris: lolos, kepala rantai bergeser, tanpa baris jurnal, kebijakan tercatat.
expect_ok_line "FORBIDDEN tanpa baris jurnal menghasilkan APPLIED" "APPLIED" \
  "$(adm "$E1" ADMIT_LEDGER "$ZERO_H" "$DEVH_SQL" NULL "'[]'::jsonb" "$SIG_F1" "$(hx "$HF1")" ", 'FORBIDDEN'")"
[[ "$(scalar "SELECT journal_policy FROM atago.append_only_ledger WHERE event_id='${E1}';")" == "FORBIDDEN" ]] || { echo "GAGAL: kebijakan ledger bukan FORBIDDEN" >&2; exit 1; }
[[ "$(scalar "SELECT count(*) FROM atago.ledger_entries WHERE event_id='${E1}';")" == "0" ]] || { echo "GAGAL: ada baris jurnal" >&2; exit 1; }
[[ "$(scalar "SELECT encode(head_event_hash,'hex') FROM atago.tenant_chain_heads WHERE tenant_id='${T1}';")" == "$HF1" ]] || { echo "GAGAL: kepala rantai tidak bergeser" >&2; exit 1; }
[[ "$(scalar "SELECT encode(device_head_hash,'hex') FROM atago.tenant_devices WHERE device_id='${D1}';")" == "$DEVH" ]] || { echo "GAGAL: kepala perangkat tidak bergeser" >&2; exit 1; }
echo "OK: kepala rantai, kepala perangkat, dan kebijakan tercatat"

# 1b. Panggilan 14 argumen (tanpa parameter ke-15) = REQUIRED, event berjurnal lolos.
expect_ok_line "panggilan 14 argumen dengan jurnal seimbang menghasilkan APPLIED" "APPLIED" \
  "$(adm "$E7" ADMIT_LEDGER "$(hx "$HF1")" "$DEVH_SQL" NULL "'${ENT_B}'::jsonb" "$SIG_F7" "$(hx "$HF7")")"
[[ "$(scalar "SELECT journal_policy FROM atago.append_only_ledger WHERE event_id='${E7}';")" == "REQUIRED" ]] || { echo "GAGAL: bawaan bukan REQUIRED" >&2; exit 1; }

# 2 sampai 5. Penolakan di apply_admitted().
expect_fail "FORBIDDEN dengan baris jurnal ditolak" "23514" "must not carry journal entries" \
  "$(adm "$E2" ADMIT_LEDGER "$(hx "$HF1")" "$DEVH_SQL" NULL "'${ENT_A}'::jsonb" "$SIG_F2" "$(hx "$HF2")" ", 'FORBIDDEN'")"
expect_fail "REQUIRED dengan [] ditolak" "23514" "requires at least 2 journal entries" \
  "$(adm "$E3" ADMIT_LEDGER "$(hx "$HF1")" "$DEVH_SQL" NULL "'[]'::jsonb" "$SIG_F3" "$(hx "$HF3")" ", 'REQUIRED'")"
expect_fail "kebijakan huruf kecil ditolak" "P0001" "is not recognised" \
  "$(adm "$E4" ADMIT_LEDGER "$(hx "$HF1")" "$DEVH_SQL" NULL "'[]'::jsonb" "$SIG_F4" "$(hx "$HF4")" ", 'forbidden'")"
expect_fail "kebijakan NULL ditolak" "P0001" "is not recognised" \
  "$(adm "$E4" ADMIT_LEDGER "$(hx "$HF1")" "$DEVH_SQL" NULL "'[]'::jsonb" "$SIG_F4" "$(hx "$HF4")" ", NULL")"
expect_fail "panggilan 14 argumen dengan [] ditolak (bawaan REQUIRED)" "23514" "requires at least 2 journal entries" \
  "$(adm "$E5" ADMIT_LEDGER "$(hx "$HF1")" "$DEVH_SQL" NULL "'[]'::jsonb" "$SIG_F5" "$(hx "$HF5")")"

# 6. Trigger saldo per kebijakan (lapisan kedua, saat COMMIT).
ledger_ins() { # event_no policy hash
  echo "INSERT INTO atago.append_only_ledger (tenant_id,event_id,device_id,prev_event_hash,event_hash,occurred_at_us,payload,seal_key_id,seal_sig,journal_policy) VALUES ('${T1}','$(ev_id "$1")','${D1}',decode('${HF7}','hex'),decode('$3','hex'),${OCC},decode('${PAYLOAD_HEX}','hex'),'seal-v1-active',${ZERO64},'$2');"
}
entry_ins() { # event_no entry_no
  echo "INSERT INTO atago.ledger_entries (tenant_id,event_id,entry_id,line_no,account_code,side,amount_minor) VALUES ('${T1}','$(ev_id "$1")','$(ev_id "$2")',0,'1101','DEBIT',100);"
}
HX1=$(printf 'aa%.0s' {1..32}); HX2=$(printf 'bb%.0s' {1..32})
expect_fail "trigger: FORBIDDEN dengan 1 baris gagal saat COMMIT" "23514" "forbids journal entries" \
  "BEGIN; $(ledger_ins 0xf101 FORBIDDEN "$HX1") $(entry_ins 0xf101 0xf401) COMMIT;"
expect_fail "trigger: REQUIRED dengan 1 baris gagal saat COMMIT" "23514" "unbalanced or incomplete" \
  "BEGIN; $(ledger_ins 0xf102 REQUIRED "$HX2") $(entry_ins 0xf102 0xf402) COMMIT;"
expect_fail "CHECK: kebijakan ledger di luar daftar ditolak" "23514" "chk_append_only_ledger_journal_policy" \
  "BEGIN; $(ledger_ins 0xf103 BOGUS "$HX1") COMMIT;"

# 7 dan 8. Karantina UNEXPECTED_JOURNAL_ROWS: tercatat, tidak bisa dilepas.
expect_ok_line "karantina UNEXPECTED_JOURNAL_ROWS menghasilkan QUARANTINED" "QUARANTINED" \
  "$(adm "$EQ" QUARANTINE "$ZERO_H" "$DEVH_SQL" "'UNEXPECTED_JOURNAL_ROWS'" NULL "$SIG_Q" "$ZERO_H")"
[[ "$(scalar "SELECT quarantine_reason FROM atago.quarantined_deltas WHERE event_id='${EQ}';")" == "UNEXPECTED_JOURNAL_ROWS" ]] || { echo "GAGAL: alasan karantina tidak tercatat" >&2; exit 1; }
expect_fail "alasan karantina tak dikenal ditolak CHECK" "23514" "chk_quarantined_deltas_reason" \
  "$(adm "$EQB" QUARANTINE "$ZERO_H" "$DEVH_SQL" "'BOGUS_REASON'" NULL "$SIG_QB" "$ZERO_H")"
expect_fail "UNEXPECTED_JOURNAL_ROWS tidak bisa dilepas ke ledger" "P0001" "cannot be released" \
  "$(as_role atago_admit "$S_WORKER" "SELECT atago.release_quarantined_to_ledger('${T1}','${EQ}','019a1101-0000-7000-8000-00000000f501','${A1}',${OCC},${ZERO64},decode('${HF7}','hex'),decode('${HF2}','hex'),'[]'::jsonb,'seal-v1-active',${ZERO64});")"

# 9. Hak atago_projector.
PROJ=atago_projector
expect_ok_line "projector boleh membaca ledger tenantnya (2 baris)" "2" \
  "$(as_role $PROJ "$S_WORKER" "SELECT count(*) FROM atago.append_only_ledger;")"
expect_ok_line "projector boleh membaca harga pokok (0 baris)" "0" \
  "$(as_role $PROJ "$S_WORKER" "SELECT count(*) FROM atago.item_cost_projections;")"
expect_fail "projector tidak boleh INSERT ledger" "42501" "permission denied" \
  "$(as_role $PROJ "$S_WORKER" "INSERT INTO atago.append_only_ledger (tenant_id,event_id,device_id,prev_event_hash,event_hash,occurred_at_us,payload,seal_key_id,seal_sig) VALUES ('${T1}','$(ev_id 0xf601)','${D1}',decode('${HX1}','hex'),decode('${HX2}','hex'),1,decode('00','hex'),'seal-v1-active',${ZERO64});")"
expect_fail "projector tidak boleh UPDATE ledger" "42501" "permission denied" \
  "$(as_role $PROJ "$S_WORKER" "UPDATE atago.append_only_ledger SET occurred_at_us = 1;")"
expect_fail "projector tidak boleh DELETE ledger" "42501" "permission denied" \
  "$(as_role $PROJ "$S_WORKER" "DELETE FROM atago.append_only_ledger;")"
for tbl in sync_inbox tenant_devices actors; do
  expect_fail "projector tidak boleh membaca ${tbl}" "42501" "permission denied" \
    "$(as_role $PROJ "$S_WORKER" "SELECT 1 FROM atago.${tbl};")"
done
expect_fail "projector tidak boleh DELETE katalog" "42501" "permission denied" \
  "$(as_role $PROJ "$S_WORKER" "DELETE FROM atago.cashier_catalog_projections;")"
ITEM2='019a1101-0000-7000-8000-000000000602'
expect_ok_line "projector boleh membuat baris katalog tanpa sku; watermark awal nol, aktif, tanpa oversell" \
  "00000000000000000000000000000000|t|f" \
  "$(as_role $PROJ "$S_WORKER" "INSERT INTO atago.cashier_catalog_projections (tenant_id,item_id) VALUES ('${T1}','${ITEM2}') RETURNING encode(sku_event_id,'hex'), is_active, oversell_flag;")"
expect_ok_line "projector boleh UPDATE oversell_flag" "t" \
  "$(as_role $PROJ "$S_WORKER" "INSERT INTO atago.cashier_catalog_projections (tenant_id,item_id) VALUES ('${T1}','${ITEM2}'); UPDATE atago.cashier_catalog_projections SET oversell_flag = true WHERE item_id='${ITEM2}' RETURNING oversell_flag;")"
expect_ok_line "projector boleh menulis projection_offsets" "7" \
  "$(as_role $PROJ "$S_WORKER" "INSERT INTO atago.projection_offsets (tenant_id,projector_name,last_ledger_seq) VALUES ('${T1}','catalog',7) RETURNING last_ledger_seq;")"
expect_ok_line "RLS: projector tidak melihat katalog tenant lain" "0" \
  "$(as_role $PROJ "$S_WORKER" "SELECT count(*) FROM atago.cashier_catalog_projections WHERE tenant_id='${T2}';")"
expect_fail "RLS: projector tidak boleh menulis katalog tenant lain" "42501" "row-level security" \
  "$(as_role $PROJ "$S_WORKER" "INSERT INTO atago.cashier_catalog_projections (tenant_id,item_id) VALUES ('${T2}','019a1101-0000-7000-8000-000000000603');")"
FN='atago.apply_admitted(uuid,uuid,uuid,text,bytea,bytea,bytea,bigint,bytea,uuid,text,jsonb,text,bytea,text)'
[[ "$(scalar "SELECT has_function_privilege('atago_projector','${FN}','EXECUTE');")" == "f" ]] || { echo "GAGAL: projector boleh EXECUTE apply_admitted" >&2; exit 1; }
for tbl in append_only_ledger ledger_entries quarantine_resolutions; do
  for priv in INSERT UPDATE DELETE; do
    [[ "$(scalar "SELECT has_table_privilege('atago_projector','atago.${tbl}','${priv}');")" == "f" ]] || { echo "GAGAL: hak langsung: projector punya ${priv} pada ${tbl}" >&2; exit 1; }
  done
done
echo "OK: hak langsung projector tanpa INSERT/UPDATE/DELETE pada ledger, ledger_entries, quarantine_resolutions"
[[ "$(scalar "SELECT has_function_privilege('atago_admit','${FN}','EXECUTE');")" == "t" ]] || { echo "GAGAL: atago_admit tidak boleh EXECUTE apply_admitted" >&2; exit 1; }
[[ "$(scalar "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='atago' AND p.proname='apply_admitted';")" == "1" ]] || { echo "GAGAL: ada lebih dari satu apply_admitted" >&2; exit 1; }
echo "OK: hak EXECUTE apply_admitted dan tanda tangan tunggal"

# 10. Kasir tetap tanpa SELECT harga pokok.
expect_fail "kasir tetap tidak boleh membaca harga pokok" "42501" "permission denied" \
  "$(as_role atago_cashier_reader "$S_CASHIER" "SELECT 1 FROM atago.item_cost_projections;")"

echo "OK test_db_projection (ADR-0120: kebijakan jurnal, trigger, karantina, role atago_projector, kolom proyeksi)"
