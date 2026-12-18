#!/usr/bin/env bash
# Uji integrasi skema Langkah 5 (SAD v0.4.4 Bagian 7.5, 8.2, 9.2 #10, #12, #13, #14; ADR-0073, ADR-0074).
set -euo pipefail
export LC_ALL=C

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TEST_DB="atago_step5_test_$$"

cleanup() {
  sudo -u postgres psql -v ON_ERROR_STOP=0 -d postgres -c "DROP DATABASE IF EXISTS ${TEST_DB};" >/dev/null 2>&1 || true
}
trap cleanup EXIT

if ! pg_isready -q 2>/dev/null; then
  sudo service postgresql start >/dev/null
fi

PY_BIN="python3"
if ! python3 -c "import blake3, cryptography" 2>/dev/null; then
  if [[ -x /tmp/atago_venv/bin/python3 ]]; then
    PY_BIN="/tmp/atago_venv/bin/python3"
  else
    rm -rf /tmp/atago_venv && python3 -m venv --system-site-packages /tmp/atago_venv
    /tmp/atago_venv/bin/pip install --quiet blake3
    PY_BIN="/tmp/atago_venv/bin/python3"
  fi
fi

# Hitung vektor segel deterministik & kasus negatif dari Vektor Emas 001
VEC_ENV=$("$PY_BIN" - <<'PY'
import uuid
from blake3 import blake3
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

# RFC 8032 Test 1, 2, 3 public test vectors (NOT-SECRET)
DEV_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
ACT_SEED = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
SEAL_SEED = bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")

dev_pub = Ed25519PrivateKey.from_private_bytes(DEV_SEED).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
act_pub = Ed25519PrivateKey.from_private_bytes(ACT_SEED).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
seal_sk = Ed25519PrivateKey.from_private_bytes(SEAL_SEED)
seal_pub = seal_sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

t1 = uuid.UUID("019a1101-0000-7000-8000-000000000001")
t2 = uuid.UUID("019a1101-0000-7000-8000-000000000002")
d1 = uuid.UUID("019a1101-0000-7000-8000-0000000000d1")
a1 = uuid.UUID("019a1101-0000-7000-8000-0000000000a1")
e1 = uuid.UUID("019a1101-0000-7000-8000-0000000000e1")
e1_fork = uuid.UUID("019a1101-0000-7000-8000-0000000000e2")
e2 = uuid.UUID("019a1101-0000-7000-8000-0000000000e3")
e_dup_entry = uuid.UUID("019a1101-0000-7000-8000-0000000000e4")
e_reject = uuid.UUID("019a1101-0000-7000-8000-0000000000e5")
e_unbal = uuid.UUID("019a1101-0000-7000-8000-0000000000e6")

zero32 = bytes(32)
payload = bytes.fromhex("a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101")
occ = 1793491200000000

h1 = blake3(zero32 + zero32 + e1.bytes + payload + occ.to_bytes(8, "big", signed=True)).digest()
assert h1.hex() == "107c1dbc5808c1bcb521ef8ecc1cf9bc6f65d2a7a229e9555535154ddeed71aa"

dev_head_1 = blake3(b"ATAGO_DEVICE_HEAD_V1:" + d1.bytes + e1.bytes + zero32 + occ.to_bytes(8, "big", signed=True) + payload).digest()
h1_fork = blake3(zero32 + dev_head_1 + e1_fork.bytes + payload + (occ + 1).to_bytes(8, "big", signed=True)).digest()
h2 = blake3(h1 + dev_head_1 + e2.bytes + payload + (occ + 2).to_bytes(8, "big", signed=True)).digest()
dev_head_2 = blake3(b"ATAGO_DEVICE_HEAD_V1:" + d1.bytes + e2.bytes + dev_head_1 + (occ + 2).to_bytes(8, "big", signed=True) + payload).digest()
h_dup_entry = blake3(h2 + dev_head_2 + e_dup_entry.bytes + payload + (occ + 3).to_bytes(8, "big", signed=True)).digest()
h_unbal = blake3(h2 + dev_head_2 + e_unbal.bytes + payload + (occ + 4).to_bytes(8, "big", signed=True)).digest()

def sign_seal(decision: str, tid: uuid.UUID, did: uuid.UUID, eid: uuid.UUID, prev_h: bytes, ev_h: bytes) -> str:
    msg = b"ATAGO_ADMIT_SEAL_V1:" + decision.encode() + b":" + tid.bytes + did.bytes + eid.bytes + prev_h + ev_h
    return seal_sk.sign(msg).hex()

sig_e1 = sign_seal("ADMIT_LEDGER", t1, d1, e1, zero32, h1)
bad_sig = bytearray.fromhex(sig_e1)
bad_sig[0] ^= 0x01

print(f"DEV_PUB={dev_pub}")
print(f"ACT_PUB={act_pub}")
print(f"SEAL_PUB={seal_pub}")
print(f"H1={h1.hex()}")
print(f"DEV_HEAD_1={dev_head_1.hex()}")
print(f"H1_FORK={h1_fork.hex()}")
print(f"H2={h2.hex()}")
print(f"DEV_HEAD_2={dev_head_2.hex()}")
print(f"H_DUP_ENTRY={h_dup_entry.hex()}")
print(f"H_UNBAL={h_unbal.hex()}")
print(f"SIG_E1={sig_e1}")
print(f"SIG_E1_BAD={bad_sig.hex()}")
print(f"SIG_E1_FORK={sign_seal('ADMIT_LEDGER', t1, d1, e1_fork, zero32, h1_fork)}")
print(f"SIG_E2={sign_seal('ADMIT_LEDGER', t1, d1, e2, h1, h2)}")
print(f"SIG_DUP_ENTRY={sign_seal('ADMIT_LEDGER', t1, d1, e_dup_entry, h2, h_dup_entry)}")
print(f"SIG_UNBAL={sign_seal('ADMIT_LEDGER', t1, d1, e_unbal, h2, h_unbal)}")
print(f"SIG_WRONG_TENANT={sign_seal('ADMIT_LEDGER', t2, d1, e_reject, zero32, h1)}")
e_pend = uuid.UUID("019a1101-0000-7000-8000-0000000000e7")
e_quar = uuid.UUID("019a1101-0000-7000-8000-0000000000e8")
print(f"SIG_PENDING={sign_seal('PENDING_CAUSAL', t1, d1, e_pend, zero32, zero32)}")
print(f"SIG_QUARANTINE={sign_seal('QUARANTINE', t1, d1, e_quar, zero32, zero32)}")
d2 = uuid.UUID("019a1101-0000-7000-8000-0000000000d2")
e_iso = uuid.UUID("019a1101-0000-7000-8000-0000000000e9")
print(f"SIG_ISO={sign_seal('QUARANTINE', t2, d2, e_iso, zero32, zero32)}")
e_quar_rb = uuid.UUID("019a1101-0000-7000-8000-0000000000ea")
e_quar_ow = uuid.UUID("019a1101-0000-7000-8000-0000000000eb")
quar_head_dummy = bytes.fromhex("ef" * 32)
quar_head_rb = blake3(b"ATAGO_DEVICE_HEAD_V1:" + d1.bytes + e_quar_rb.bytes + quar_head_dummy + (occ + 1).to_bytes(8, "big", signed=True) + payload).digest()
quar_head_ow = blake3(b"ATAGO_DEVICE_HEAD_V1:" + d1.bytes + e_quar_ow.bytes + quar_head_rb + (occ + 10).to_bytes(8, "big", signed=True) + payload).digest()
h_pend_rel = blake3(h2 + quar_head_ow + e_pend.bytes + payload + (occ + 7).to_bytes(8, "big", signed=True)).digest()
h_rel_rb = blake3(h_pend_rel + quar_head_ow + e_quar_rb.bytes + payload + (occ + 1).to_bytes(8, "big", signed=True)).digest()
h_rel_ow = blake3(h_rel_rb + quar_head_ow + e_quar_ow.bytes + payload + (occ + 10).to_bytes(8, "big", signed=True)).digest()
print(f"QUAR_HEAD_RB={quar_head_rb.hex()}")
print(f"QUAR_HEAD_OW={quar_head_ow.hex()}")
print(f"H_PEND_REL={h_pend_rel.hex()}")
print(f"H_REL_RB={h_rel_rb.hex()}")
print(f"H_REL_OW={h_rel_ow.hex()}")
print(f"SIG_QUAR_RB={sign_seal('QUARANTINE', t1, d1, e_quar_rb, zero32, zero32)}")
print(f"SIG_QUAR_OW={sign_seal('QUARANTINE', t1, d1, e_quar_ow, zero32, zero32)}")
print(f"SIG_PEND_REPROC={sign_seal('ADMIT_LEDGER', t1, d1, e_pend, h2, h_pend_rel)}")
sig_rel_rb = sign_seal('ADMIT_LEDGER', t1, d1, e_quar_rb, h_pend_rel, h_rel_rb)
bad_rel_rb = bytearray.fromhex(sig_rel_rb)
bad_rel_rb[0] ^= 0x01
print(f"SIG_REL_RB={sig_rel_rb}")
print(f"SIG_REL_RB_BAD={bad_rel_rb.hex()}")
print(f"SIG_REL_REVOKED={sign_seal('ADMIT_LEDGER', t1, d1, e_quar, h_pend_rel, h_rel_rb)}")
print(f"SIG_REL_OW_FORK={sign_seal('ADMIT_LEDGER', t1, d1, e_quar_ow, h_pend_rel, h_rel_ow)}")
print(f"SIG_REL_OW={sign_seal('ADMIT_LEDGER', t1, d1, e_quar_ow, h_rel_rb, h_rel_ow)}")
print(f"SIG_REL_RB_T2={sign_seal('ADMIT_LEDGER', t2, d1, e_quar_rb, h_pend_rel, h_rel_rb)}")
PY
)
[[ -n "${VEC_ENV}" ]] || { echo "GAGAL: pembangkit vektor Python tidak menghasilkan output" >&2; exit 1; }
while IFS='=' read -r k v; do
  [[ -n "$k" ]] || continue
  if ! [[ "$k" =~ ^[A-Z0-9_]+$ && "$v" =~ ^[0-9a-fA-F]+$ ]]; then
    echo "GAGAL: keluaran pembangkit vektor tidak valid ($k)" >&2
    exit 1
  fi
  printf -v "$k" '%s' "$v"
done <<< "${VEC_ENV}"
[[ -n "${SEAL_PUB:-}" ]] || { echo "GAGAL: SEAL_PUB kosong setelah pembangkit vektor" >&2; exit 1; }

sudo -u postgres psql -v ON_ERROR_STOP=1 -d postgres -f db/bootstrap_roles.sql >/dev/null
sudo -u postgres psql -v ON_ERROR_STOP=1 -d postgres -c "CREATE DATABASE ${TEST_DB} OWNER atago_migrator;" >/dev/null

while IFS= read -r mig; do
  sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" -f "$mig" >/dev/null
done < <(find "${MIG_DIR:-db/migrations}" -maxdepth 1 -type f -name '*.sql' | sort -V)

# Seed data dasar & sesi untuk Tenant 1 dan Tenant 2
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
-- seed fixture awal oleh superuser postgres sebelum pengujian role non-superuser

INSERT INTO atago.tenants (tenant_id, name) VALUES
  ('019a1101-0000-7000-8000-000000000001', 'Toko Uji Satu'),
  ('019a1101-0000-7000-8000-000000000002', 'Toko Uji Dua');

INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) VALUES
  ('seal-v1-active', decode('${SEAL_PUB}', 'hex'), true),
  ('seal-v0-retired', decode('${SEAL_PUB}', 'hex'), false);

INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, lease_expires_at) VALUES
  ('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000d1', decode('${DEV_PUB}', 'hex'), 'ACTIVE', now() + interval '30 days');

INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) VALUES
  ('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000a1', decode('${ACT_PUB}', 'hex'), 'ACTIVE');

INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES
  ('019a1101-0000-7000-8000-000000000101', '019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000d1', '019a1101-0000-7000-8000-0000000000a1', 'API', now() + interval '1 hour'),
  ('019a1101-0000-7000-8000-000000000102', '019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000d1', '019a1101-0000-7000-8000-0000000000a1', 'WORKER', now() + interval '1 hour'),
  ('019a1101-0000-7000-8000-000000000103', '019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000d1', '019a1101-0000-7000-8000-0000000000a1', 'CASHIER', now() + interval '1 hour'),
  ('019a1101-0000-7000-8000-000000000104', '019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000d1', '019a1101-0000-7000-8000-0000000000a1', 'OWNER', now() + interval '1 hour'),
  ('019a1101-0000-7000-8000-000000000201', '019a1101-0000-7000-8000-000000000002', '019a1101-0000-7000-8000-0000000000d2', '019a1101-0000-7000-8000-0000000000a2', 'OWNER', now() + interval '1 hour');

INSERT INTO atago.cashier_catalog_projections (tenant_id, item_id, sku, item_name, selling_price_minor, stock_qty) VALUES
  ('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-000000000501', 'SKU-001', 'Kopi Tubruk', 15000, 12.5000);

INSERT INTO atago.item_cost_projections (tenant_id, item_id, cost_price_minor, margin_minor, payout_minor) VALUES
  ('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-000000000501', 6000, 9000, 0);

RESET ROLE;
SQL

run_expect_fail() {
  local desc=$1 expected_code=$2 expected_msg=$3 sql=$4
  if [[ -z "$expected_code" || -z "$expected_msg" || -z "$sql" ]]; then
    echo "GAGAL: run_expect_fail(${desc}) wajib menyertakan expected_code, expected_msg, dan sql" >&2
    exit 1
  fi
  local out rc=0
  out=$(sudo -u postgres psql -X -v ON_ERROR_STOP=1 -v VERBOSITY=verbose -d "${TEST_DB}" -c "$sql" 2>&1) || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    echo "GAGAL: ${desc} seharusnya ditolak tetapi berhasil!" >&2
    exit 1
  fi
  if ! [[ "$out" =~ ERROR:[[:space:]]+${expected_code}: ]]; then
    echo "GAGAL: ${desc} gagal bukan dengan ERRCODE ${expected_code}; keluaran: ${out}" >&2
    exit 1
  fi
  if [[ "$out" != *"$expected_msg"* ]]; then
    echo "GAGAL: ${desc} gagal tanpa pesan '${expected_msg}'; keluaran: ${out}" >&2
    exit 1
  fi
}

# Uji 1: atago_api_user boleh INSERT sync_inbox, namun ditolak menulis/membaca ledger (SAD 9.2 #12)
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
BEGIN;
SET LOCAL ROLE atago_api_user;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000101';
INSERT INTO atago.sync_inbox (
  tenant_id, event_id, device_id, device_prev_hash, occurred_at_us,
  payload, sig_ed25519, sig_mldsa65, sig_actor_ed25519
) VALUES (
  '019a1101-0000-7000-8000-000000000001',
  '019a1101-0000-7000-8000-0000000000e1',
  '019a1101-0000-7000-8000-0000000000d1',
  atago.zero_hash32(),
  1793491200000000,
  decode('a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101', 'hex'),
  decode('7f7e33fc95aca3c41b9cf38a455e8987ea82fb8163f7d14c6b00d7706fb085b3b177d80ff90ef538e744b40f782719ae7ce36126041430f120d3ff2681bc5801', 'hex'),
  decode(repeat('00', 3309), 'hex'),
  decode('a1133cd36f909130478ed195b7a43211534d46c93db06cfd01d04ec03cc694eac151fb8629d8f1ddeff6ff2360e6b12eb9f2476232b5199cb6f28ea9d8e7d206', 'hex')
) ON CONFLICT (tenant_id, event_id) DO NOTHING;
COMMIT;
SQL

run_expect_fail "atago_api_user INSERT mentah ke append_only_ledger" "42501" "permission denied for table append_only_ledger" \
  "SET ROLE atago_api_user; INSERT INTO atago.append_only_ledger (tenant_id, event_id, device_id, prev_event_hash, event_hash, occurred_at_us, payload, seal_key_id, seal_sig) VALUES ('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000e1', '019a1101-0000-7000-8000-0000000000d1', atago.zero_hash32(), decode('${H1}', 'hex'), 1793491200000000, '\x01'::bytea, 'seal-v1-active', decode('${SIG_E1}', 'hex'));"

run_expect_fail "atago_admit INSERT mentah ke append_only_ledger" "42501" "permission denied for table append_only_ledger" \
  "SET ROLE atago_admit; INSERT INTO atago.append_only_ledger (tenant_id, event_id, device_id, prev_event_hash, event_hash, occurred_at_us, payload, seal_key_id, seal_sig) VALUES ('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000e1', '019a1101-0000-7000-8000-0000000000d1', atago.zero_hash32(), decode('${H1}', 'hex'), 1793491200000000, '\x01'::bytea, 'seal-v1-active', decode('${SIG_E1}', 'hex'));"

# Uji 2: Segel salah / panjang salah / kunci nonaktif / perangkat lintas-tenant ditolak (SAD 9.2 #13)
run_expect_fail "segel rusak 1 bit ditolak" "P0001" "invalid Ed25519 process seal signature" \
  "BEGIN; SET LOCAL ROLE atago_admit; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102'; SELECT atago.apply_admitted('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000d1', '019a1101-0000-7000-8000-0000000000e1', 'ADMIT_LEDGER', atago.zero_hash32(), decode('${H1}', 'hex'), decode('${DEV_HEAD_1}', 'hex'), 1793491200000000, decode('a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101', 'hex'), NULL, NULL, '[{\"entry_id\":\"019a1101-0000-7000-8000-000000000301\",\"account_code\":\"1101\",\"side\":\"DEBIT\",\"amount_minor\":15000},{\"entry_id\":\"019a1101-0000-7000-8000-000000000302\",\"account_code\":\"4101\",\"side\":\"CREDIT\",\"amount_minor\":15000}]'::jsonb, 'seal-v1-active', decode('${SIG_E1_BAD}', 'hex')); COMMIT;"

run_expect_fail "kunci segel nonaktif ditolak" "P0001" "unknown or inactive seal key seal-v0-retired" \
  "BEGIN; SET LOCAL ROLE atago_admit; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102'; SELECT atago.apply_admitted('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000d1', '019a1101-0000-7000-8000-0000000000e1', 'ADMIT_LEDGER', atago.zero_hash32(), decode('${H1}', 'hex'), decode('${DEV_HEAD_1}', 'hex'), 1793491200000000, decode('a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101', 'hex'), NULL, NULL, '[{\"entry_id\":\"019a1101-0000-7000-8000-000000000301\",\"account_code\":\"1101\",\"side\":\"DEBIT\",\"amount_minor\":15000},{\"entry_id\":\"019a1101-0000-7000-8000-000000000302\",\"account_code\":\"4101\",\"side\":\"CREDIT\",\"amount_minor\":15000}]'::jsonb, 'seal-v0-retired', decode('${SIG_E1}', 'hex')); COMMIT;"

# Uji 3: Segel sah menghasilkan APPLIED, idempoten ALREADY_APPLIED, anti-fork menolak genesis kedua, dan anak kedua sah
RES_APPLIED=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_admit;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102';
SELECT atago.apply_admitted(
  '019a1101-0000-7000-8000-000000000001',
  '019a1101-0000-7000-8000-0000000000d1',
  '019a1101-0000-7000-8000-0000000000e1',
  'ADMIT_LEDGER',
  atago.zero_hash32(),
  decode('${H1}', 'hex'),
  decode('${DEV_HEAD_1}', 'hex'),
  1793491200000000,
  decode('a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101', 'hex'),
  NULL,
  NULL,
  '[{"entry_id":"019a1101-0000-7000-8000-000000000301","account_code":"1101","side":"DEBIT","amount_minor":15000},{"entry_id":"019a1101-0000-7000-8000-000000000302","account_code":"4101","side":"CREDIT","amount_minor":15000}]'::jsonb,
  'seal-v1-active',
  decode('${SIG_E1}', 'hex')
);
COMMIT;
SQL
)
[[ "$RES_APPLIED" == *"APPLIED"* ]] || { echo "GAGAL: hasil apply pertama bukan APPLIED ($RES_APPLIED)" >&2; exit 1; }

# Replay event_id -> ALREADY_APPLIED (SAD 9.2 #11)
RES_REPLAY=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_admit;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102';
SELECT atago.apply_admitted(
  '019a1101-0000-7000-8000-000000000001',
  '019a1101-0000-7000-8000-0000000000d1',
  '019a1101-0000-7000-8000-0000000000e1',
  'ADMIT_LEDGER',
  atago.zero_hash32(),
  decode('${H1}', 'hex'),
  decode('${DEV_HEAD_1}', 'hex'),
  1793491200000000,
  decode('a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101', 'hex'),
  NULL,
  NULL,
  '[{"entry_id":"019a1101-0000-7000-8000-000000000301","account_code":"1101","side":"DEBIT","amount_minor":15000},{"entry_id":"019a1101-0000-7000-8000-000000000302","account_code":"4101","side":"CREDIT","amount_minor":15000}]'::jsonb,
  'seal-v1-active',
  decode('${SIG_E1}', 'hex')
);
COMMIT;
SQL
)
[[ "$RES_REPLAY" == *"ALREADY_APPLIED"* ]] || { echo "GAGAL: replay tidak mengembalikan ALREADY_APPLIED" >&2; exit 1; }

# Anti-fork: dua genesis pada tenant yang sama ditolak (SAD 9.2 #10)
run_expect_fail "dua genesis pada satu tenant (fork) ditolak" "23505" "uq_append_only_ledger_tenant_prev_hash" \
  "BEGIN; SET LOCAL ROLE atago_admit; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102'; SELECT atago.apply_admitted('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000d1', '019a1101-0000-7000-8000-0000000000e2', 'ADMIT_LEDGER', atago.zero_hash32(), decode('${H1_FORK}', 'hex'), decode('${DEV_HEAD_1}', 'hex'), 1793491200000001, decode('a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101', 'hex'), NULL, NULL, '[{\"entry_id\":\"019a1101-0000-7000-8000-000000000303\",\"account_code\":\"1101\",\"side\":\"DEBIT\",\"amount_minor\":15000},{\"entry_id\":\"019a1101-0000-7000-8000-000000000304\",\"account_code\":\"4101\",\"side\":\"CREDIT\",\"amount_minor\":15000}]'::jsonb, 'seal-v1-active', decode('${SIG_E1_FORK}', 'hex')); COMMIT;"

# Event kedua melanjutkan rantai H1 -> H2 sah
RES_E2=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_admit;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102';
SELECT atago.apply_admitted(
  '019a1101-0000-7000-8000-000000000001',
  '019a1101-0000-7000-8000-0000000000d1',
  '019a1101-0000-7000-8000-0000000000e3',
  'ADMIT_LEDGER',
  decode('${H1}', 'hex'),
  decode('${H2}', 'hex'),
  decode('${DEV_HEAD_2}', 'hex'),
  1793491200000002,
  decode('a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101', 'hex'),
  NULL,
  NULL,
  '[{"entry_id":"019a1101-0000-7000-8000-000000000305","account_code":"1101","side":"DEBIT","amount_minor":20000},{"entry_id":"019a1101-0000-7000-8000-000000000306","account_code":"4101","side":"CREDIT","amount_minor":20000}]'::jsonb,
  'seal-v1-active',
  decode('${SIG_E2}', 'hex')
);
COMMIT;
SQL
)
[[ "$RES_E2" == *"APPLIED"* ]] || { echo "GAGAL: event kedua gagal diterapkan" >&2; exit 1; }

# Uji 4: entry_id ganda antar-event ditolak oleh uq_ledger_entries_tenant_entry_id (ADR-0040)
run_expect_fail "entry_id ganda antar-event dalam satu tenant ditolak" "23505" "uq_ledger_entries_tenant_entry_id" \
  "BEGIN; SET LOCAL ROLE atago_admit; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102'; SELECT atago.apply_admitted('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000d1', '019a1101-0000-7000-8000-0000000000e4', 'ADMIT_LEDGER', decode('${H2}', 'hex'), decode('${H_DUP_ENTRY}', 'hex'), decode('${DEV_HEAD_2}', 'hex'), 1793491200000003, decode('a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101', 'hex'), NULL, NULL, '[{\"entry_id\":\"019a1101-0000-7000-8000-000000000301\",\"account_code\":\"1101\",\"side\":\"DEBIT\",\"amount_minor\":5000},{\"entry_id\":\"019a1101-0000-7000-8000-000000000307\",\"account_code\":\"4101\",\"side\":\"CREDIT\",\"amount_minor\":5000}]'::jsonb, 'seal-v1-active', decode('${SIG_DUP_ENTRY}', 'hex')); COMMIT;"

# Uji 5: Sesi kasir membaca kolom harga pokok ditolak, namun boleh baca katalog jual (SAD 8.2 & 9.2 #14)
run_expect_fail "sesi kasir membaca item_cost_projections ditolak" "42501" "permission denied for table item_cost_projections" \
  "BEGIN; SET LOCAL ROLE atago_cashier_reader; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000103'; SELECT cost_price_minor FROM atago.item_cost_projections; COMMIT;"

CATALOG_ROWS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_cashier_reader;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000103';
SELECT COUNT(*) FROM atago.cashier_catalog_projections;
COMMIT;
SQL
)
[[ "$CATALOG_ROWS" == *"1"* ]] || { echo "GAGAL: kasir gagal membaca katalog jual ($CATALOG_ROWS)" >&2; exit 1; }

# Uji 6: Isolasi RLS lintas-tenant (Owner Tenant 2 melihat 0 baris dari Tenant 1)
CROSS_ROWS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_owner_reader;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000201';
SELECT COUNT(*) FROM atago.item_cost_projections;
COMMIT;
SQL
)
[[ "$CROSS_ROWS" == *"0"* ]] || { echo "GAGAL: kebocoran RLS lintas-tenant ($CROSS_ROWS)" >&2; exit 1; }

# ADR-0083: the device head moves on PENDING_CAUSAL and QUARANTINE.
PENDING_HEAD="cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
QUAR_HEAD="efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef"
PAYLOAD_HEX="a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101"

RES_PENDING=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_admit;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102';
SELECT atago.apply_admitted(
  '019a1101-0000-7000-8000-000000000001',
  '019a1101-0000-7000-8000-0000000000d1',
  '019a1101-0000-7000-8000-0000000000e7',
  'PENDING_CAUSAL',
  atago.zero_hash32(), atago.zero_hash32(),
  decode('${PENDING_HEAD}', 'hex'),
  1793491200000007,
  decode('${PAYLOAD_HEX}', 'hex'),
  '019a1101-0000-7000-8000-000000000060',
  NULL, NULL,
  'seal-v1-active',
  decode('${SIG_PENDING}', 'hex')
);
COMMIT;
SQL
)
[[ "$RES_PENDING" == *"PENDING_RECORDED"* ]] || { echo "GAGAL: PENDING_CAUSAL tidak PENDING_RECORDED" >&2; exit 1; }

RES_QUAR=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_admit;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102';
SELECT atago.apply_admitted(
  '019a1101-0000-7000-8000-000000000001',
  '019a1101-0000-7000-8000-0000000000d1',
  '019a1101-0000-7000-8000-0000000000e8',
  'QUARANTINE',
  atago.zero_hash32(), atago.zero_hash32(),
  decode('${QUAR_HEAD}', 'hex'),
  1793491200000008,
  decode('${PAYLOAD_HEX}', 'hex'),
  NULL,
  'REVOKED_OR_STALE_DEVICE',
  NULL,
  'seal-v1-active',
  decode('${SIG_QUARANTINE}', 'hex')
);
COMMIT;
SQL
)
[[ "$RES_QUAR" == *"QUARANTINED"* ]] || { echo "GAGAL: QUARANTINE tidak QUARANTINED" >&2; exit 1; }

HEAD_FINAL=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
SET ROLE atago_admit;
SET app.current_session_id = '019a1101-0000-7000-8000-000000000102';
SELECT encode(device_head_hash, 'hex') FROM atago.tenant_devices
  WHERE tenant_id = '019a1101-0000-7000-8000-000000000001'::uuid
    AND device_id = '019a1101-0000-7000-8000-0000000000d1'::uuid;
SQL
)
HEAD_FINAL=$(printf '%s\n' "$HEAD_FINAL" | tail -n 1)
[[ "$HEAD_FINAL" == "$QUAR_HEAD" ]] || { echo "GAGAL: ADR-0083, kepala perangkat tidak bergeser ($HEAD_FINAL)" >&2; exit 1; }

# Uji 7: tenant isolation of apply_admitted(). The seal is valid and the device exists in
# tenant 2, so only the session differs between the cases. No call is ever committed.
ISO_OWNER=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT r.rolname || '|' || r.rolsuper || '|' || r.rolbypassrls FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner WHERE p.proname = 'apply_admitted' AND p.pronamespace = 'atago'::regnamespace;")
[[ "$ISO_OWNER" == "atago_migrator|false|false" ]] || { echo "GAGAL: pemilik apply_admitted tidak sesuai ($ISO_OWNER)" >&2; exit 1; }

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, lease_expires_at) VALUES
  ('019a1101-0000-7000-8000-000000000002', '019a1101-0000-7000-8000-0000000000d2', decode('${DEV_PUB}', 'hex'), 'ACTIVE', now() + interval '30 days');
INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES
  ('019a1101-0000-7000-8000-000000000202', '019a1101-0000-7000-8000-000000000002', '019a1101-0000-7000-8000-0000000000d2', '019a1101-0000-7000-8000-0000000000a2', 'WORKER', now() + interval '1 hour');
SQL

# iso_call <superuser setup sql> <session id, may be empty>: prints the psql output.
iso_call() {
  local setup=$1 session=$2 session_line=""
  if [[ -n "$session" ]]; then
    session_line="SET LOCAL app.current_session_id = '${session}';"
  fi
  sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" 2>&1 <<SQL || true
BEGIN;
${setup}
SET LOCAL ROLE atago_admit;
${session_line}
SELECT atago.apply_admitted(
  '019a1101-0000-7000-8000-000000000002',
  '019a1101-0000-7000-8000-0000000000d2',
  '019a1101-0000-7000-8000-0000000000e9',
  'QUARANTINE',
  atago.zero_hash32(), atago.zero_hash32(),
  decode('${QUAR_HEAD}', 'hex'),
  1793491200000009,
  decode('${PAYLOAD_HEX}', 'hex'),
  NULL,
  'REVOKED_OR_STALE_DEVICE',
  NULL,
  'seal-v1-active',
  decode('${SIG_ISO}', 'hex')
);
ROLLBACK;
SQL
}

expect_output() {
  local desc=$1 needle=$2 output=$3
  [[ "$output" == *"$needle"* ]] || { echo "GAGAL: ${desc}; keluaran: ${output}" >&2; exit 1; }
  echo "OK isolasi: ${desc}"
}

SESSION_T1='019a1101-0000-7000-8000-000000000102'
SESSION_T2='019a1101-0000-7000-8000-000000000202'
NO_FORCE_DEVICES='ALTER TABLE atago.tenant_devices NO FORCE ROW LEVEL SECURITY;'
NO_FORCE_QUARANTINE='ALTER TABLE atago.quarantined_deltas NO FORCE ROW LEVEL SECURITY;'

expect_output "sesi tenant 1 menulis ke tenant 2 ditolak oleh gerbang sesi" \
  "tenant does not match the session" "$(iso_call '' "$SESSION_T1")"
expect_output "tanpa sesi ditolak oleh gerbang sesi" \
  "tenant does not match the session" "$(iso_call '' '')"
expect_output "kontrol positif: sesi tenant 2 diterima" \
  "QUARANTINED" "$(iso_call '' "$SESSION_T2")"
expect_output "pertahanan berlapis: tanpa FORCE di kedua tabel, gerbang sesi tetap menolak" \
  "tenant does not match the session" \
  "$(iso_call "${NO_FORCE_DEVICES} ${NO_FORCE_QUARANTINE}" "$SESSION_T1")"
expect_output "FORCE pulih setelah ROLLBACK" \
  "tenant does not match the session" "$(iso_call '' "$SESSION_T1")"

# Uji 8: Migrasi 0014 — alasan karantina waktu/rollback, monotonitas last_accepted_occurred_at,
# dan pelepasan karantina bersegel ke buku besar (ADR-0111 A4)
REL_OWNER_SIG_HEX=$(python3 -c 'print("aa" * 64)')

RES_QUAR_RB=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_admit;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102';
SELECT atago.apply_admitted(
  '019a1101-0000-7000-8000-000000000001',
  '019a1101-0000-7000-8000-0000000000d1',
  '019a1101-0000-7000-8000-0000000000ea',
  'QUARANTINE',
  atago.zero_hash32(), atago.zero_hash32(),
  decode('${QUAR_HEAD_RB}', 'hex'),
  1793491200000001,
  decode('${PAYLOAD_HEX}', 'hex'),
  NULL,
  'CLOCK_ROLLBACK_SUSPECTED',
  NULL,
  'seal-v1-active',
  decode('${SIG_QUAR_RB}', 'hex')
);
COMMIT;
SQL
)
[[ "$RES_QUAR_RB" == *"QUARANTINED"* ]] || { echo "GAGAL: CLOCK_ROLLBACK_SUSPECTED gagal ($RES_QUAR_RB)" >&2; exit 1; }

LAST_ACC_AFTER_RB=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c   "SELECT last_accepted_occurred_at FROM atago.tenant_devices WHERE tenant_id = '019a1101-0000-7000-8000-000000000001'::uuid AND device_id = '019a1101-0000-7000-8000-0000000000d1'::uuid;" | tail -n 1)
[[ "$LAST_ACC_AFTER_RB" == "1793491200000008" ]] || { echo "GAGAL: last_accepted_occurred_at mundur setelah rollback ($LAST_ACC_AFTER_RB)" >&2; exit 1; }

RES_QUAR_OW=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_admit;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102';
SELECT atago.apply_admitted(
  '019a1101-0000-7000-8000-000000000001',
  '019a1101-0000-7000-8000-0000000000d1',
  '019a1101-0000-7000-8000-0000000000eb',
  'QUARANTINE',
  atago.zero_hash32(), atago.zero_hash32(),
  decode('${QUAR_HEAD_OW}', 'hex'),
  1793491200000010,
  decode('${PAYLOAD_HEX}', 'hex'),
  NULL,
  'OFFLINE_WINDOW_EXCEEDED',
  NULL,
  'seal-v1-active',
  decode('${SIG_QUAR_OW}', 'hex')
);
COMMIT;
SQL
)
[[ "$RES_QUAR_OW" == *"QUARANTINED"* ]] || { echo "GAGAL: OFFLINE_WINDOW_EXCEEDED gagal ($RES_QUAR_OW)" >&2; exit 1; }

# Reprocess pending_causal_events (p_new_device_head IS NULL) tidak boleh memundurkan last_accepted_occurred_at
RES_PEND_REPROC=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_admit;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102';
SELECT atago.apply_admitted(
  '019a1101-0000-7000-8000-000000000001',
  '019a1101-0000-7000-8000-0000000000d1',
  '019a1101-0000-7000-8000-0000000000e7',
  'ADMIT_LEDGER',
  decode('${H2}', 'hex'),
  decode('${H_PEND_REL}', 'hex'),
  NULL,
  1793491200000007,
  decode('${PAYLOAD_HEX}', 'hex'),
  NULL,
  NULL,
  '[{"entry_id":"019a1101-0000-7000-8000-000000000401","account_code":"1101","side":"DEBIT","amount_minor":5000},{"entry_id":"019a1101-0000-7000-8000-000000000402","account_code":"4101","side":"CREDIT","amount_minor":5000}]'::jsonb,
  'seal-v1-active',
  decode('${SIG_PEND_REPROC}', 'hex')
);
COMMIT;
SQL
)
[[ "$RES_PEND_REPROC" == *"APPLIED"* ]] || { echo "GAGAL: reprocess pending gagal ($RES_PEND_REPROC)" >&2; exit 1; }

LAST_ACC_AFTER_PEND=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c   "SELECT last_accepted_occurred_at FROM atago.tenant_devices WHERE tenant_id = '019a1101-0000-7000-8000-000000000001'::uuid AND device_id = '019a1101-0000-7000-8000-0000000000d1'::uuid;" | tail -n 1)
[[ "$LAST_ACC_AFTER_PEND" == "1793491200000010" ]] || { echo "GAGAL: reprocess pending memundurkan last_accepted_occurred_at ($LAST_ACC_AFTER_PEND)" >&2; exit 1; }

# Cek RLS, kepemilikan fungsi, dan larangan akses mentah
RES_RLS_TABLE=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c   "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = 'quarantine_resolutions';")
[[ "$RES_RLS_TABLE" == "true|true" ]] || { echo "GAGAL: quarantine_resolutions tidak ENABLE+FORCE RLS ($RES_RLS_TABLE)" >&2; exit 1; }

REL_OWNER=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c   "SELECT r.rolname || '|' || r.rolsuper || '|' || r.rolbypassrls FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner WHERE p.proname = 'release_quarantined_to_ledger' AND p.pronamespace = 'atago'::regnamespace;")
[[ "$REL_OWNER" == "atago_migrator|false|false" ]] || { echo "GAGAL: pemilik release_quarantined_to_ledger tidak sesuai ($REL_OWNER)" >&2; exit 1; }

run_expect_fail "atago_admit INSERT mentah ke quarantine_resolutions ditolak" "42501" "permission denied for table quarantine_resolutions" \
  "BEGIN; SET LOCAL ROLE atago_admit; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102'; INSERT INTO atago.quarantine_resolutions (tenant_id, event_id, resolution, release_id, actor_id, issued_at_us, owner_sig_ed25519) VALUES ('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000ea', 'RELEASED', '019a1101-0000-7000-8000-000000000901', '019a1101-0000-7000-8000-0000000000a1', 1793491200000020, decode('${REL_OWNER_SIG_HEX}', 'hex')); COMMIT;"

run_expect_fail "atago_cashier_reader membaca quarantine_resolutions ditolak" "42501" "permission denied for table quarantine_resolutions" \
  "BEGIN; SET LOCAL ROLE atago_cashier_reader; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000103'; SELECT COUNT(*) FROM atago.quarantine_resolutions; COMMIT;"

run_expect_fail "release lintas tenant ditolak gerbang sesi" "P0001" "tenant does not match the session" \
  "BEGIN; SET LOCAL ROLE atago_admit; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000202'; SELECT atago.release_quarantined_to_ledger('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000ea', '019a1101-0000-7000-8000-000000000901', '019a1101-0000-7000-8000-0000000000a1', 1793491200000020, decode('${REL_OWNER_SIG_HEX}', 'hex'), decode('${H_PEND_REL}', 'hex'), decode('${H_REL_RB}', 'hex'), '[{\"entry_id\":\"019a1101-0000-7000-8000-000000000403\",\"account_code\":\"1101\",\"side\":\"DEBIT\",\"amount_minor\":7000},{\"entry_id\":\"019a1101-0000-7000-8000-000000000404\",\"account_code\":\"4101\",\"side\":\"CREDIT\",\"amount_minor\":7000}]'::jsonb, 'seal-v1-active', decode('${SIG_REL_RB}', 'hex')); COMMIT;"

run_expect_fail "release tanpa sesi aktif ditolak" "P0001" "tenant does not match the session" \
  "BEGIN; SET LOCAL ROLE atago_admit; SELECT atago.release_quarantined_to_ledger('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000ea', '019a1101-0000-7000-8000-000000000901', '019a1101-0000-7000-8000-0000000000a1', 1793491200000020, decode('${REL_OWNER_SIG_HEX}', 'hex'), decode('${H_PEND_REL}', 'hex'), decode('${H_REL_RB}', 'hex'), '[{\"entry_id\":\"019a1101-0000-7000-8000-000000000403\",\"account_code\":\"1101\",\"side\":\"DEBIT\",\"amount_minor\":7000},{\"entry_id\":\"019a1101-0000-7000-8000-000000000404\",\"account_code\":\"4101\",\"side\":\"CREDIT\",\"amount_minor\":7000}]'::jsonb, 'seal-v1-active', decode('${SIG_REL_RB}', 'hex')); COMMIT;"

run_expect_fail "release dengan segel rusak ditolak" "P0001" "invalid Ed25519 process seal signature" \
  "BEGIN; SET LOCAL ROLE atago_admit; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102'; SELECT atago.release_quarantined_to_ledger('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000ea', '019a1101-0000-7000-8000-000000000901', '019a1101-0000-7000-8000-0000000000a1', 1793491200000020, decode('${REL_OWNER_SIG_HEX}', 'hex'), decode('${H_PEND_REL}', 'hex'), decode('${H_REL_RB}', 'hex'), '[{\"entry_id\":\"019a1101-0000-7000-8000-000000000403\",\"account_code\":\"1101\",\"side\":\"DEBIT\",\"amount_minor\":7000},{\"entry_id\":\"019a1101-0000-7000-8000-000000000404\",\"account_code\":\"4101\",\"side\":\"CREDIT\",\"amount_minor\":7000}]'::jsonb, 'seal-v1-active', decode('${SIG_REL_RB_BAD}', 'hex')); COMMIT;"

run_expect_fail "release REVOKED_OR_STALE_DEVICE saat perangkat masih REVOKED ditolak" "P0001" "quarantine reason REVOKED_OR_STALE_DEVICE cannot be released while device status is REVOKED" \
  "BEGIN; UPDATE atago.tenant_devices SET status = 'REVOKED' WHERE tenant_id = '019a1101-0000-7000-8000-000000000001'::uuid AND device_id = '019a1101-0000-7000-8000-0000000000d1'::uuid; SET LOCAL ROLE atago_admit; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102'; SELECT atago.release_quarantined_to_ledger('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000e8', '019a1101-0000-7000-8000-000000000901', '019a1101-0000-7000-8000-0000000000a1', 1793491200000020, decode('${REL_OWNER_SIG_HEX}', 'hex'), decode('${H_PEND_REL}', 'hex'), decode('${H_REL_RB}', 'hex'), '[{\"entry_id\":\"019a1101-0000-7000-8000-000000000403\",\"account_code\":\"1101\",\"side\":\"DEBIT\",\"amount_minor\":7000},{\"entry_id\":\"019a1101-0000-7000-8000-000000000404\",\"account_code\":\"4101\",\"side\":\"CREDIT\",\"amount_minor\":7000}]'::jsonb, 'seal-v1-active', decode('${SIG_REL_REVOKED}', 'hex')); COMMIT;"

run_expect_fail "release jurnal tidak seimbang ditolak" "23514" "unbalanced journal entries" \
  "BEGIN; SET LOCAL ROLE atago_admit; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102'; SELECT atago.release_quarantined_to_ledger('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000ea', '019a1101-0000-7000-8000-000000000901', '019a1101-0000-7000-8000-0000000000a1', 1793491200000020, decode('${REL_OWNER_SIG_HEX}', 'hex'), decode('${H_PEND_REL}', 'hex'), decode('${H_REL_RB}', 'hex'), '[{\"entry_id\":\"019a1101-0000-7000-8000-000000000403\",\"account_code\":\"1101\",\"side\":\"DEBIT\",\"amount_minor\":7000},{\"entry_id\":\"019a1101-0000-7000-8000-000000000404\",\"account_code\":\"4101\",\"side\":\"CREDIT\",\"amount_minor\":6000}]'::jsonb, 'seal-v1-active', decode('${SIG_REL_RB}', 'hex')); COMMIT;"

RES_REL_RB=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_admit;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102';
SELECT atago.release_quarantined_to_ledger(
  '019a1101-0000-7000-8000-000000000001',
  '019a1101-0000-7000-8000-0000000000ea',
  '019a1101-0000-7000-8000-000000000901',
  '019a1101-0000-7000-8000-0000000000a1',
  1793491200000020,
  decode('${REL_OWNER_SIG_HEX}', 'hex'),
  decode('${H_PEND_REL}', 'hex'),
  decode('${H_REL_RB}', 'hex'),
  '[{"entry_id":"019a1101-0000-7000-8000-000000000403","account_code":"1101","side":"DEBIT","amount_minor":7000},{"entry_id":"019a1101-0000-7000-8000-000000000404","account_code":"4101","side":"CREDIT","amount_minor":7000}]'::jsonb,
  'seal-v1-active',
  decode('${SIG_REL_RB}', 'hex')
);
COMMIT;
SQL
)
[[ "$RES_REL_RB" == *"RELEASED"* ]] || { echo "GAGAL: rilis CLOCK_ROLLBACK_SUSPECTED gagal ($RES_REL_RB)" >&2; exit 1; }

HEAD_AFTER_REL=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c   "SELECT encode(device_head_hash, 'hex') FROM atago.tenant_devices WHERE tenant_id = '019a1101-0000-7000-8000-000000000001'::uuid AND device_id = '019a1101-0000-7000-8000-0000000000d1'::uuid;" | tail -n 1)
[[ "$HEAD_AFTER_REL" == "$QUAR_HEAD_OW" ]] || { echo "GAGAL: ADR-0111 A4.5, kepala perangkat ikut berubah saat rilis ($HEAD_AFTER_REL)" >&2; exit 1; }

RES_REL_REPLAY=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_admit;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102';
SELECT atago.release_quarantined_to_ledger(
  '019a1101-0000-7000-8000-000000000001',
  '019a1101-0000-7000-8000-0000000000ea',
  '019a1101-0000-7000-8000-000000000901',
  '019a1101-0000-7000-8000-0000000000a1',
  1793491200000020,
  decode('${REL_OWNER_SIG_HEX}', 'hex'),
  decode('${H_PEND_REL}', 'hex'),
  decode('${H_REL_RB}', 'hex'),
  '[{"entry_id":"019a1101-0000-7000-8000-000000000403","account_code":"1101","side":"DEBIT","amount_minor":7000},{"entry_id":"019a1101-0000-7000-8000-000000000404","account_code":"4101","side":"CREDIT","amount_minor":7000}]'::jsonb,
  'seal-v1-active',
  decode('${SIG_REL_RB}', 'hex')
);
COMMIT;
SQL
)
[[ "$RES_REL_REPLAY" == *"ALREADY_APPLIED"* ]] || { echo "GAGAL: replay rilis karantina tidak mengembalikan ALREADY_APPLIED ($RES_REL_REPLAY)" >&2; exit 1; }

run_expect_fail "anti-fork pada release_quarantined_to_ledger ditolak" "23505" "uq_append_only_ledger_tenant_prev_hash" \
  "BEGIN; SET LOCAL ROLE atago_admit; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102'; SELECT atago.release_quarantined_to_ledger('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000eb', '019a1101-0000-7000-8000-000000000902', '019a1101-0000-7000-8000-0000000000a1', 1793491200000021, decode('${REL_OWNER_SIG_HEX}', 'hex'), decode('${H_PEND_REL}', 'hex'), decode('${H_REL_OW}', 'hex'), '[{\"entry_id\":\"019a1101-0000-7000-8000-000000000405\",\"account_code\":\"1101\",\"side\":\"DEBIT\",\"amount_minor\":8000},{\"entry_id\":\"019a1101-0000-7000-8000-000000000406\",\"account_code\":\"4101\",\"side\":\"CREDIT\",\"amount_minor\":8000}]'::jsonb, 'seal-v1-active', decode('${SIG_REL_OW_FORK}', 'hex')); COMMIT;"

RES_REL_OW=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_admit;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102';
SELECT atago.release_quarantined_to_ledger(
  '019a1101-0000-7000-8000-000000000001',
  '019a1101-0000-7000-8000-0000000000eb',
  '019a1101-0000-7000-8000-000000000902',
  '019a1101-0000-7000-8000-0000000000a1',
  1793491200000021,
  decode('${REL_OWNER_SIG_HEX}', 'hex'),
  decode('${H_REL_RB}', 'hex'),
  decode('${H_REL_OW}', 'hex'),
  '[{"entry_id":"019a1101-0000-7000-8000-000000000405","account_code":"1101","side":"DEBIT","amount_minor":8000},{"entry_id":"019a1101-0000-7000-8000-000000000406","account_code":"4101","side":"CREDIT","amount_minor":8000}]'::jsonb,
  'seal-v1-active',
  decode('${SIG_REL_OW}', 'hex')
);
COMMIT;
SQL
)
[[ "$RES_REL_OW" == *"RELEASED"* ]] || { echo "GAGAL: rilis OFFLINE_WINDOW_EXCEEDED gagal ($RES_REL_OW)" >&2; exit 1; }

run_expect_fail "quarantine_resolutions menolak UPDATE (append-only)" "42501" "quarantine_resolutions is append-only" \
  "UPDATE atago.quarantine_resolutions SET resolution = 'RELEASED' WHERE tenant_id = '019a1101-0000-7000-8000-000000000001'::uuid;"

run_expect_fail "quarantine_resolutions menolak DELETE (append-only)" "42501" "quarantine_resolutions is append-only" \
  "DELETE FROM atago.quarantine_resolutions WHERE tenant_id = '019a1101-0000-7000-8000-000000000001'::uuid;"

REL_CROSS_ROWS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_owner_reader;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000201';
SELECT COUNT(*) FROM atago.quarantine_resolutions;
COMMIT;
SQL
)
[[ "$REL_CROSS_ROWS" == *"0"* ]] || { echo "GAGAL: kebocoran RLS lintas-tenant pada quarantine_resolutions ($REL_CROSS_ROWS)" >&2; exit 1; }

# Uji 9: Migrasi 0015 — inbox_rejections, record_inbox_reject, current_api_session, read_device_horizon, read_device_event_statuses (ADR-0112)
REJ_TABLE_RLS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = 'inbox_rejections';")
[[ "$REJ_TABLE_RLS" == "true|true" ]] || { echo "GAGAL: inbox_rejections tidak ENABLE+FORCE RLS ($REJ_TABLE_RLS)" >&2; exit 1; }

API_SESS_OWNER=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT r.rolname || '|' || r.rolsuper || '|' || r.rolbypassrls FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner WHERE p.proname = 'current_api_session' AND p.pronamespace = 'atago'::regnamespace;")
[[ "$API_SESS_OWNER" == "atago_rls_resolver|false|true" ]] || { echo "GAGAL: pemilik current_api_session tidak sesuai ($API_SESS_OWNER)" >&2; exit 1; }

for fn in record_inbox_reject read_device_horizon read_device_event_statuses; do
  FN_OWNER=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
    "SELECT r.rolname || '|' || r.rolsuper || '|' || r.rolbypassrls FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner WHERE p.proname = '${fn}' AND p.pronamespace = 'atago'::regnamespace;")
  [[ "$FN_OWNER" == "atago_migrator|false|false" ]] || { echo "GAGAL: pemilik ${fn} tidak sesuai ($FN_OWNER)" >&2; exit 1; }
done

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, lease_expires_at) VALUES
  ('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000d3', decode('${DEV_PUB}', 'hex'), 'ACTIVE', now() + interval '30 days');
INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES
  ('019a1101-0000-7000-8000-000000000105', '019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000d3', '019a1101-0000-7000-8000-0000000000a1', 'API', now() + interval '1 hour'),
  ('019a1101-0000-7000-8000-000000000203', '019a1101-0000-7000-8000-000000000002', '019a1101-0000-7000-8000-0000000000d2', '019a1101-0000-7000-8000-0000000000a2', 'API', now() + interval '1 hour');
SQL

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
BEGIN;
SET LOCAL ROLE atago_api_user;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000101';
INSERT INTO atago.sync_inbox (
  tenant_id, event_id, device_id, device_prev_hash, occurred_at_us,
  payload, sig_ed25519, sig_mldsa65, sig_actor_ed25519
) VALUES
(
  '019a1101-0000-7000-8000-000000000001',
  '019a1101-0000-7000-8000-0000000000f1',
  '019a1101-0000-7000-8000-0000000000d1',
  atago.zero_hash32(),
  1793491200000025,
  decode('${PAYLOAD_HEX}', 'hex'),
  decode('7f7e33fc95aca3c41b9cf38a455e8987ea82fb8163f7d14c6b00d7706fb085b3b177d80ff90ef538e744b40f782719ae7ce36126041430f120d3ff2681bc5801', 'hex'),
  decode(repeat('00', 3309), 'hex'),
  decode('a1133cd36f909130478ed195b7a43211534d46c93db06cfd01d04ec03cc694eac151fb8629d8f1ddeff6ff2360e6b12eb9f2476232b5199cb6f28ea9d8e7d206', 'hex')
),
(
  '019a1101-0000-7000-8000-000000000001',
  '019a1101-0000-7000-8000-0000000000f2',
  '019a1101-0000-7000-8000-0000000000d1',
  atago.zero_hash32(),
  1793491200000026,
  decode('${PAYLOAD_HEX}', 'hex'),
  decode('7f7e33fc95aca3c41b9cf38a455e8987ea82fb8163f7d14c6b00d7706fb085b3b177d80ff90ef538e744b40f782719ae7ce36126041430f120d3ff2681bc5801', 'hex'),
  decode(repeat('00', 3309), 'hex'),
  decode('a1133cd36f909130478ed195b7a43211534d46c93db06cfd01d04ec03cc694eac151fb8629d8f1ddeff6ff2360e6b12eb9f2476232b5199cb6f28ea9d8e7d206', 'hex')
);
COMMIT;
SQL

run_expect_fail "atago_api_user SELECT inbox_rejections ditolak" "42501" "permission denied for table inbox_rejections" \
  "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000101'; SELECT COUNT(*) FROM atago.inbox_rejections; COMMIT;"

run_expect_fail "atago_api_user SELECT tenant_devices ditolak" "42501" "permission denied for table tenant_devices" \
  "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000101'; SELECT COUNT(*) FROM atago.tenant_devices; COMMIT;"

run_expect_fail "atago_api_user memanggil record_inbox_reject ditolak" "42501" "permission denied for function record_inbox_reject" \
  "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000101'; SELECT atago.record_inbox_reject('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000f1', '019a1101-0000-7000-8000-0000000000d1', 'CLOCK_DRIFT', 'worker-uji9', 1793491200000030); COMMIT;"

run_expect_fail "atago_admit INSERT mentah ke inbox_rejections ditolak" "42501" "permission denied for table inbox_rejections" \
  "BEGIN; SET LOCAL ROLE atago_admit; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102'; INSERT INTO atago.inbox_rejections (tenant_id, event_id, device_id, reject_code) VALUES ('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000f1', '019a1101-0000-7000-8000-0000000000d1', 'CLOCK_DRIFT'); COMMIT;"

REJ_CROSS_OUT=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" 2>&1 <<SQL || true
BEGIN;
SET LOCAL ROLE atago_admit;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102';
SELECT atago.record_inbox_reject(
  '019a1101-0000-7000-8000-000000000002',
  '019a1101-0000-7000-8000-0000000000f1',
  '019a1101-0000-7000-8000-0000000000d2',
  'CLOCK_DRIFT',
  'worker-uji9',
  1793491200000030
);
ROLLBACK;
SQL
)
expect_output "record_inbox_reject lintas tenant ditolak gerbang sesi" \
  "tenant does not match the session" "$REJ_CROSS_OUT"

RES_MARK_REJ=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_admit;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102';
UPDATE atago.sync_inbox
SET claimed_at = now(), claimed_by = 'worker-uji9'
WHERE tenant_id = '019a1101-0000-7000-8000-000000000001'::uuid
  AND event_id = '019a1101-0000-7000-8000-0000000000f1'::uuid;
SELECT atago.record_inbox_reject(
  '019a1101-0000-7000-8000-000000000001',
  '019a1101-0000-7000-8000-0000000000f1',
  '019a1101-0000-7000-8000-0000000000d1',
  'CLOCK_DRIFT',
  'worker-uji9',
  1793491200000030
);
COMMIT;
SQL
)
[[ "$RES_MARK_REJ" == *"MARKED"* ]] || { echo "GAGAL: record_inbox_reject tidak mengembalikan MARKED ($RES_MARK_REJ)" >&2; exit 1; }

RES_MARK_REJ_DUP=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_admit;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102';
SELECT atago.record_inbox_reject(
  '019a1101-0000-7000-8000-000000000001',
  '019a1101-0000-7000-8000-0000000000f1',
  '019a1101-0000-7000-8000-0000000000d1',
  'CLOCK_DRIFT',
  'worker-uji9',
  1793491200000031
);
COMMIT;
SQL
)
[[ "$RES_MARK_REJ_DUP" == *"NOT_UPDATED"* ]] || { echo "GAGAL: replay record_inbox_reject tidak mengembalikan NOT_UPDATED ($RES_MARK_REJ_DUP)" >&2; exit 1; }

run_expect_fail "record_inbox_reject atas event yang sudah di ledger ditolak" "P0001" "cannot record reject for already admitted event" \
  "BEGIN; SET LOCAL ROLE atago_admit; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102'; UPDATE atago.sync_inbox SET processed_at = NULL, claimed_by = 'worker-uji9' WHERE tenant_id = '019a1101-0000-7000-8000-000000000001'::uuid AND event_id = '019a1101-0000-7000-8000-0000000000e1'::uuid; SELECT atago.record_inbox_reject('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000e1', '019a1101-0000-7000-8000-0000000000d1', 'MALFORMED', 'worker-uji9', 1793491200000032); COMMIT;"

run_expect_fail "inbox_rejections menolak UPDATE (append-only)" "42501" "inbox_rejections is append-only" \
  "UPDATE atago.inbox_rejections SET reject_code = 'MALFORMED' WHERE tenant_id = '019a1101-0000-7000-8000-000000000001'::uuid;"

run_expect_fail "inbox_rejections menolak DELETE (append-only)" "42501" "inbox_rejections is append-only" \
  "DELETE FROM atago.inbox_rejections WHERE tenant_id = '019a1101-0000-7000-8000-000000000001'::uuid;"

AUD_T1_ROWS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL | grep -E '^[0-9]+$' | tail -n 1
BEGIN;
SET LOCAL ROLE atago_auditor;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000104';
SELECT COUNT(*) FROM atago.inbox_rejections;
COMMIT;
SQL
)
[[ "$AUD_T1_ROWS" == "1" ]] || { echo "GAGAL: atago_auditor tenant 1 tidak melihat 1 baris inbox_rejections ($AUD_T1_ROWS)" >&2; exit 1; }

AUD_T2_ROWS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL | grep -E '^[0-9]+$' | tail -n 1
BEGIN;
SET LOCAL ROLE atago_auditor;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000201';
SELECT COUNT(*) FROM atago.inbox_rejections;
COMMIT;
SQL
)
[[ "$AUD_T2_ROWS" == "0" ]] || { echo "GAGAL: kebocoran RLS inbox_rejections ke tenant 2 ($AUD_T2_ROWS)" >&2; exit 1; }

run_expect_fail "atago_api_user ditolak memakai sesi OWNER pada read_device_horizon" "42501" "active API session does not match device" \
  "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000104'; SELECT * FROM atago.read_device_horizon('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000d1'); COMMIT;"

run_expect_fail "atago_api_user ditolak memakai sesi WORKER pada read_device_horizon" "42501" "active API session does not match device" \
  "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102'; SELECT * FROM atago.read_device_horizon('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000d1'); COMMIT;"

run_expect_fail "atago_api_user tenant 2 ditolak membaca horizon tenant 1" "P0001" "tenant does not match the session" \
  "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000203'; SELECT * FROM atago.read_device_horizon('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000d1'); COMMIT;"

run_expect_fail "atago_api_user perangkat lain di tenant sama ditolak read_device_horizon" "42501" "active API session does not match device" \
  "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000105'; SELECT * FROM atago.read_device_horizon('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000d1'); COMMIT;"

run_expect_fail "atago_api_user perangkat lain di tenant sama ditolak read_device_event_statuses" "42501" "active API session does not match device" \
  "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000105'; SELECT * FROM atago.read_device_event_statuses('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000d1', ARRAY['019a1101-0000-7000-8000-0000000000f1'::uuid]); COMMIT;"

HORIZON_ROW=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL | grep -E '^[0-9a-f]{64}\|[0-9]+$' | tail -n 1
BEGIN;
SET LOCAL ROLE atago_api_user;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000101';
SELECT encode(device_head_hash, 'hex') || '|' || COALESCE(last_accepted_occurred_at::text, '')
FROM atago.read_device_horizon('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000d1');
COMMIT;
SQL
)
[[ "$HORIZON_ROW" == "${QUAR_HEAD_OW}|1793491200000010" ]] || { echo "GAGAL: read_device_horizon tidak sesuai ($HORIZON_ROW)" >&2; exit 1; }

STATUS_ROWS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL | grep -E '^019a1101-'
BEGIN;
SET LOCAL ROLE atago_api_user;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000101';
SELECT event_id::text || '|' || status || '|' || COALESCE(reject_code, '')
FROM atago.read_device_event_statuses(
  '019a1101-0000-7000-8000-000000000001',
  '019a1101-0000-7000-8000-0000000000d1',
  ARRAY[
    '019a1101-0000-7000-8000-0000000000e1'::uuid,
    '019a1101-0000-7000-8000-0000000000f1'::uuid,
    '019a1101-0000-7000-8000-0000000000f2'::uuid,
    '019a1101-0000-7000-8000-0000000000f4'::uuid
  ]
)
ORDER BY event_id;
COMMIT;
SQL
)
EXPECTED_STATUSES=$'019a1101-0000-7000-8000-0000000000e1|ACKED|\n019a1101-0000-7000-8000-0000000000f1|REJECTED|CLOCK_DRIFT\n019a1101-0000-7000-8000-0000000000f2|PENDING|\n019a1101-0000-7000-8000-0000000000f4|MISSING|'
[[ "$STATUS_ROWS" == "$EXPECTED_STATUSES" ]] || { echo "GAGAL: read_device_event_statuses tidak sesuai:
$STATUS_ROWS" >&2; exit 1; }

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
INSERT INTO atago.sync_inbox (
  tenant_id, event_id, device_id, device_prev_hash, occurred_at_us,
  payload, sig_ed25519, sig_mldsa65, sig_actor_ed25519, processed_at
) VALUES (
  '019a1101-0000-7000-8000-000000000001',
  '019a1101-0000-7000-8000-0000000000f3',
  '019a1101-0000-7000-8000-0000000000d1',
  atago.zero_hash32(),
  1793491200000027,
  decode('${PAYLOAD_HEX}', 'hex'),
  decode('7f7e33fc95aca3c41b9cf38a455e8987ea82fb8163f7d14c6b00d7706fb085b3b177d80ff90ef538e744b40f782719ae7ce36126041430f120d3ff2681bc5801', 'hex'),
  decode(repeat('00', 3309), 'hex'),
  decode('a1133cd36f909130478ed195b7a43211534d46c93db06cfd01d04ec03cc694eac151fb8629d8f1ddeff6ff2360e6b12eb9f2476232b5199cb6f28ea9d8e7d206', 'hex'),
  now()
);
SQL

run_expect_fail "fail-closed jika processed_at terisi tanpa hasil terminal" "P0001" "processed inbox row missing terminal outcome" \
  "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000101'; SELECT * FROM atago.read_device_event_statuses('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000d1', ARRAY['019a1101-0000-7000-8000-0000000000f3'::uuid]); COMMIT;"

# Uji 7 (ADR-0114 0016): ENTRY_ID_COLLISION & NO_JOURNAL_ROWS diterima quarantined_deltas dan ditolak release_quarantined_to_ledger
SIG_Q_COLL=$(python3 -c '
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"))
msg = b"ATAGO_ADMIT_SEAL_V1:QUARANTINE:" + bytes.fromhex("019a1101000070008000000000000001019a11010000700080000000000000d1019a11010000700080000000000000e4") + b"\x00"*64
print(sk.sign(msg).hex())
')
SIG_Q_EMPTY=$(python3 -c '
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"))
msg = b"ATAGO_ADMIT_SEAL_V1:QUARANTINE:" + bytes.fromhex("019a1101000070008000000000000001019a11010000700080000000000000d1019a11010000700080000000000000e5") + b"\x00"*64
print(sk.sign(msg).hex())
')
RES_Q114=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL | grep -E '^QUARANTINED$'
BEGIN;
SET LOCAL ROLE atago_admit;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102';
SELECT atago.apply_admitted('019a1101-0000-7000-8000-000000000001','019a1101-0000-7000-8000-0000000000d1','019a1101-0000-7000-8000-0000000000e4','QUARANTINE',atago.zero_hash32(),atago.zero_hash32(),decode('${DEV_HEAD_2}','hex'),1793491200000003,decode('a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101','hex'),NULL,'ENTRY_ID_COLLISION',NULL,'seal-v1-active',decode('${SIG_Q_COLL}','hex'));
SELECT atago.apply_admitted('019a1101-0000-7000-8000-000000000001','019a1101-0000-7000-8000-0000000000d1','019a1101-0000-7000-8000-0000000000e5','QUARANTINE',atago.zero_hash32(),atago.zero_hash32(),decode('${DEV_HEAD_2}','hex'),1793491200000004,decode('a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101','hex'),NULL,'NO_JOURNAL_ROWS',NULL,'seal-v1-active',decode('${SIG_Q_EMPTY}','hex'));
COMMIT;
SQL
)
[[ "$(printf '%s\n' "$RES_Q114" | wc -l)" == "2" ]] || { echo "GAGAL: karantina ADR-0114 gagal ($RES_Q114)" >&2; exit 1; }

run_expect_fail "release_quarantined_to_ledger menolak ENTRY_ID_COLLISION" "P0001" "quarantine reason ENTRY_ID_COLLISION cannot be released" \
  "BEGIN; SET LOCAL ROLE atago_admit; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102'; SELECT atago.release_quarantined_to_ledger('019a1101-0000-7000-8000-000000000001','019a1101-0000-7000-8000-0000000000e4','019a1101-0000-7000-8000-000000000901','019a1101-0000-7000-8000-0000000000a1',1793491200000050,decode(repeat('11',64),'hex'),decode('${H2}','hex'),decode('${H2}','hex'),'[]'::jsonb,'seal-v1-active',decode(repeat('11',64),'hex')); COMMIT;"

run_expect_fail "release_quarantined_to_ledger menolak NO_JOURNAL_ROWS" "P0001" "quarantine reason NO_JOURNAL_ROWS cannot be released" \
  "BEGIN; SET LOCAL ROLE atago_admit; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102'; SELECT atago.release_quarantined_to_ledger('019a1101-0000-7000-8000-000000000001','019a1101-0000-7000-8000-0000000000e5','019a1101-0000-7000-8000-000000000902','019a1101-0000-7000-8000-0000000000a1',1793491200000051,decode(repeat('11',64),'hex'),decode('${H2}','hex'),decode('${H2}','hex'),'[]'::jsonb,'seal-v1-active',decode(repeat('11',64),'hex')); COMMIT;"

# Uji 8 (ADR-0117 0017): capability_cert_revocations (RLS, append-only, FK komposit, hak role)
REV_RLS_TABLE=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = 'capability_cert_revocations';")
[[ "$REV_RLS_TABLE" == "true|true" ]] || { echo "GAGAL: capability_cert_revocations tidak ENABLE+FORCE RLS ($REV_RLS_TABLE)" >&2; exit 1; }

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519)
VALUES
  ('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-000000000c01', '019a1101-0000-7000-8000-0000000000a1', decode('a1', 'hex'), decode(repeat('11', 64), 'hex')),
  ('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-000000000c02', '019a1101-0000-7000-8000-0000000000a1', decode('a1', 'hex'), decode(repeat('22', 64), 'hex')),
  ('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-000000000c03', '019a1101-0000-7000-8000-0000000000a1', decode('a1', 'hex'), decode(repeat('33', 64), 'hex'));
INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) VALUES
  ('019a1101-0000-7000-8000-000000000002', '019a1101-0000-7000-8000-0000000000a2', decode(repeat('44', 32), 'hex'), 'ACTIVE')
ON CONFLICT DO NOTHING;
INSERT INTO atago.capability_cert_revocations (tenant_id, cert_id, revoked_by_actor_id)
VALUES
  ('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-000000000c01', '019a1101-0000-7000-8000-0000000000a1'),
  ('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-000000000c02', NULL);
SQL

REV_ADMIT_T1=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL | grep -E "^[0-9]+$" | tail -n 1
BEGIN;
SET LOCAL ROLE atago_admit;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102';
SELECT COUNT(*) FROM atago.capability_cert_revocations;
COMMIT;
SQL
)
[[ "$REV_ADMIT_T1" == "2" ]] || { echo "GAGAL: atago_admit gagal membaca capability_cert_revocations tenant 1 ($REV_ADMIT_T1)" >&2; exit 1; }

REV_ADMIT_T2=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL | grep -E "^[0-9]+$" | tail -n 1
BEGIN;
SET LOCAL ROLE atago_admit;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000201';
SELECT COUNT(*) FROM atago.capability_cert_revocations;
COMMIT;
SQL
)
[[ "$REV_ADMIT_T2" == "0" ]] || { echo "GAGAL: kebocoran RLS capability_cert_revocations ke tenant 2 ($REV_ADMIT_T2)" >&2; exit 1; }

REV_AUDITOR_T1=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL | grep -E "^[0-9]+$" | tail -n 1
BEGIN;
SET LOCAL ROLE atago_auditor;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000103';
SELECT COUNT(*) FROM atago.capability_cert_revocations;
COMMIT;
SQL
)
[[ "$REV_AUDITOR_T1" == "2" ]] || { echo "GAGAL: atago_auditor gagal membaca capability_cert_revocations ($REV_AUDITOR_T1)" >&2; exit 1; }

run_expect_fail "capability_cert_revocations menolak UPDATE (append-only)" "42501" "capability_cert_revocations is append-only" \
  "UPDATE atago.capability_cert_revocations SET revoked_by_actor_id = NULL WHERE cert_id = '019a1101-0000-7000-8000-000000000c01';"

run_expect_fail "capability_cert_revocations menolak DELETE (append-only)" "42501" "capability_cert_revocations is append-only" \
  "DELETE FROM atago.capability_cert_revocations WHERE cert_id = '019a1101-0000-7000-8000-000000000c01';"

run_expect_fail "capability_cert_revocations menolak FK revoked_by_actor_id lintas tenant" "23503" "capability_cert_revocations_tenant_id_revoked_by_actor_id_fkey" \
  "INSERT INTO atago.capability_cert_revocations (tenant_id, cert_id, revoked_by_actor_id) VALUES ('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-000000000c03', '019a1101-0000-7000-8000-0000000000a2');"

run_expect_fail "atago_api_user ditolak SELECT capability_cert_revocations" "42501" "permission denied for table capability_cert_revocations" \
  "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000101'; SELECT COUNT(*) FROM atago.capability_cert_revocations; COMMIT;"

run_expect_fail "atago_admit ditolak INSERT capability_cert_revocations" "42501" "permission denied for table capability_cert_revocations" \
  "BEGIN; SET LOCAL ROLE atago_admit; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102'; INSERT INTO atago.capability_cert_revocations (tenant_id, cert_id) VALUES ('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-000000000c01'); COMMIT;"

# Uji 9 (ADR-0118 0018): PENDING_CAPACITY_EXCEEDED dan expire_stale_devices_beyond_horizon (90 hari)
EXP_FN_OWNER=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT r.rolname || '|' || r.rolsuper || '|' || r.rolbypassrls FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner WHERE p.proname = 'expire_stale_devices_beyond_horizon' AND p.pronamespace = 'atago'::regnamespace;")
[[ "$EXP_FN_OWNER" == "atago_migrator|false|false" ]] || { echo "GAGAL: pemilik expire_stale_devices_beyond_horizon tidak sesuai ($EXP_FN_OWNER)" >&2; exit 1; }

run_expect_fail "atago_api_user ditolak memanggil expire_stale_devices_beyond_horizon" "42501" "permission denied for function expire_stale_devices_beyond_horizon" \
  "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000101'; SELECT atago.expire_stale_devices_beyond_horizon('019a1101-0000-7000-8000-000000000001', 1793491200000000); COMMIT;"

run_expect_fail "expire_stale_devices_beyond_horizon lintas tenant ditolak gerbang sesi" "P0001" "tenant does not match the session" \
  "BEGIN; SET LOCAL ROLE atago_admit; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102'; SELECT atago.expire_stale_devices_beyond_horizon('019a1101-0000-7000-8000-000000000002', 1793491200000000); COMMIT;"

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, lease_expires_at) VALUES
  ('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000d4', decode('${DEV_PUB}', 'hex'), 'STALE', to_timestamp(1793491200) - interval '89 days'),
  ('019a1101-0000-7000-8000-000000000001', '019a1101-0000-7000-8000-0000000000d5', decode('${DEV_PUB}', 'hex'), 'STALE', to_timestamp(1793491200) - interval '90 days');
SQL

EXP_COUNT=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL | grep -E '^[0-9]+$' | tail -n 1
BEGIN;
SET LOCAL ROLE atago_admit;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102';
SELECT atago.expire_stale_devices_beyond_horizon('019a1101-0000-7000-8000-000000000001', 1793491200000000);
COMMIT;
SQL
)
[[ "$EXP_COUNT" == "1" ]] || { echo "GAGAL: expire_stale_devices_beyond_horizon harus mempromosikan tepat 1 perangkat ($EXP_COUNT)" >&2; exit 1; }

STALE_STATUSES=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT device_id::text || '|' || status FROM atago.tenant_devices WHERE tenant_id = '019a1101-0000-7000-8000-000000000001'::uuid AND device_id IN ('019a1101-0000-7000-8000-0000000000d4'::uuid, '019a1101-0000-7000-8000-0000000000d5'::uuid) ORDER BY device_id;")
EXPECTED_STALE=$'019a1101-0000-7000-8000-0000000000d4|STALE\n019a1101-0000-7000-8000-0000000000d5|REVOKED'
[[ "$STALE_STATUSES" == "$EXPECTED_STALE" ]] || { echo "GAGAL: status horizon STALE tidak sesuai: $STALE_STATUSES" >&2; exit 1; }

SIG_Q_CAP=$(python3 -c '
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"))
msg = b"ATAGO_ADMIT_SEAL_V1:QUARANTINE:" + bytes.fromhex("019a1101000070008000000000000001019a11010000700080000000000000d1019a11010000700080000000000000ec") + b"\x00"*64
print(sk.sign(msg).hex())
')
RES_Q_CAP=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL | grep -E '^QUARANTINED$'
BEGIN;
SET LOCAL ROLE atago_admit;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102';
SELECT atago.apply_admitted('019a1101-0000-7000-8000-000000000001','019a1101-0000-7000-8000-0000000000d1','019a1101-0000-7000-8000-0000000000ec','QUARANTINE',atago.zero_hash32(),atago.zero_hash32(),decode('${DEV_HEAD_2}','hex'),1793491200000005,decode('${PAYLOAD_HEX}','hex'),NULL,'PENDING_CAPACITY_EXCEEDED',NULL,'seal-v1-active',decode('${SIG_Q_CAP}','hex'));
COMMIT;
SQL
)
[[ "$RES_Q_CAP" == "QUARANTINED" ]] || { echo "GAGAL: karantina PENDING_CAPACITY_EXCEEDED gagal ($RES_Q_CAP)" >&2; exit 1; }

run_expect_fail "release_quarantined_to_ledger menolak PENDING_CAPACITY_EXCEEDED" "P0001" "quarantine reason PENDING_CAPACITY_EXCEEDED cannot be released" \
  "BEGIN; SET LOCAL ROLE atago_admit; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000102'; SELECT atago.release_quarantined_to_ledger('019a1101-0000-7000-8000-000000000001','019a1101-0000-7000-8000-0000000000ec','019a1101-0000-7000-8000-000000000903','019a1101-0000-7000-8000-0000000000a1',1793491200000052,decode(repeat('11',64),'hex'),decode('${H2}','hex'),decode('${H2}','hex'),'[]'::jsonb,'seal-v1-active',decode(repeat('11',64),'hex')); COMMIT;"

# Uji 10 (Fase 10A / ADR-0135, migrasi 0028): RLS/RBAC checkpoint V2, isolasi HPP, & antrean dismiss DUPLICATE_REVERSAL
for tbl in projection_epoch_checkpoint_catalog projection_epoch_checkpoint_costs projection_epoch_checkpoint_journals lane_b_quarantine_dismiss_requests lane_b_quarantine_dismiss_items; do
  TBL_RLS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
    "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = '${tbl}';")
  [[ "$TBL_RLS" == "true|true" ]] || { echo "GAGAL: ${tbl} tidak ENABLE+FORCE RLS ($TBL_RLS)" >&2; exit 1; }
done

for role in atago_cashier_reader atago_api_user; do
  run_expect_fail "${role} ditolak SELECT projection_epoch_checkpoint_costs" "42501" "permission denied for table projection_epoch_checkpoint_costs" \
    "BEGIN; SET LOCAL ROLE ${role}; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000103'; SELECT COUNT(*) FROM atago.projection_epoch_checkpoint_costs; COMMIT;"
  run_expect_fail "${role} ditolak SELECT lane_b_quarantine_dismiss_requests" "42501" "permission denied for table lane_b_quarantine_dismiss_requests" \
    "SET ROLE ${role}; SELECT COUNT(*) FROM atago.lane_b_quarantine_dismiss_requests;"
  run_expect_fail "${role} ditolak SELECT lane_b_quarantine_dismiss_items" "42501" "permission denied for table lane_b_quarantine_dismiss_items" \
    "SET ROLE ${role}; SELECT COUNT(*) FROM atago.lane_b_quarantine_dismiss_items;"
done

run_expect_fail "atago_cashier_reader ditolak DELETE projection_epoch_checkpoint_catalog" "42501" "permission denied for table projection_epoch_checkpoint_catalog" \
  "SET ROLE atago_cashier_reader; DELETE FROM atago.projection_epoch_checkpoint_catalog;"

run_expect_fail "atago_admit ditolak DELETE lane_b_quarantine_dismiss_requests" "42501" "permission denied for table lane_b_quarantine_dismiss_requests" \
  "SET ROLE atago_admit; DELETE FROM atago.lane_b_quarantine_dismiss_requests;"

for role in atago_api_user atago_auth_user atago_cashier_reader; do
  run_expect_fail "${role} ditolak dismiss_quarantined_delta" "42501" "permission denied for function dismiss_quarantined_delta" \
    "BEGIN; SET LOCAL ROLE ${role}; SELECT atago.dismiss_quarantined_delta('019a1101-0000-7000-8000-000000000001'::uuid, '019a1101-0000-7000-8000-0000000000e8'::uuid, '019a1101-0000-7000-8000-000000000910'::uuid, '019a1101-0000-7000-8000-0000000000a1'::uuid, 1793491200000060::bigint, 'uji', decode(repeat('11', 64), 'hex')); COMMIT;"
  run_expect_fail "${role} ditolak worker_claim_quarantine_dismisses" "42501" "permission denied for function worker_claim_quarantine_dismisses" \
    "BEGIN; SET LOCAL ROLE ${role}; SELECT * FROM atago.worker_claim_quarantine_dismisses('019a1101-0000-7000-8000-000000000001'::uuid, 'w1', 10, 60); COMMIT;"
  run_expect_fail "${role} ditolak worker_record_quarantine_dismiss_outcome" "42501" "permission denied for function worker_record_quarantine_dismiss_outcome" \
    "BEGIN; SET LOCAL ROLE ${role}; SELECT atago.worker_record_quarantine_dismiss_outcome('019a1101-0000-7000-8000-000000000001'::uuid, '019a1101-0000-7000-8000-000000000910'::uuid, 'w1', NULL, '[]'::jsonb); COMMIT;"
done

for role in atago_api_user atago_admit atago_cashier_reader; do
  run_expect_fail "${role} ditolak lane_b_enqueue_quarantine_dismiss" "42501" "permission denied for function lane_b_enqueue_quarantine_dismiss" \
    "BEGIN; SET LOCAL ROLE ${role}; SELECT * FROM atago.lane_b_enqueue_quarantine_dismiss('019a1101-0000-7000-8000-000000000001'::uuid, '019a1101-0000-7000-8000-000000000910'::uuid, '019a1101-0000-7000-8000-0000000000a1'::uuid, 1793491200000060::bigint, 'uji', ARRAY['019a1101-0000-7000-8000-0000000000e8'::uuid], decode(repeat('11', 64), 'hex')); COMMIT;"
done

PROJ_PRIVS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT has_table_privilege('atago_projector', 'atago.projection_epoch_checkpoint_catalog', 'SELECT')::text || '|' ||
          has_table_privilege('atago_projector', 'atago.projection_epoch_checkpoint_catalog', 'INSERT')::text || '|' ||
          has_table_privilege('atago_projector', 'atago.projection_epoch_checkpoint_catalog', 'UPDATE')::text || '|' ||
          has_table_privilege('atago_projector', 'atago.projection_epoch_checkpoint_costs', 'INSERT')::text || '|' ||
          has_table_privilege('atago_projector', 'atago.projection_epoch_checkpoint_costs', 'DELETE')::text || '|' ||
          has_table_privilege('atago_projector', 'atago.projection_epoch_checkpoint_journals', 'INSERT')::text || '|' ||
          has_table_privilege('atago_projector', 'atago.append_only_ledger', 'INSERT')::text;")
[[ "$PROJ_PRIVS" == "true|true|false|true|false|true|false" ]] || { echo "GAGAL: hak tabel atago_projector pada 0028 tidak sesuai ($PROJ_PRIVS)" >&2; exit 1; }

for fn in dismiss_quarantined_delta lane_b_enqueue_quarantine_dismiss worker_claim_quarantine_dismisses worker_record_quarantine_dismiss_outcome; do
  FN_OWN=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
    "SELECT r.rolname || '|' || r.rolsuper || '|' || r.rolbypassrls FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner WHERE p.proname = '${fn}' AND p.pronamespace = 'atago'::regnamespace;")
  [[ "$FN_OWN" == "atago_migrator|false|false" ]] || { echo "GAGAL: pemilik ${fn} tidak sesuai ($FN_OWN)" >&2; exit 1; }
done

DISMISS_TRG_OWN=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT r.rolname || '|' || r.rolsuper || '|' || r.rolbypassrls FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner WHERE p.proname = 'forbid_lane_b_dismiss_expired_quarantine' AND p.pronamespace = 'atago'::regnamespace;")
[[ "$DISMISS_TRG_OWN" == "atago_rls_resolver|false|true" ]] || { echo "GAGAL: pemilik forbid_lane_b_dismiss_expired_quarantine tidak sesuai ($DISMISS_TRG_OWN)" >&2; exit 1; }

# --- Fase 12B-1A slice D1 (migrasi 0030, errata E-040..E-054) ---
D1_T1='019a1101-0000-7000-8000-000000000001'
D1_T2='019a1101-0000-7000-8000-000000000002'
D1_ZERO='00000000-0000-0000-0000-000000000000'
D1_WIN="decode(repeat('01',16),'hex'), decode(repeat('02',16),'hex')"
D1_PARENTS="locations catalog_uoms price_books promos"
D1_CHILDREN="catalog_uom_options catalog_uom_price_tiers price_book_entries promo_targets"

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
INSERT INTO atago.locations (tenant_id, location_id, location_code, location_name, location_type, is_active, default_tax_mode, default_tax_bps, win_occurred_at_us, win_actor_id, win_event_id) VALUES
  ('${D1_T1}', '019a1101-0000-7000-8000-000000000601', 'LOC-T1', 'Toko Satu', 'STORE', true, 'NONE', 0, 1, ${D1_WIN}),
  ('${D1_T2}', '019a1101-0000-7000-8000-000000000602', 'LOC-T2', 'Toko Dua', 'STORE', true, 'NONE', 0, 1, ${D1_WIN});
INSERT INTO atago.catalog_uoms (tenant_id, item_id, location_id, base_uom_code, allow_open_price, min_unit_price_minor, track_inventory, is_consignment, require_serial, tax_mode, tax_bps, win_occurred_at_us, win_actor_id, win_event_id) VALUES
  ('${D1_T1}', '019a1101-0000-7000-8000-000000000501', '${D1_ZERO}', 'PCS', false, 0, true, false, false, 'NONE', 0, 1, ${D1_WIN});
INSERT INTO atago.catalog_uom_options (tenant_id, item_id, location_id, uom_code, barcode, base_units_per_unit_scaled, is_fractional, min_step_scaled, unit_price_minor, auto_unpack) VALUES
  ('${D1_T1}', '019a1101-0000-7000-8000-000000000501', '${D1_ZERO}', 'PCS', '111', 10000, false, 10000, 15000, false);
INSERT INTO atago.catalog_uom_price_tiers (tenant_id, item_id, location_id, uom_code, customer_tier_code, min_qty_scaled, unit_price_minor) VALUES
  ('${D1_T1}', '019a1101-0000-7000-8000-000000000501', '${D1_ZERO}', 'PCS', 'GROSIR', 100000, 14000);
INSERT INTO atago.price_books (tenant_id, price_book_id, price_book_code, location_id, customer_id, is_active, win_occurred_at_us, win_actor_id, win_event_id) VALUES
  ('${D1_T1}', '019a1101-0000-7000-8000-000000000611', 'WALK_IN', '${D1_ZERO}', NULL, true, 1, ${D1_WIN});
INSERT INTO atago.price_book_entries (tenant_id, price_book_id, item_id, uom_code, unit_price_minor) VALUES
  ('${D1_T1}', '019a1101-0000-7000-8000-000000000611', '019a1101-0000-7000-8000-000000000501', 'PCS', 15000);
INSERT INTO atago.promos (tenant_id, promo_id, promo_code, location_id, start_at_utc, end_at_utc, discount_type, discount_value, stackable, is_active, win_occurred_at_us, win_actor_id, win_event_id) VALUES
  ('${D1_T1}', '019a1101-0000-7000-8000-000000000621', 'PROMO1', '${D1_ZERO}', 1000, 2000, 'PERCENT_BPS', 1000, false, true, 1, ${D1_WIN});
INSERT INTO atago.promo_targets (tenant_id, promo_id, item_id, uom_code, min_qty_scaled) VALUES
  ('${D1_T1}', '019a1101-0000-7000-8000-000000000621', '019a1101-0000-7000-8000-000000000501', 'PCS', 0);
SQL

d1_priv() {
  sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT has_table_privilege('$1', 'atago.$2', '$3')::text;"
}
d1_expect_priv() {
  local role=$1 tbl=$2 priv=$3 want=$4 got
  got=$(d1_priv "$role" "$tbl" "$priv")
  [[ "$got" == "$want" ]] || { echo "GAGAL: hak ${priv} ${role} pada ${tbl} seharusnya ${want} tetapi ${got}" >&2; exit 1; }
}

for t in $D1_PARENTS; do
  for p in SELECT INSERT UPDATE; do d1_expect_priv atago_projector "$t" "$p" true; done
  d1_expect_priv atago_projector "$t" DELETE false
done
for t in $D1_CHILDREN; do
  for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv atago_projector "$t" "$p" true; done
done
for t in $D1_PARENTS $D1_CHILDREN; do
  for role in atago_owner_reader atago_auditor; do
    d1_expect_priv "$role" "$t" SELECT true
    for p in INSERT UPDATE DELETE; do d1_expect_priv "$role" "$t" "$p" false; done
  done
  for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv atago_cashier_reader "$t" "$p" false; done
  run_expect_fail "sesi kasir membaca ${t} ditolak" "42501" "permission denied for table ${t}" \
    "BEGIN; SET LOCAL ROLE atago_cashier_reader; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000103'; SELECT COUNT(*) FROM atago.${t}; COMMIT;"
done
for t in projected_events append_only_ledger ledger_entries; do
  d1_expect_priv atago_projector "$t" DELETE false
done

D1_VIEW_T2=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_owner_reader;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000201';
SELECT string_agg(location_code, ',' ORDER BY location_code) FROM atago.locations;
COMMIT;
SQL
)
[[ "$D1_VIEW_T2" == *LOC-T2* && "$D1_VIEW_T2" != *LOC-T1* ]] || { echo "GAGAL: isolasi locations toko 2 salah ($D1_VIEW_T2)" >&2; exit 1; }

D1_VIEW_T1=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_owner_reader;
SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000104';
SELECT string_agg(location_code, ',' ORDER BY location_code) FROM atago.locations;
COMMIT;
SQL
)
[[ "$D1_VIEW_T1" == *LOC-T1* && "$D1_VIEW_T1" != *LOC-T2* ]] || { echo "GAGAL: isolasi locations toko 1 salah ($D1_VIEW_T1)" >&2; exit 1; }

d1_uom_sql() {
  echo "INSERT INTO atago.catalog_uoms (tenant_id, item_id, location_id, base_uom_code, allow_open_price, min_unit_price_minor, track_inventory, is_consignment, require_serial, tax_mode, tax_bps, container_is_returnable, container_deposit_minor, win_occurred_at_us, win_actor_id, win_event_id) VALUES ('${D1_T1}', '$1', '${D1_ZERO}', 'PCS', $2, $3, $4, $5, false, 'NONE', 0, $6, $7, 1, ${D1_WIN});"
}
d1_promo_sql() {
  echo "INSERT INTO atago.promos (tenant_id, promo_id, promo_code, location_id, start_at_utc, end_at_utc, discount_type, discount_value, stackable, is_active, win_occurred_at_us, win_actor_id, win_event_id) VALUES ('${D1_T1}', '$1', 'P', '${D1_ZERO}', $2, $3, '$4', $5, false, true, 1, ${D1_WIN});"
}
d1_book_sql() {
  echo "INSERT INTO atago.price_books (tenant_id, price_book_id, price_book_code, location_id, customer_id, is_active, win_occurred_at_us, win_actor_id, win_event_id) VALUES ('${D1_T1}', '$1', '$2', '${D1_ZERO}', $3, true, 1, ${D1_WIN});"
}

run_expect_fail "promo dengan akhir sama dengan awal ditolak" "23514" "chk_promos_schedule_order" \
  "$(d1_promo_sql 019a1101-0000-7000-8000-000000000631 2000 2000 FIXED_MINOR 100)"
run_expect_fail "promo persen di atas 100 persen ditolak" "23514" "chk_promos_percent_within_hundred" \
  "$(d1_promo_sql 019a1101-0000-7000-8000-000000000632 1000 2000 PERCENT_BPS 10001)"
run_expect_fail "promo dengan nilai diskon 0 ditolak" "23514" "promos_discount_value_check" \
  "$(d1_promo_sql 019a1101-0000-7000-8000-000000000633 1000 2000 FIXED_MINOR 0)"
run_expect_fail "daftar harga CONTRACT tanpa pelanggan ditolak" "23514" "chk_price_books_customer_iff_contract" \
  "$(d1_book_sql 019a1101-0000-7000-8000-000000000641 CONTRACT NULL)"
run_expect_fail "daftar harga non-CONTRACT dengan pelanggan ditolak" "23514" "chk_price_books_customer_iff_contract" \
  "$(d1_book_sql 019a1101-0000-7000-8000-000000000642 WALK_IN "'019a1101-0000-7000-8000-000000000701'")"
run_expect_fail "konsinyasi tanpa lacak stok ditolak" "23514" "chk_catalog_uoms_consignment_tracks_stock" \
  "$(d1_uom_sql 019a1101-0000-7000-8000-000000000502 false 0 false true false 0)"
run_expect_fail "harga terkunci dengan batas bawah ditolak" "23514" "chk_catalog_uoms_locked_price_has_no_floor" \
  "$(d1_uom_sql 019a1101-0000-7000-8000-000000000503 false 500 true false false 0)"
run_expect_fail "wadah tak dikembalikan dengan deposit ditolak" "23514" "chk_catalog_uoms_unreturnable_has_no_deposit" \
  "$(d1_uom_sql 019a1101-0000-7000-8000-000000000504 false 0 true false false 100)"
run_expect_fail "atribut varian bukan objek ditolak" "23514" "catalog_uoms_variant_attributes_check" \
  "INSERT INTO atago.catalog_uoms (tenant_id, item_id, location_id, base_uom_code, variant_attributes, allow_open_price, min_unit_price_minor, track_inventory, is_consignment, require_serial, tax_mode, tax_bps, win_occurred_at_us, win_actor_id, win_event_id) VALUES ('${D1_T1}', '019a1101-0000-7000-8000-000000000505', '${D1_ZERO}', 'PCS', '[]'::jsonb, false, 0, true, false, false, 'NONE', 0, 1, ${D1_WIN});"
run_expect_fail "tier grosir dengan kuantitas minimal 0 ditolak" "23514" "catalog_uom_price_tiers_min_qty_scaled_check" \
  "INSERT INTO atago.catalog_uom_price_tiers (tenant_id, item_id, location_id, uom_code, customer_tier_code, min_qty_scaled, unit_price_minor) VALUES ('${D1_T1}', '019a1101-0000-7000-8000-000000000501', '${D1_ZERO}', 'PCS', 'ZERO', 0, 100);"
run_expect_fail "baris daftar harga tanpa induk ditolak" "23503" "violates foreign key constraint" \
  "INSERT INTO atago.price_book_entries (tenant_id, price_book_id, item_id, uom_code, unit_price_minor) VALUES ('${D1_T1}', '019a1101-0000-7000-8000-000000000699', '019a1101-0000-7000-8000-000000000501', 'PCS', 100);"
run_expect_fail "jenis lokasi tidak dikenal ditolak" "23514" "locations_location_type_check" \
  "INSERT INTO atago.locations (tenant_id, location_id, location_code, location_name, location_type, is_active, default_tax_mode, default_tax_bps, win_occurred_at_us, win_actor_id, win_event_id) VALUES ('${D1_T1}', '019a1101-0000-7000-8000-000000000603', 'LOC-X', 'Kios', 'KIOSK', true, 'NONE', 0, 1, ${D1_WIN});"
# --- akhir blok D1 ---


# --- Fase 12B-1A slice D2 (migrasi 0031, saldo stok per cabang) ---
D2_LOC1='019a1101-0000-7000-8000-000000000601'
D2_LOC2='019a1101-0000-7000-8000-000000000602'
D2_ITEM='019a1101-0000-7000-8000-000000000501'

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
INSERT INTO atago.stock_balances (tenant_id, location_id, item_id, batch_code, expiry_date, qty) VALUES
  ('${D1_T1}', '${D2_LOC1}', '${D2_ITEM}', 'B1', '2027-01-31', 5.0000),
  ('${D1_T2}', '${D2_LOC2}', '${D2_ITEM}', '', 'infinity', -1.5000);
SQL

D2_FLAGS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT string_agg(oversell_flag::text, ',' ORDER BY qty) FROM atago.stock_balances;")
[[ "$D2_FLAGS" == "true,false" ]] || { echo "GAGAL: oversell_flag otomatis salah ($D2_FLAGS)" >&2; exit 1; }

for p in SELECT INSERT UPDATE; do d1_expect_priv atago_projector stock_balances "$p" true; done
d1_expect_priv atago_projector stock_balances DELETE false
for role in atago_owner_reader atago_auditor; do
  d1_expect_priv "$role" stock_balances SELECT true
  for p in INSERT UPDATE DELETE; do d1_expect_priv "$role" stock_balances "$p" false; done
done
for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv atago_cashier_reader stock_balances "$p" false; done
run_expect_fail "sesi kasir membaca stock_balances ditolak" "42501" "permission denied for table stock_balances" \
  "BEGIN; SET LOCAL ROLE atago_cashier_reader; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000103'; SELECT COUNT(*) FROM atago.stock_balances; COMMIT;"

d2_view() {
  sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_owner_reader;
SET LOCAL app.current_session_id = '$1';
SELECT string_agg(qty::text, ',') FROM atago.stock_balances;
COMMIT;
SQL
}
D2_VIEW_T1=$(d2_view 019a1101-0000-7000-8000-000000000104)
[[ "$D2_VIEW_T1" == *5.0000* && "$D2_VIEW_T1" != *-1.5000* ]] || { echo "GAGAL: isolasi stock_balances toko 1 salah ($D2_VIEW_T1)" >&2; exit 1; }
D2_VIEW_T2=$(d2_view 019a1101-0000-7000-8000-000000000201)
[[ "$D2_VIEW_T2" == *-1.5000* && "$D2_VIEW_T2" != *5.0000* ]] || { echo "GAGAL: isolasi stock_balances toko 2 salah ($D2_VIEW_T2)" >&2; exit 1; }

run_expect_fail "oversell_flag tidak bisa diisi langsung" "428C9" "oversell_flag" \
  "INSERT INTO atago.stock_balances (tenant_id, location_id, item_id, batch_code, expiry_date, qty, oversell_flag) VALUES ('${D1_T1}', '${D2_LOC1}', '${D2_ITEM}', 'B2', '2027-01-31', 1, true);"
run_expect_fail "saldo melampaui batas kolom ditolak" "22003" "numeric field overflow" \
  "INSERT INTO atago.stock_balances (tenant_id, location_id, item_id, batch_code, expiry_date, qty) VALUES ('${D1_T1}', '${D2_LOC1}', '${D2_ITEM}', 'B3', '2027-01-31', 100000000000000);"
run_expect_fail "kode batch lebih dari 32 byte ditolak" "23514" "stock_balances_batch_code_check" \
  "INSERT INTO atago.stock_balances (tenant_id, location_id, item_id, batch_code, expiry_date, qty) VALUES ('${D1_T1}', '${D2_LOC1}', '${D2_ITEM}', repeat('B', 33), '2027-01-31', 1);"
run_expect_fail "kunci saldo kembar ditolak" "23505" "stock_balances_pkey" \
  "INSERT INTO atago.stock_balances (tenant_id, location_id, item_id, batch_code, expiry_date, qty) VALUES ('${D1_T1}', '${D2_LOC1}', '${D2_ITEM}', 'B1', '2027-01-31', 1);"
# --- akhir blok D2 ---

# --- Fase 12B-1A slice D3 (migrasi 0032, HPP MAC per cabang & isolasi Zero-HPP) ---
D3_LOC1='019a1101-0000-7000-8000-000000000601'
D3_LOC2='019a1101-0000-7000-8000-000000000602'
D3_ITEM='019a1101-0000-7000-8000-000000000501'

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
INSERT INTO atago.stock_cost_balances (tenant_id, location_id, item_id, owned_qty, total_cost_minor, avg_unit_cost_minor) VALUES
  ('${D1_T1}', '${D3_LOC1}', '${D3_ITEM}', 10.0000, 125000, 12500),
  ('${D1_T2}', '${D3_LOC2}', '${D3_ITEM}', 5.0000, 99000, 19800);
SQL

for p in SELECT INSERT UPDATE; do d1_expect_priv atago_projector stock_cost_balances "$p" true; done
d1_expect_priv atago_projector stock_cost_balances DELETE false
for role in atago_owner_reader atago_auditor; do
  d1_expect_priv "$role" stock_cost_balances SELECT true
  for p in INSERT UPDATE DELETE; do d1_expect_priv "$role" stock_cost_balances "$p" false; done
done
for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv atago_cashier_reader stock_cost_balances "$p" false; done
run_expect_fail "sesi kasir membaca stock_cost_balances ditolak" "42501" "permission denied for table stock_cost_balances" \
  "BEGIN; SET LOCAL ROLE atago_cashier_reader; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000103'; SELECT COUNT(*) FROM atago.stock_cost_balances; COMMIT;"

d3_view() {
  sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_owner_reader;
SET LOCAL app.current_session_id = '$1';
SELECT string_agg(avg_unit_cost_minor::text, ',') FROM atago.stock_cost_balances;
COMMIT;
SQL
}
D3_VIEW_T1=$(d3_view 019a1101-0000-7000-8000-000000000104)
[[ "$D3_VIEW_T1" == *12500* && "$D3_VIEW_T1" != *19800* ]] || { echo "GAGAL: isolasi stock_cost_balances toko 1 salah ($D3_VIEW_T1)" >&2; exit 1; }
D3_VIEW_T2=$(d3_view 019a1101-0000-7000-8000-000000000201)
[[ "$D3_VIEW_T2" == *19800* && "$D3_VIEW_T2" != *12500* ]] || { echo "GAGAL: isolasi stock_cost_balances toko 2 salah ($D3_VIEW_T2)" >&2; exit 1; }

run_expect_fail "total modal negatif ditolak" "23514" "stock_cost_balances_total_cost_minor_check" \
  "INSERT INTO atago.stock_cost_balances (tenant_id, location_id, item_id, owned_qty, total_cost_minor, avg_unit_cost_minor) VALUES ('${D1_T1}', '${D3_LOC2}', '${D3_ITEM}', 1, -1, 0);"
run_expect_fail "avg HPP negatif ditolak" "23514" "stock_cost_balances_avg_unit_cost_minor_check" \
  "INSERT INTO atago.stock_cost_balances (tenant_id, location_id, item_id, owned_qty, total_cost_minor, avg_unit_cost_minor) VALUES ('${D1_T1}', '${D3_LOC2}', '${D3_ITEM}', 1, 0, -1);"
# --- akhir blok D3 ---

# --- Fase 12B-1A slice D4 (migrasi 0033, V3 checkpoint append-only) ---
for tbl in projection_epoch_checkpoint_master projection_epoch_checkpoint_stock projection_epoch_checkpoint_stock_cost; do
  TBL_RLS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
    "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = '${tbl}';")
  [[ "$TBL_RLS" == "true|true" ]] || { echo "GAGAL: ${tbl} tidak ENABLE+FORCE RLS ($TBL_RLS)" >&2; exit 1; }
  POLICY_COUNT=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
    "SELECT count(*) FROM pg_policies WHERE schemaname = 'atago' AND tablename = '${tbl}' AND policyname = 'tenant_isolation';")
  [[ "$POLICY_COUNT" == "1" ]] || { echo "GAGAL: ${tbl} tidak memiliki tenant_isolation" >&2; exit 1; }
  TRIGGER_COUNT=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
    "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'atago.${tbl}'::regclass AND tgname = 'trg_${tbl}_immutable' AND NOT tgisinternal;")
  [[ "$TRIGGER_COUNT" == "1" ]] || { echo "GAGAL: trigger immutable ${tbl} tidak ditemukan" >&2; exit 1; }

  for p in SELECT INSERT; do d1_expect_priv atago_projector "$tbl" "$p" true; done
  for p in UPDATE DELETE; do d1_expect_priv atago_projector "$tbl" "$p" false; done
  for role in atago_owner_reader atago_auditor; do
    d1_expect_priv "$role" "$tbl" SELECT true
    for p in INSERT UPDATE DELETE; do d1_expect_priv "$role" "$tbl" "$p" false; done
  done
  for role in atago_cashier_reader atago_api_user; do
    for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv "$role" "$tbl" "$p" false; done
  done
done

# --- akhir blok D4 ---

# --- Fase 12B-1B slice E1-b (migrasi 0034, item_boms & item_bom_components) ---
E1B_P1='019a1101-0000-7000-8000-000000000701'
E1B_P2='019a1101-0000-7000-8000-000000000702'
E1B_C1='019a1101-0000-7000-8000-000000000711'
E1B_C2='019a1101-0000-7000-8000-000000000712'

for tbl in item_boms item_bom_components; do
  TBL_RLS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
    "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = '${tbl}';")
  [[ "$TBL_RLS" == "true|true" ]] || { echo "GAGAL: ${tbl} tidak ENABLE+FORCE RLS ($TBL_RLS)" >&2; exit 1; }
  POLICY_COUNT=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
    "SELECT count(*) FROM pg_policies WHERE schemaname = 'atago' AND tablename = '${tbl}' AND policyname = 'tenant_isolation';")
  [[ "$POLICY_COUNT" == "1" ]] || { echo "GAGAL: ${tbl} tidak memiliki tenant_isolation" >&2; exit 1; }
  for role in atago_owner_reader atago_auditor; do
    d1_expect_priv "$role" "$tbl" SELECT true
    for p in INSERT UPDATE DELETE; do d1_expect_priv "$role" "$tbl" "$p" false; done
  done
  for role in atago_cashier_reader atago_api_user; do
    for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv "$role" "$tbl" "$p" false; done
  done
done

for p in SELECT INSERT UPDATE; do d1_expect_priv atago_projector item_boms "$p" true; done
d1_expect_priv atago_projector item_boms DELETE false
for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv atago_projector item_bom_components "$p" true; done

run_expect_fail "sesi kasir membaca item_boms ditolak" "42501" "permission denied for table item_boms" \
  "BEGIN; SET LOCAL ROLE atago_cashier_reader; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000103'; SELECT COUNT(*) FROM atago.item_boms; COMMIT;"
run_expect_fail "sesi kasir membaca item_bom_components ditolak" "42501" "permission denied for table item_bom_components" \
  "BEGIN; SET LOCAL ROLE atago_cashier_reader; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000103'; SELECT COUNT(*) FROM atago.item_bom_components; COMMIT;"

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
INSERT INTO atago.item_boms (tenant_id, parent_item_id, win_occurred_at_us, win_actor_id, win_event_id) VALUES
  ('${D1_T1}', '${E1B_P1}', 1793491200000100, decode('11111111111111111111111111111111', 'hex'), decode('22222222222222222222222222222222', 'hex')),
  ('${D1_T2}', '${E1B_P2}', 1793491200000100, decode('11111111111111111111111111111111', 'hex'), decode('33333333333333333333333333333333', 'hex'));
INSERT INTO atago.item_bom_components (tenant_id, parent_item_id, component_item_id, component_base_qty_scaled) VALUES
  ('${D1_T1}', '${E1B_P1}', '${E1B_C1}', 10000),
  ('${D1_T2}', '${E1B_P2}', '${E1B_C2}', 20000);
SQL

e1b_view() {
  sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_owner_reader;
SET LOCAL app.current_session_id = '$1';
SELECT COALESCE(string_agg(parent_item_id::text, ','), '') FROM atago.item_boms;
COMMIT;
SQL
}
E1B_VIEW_T1=$(e1b_view 019a1101-0000-7000-8000-000000000104)
[[ "$E1B_VIEW_T1" == *"$E1B_P1"* && "$E1B_VIEW_T1" != *"$E1B_P2"* ]] || { echo "GAGAL: isolasi item_boms toko 1 salah ($E1B_VIEW_T1)" >&2; exit 1; }
E1B_VIEW_T2=$(e1b_view 019a1101-0000-7000-8000-000000000201)
[[ "$E1B_VIEW_T2" == *"$E1B_P2"* && "$E1B_VIEW_T2" != *"$E1B_P1"* ]] || { echo "GAGAL: isolasi item_boms toko 2 salah ($E1B_VIEW_T2)" >&2; exit 1; }

run_expect_fail "parent_item_id nol ditolak" "23514" "chk_item_boms_parent_not_nil" \
  "INSERT INTO atago.item_boms (tenant_id, parent_item_id, win_occurred_at_us, win_actor_id, win_event_id) VALUES ('${D1_T1}', '00000000-0000-0000-0000-000000000000', 1793491200000100, decode('11111111111111111111111111111111', 'hex'), decode('44444444444444444444444444444444', 'hex'));"
run_expect_fail "komponen sama dengan induk ditolak" "23514" "chk_item_bom_components_not_self" \
  "INSERT INTO atago.item_bom_components (tenant_id, parent_item_id, component_item_id, component_base_qty_scaled) VALUES ('${D1_T1}', '${E1B_P1}', '${E1B_P1}', 10000);"
run_expect_fail "component_item_id nol ditolak" "23514" "chk_item_bom_components_not_nil" \
  "INSERT INTO atago.item_bom_components (tenant_id, parent_item_id, component_item_id, component_base_qty_scaled) VALUES ('${D1_T1}', '${E1B_P1}', '00000000-0000-0000-0000-000000000000', 10000);"
run_expect_fail "kuantitas bahan nol ditolak" "23514" "item_bom_components_component_base_qty_scaled_check" \
  "INSERT INTO atago.item_bom_components (tenant_id, parent_item_id, component_item_id, component_base_qty_scaled) VALUES ('${D1_T1}', '${E1B_P1}', '${E1B_C2}', 0);"
# --- akhir blok E1-b ---

# --- Fase 12B-1B slice E3 (migrasi 0035, serial_numbers) ---
E3_ITEM1='019a1101-0000-7000-8000-000000000801'
E3_ITEM2='019a1101-0000-7000-8000-000000000802'
E3_LOC1='019a1101-0000-7000-8000-000000000811'
E3_LOC2='019a1101-0000-7000-8000-000000000812'
E3_EV1='019a1101-0000-7000-8000-000000000821'
E3_EV2='019a1101-0000-7000-8000-000000000822'

TBL_RLS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = 'serial_numbers';")
[[ "$TBL_RLS" == "true|true" ]] || { echo "GAGAL: serial_numbers tidak ENABLE+FORCE RLS ($TBL_RLS)" >&2; exit 1; }
POLICY_COUNT=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT count(*) FROM pg_policies WHERE schemaname = 'atago' AND tablename = 'serial_numbers' AND policyname = 'tenant_isolation';")
[[ "$POLICY_COUNT" == "1" ]] || { echo "GAGAL: serial_numbers tidak memiliki tenant_isolation" >&2; exit 1; }

for p in SELECT INSERT UPDATE; do d1_expect_priv atago_projector serial_numbers "$p" true; done
d1_expect_priv atago_projector serial_numbers DELETE false
for role in atago_owner_reader atago_auditor; do
  d1_expect_priv "$role" serial_numbers SELECT true
  for p in INSERT UPDATE DELETE; do d1_expect_priv "$role" serial_numbers "$p" false; done
done
for role in atago_cashier_reader atago_api_user; do
  for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv "$role" serial_numbers "$p" false; done
done

run_expect_fail "sesi kasir membaca serial_numbers ditolak" "42501" "permission denied for table serial_numbers" \
  "BEGIN; SET LOCAL ROLE atago_cashier_reader; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000103'; SELECT COUNT(*) FROM atago.serial_numbers; COMMIT;"

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
INSERT INTO atago.serial_numbers (tenant_id, item_id, serial_number, location_id, batch_code, status, needs_review, last_event_id) VALUES
  ('${D1_T1}', '${E3_ITEM1}', 'SN-T1-001', '${E3_LOC1}', 'B1', 'IN_STOCK', false, '${E3_EV1}'),
  ('${D1_T2}', '${E3_ITEM2}', 'SN-T2-001', '${E3_LOC2}', 'B2', 'IN_STOCK', false, '${E3_EV2}');
SQL

e3_view() {
  sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_owner_reader;
SET LOCAL app.current_session_id = '$1';
SELECT COALESCE(string_agg(serial_number, ','), '') FROM atago.serial_numbers;
COMMIT;
SQL
}
E3_VIEW_T1=$(e3_view 019a1101-0000-7000-8000-000000000104)
[[ "$E3_VIEW_T1" == *"SN-T1-001"* && "$E3_VIEW_T1" != *"SN-T2-001"* ]] || { echo "GAGAL: isolasi serial_numbers toko 1 salah ($E3_VIEW_T1)" >&2; exit 1; }
E3_VIEW_T2=$(e3_view 019a1101-0000-7000-8000-000000000201)
[[ "$E3_VIEW_T2" == *"SN-T2-001"* && "$E3_VIEW_T2" != *"SN-T1-001"* ]] || { echo "GAGAL: isolasi serial_numbers toko 2 salah ($E3_VIEW_T2)" >&2; exit 1; }

run_expect_fail "serial_number kosong ditolak" "23514" "serial_numbers_serial_number_check" \
  "INSERT INTO atago.serial_numbers (tenant_id, item_id, serial_number, location_id, status, last_event_id) VALUES ('${D1_T1}', '${E3_ITEM1}', '   ', '${E3_LOC1}', 'IN_STOCK', '${E3_EV1}');"
run_expect_fail "serial_number berkarakter kontrol ditolak" "23514" "serial_numbers_serial_number_check" \
  "INSERT INTO atago.serial_numbers (tenant_id, item_id, serial_number, location_id, status, last_event_id) VALUES ('${D1_T1}', '${E3_ITEM1}', E'SN\n1', '${E3_LOC1}', 'IN_STOCK', '${E3_EV1}');"
run_expect_fail "status serial tidak sah ditolak" "23514" "serial_numbers_status_check" \
  "INSERT INTO atago.serial_numbers (tenant_id, item_id, serial_number, location_id, status, last_event_id) VALUES ('${D1_T1}', '${E3_ITEM1}', 'SN-BAD-ST', '${E3_LOC1}', 'BOGUS', '${E3_EV1}');"
# 12B-3 irisan 3C (migrasi 0039): status SOLD sah (SPEC-12B1B-004); baris dibatalkan lewat ROLLBACK.
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL || { echo "GAGAL: status serial SOLD harus diterima (migrasi 0039)" >&2; exit 1; }
BEGIN;
INSERT INTO atago.serial_numbers (tenant_id, item_id, serial_number, location_id, status, last_event_id) VALUES ('${D1_T1}', '${E3_ITEM1}', 'SN-SOLD-OK', '${E3_LOC1}', 'SOLD', '${E3_EV1}');
ROLLBACK;
SQL
# --- akhir blok E3 ---

# --- Fase 12B-1B slice E4 (migrasi 0036, V4 checkpoint append-only) ---
E4_TBL=projection_epoch_checkpoint_v4_rows
E4_COL=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT data_type || '|' || is_nullable FROM information_schema.columns WHERE table_schema = 'atago' AND table_name = 'projection_epoch_checkpoints' AND column_name = 'snapshot_hash_v4';")
[[ "$E4_COL" == "bytea|YES" ]] || { echo "GAGAL: kolom snapshot_hash_v4 tidak sesuai ($E4_COL)" >&2; exit 1; }
for con in chk_projection_epoch_snapshot_hash_v4_len chk_projection_epoch_snapshot_hash_v4_requires_v3; do
  E4_CON=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
    "SELECT count(*) FROM pg_constraint WHERE conrelid = 'atago.projection_epoch_checkpoints'::regclass AND conname = '${con}';")
  [[ "$E4_CON" == "1" ]] || { echo "GAGAL: constraint ${con} tidak ditemukan" >&2; exit 1; }
done

TBL_RLS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = '${E4_TBL}';")
[[ "$TBL_RLS" == "true|true" ]] || { echo "GAGAL: ${E4_TBL} tidak ENABLE+FORCE RLS ($TBL_RLS)" >&2; exit 1; }
POLICY_COUNT=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT count(*) FROM pg_policies WHERE schemaname = 'atago' AND tablename = '${E4_TBL}' AND policyname = 'tenant_isolation';")
[[ "$POLICY_COUNT" == "1" ]] || { echo "GAGAL: ${E4_TBL} tidak memiliki tenant_isolation" >&2; exit 1; }
TRIGGER_COUNT=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'atago.${E4_TBL}'::regclass AND tgname = 'trg_${E4_TBL}_immutable' AND NOT tgisinternal;")
[[ "$TRIGGER_COUNT" == "1" ]] || { echo "GAGAL: trigger immutable ${E4_TBL} tidak ditemukan" >&2; exit 1; }

for p in SELECT INSERT; do d1_expect_priv atago_projector "$E4_TBL" "$p" true; done
for p in UPDATE DELETE; do d1_expect_priv atago_projector "$E4_TBL" "$p" false; done
for role in atago_owner_reader atago_auditor; do
  d1_expect_priv "$role" "$E4_TBL" SELECT true
  for p in INSERT UPDATE DELETE; do d1_expect_priv "$role" "$E4_TBL" "$p" false; done
done
for role in atago_cashier_reader atago_api_user; do
  for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv "$role" "$E4_TBL" "$p" false; done
done

run_expect_fail "tabel V4 di luar tiga nama sah ditolak" "23514" "projection_epoch_checkpoint_v4_rows_table_name_check" \
  "INSERT INTO atago.projection_epoch_checkpoint_v4_rows (tenant_id, projector_name, epoch_seq, table_name, row_key, canonical_row) VALUES ('${D1_T1}', 'pos_m1_catalog', 1, 'locations', '\x01', '\x01');"
run_expect_fail "row_key V4 kosong ditolak" "23514" "projection_epoch_checkpoint_v4_rows_row_key_check" \
  "INSERT INTO atago.projection_epoch_checkpoint_v4_rows (tenant_id, projector_name, epoch_seq, table_name, row_key, canonical_row) VALUES ('${D1_T1}', 'pos_m1_catalog', 1, 'item_boms', '\x', '\x01');"
run_expect_fail "canonical_row V4 kosong ditolak" "23514" "projection_epoch_checkpoint_v4_rows_canonical_row_check" \
  "INSERT INTO atago.projection_epoch_checkpoint_v4_rows (tenant_id, projector_name, epoch_seq, table_name, row_key, canonical_row) VALUES ('${D1_T1}', 'pos_m1_catalog', 1, 'item_boms', '\x01', '\x');"
# --- akhir blok E4 ---

# --- Fase 12B-2 (migrasi 0037, shift kasir, treasury, & tutup buku) ---
for tbl in cashier_shifts treasury_account_balances treasury_movements daily_closes; do
  TBL_RLS="$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = '$tbl';")"
  [[ "$TBL_RLS" == "true|true" ]] || { echo "GAGAL: $tbl tidak ENABLE+FORCE RLS ($TBL_RLS)" >&2; exit 1; }
  for role in atago_owner_reader atago_auditor; do
    d1_expect_priv "$role" "$tbl" SELECT true
    for p in INSERT UPDATE DELETE; do d1_expect_priv "$role" "$tbl" "$p" false; done
  done
  for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv atago_api_user "$tbl" "$p" false; done
done
for tbl in cashier_shifts treasury_account_balances daily_closes; do
  for p in SELECT INSERT UPDATE; do d1_expect_priv atago_projector "$tbl" "$p" true; done
  d1_expect_priv atago_projector "$tbl" DELETE false
done
for p in SELECT INSERT; do d1_expect_priv atago_projector treasury_movements "$p" true; done
for p in UPDATE DELETE; do d1_expect_priv atago_projector treasury_movements "$p" false; done
d1_expect_priv atago_cashier_reader cashier_shifts SELECT true
for p in INSERT UPDATE DELETE; do d1_expect_priv atago_cashier_reader cashier_shifts "$p" false; done
for tbl in treasury_account_balances treasury_movements daily_closes; do
  for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv atago_cashier_reader "$tbl" "$p" false; done
done
run_expect_fail "sesi kasir membaca treasury_account_balances ditolak" "42501" "permission denied for table treasury_account_balances" \
  "BEGIN; SET LOCAL ROLE atago_cashier_reader; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000103'; SELECT COUNT(*) FROM atago.treasury_account_balances; COMMIT;"

# --- Fase 12B-2 checkpoint V5 (migrasi 0038, V5 checkpoint append-only) ---
F2_TBL=projection_epoch_checkpoint_v5_rows
F2_COL=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT data_type || '|' || is_nullable FROM information_schema.columns WHERE table_schema = 'atago' AND table_name = 'projection_epoch_checkpoints' AND column_name = 'snapshot_hash_v5';")
[[ "$F2_COL" == "bytea|YES" ]] || { echo "GAGAL: kolom snapshot_hash_v5 tidak sesuai ($F2_COL)" >&2; exit 1; }
for con in chk_projection_epoch_snapshot_hash_v5_len chk_projection_epoch_snapshot_hash_v5_requires_v4; do
  F2_CON=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
    "SELECT count(*) FROM pg_constraint WHERE conrelid = 'atago.projection_epoch_checkpoints'::regclass AND conname = '${con}';")
  [[ "$F2_CON" == "1" ]] || { echo "GAGAL: constraint ${con} tidak ditemukan" >&2; exit 1; }
done

F2_RLS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = '${F2_TBL}';")
[[ "$F2_RLS" == "true|true" ]] || { echo "GAGAL: ${F2_TBL} tidak ENABLE+FORCE RLS ($F2_RLS)" >&2; exit 1; }
F2_POLICY=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT count(*) FROM pg_policies WHERE schemaname = 'atago' AND tablename = '${F2_TBL}' AND policyname = 'tenant_isolation';")
[[ "$F2_POLICY" == "1" ]] || { echo "GAGAL: ${F2_TBL} tidak memiliki tenant_isolation" >&2; exit 1; }
F2_TRIGGER=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'atago.${F2_TBL}'::regclass AND tgname = 'trg_${F2_TBL}_immutable' AND NOT tgisinternal;")
[[ "$F2_TRIGGER" == "1" ]] || { echo "GAGAL: trigger immutable ${F2_TBL} tidak ditemukan" >&2; exit 1; }

for p in SELECT INSERT; do d1_expect_priv atago_projector "$F2_TBL" "$p" true; done
for p in UPDATE DELETE; do d1_expect_priv atago_projector "$F2_TBL" "$p" false; done
for role in atago_owner_reader atago_auditor; do
  d1_expect_priv "$role" "$F2_TBL" SELECT true
  for p in INSERT UPDATE DELETE; do d1_expect_priv "$role" "$F2_TBL" "$p" false; done
done
for role in atago_cashier_reader atago_api_user; do
  for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv "$role" "$F2_TBL" "$p" false; done
done

run_expect_fail "tabel V5 di luar empat nama sah ditolak" "23514" "projection_epoch_checkpoint_v5_rows_table_name_check" \
  "INSERT INTO atago.projection_epoch_checkpoint_v5_rows (tenant_id, projector_name, epoch_seq, table_name, row_key, canonical_row) VALUES ('${D1_T1}', 'pos_m1_catalog', 1, 'item_boms', '\x01', '\x01');"
run_expect_fail "row_key V5 kosong ditolak" "23514" "projection_epoch_checkpoint_v5_rows_row_key_check" \
  "INSERT INTO atago.projection_epoch_checkpoint_v5_rows (tenant_id, projector_name, epoch_seq, table_name, row_key, canonical_row) VALUES ('${D1_T1}', 'pos_m1_catalog', 1, 'cashier_shifts', '\x', '\x01');"
run_expect_fail "canonical_row V5 kosong ditolak" "23514" "projection_epoch_checkpoint_v5_rows_canonical_row_check" \
  "INSERT INTO atago.projection_epoch_checkpoint_v5_rows (tenant_id, projector_name, epoch_seq, table_name, row_key, canonical_row) VALUES ('${D1_T1}', 'pos_m1_catalog', 1, 'daily_closes', '\x01', '\x');"
# --- akhir blok V5 ---

# --- Fase 12B-3 irisan 3E-1a (migrasi 0040, sale_stock_allocations) ---
E1A_TBL=sale_stock_allocations
E1A_ITEM='019a1101-0000-7000-8000-000000000901'
E1A_LOC='019a1101-0000-7000-8000-000000000911'
E1A_EV='019a1101-0000-7000-8000-000000000921'

E1A_RLS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = '${E1A_TBL}';")
[[ "$E1A_RLS" == "true|true" ]] || { echo "GAGAL: ${E1A_TBL} tidak ENABLE+FORCE RLS ($E1A_RLS)" >&2; exit 1; }
E1A_POLICY=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT count(*) FROM pg_policies WHERE schemaname = 'atago' AND tablename = '${E1A_TBL}' AND policyname = 'tenant_isolation';")
[[ "$E1A_POLICY" == "1" ]] || { echo "GAGAL: ${E1A_TBL} tidak memiliki tenant_isolation" >&2; exit 1; }

for p in SELECT INSERT; do d1_expect_priv atago_projector "${E1A_TBL}" "$p" true; done
for p in UPDATE DELETE; do d1_expect_priv atago_projector "${E1A_TBL}" "$p" false; done
for role in atago_owner_reader atago_auditor; do
  d1_expect_priv "$role" "${E1A_TBL}" SELECT true
  for p in INSERT UPDATE DELETE; do d1_expect_priv "$role" "${E1A_TBL}" "$p" false; done
done
for role in atago_cashier_reader atago_api_user; do
  for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv "$role" "${E1A_TBL}" "$p" false; done
done

run_expect_fail "sesi kasir membaca sale_stock_allocations ditolak" "42501" "permission denied for table sale_stock_allocations" \
  "BEGIN; SET LOCAL ROLE atago_cashier_reader; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000103'; SELECT COUNT(*) FROM atago.sale_stock_allocations; COMMIT;"
run_expect_fail "qty alokasi nol ditolak" "23514" "sale_stock_allocations_qty_check" \
  "INSERT INTO atago.sale_stock_allocations (tenant_id, sale_event_id, line_no, item_id, location_id, batch_code, expiry_date, qty, cost_minor, costed) VALUES ('${D1_T1}', '${E1A_EV}', 0, '${E1A_ITEM}', '${E1A_LOC}', '', 'infinity', 0, 0, true);"
run_expect_fail "cost_minor alokasi negatif ditolak" "23514" "sale_stock_allocations_cost_minor_check" \
  "INSERT INTO atago.sale_stock_allocations (tenant_id, sale_event_id, line_no, item_id, location_id, batch_code, expiry_date, qty, cost_minor, costed) VALUES ('${D1_T1}', '${E1A_EV}', 0, '${E1A_ITEM}', '${E1A_LOC}', '', 'infinity', 1, -1, true);"
run_expect_fail "line_no alokasi negatif ditolak" "23514" "sale_stock_allocations_line_no_check" \
  "INSERT INTO atago.sale_stock_allocations (tenant_id, sale_event_id, line_no, item_id, location_id, batch_code, expiry_date, qty, cost_minor, costed) VALUES ('${D1_T1}', '${E1A_EV}', -1, '${E1A_ITEM}', '${E1A_LOC}', '', 'infinity', 1, 0, true);"
run_expect_fail "alokasi tanpa modal wajib bernilai nol" "23514" "sale_stock_allocations_uncosted_zero" \
  "INSERT INTO atago.sale_stock_allocations (tenant_id, sale_event_id, line_no, item_id, location_id, batch_code, expiry_date, qty, cost_minor, costed) VALUES ('${D1_T1}', '${E1A_EV}', 0, '${E1A_ITEM}', '${E1A_LOC}', '', 'infinity', 1, 5, false);"
# --- akhir blok 3E-1a ---

# --- Fase 12B-3 irisan 3E-3 (migrasi 0041, sales_return_lines) ---
E3_RET_TBL=sales_return_lines
E3_RET_ITEM='019a1101-0000-7000-8000-000000000902'
E3_RET_LOC='019a1101-0000-7000-8000-000000000912'
E3_RET_EV='019a1101-0000-7000-8000-000000000922'
E3_RET_SALE='019a1101-0000-7000-8000-000000000923'

E3_RET_RLS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = '${E3_RET_TBL}';")
[[ "$E3_RET_RLS" == "true|true" ]] || { echo "GAGAL: ${E3_RET_TBL} tidak ENABLE+FORCE RLS ($E3_RET_RLS)" >&2; exit 1; }
E3_RET_POLICY=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT count(*) FROM pg_policies WHERE schemaname = 'atago' AND tablename = '${E3_RET_TBL}' AND policyname = 'tenant_isolation';")
[[ "$E3_RET_POLICY" == "1" ]] || { echo "GAGAL: ${E3_RET_TBL} tidak memiliki tenant_isolation" >&2; exit 1; }
E3_RET_TRG=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c \
  "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'atago.${E3_RET_TBL}'::regclass AND tgname = 'trg_${E3_RET_TBL}_immutable' AND NOT tgisinternal;")
[[ "$E3_RET_TRG" == "1" ]] || { echo "GAGAL: trigger immutable ${E3_RET_TBL} tidak ditemukan" >&2; exit 1; }

for p in SELECT INSERT; do d1_expect_priv atago_projector "${E3_RET_TBL}" "$p" true; done
for p in UPDATE DELETE; do d1_expect_priv atago_projector "${E3_RET_TBL}" "$p" false; done
for role in atago_owner_reader atago_auditor; do
  d1_expect_priv "$role" "${E3_RET_TBL}" SELECT true
  for p in INSERT UPDATE DELETE; do d1_expect_priv "$role" "${E3_RET_TBL}" "$p" false; done
done
for role in atago_cashier_reader atago_api_user; do
  for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv "$role" "${E3_RET_TBL}" "$p" false; done
done

run_expect_fail "sesi kasir membaca sales_return_lines ditolak" "42501" "permission denied for table sales_return_lines" \
  "BEGIN; SET LOCAL ROLE atago_cashier_reader; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000103'; SELECT COUNT(*) FROM atago.sales_return_lines; COMMIT;"
run_expect_fail "return_line_no negatif ditolak" "23514" "sales_return_lines_return_line_no_check" \
  "INSERT INTO atago.sales_return_lines (tenant_id, return_event_id, return_line_no, original_sale_event_id, item_id, location_id, base_qty_scaled, refund_minor, restock) VALUES ('${D1_T1}', '${E3_RET_EV}', -1, '${E3_RET_SALE}', '${E3_RET_ITEM}', '${E3_RET_LOC}', 1, 100, true);"
run_expect_fail "base_qty_scaled retur nol ditolak" "23514" "sales_return_lines_base_qty_scaled_check" \
  "INSERT INTO atago.sales_return_lines (tenant_id, return_event_id, return_line_no, original_sale_event_id, item_id, location_id, base_qty_scaled, refund_minor, restock) VALUES ('${D1_T1}', '${E3_RET_EV}', 0, '${E3_RET_SALE}', '${E3_RET_ITEM}', '${E3_RET_LOC}', 0, 100, true);"
run_expect_fail "refund_minor retur nol ditolak" "23514" "sales_return_lines_refund_minor_check" \
  "INSERT INTO atago.sales_return_lines (tenant_id, return_event_id, return_line_no, original_sale_event_id, item_id, location_id, base_qty_scaled, refund_minor, restock) VALUES ('${D1_T1}', '${E3_RET_EV}', 0, '${E3_RET_SALE}', '${E3_RET_ITEM}', '${E3_RET_LOC}', 1, 0, true);"
# --- akhir blok 3E-3 ---

# --- Fase 12B-3F irisan 3F-gamma (migrasi 0042, kebijakan kredit, uang muka, & riwayat AP) ---
F3F_CUST1='019a1101-0000-7000-8000-000000000a01'
F3F_CUST2='019a1101-0000-7000-8000-000000000a02'
F3F_SUP1='019a1101-0000-7000-8000-000000000a11'
F3F_LOC1='019a1101-0000-7000-8000-000000000a21'
F3F_EV1='019a1101-0000-7000-8000-000000000a31'
F3F_EV2='019a1101-0000-7000-8000-000000000a32'
F3F_REF1='019a1101-0000-7000-8000-000000000a41'

for tbl in customer_credit_policies customer_advance_balances customer_advance_movements supplier_ap_settlements; do
  F3F_RLS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c     "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = '${tbl}';")
  [[ "$F3F_RLS" == "true|true" ]] || { echo "GAGAL: ${tbl} tidak ENABLE+FORCE RLS ($F3F_RLS)" >&2; exit 1; }
  F3F_POL=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c     "SELECT count(*) FROM pg_policies WHERE schemaname = 'atago' AND tablename = '${tbl}' AND policyname = 'tenant_isolation';")
  [[ "$F3F_POL" == "1" ]] || { echo "GAGAL: ${tbl} tidak memiliki tenant_isolation" >&2; exit 1; }
  for role in atago_owner_reader atago_auditor; do
    d1_expect_priv "$role" "${tbl}" SELECT true
    for p in INSERT UPDATE DELETE; do d1_expect_priv "$role" "${tbl}" "$p" false; done
  done
  for role in atago_cashier_reader atago_api_user; do
    for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv "$role" "${tbl}" "$p" false; done
  done
  run_expect_fail "sesi kasir membaca ${tbl} ditolak" "42501" "permission denied for table ${tbl}"     "BEGIN; SET LOCAL ROLE atago_cashier_reader; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000103'; SELECT COUNT(*) FROM atago.${tbl}; COMMIT;"
done

for tbl in customer_credit_policies customer_advance_balances; do
  for p in SELECT INSERT UPDATE; do d1_expect_priv atago_projector "${tbl}" "$p" true; done
  d1_expect_priv atago_projector "${tbl}" DELETE false
done

for tbl in customer_advance_movements supplier_ap_settlements; do
  for p in SELECT INSERT; do d1_expect_priv atago_projector "${tbl}" "$p" true; done
  for p in UPDATE DELETE; do d1_expect_priv atago_projector "${tbl}" "$p" false; done
  F3F_TRG=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c     "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'atago.${tbl}'::regclass AND tgname = 'trg_${tbl}_immutable' AND NOT tgisinternal;")
  [[ "$F3F_TRG" == "1" ]] || { echo "GAGAL: trigger immutable ${tbl} tidak ditemukan" >&2; exit 1; }
done

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
INSERT INTO atago.customer_credit_policies (tenant_id, customer_id, price_tier_code, credit_limit_minor, warning_threshold_bps, max_container_loan_scaled, credit_status, win_occurred_at_us, win_actor_id, win_event_id) VALUES
  ('${D1_T1}', '${F3F_CUST1}', 'GROSIR_T1', 500000, 8000, 10000, 'ACTIVE', 1796000000000100, decode('11111111111111111111111111111111', 'hex'), decode('22222222222222222222222222222222', 'hex')),
  ('${D1_T2}', '${F3F_CUST2}', 'GROSIR_T2', 750000, 9000, 20000, 'ACTIVE', 1796000000000200, decode('11111111111111111111111111111111', 'hex'), decode('33333333333333333333333333333333', 'hex'));
INSERT INTO atago.customer_advance_balances (tenant_id, customer_id, balance_minor, needs_review, last_event_id) VALUES
  ('${D1_T1}', '${F3F_CUST1}', 100000, false, '${F3F_EV1}'),
  ('${D1_T2}', '${F3F_CUST2}', 200000, false, '${F3F_EV2}');
SQL

f3f_pol_view() {
  sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_owner_reader;
SET LOCAL app.current_session_id = '$1';
SELECT COALESCE(string_agg(price_tier_code, ','), '') FROM atago.customer_credit_policies;
COMMIT;
SQL
}
F3F_VIEW_T1=$(f3f_pol_view 019a1101-0000-7000-8000-000000000104)
[[ "$F3F_VIEW_T1" == *"GROSIR_T1"* && "$F3F_VIEW_T1" != *"GROSIR_T2"* ]] || { echo "GAGAL: isolasi customer_credit_policies toko 1 salah ($F3F_VIEW_T1)" >&2; exit 1; }
F3F_VIEW_T2=$(f3f_pol_view 019a1101-0000-7000-8000-000000000201)
[[ "$F3F_VIEW_T2" == *"GROSIR_T2"* && "$F3F_VIEW_T2" != *"GROSIR_T1"* ]] || { echo "GAGAL: isolasi customer_credit_policies toko 2 salah ($F3F_VIEW_T2)" >&2; exit 1; }

run_expect_fail "customer_id nol di customer_credit_policies ditolak" "23514" "chk_customer_credit_policies_customer_not_nil"   "INSERT INTO atago.customer_credit_policies (tenant_id, customer_id, price_tier_code, credit_limit_minor, warning_threshold_bps, max_container_loan_scaled, credit_status, win_occurred_at_us, win_actor_id, win_event_id) VALUES ('${D1_T1}', '00000000-0000-0000-0000-000000000000', 'OK', 0, 0, 0, 'ACTIVE', 100, decode('11111111111111111111111111111111', 'hex'), decode('22222222222222222222222222222222', 'hex'));"
run_expect_fail "warning_threshold_bps > 10000 ditolak" "23514" "customer_credit_policies_warning_threshold_bps_check"   "INSERT INTO atago.customer_credit_policies (tenant_id, customer_id, price_tier_code, credit_limit_minor, warning_threshold_bps, max_container_loan_scaled, credit_status, win_occurred_at_us, win_actor_id, win_event_id) VALUES ('${D1_T1}', '${F3F_CUST2}', 'OK', 0, 10001, 0, 'ACTIVE', 100, decode('11111111111111111111111111111111', 'hex'), decode('22222222222222222222222222222222', 'hex'));"
run_expect_fail "credit_status tidak sah ditolak" "23514" "customer_credit_policies_credit_status_check"   "INSERT INTO atago.customer_credit_policies (tenant_id, customer_id, price_tier_code, credit_limit_minor, warning_threshold_bps, max_container_loan_scaled, credit_status, win_occurred_at_us, win_actor_id, win_event_id) VALUES ('${D1_T1}', '${F3F_CUST2}', 'OK', 0, 0, 0, 'BOGUS', 100, decode('11111111111111111111111111111111', 'hex'), decode('22222222222222222222222222222222', 'hex'));"
run_expect_fail "delta_minor nol di customer_advance_movements ditolak" "23514" "customer_advance_movements_delta_minor_check"   "INSERT INTO atago.customer_advance_movements (tenant_id, event_id, event_type, customer_id, location_id, delta_minor, method_code, note, occurred_at_us) VALUES ('${D1_T1}', '${F3F_EV1}', 'customer_deposit_in', '${F3F_CUST1}', '${F3F_LOC1}', 0, 'CASH', '', 100);"
run_expect_fail "liability_type tidak sah di supplier_ap_settlements ditolak" "23514" "supplier_ap_settlements_liability_type_check"   "INSERT INTO atago.supplier_ap_settlements (tenant_id, event_id, event_type, ref_id, supplier_id, location_id, liability_type, amount_minor, counter_account, reason_code, external_ref, note, occurred_at_us) VALUES ('${D1_T1}', '${F3F_EV1}', 'ap_settlement', '${F3F_REF1}', '${F3F_SUP1}', '${F3F_LOC1}', 'BOGUS', 1000, 'CASH_VAULT', '', '', '', 100);"
# --- akhir blok 3F-gamma ---

# --- Fase 12B-3F irisan 3F-delta (migrasi 0043, faktur AR terbuka & alokasi pelunasan) ---
F3FD_SALE1='019a1101-0000-7000-8000-000000000b01'
F3FD_SALE2='019a1101-0000-7000-8000-000000000b02'
F3FD_EV1='019a1101-0000-7000-8000-000000000b11'
F3FD_EV2='019a1101-0000-7000-8000-000000000b12'

for tbl in ar_open_invoices ar_settlements ar_settlement_allocations; do
  F3FD_RLS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = '${tbl}';")
  [[ "$F3FD_RLS" == "true|true" ]] || { echo "GAGAL: ${tbl} tidak ENABLE+FORCE RLS ($F3FD_RLS)" >&2; exit 1; }
  F3FD_POL=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT count(*) FROM pg_policies WHERE schemaname = 'atago' AND tablename = '${tbl}' AND policyname = 'tenant_isolation';")
  [[ "$F3FD_POL" == "1" ]] || { echo "GAGAL: ${tbl} tidak memiliki tenant_isolation" >&2; exit 1; }
  for role in atago_owner_reader atago_auditor; do
    d1_expect_priv "$role" "${tbl}" SELECT true
    for p in INSERT UPDATE DELETE; do d1_expect_priv "$role" "${tbl}" "$p" false; done
  done
  for role in atago_cashier_reader atago_api_user; do
    for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv "$role" "${tbl}" "$p" false; done
  done
  run_expect_fail "sesi kasir membaca ${tbl} ditolak" "42501" "permission denied for table ${tbl}" "BEGIN; SET LOCAL ROLE atago_cashier_reader; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000103'; SELECT COUNT(*) FROM atago.${tbl}; COMMIT;"
done

for p in SELECT INSERT UPDATE; do d1_expect_priv atago_projector ar_open_invoices "$p" true; done
d1_expect_priv atago_projector ar_open_invoices DELETE false

for tbl in ar_settlements ar_settlement_allocations; do
  for p in SELECT INSERT; do d1_expect_priv atago_projector "${tbl}" "$p" true; done
  for p in UPDATE DELETE; do d1_expect_priv atago_projector "${tbl}" "$p" false; done
  F3FD_TRG=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'atago.${tbl}'::regclass AND tgname = 'trg_${tbl}_immutable' AND NOT tgisinternal;")
  [[ "$F3FD_TRG" == "1" ]] || { echo "GAGAL: trigger immutable ${tbl} tidak ditemukan" >&2; exit 1; }
done

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
INSERT INTO atago.ar_open_invoices (tenant_id, sale_event_id, customer_id, location_id, occurred_at_us, original_minor, remaining_minor, status, needs_review, last_event_id) VALUES
  ('${D1_T1}', '${F3FD_SALE1}', '${F3F_CUST1}', '${F3F_LOC1}', 1797000000000100, 111000, 111000, 'OPEN', false, '${F3FD_SALE1}'),
  ('${D1_T2}', '${F3FD_SALE2}', '${F3F_CUST2}', '${F3F_LOC1}', 1797000000000200, 222000, 222000, 'OPEN', false, '${F3FD_SALE2}');
SQL

f3fd_inv_view() {
  sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_owner_reader;
SET LOCAL app.current_session_id = '$1';
SELECT COALESCE(string_agg(original_minor::text, ','), '') FROM atago.ar_open_invoices;
COMMIT;
SQL
}
F3FD_VIEW_T1=$(f3fd_inv_view 019a1101-0000-7000-8000-000000000104)
[[ "$F3FD_VIEW_T1" == *"111000"* && "$F3FD_VIEW_T1" != *"222000"* ]] || { echo "GAGAL: isolasi ar_open_invoices toko 1 salah ($F3FD_VIEW_T1)" >&2; exit 1; }
F3FD_VIEW_T2=$(f3fd_inv_view 019a1101-0000-7000-8000-000000000201)
[[ "$F3FD_VIEW_T2" == *"222000"* && "$F3FD_VIEW_T2" != *"111000"* ]] || { echo "GAGAL: isolasi ar_open_invoices toko 2 salah ($F3FD_VIEW_T2)" >&2; exit 1; }

run_expect_fail "remaining_minor > original_minor ditolak" "23514" "ar_open_invoices_check" "INSERT INTO atago.ar_open_invoices (tenant_id, sale_event_id, customer_id, location_id, occurred_at_us, original_minor, remaining_minor, status, needs_review, last_event_id) VALUES ('${D1_T1}', '${F3FD_EV1}', '${F3F_CUST1}', '${F3F_LOC1}', 100, 1000, 1500, 'OPEN', false, '${F3FD_EV1}');"
run_expect_fail "status OPEN dengan sisa tidak penuh ditolak" "23514" "chk_ar_open_invoices_status_balance" "INSERT INTO atago.ar_open_invoices (tenant_id, sale_event_id, customer_id, location_id, occurred_at_us, original_minor, remaining_minor, status, needs_review, last_event_id) VALUES ('${D1_T1}', '${F3FD_EV1}', '${F3F_CUST1}', '${F3F_LOC1}', 100, 1000, 500, 'OPEN', false, '${F3FD_EV1}');"
run_expect_fail "status PAID dengan sisa > 0 ditolak" "23514" "chk_ar_open_invoices_status_balance" "INSERT INTO atago.ar_open_invoices (tenant_id, sale_event_id, customer_id, location_id, occurred_at_us, original_minor, remaining_minor, status, needs_review, last_event_id) VALUES ('${D1_T1}', '${F3FD_EV1}', '${F3F_CUST1}', '${F3F_LOC1}', 100, 1000, 1, 'PAID', false, '${F3FD_EV1}');"
run_expect_fail "sale_event_id nol di ar_open_invoices ditolak" "23514" "chk_ar_open_invoices_sale_not_nil" "INSERT INTO atago.ar_open_invoices (tenant_id, sale_event_id, customer_id, location_id, occurred_at_us, original_minor, remaining_minor, status, needs_review, last_event_id) VALUES ('${D1_T1}', '00000000-0000-0000-0000-000000000000', '${F3F_CUST1}', '${F3F_LOC1}', 100, 1000, 1000, 'OPEN', false, '${F3FD_EV1}');"
run_expect_fail "paid_minor != ar_minor + advance_minor ditolak" "23514" "chk_ar_settlements_paid_split" "INSERT INTO atago.ar_settlements (tenant_id, event_id, event_type, customer_id, location_id, allocation_mode, method_code, reason_code, allow_advance_credit, paid_minor, ar_minor, advance_minor, applied_minor, unapplied_minor, needs_review, note, occurred_at_us) VALUES ('${D1_T1}', '${F3FD_EV1}', 'debt_settlement', '${F3F_CUST1}', '${F3F_LOC1}', 'FIFO_OLDEST_FIRST', 'CASH', '', false, 1000, 800, 100, 800, 0, false, '', 100);"
run_expect_fail "ar_minor != applied_minor + unapplied_minor ditolak" "23514" "chk_ar_settlements_ar_split" "INSERT INTO atago.ar_settlements (tenant_id, event_id, event_type, customer_id, location_id, allocation_mode, method_code, reason_code, allow_advance_credit, paid_minor, ar_minor, advance_minor, applied_minor, unapplied_minor, needs_review, note, occurred_at_us) VALUES ('${D1_T1}', '${F3FD_EV1}', 'debt_settlement', '${F3F_CUST1}', '${F3F_LOC1}', 'FIFO_OLDEST_FIRST', 'CASH', '', false, 1000, 1000, 0, 500, 400, true, '', 100);"
run_expect_fail "unapplied_minor > 0 tanpa needs_review ditolak" "23514" "chk_ar_settlements_unapplied_review" "INSERT INTO atago.ar_settlements (tenant_id, event_id, event_type, customer_id, location_id, allocation_mode, method_code, reason_code, allow_advance_credit, paid_minor, ar_minor, advance_minor, applied_minor, unapplied_minor, needs_review, note, occurred_at_us) VALUES ('${D1_T1}', '${F3FD_EV1}', 'debt_settlement', '${F3F_CUST1}', '${F3F_LOC1}', 'FIFO_OLDEST_FIRST', 'CASH', '', false, 1000, 1000, 0, 0, 1000, false, '', 100);"
run_expect_fail "alloc_seq negatif di ar_settlement_allocations ditolak" "23514" "ar_settlement_allocations_alloc_seq_check" "INSERT INTO atago.ar_settlement_allocations (tenant_id, settlement_event_id, alloc_seq, sale_event_id, customer_id, allocated_minor, remaining_after_minor, occurred_at_us) VALUES ('${D1_T1}', '${F3FD_EV1}', -1, '${F3FD_SALE1}', '${F3F_CUST1}', 500, 500, 100);"
run_expect_fail "allocated_minor nol di ar_settlement_allocations ditolak" "23514" "ar_settlement_allocations_allocated_minor_check" "INSERT INTO atago.ar_settlement_allocations (tenant_id, settlement_event_id, alloc_seq, sale_event_id, customer_id, allocated_minor, remaining_after_minor, occurred_at_us) VALUES ('${D1_T1}', '${F3FD_EV1}', 0, '${F3FD_SALE1}', '${F3F_CUST1}', 0, 500, 100);"
# --- akhir blok 3F-delta ---


# --- Fase 12B-3F irisan 3F-epsilon (migrasi 0044, alignment CASH_VAULT pada supplier_ap_settlements) ---
run_expect_fail "counter_account CASH_DRAWER ditolak pasca 0044" "23514" "supplier_ap_settlements_counter_account_check"   "INSERT INTO atago.supplier_ap_settlements (tenant_id, event_id, event_type, ref_id, supplier_id, location_id, liability_type, amount_minor, counter_account, reason_code, external_ref, note, occurred_at_us) VALUES ('${D1_T1}', '${F3F_EV1}', 'ap_settlement', '${F3F_REF1}', '${F3F_SUP1}', '${F3F_LOC1}', 'AP_SUPPLIER', 1000, 'CASH_DRAWER', '', '', '', 100);"
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
INSERT INTO atago.supplier_ap_settlements (tenant_id, event_id, event_type, ref_id, supplier_id, location_id, liability_type, amount_minor, counter_account, reason_code, external_ref, note, occurred_at_us) VALUES
  ('${D1_T1}', '${F3F_EV1}', 'ap_settlement', '${F3F_REF1}', '${F3F_SUP1}', '${F3F_LOC1}', 'AP_SUPPLIER', 250000, 'CASH_VAULT', '', 'BRK-ROLE', '', 1798000000000100),
  ('${D1_T2}', '${F3F_EV2}', 'ar_ap_adjustment', '${F3F_REF1}', '${F3F_SUP1}', '${F3F_LOC1}', 'AP_SUPPLIER', 50000, 'OTHER_INCOME', 'SUPPLIER_REBATE', '', 'rabat role test', 1798000000000200);
SQL
# --- akhir blok 3F-epsilon ---

# --- Fase 12B-3H irisan 3H-beta (migrasi 0045, siklus wadah tukar) ---
F3H_ITEM1='019a1101-0000-7000-8000-000000000c01'
F3H_ITEM2='019a1101-0000-7000-8000-000000000c02'
F3H_EV1='019a1101-0000-7000-8000-000000000c11'
F3H_EV2='019a1101-0000-7000-8000-000000000c12'
F3H_EV3='019a1101-0000-7000-8000-000000000c13'

for tbl in container_location_balances customer_container_balances supplier_container_balances container_movements; do
  F3H_RLS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = '${tbl}';")
  [[ "$F3H_RLS" == "true|true" ]] || { echo "GAGAL: ${tbl} tidak ENABLE+FORCE RLS ($F3H_RLS)" >&2; exit 1; }
  F3H_POL=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT count(*) FROM pg_policies WHERE schemaname = 'atago' AND tablename = '${tbl}' AND policyname = 'tenant_isolation';")
  [[ "$F3H_POL" == "1" ]] || { echo "GAGAL: ${tbl} tidak memiliki tenant_isolation" >&2; exit 1; }
  for role in atago_owner_reader atago_auditor; do
    d1_expect_priv "$role" "${tbl}" SELECT true
    for p in INSERT UPDATE DELETE; do d1_expect_priv "$role" "${tbl}" "$p" false; done
  done
  for role in atago_cashier_reader atago_api_user; do
    for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv "$role" "${tbl}" "$p" false; done
  done
  run_expect_fail "sesi kasir membaca ${tbl} ditolak" "42501" "permission denied for table ${tbl}" "BEGIN; SET LOCAL ROLE atago_cashier_reader; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000103'; SELECT COUNT(*) FROM atago.${tbl}; COMMIT;"
done

for tbl in container_location_balances customer_container_balances supplier_container_balances; do
  for p in SELECT INSERT UPDATE; do d1_expect_priv atago_projector "${tbl}" "$p" true; done
  d1_expect_priv atago_projector "${tbl}" DELETE false
done

for p in SELECT INSERT; do d1_expect_priv atago_projector container_movements "$p" true; done
for p in UPDATE DELETE; do d1_expect_priv atago_projector container_movements "$p" false; done
F3H_TRG=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'atago.container_movements'::regclass AND tgname = 'trg_container_movements_immutable' AND NOT tgisinternal;")
[[ "$F3H_TRG" == "1" ]] || { echo "GAGAL: trigger immutable container_movements tidak ditemukan" >&2; exit 1; }

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
INSERT INTO atago.container_location_balances (tenant_id, location_id, container_item_id, full_qty, empty_qty, needs_review, last_event_id) VALUES
  ('${D1_T1}', '${F3F_LOC1}', '${F3H_ITEM1}', 12.0000, -1.0000, true, '${F3H_EV1}'),
  ('${D1_T2}', '${F3F_LOC1}', '${F3H_ITEM2}', 25.0000, 5.0000, false, '${F3H_EV2}');
INSERT INTO atago.container_movements (tenant_id, event_id, line_no, event_type, location_id, customer_id, supplier_id, container_item_id, full_delta, empty_delta, deposit_qty_delta, deposit_minor_delta, needs_review, occurred_at_us) VALUES
  ('${D1_T1}', '${F3H_EV1}', 0, 'sale', '${F3F_LOC1}', NULL, NULL, '${F3H_ITEM1}', -1.0000, 0.0000, 1.0000, 150000, false, 1799000000000100),
  ('${D1_T2}', '${F3H_EV2}', 0, 'container_deposit_refund', '${F3F_LOC1}', NULL, NULL, '${F3H_ITEM2}', 0.0000, 1.0000, -1.0000, -150000, false, 1799000000000200);
SQL

f3h_loc_view() {
  sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_owner_reader;
SET LOCAL app.current_session_id = '$1';
SELECT COALESCE(string_agg(full_qty::text, ','), '') FROM atago.container_location_balances;
COMMIT;
SQL
}
F3H_VIEW_T1=$(f3h_loc_view 019a1101-0000-7000-8000-000000000104)
[[ "$F3H_VIEW_T1" == *"12.0000"* && "$F3H_VIEW_T1" != *"25.0000"* ]] || { echo "GAGAL: isolasi container_location_balances toko 1 salah ($F3H_VIEW_T1)" >&2; exit 1; }
F3H_VIEW_T2=$(f3h_loc_view 019a1101-0000-7000-8000-000000000201)
[[ "$F3H_VIEW_T2" == *"25.0000"* && "$F3H_VIEW_T2" != *"12.0000"* ]] || { echo "GAGAL: isolasi container_location_balances toko 2 salah ($F3H_VIEW_T2)" >&2; exit 1; }

run_expect_fail "container_item_id nol di container_location_balances ditolak" "23514" "chk_container_location_balances_item_not_nil" "INSERT INTO atago.container_location_balances (tenant_id, location_id, container_item_id, full_qty, empty_qty, needs_review, last_event_id) VALUES ('${D1_T1}', '${F3F_LOC1}', '00000000-0000-0000-0000-000000000000', 0, 0, false, '${F3H_EV1}');"
run_expect_fail "customer_id nol di customer_container_balances ditolak" "23514" "chk_customer_container_balances_customer_not_nil" "INSERT INTO atago.customer_container_balances (tenant_id, customer_id, container_item_id, loaned_qty, deposit_qty, deposit_minor, needs_review, last_event_id) VALUES ('${D1_T1}', '00000000-0000-0000-0000-000000000000', '${F3H_ITEM1}', 0, 0, 0, false, '${F3H_EV1}');"
run_expect_fail "sent_empty_qty negatif di supplier_container_balances ditolak" "23514" "chk_supplier_container_balances_nonneg" "INSERT INTO atago.supplier_container_balances (tenant_id, supplier_id, container_item_id, sent_empty_qty, received_full_qty, needs_review, last_event_id) VALUES ('${D1_T1}', '${F3F_SUP1}', '${F3H_ITEM1}', -1.0000, 1.0000, false, '${F3H_EV1}');"
run_expect_fail "event_type tidak sah di container_movements ditolak" "23514" "chk_container_movements_event_type" "INSERT INTO atago.container_movements (tenant_id, event_id, line_no, event_type, location_id, container_item_id, occurred_at_us) VALUES ('${D1_T1}', '${F3H_EV3}', 0, 'bogus_event', '${F3F_LOC1}', '${F3H_ITEM1}', 100);"
run_expect_fail "line_no negatif di container_movements ditolak" "23514" "chk_container_movements_line_no_nonneg" "INSERT INTO atago.container_movements (tenant_id, event_id, line_no, event_type, location_id, container_item_id, occurred_at_us) VALUES ('${D1_T1}', '${F3H_EV3}', -1, 'sale', '${F3F_LOC1}', '${F3H_ITEM1}', 100);"
run_expect_fail "line_cost_minor negatif di container_movements ditolak" "23514" "chk_container_movements_cost_nonneg" "INSERT INTO atago.container_movements (tenant_id, event_id, line_no, event_type, location_id, container_item_id, line_cost_minor, occurred_at_us) VALUES ('${D1_T1}', '${F3H_EV3}', 0, 'supplier_container_exchange', '${F3F_LOC1}', '${F3H_ITEM1}', -1, 100);"
run_expect_fail "customer_id nol di container_movements ditolak" "23514" "chk_container_movements_customer_not_nil" "INSERT INTO atago.container_movements (tenant_id, event_id, line_no, event_type, location_id, customer_id, container_item_id, occurred_at_us) VALUES ('${D1_T1}', '${F3H_EV3}', 0, 'sale', '${F3F_LOC1}', '00000000-0000-0000-0000-000000000000', '${F3H_ITEM1}', 100);"
run_expect_fail "customer_id dan supplier_id bersamaan di container_movements ditolak" "23514" "chk_container_movements_party_exclusive" "INSERT INTO atago.container_movements (tenant_id, event_id, line_no, event_type, location_id, customer_id, supplier_id, container_item_id, occurred_at_us) VALUES ('${D1_T1}', '${F3H_EV3}', 0, 'sale', '${F3F_LOC1}', '${F3F_CUST1}', '${F3F_SUP1}', '${F3H_ITEM1}', 100);"
# --- akhir blok 3H-beta ---

# --- Fase 12B-3 irisan V6-beta (migrasi 0046 daily_account_rollups & 0047 checkpoint V6 + MMR) ---
for tbl in daily_account_rollups projection_epoch_checkpoint_v6_rows; do
  V6_RLS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = '${tbl}';")
  [[ "$V6_RLS" == "true|true" ]] || { echo "GAGAL: ${tbl} tidak ENABLE+FORCE RLS ($V6_RLS)" >&2; exit 1; }
  V6_POL=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT count(*) FROM pg_policies WHERE schemaname = 'atago' AND tablename = '${tbl}' AND policyname = 'tenant_isolation';")
  [[ "$V6_POL" == "1" ]] || { echo "GAGAL: ${tbl} tidak memiliki tenant_isolation" >&2; exit 1; }
  for role in atago_owner_reader atago_auditor; do
    d1_expect_priv "$role" "${tbl}" SELECT true
    for p in INSERT UPDATE DELETE; do d1_expect_priv "$role" "${tbl}" "$p" false; done
  done
  for role in atago_cashier_reader atago_api_user; do
    for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv "$role" "${tbl}" "$p" false; done
  done
  run_expect_fail "sesi kasir membaca ${tbl} ditolak" "42501" "permission denied for table ${tbl}" "BEGIN; SET LOCAL ROLE atago_cashier_reader; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000103'; SELECT COUNT(*) FROM atago.${tbl}; COMMIT;"
  run_expect_fail "sesi API membaca ${tbl} ditolak" "42501" "permission denied for table ${tbl}" "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '019a1101-0000-7000-8000-000000000101'; SELECT COUNT(*) FROM atago.${tbl}; COMMIT;"
done

for p in SELECT INSERT UPDATE; do d1_expect_priv atago_projector daily_account_rollups "$p" true; done
d1_expect_priv atago_projector daily_account_rollups DELETE false

for p in SELECT INSERT; do d1_expect_priv atago_projector projection_epoch_checkpoint_v6_rows "$p" true; done
for p in UPDATE DELETE; do d1_expect_priv atago_projector projection_epoch_checkpoint_v6_rows "$p" false; done

V6_DEL_TRG=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'atago.daily_account_rollups'::regclass AND tgname = 'trg_daily_account_rollups_no_delete' AND NOT tgisinternal;")
[[ "$V6_DEL_TRG" == "1" ]] || { echo "GAGAL: trigger anti-DELETE daily_account_rollups tidak ditemukan" >&2; exit 1; }

V6_IMM_TRG=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'atago.projection_epoch_checkpoint_v6_rows'::regclass AND tgname = 'trg_projection_epoch_checkpoint_v6_rows_immutable' AND NOT tgisinternal;")
[[ "$V6_IMM_TRG" == "1" ]] || { echo "GAGAL: trigger immutable projection_epoch_checkpoint_v6_rows tidak ditemukan" >&2; exit 1; }

V6_DG_TRG=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'atago.projection_epoch_checkpoints'::regclass AND tgname = 'trg_projection_epoch_checkpoints_no_v6_downgrade' AND NOT tgisinternal;")
[[ "$V6_DG_TRG" == "1" ]] || { echo "GAGAL: trigger larangan turun versi V6 tidak ditemukan" >&2; exit 1; }

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
INSERT INTO atago.daily_account_rollups (tenant_id, location_id, business_date_utc, account_code, debit_minor, credit_minor, entry_count) VALUES
  ('${D1_T1}', '00000000-0000-0000-0000-000000000000', DATE '2026-12-13', '1101', 15000, 0, 1),
  ('${D1_T2}', '${F3F_LOC1}', DATE '2026-12-13', '1101', 99000, 0, 1);
SQL

v6_rollup_view() {
  sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL
BEGIN;
SET LOCAL ROLE atago_owner_reader;
SET LOCAL app.current_session_id = '$1';
SELECT COALESCE(string_agg(debit_minor::text, ','), '') FROM atago.daily_account_rollups;
COMMIT;
SQL
}
V6_VIEW_T1=$(v6_rollup_view 019a1101-0000-7000-8000-000000000104)
[[ "$V6_VIEW_T1" == *"15000"* && "$V6_VIEW_T1" != *"99000"* ]] || { echo "GAGAL: isolasi daily_account_rollups toko 1 salah ($V6_VIEW_T1)" >&2; exit 1; }
V6_VIEW_T2=$(v6_rollup_view 019a1101-0000-7000-8000-000000000201)
[[ "$V6_VIEW_T2" == *"99000"* && "$V6_VIEW_T2" != *"15000"* ]] || { echo "GAGAL: isolasi daily_account_rollups toko 2 salah ($V6_VIEW_T2)" >&2; exit 1; }

run_expect_fail "DELETE pada daily_account_rollups ditolak trigger" "42501" "daily_account_rollups forbids DELETE" "DELETE FROM atago.daily_account_rollups WHERE tenant_id = '${D1_T1}'::uuid;"
run_expect_fail "debit_minor negatif di daily_account_rollups ditolak" "23514" "daily_account_rollups_debit_minor_check" "INSERT INTO atago.daily_account_rollups (tenant_id, location_id, business_date_utc, account_code, debit_minor, credit_minor, entry_count) VALUES ('${D1_T1}', '${F3F_LOC1}', DATE '2026-12-13', '4101', -1, 0, 1);"
run_expect_fail "snapshot_hash_v6 tanpa snapshot_hash_v5 ditolak" "23514" "chk_projection_epoch_snapshot_hash_v6_requires_v5" "BEGIN; SET LOCAL app.current_session_id = '${SESSION_T1}'; INSERT INTO atago.projection_epoch_checkpoints (tenant_id, projector_name, epoch_seq, frontier_us, offline_window_us, last_server_seq, snapshot_hash, sealed_at_us, snapshot_hash_v6, mmr_leaf_count, mmr_root, mmr_peaks) VALUES ('${D1_T1}', 'pos_m1_v6_chk', 1, 0, 100, 0, decode(repeat('11', 32), 'hex'), 8000000000000, decode(repeat('22', 32), 'hex'), 0, decode(repeat('33', 32), 'hex'), ''::bytea); COMMIT;"
run_expect_fail "mmr_peaks tidak kosong saat mmr_leaf_count = 0 ditolak" "23514" "chk_projection_epoch_mmr_peaks_len" "BEGIN; SET LOCAL app.current_session_id = '${SESSION_T1}'; INSERT INTO atago.projection_epoch_checkpoints (tenant_id, projector_name, epoch_seq, frontier_us, offline_window_us, last_server_seq, snapshot_hash, sealed_at_us, snapshot_hash_v2, snapshot_hash_v3, snapshot_hash_v4, snapshot_hash_v5, snapshot_hash_v6, mmr_leaf_count, mmr_root, mmr_peaks) VALUES ('${D1_T1}', 'pos_m1_v6_chk', 1, 0, 100, 0, decode(repeat('11', 32), 'hex'), 8000000000000, decode(repeat('11', 32), 'hex'), decode(repeat('11', 32), 'hex'), decode(repeat('11', 32), 'hex'), decode(repeat('11', 32), 'hex'), decode(repeat('22', 32), 'hex'), 0, decode(repeat('33', 32), 'hex'), decode(repeat('44', 32), 'hex')); COMMIT;"

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
BEGIN;
SET LOCAL app.current_session_id = '${SESSION_T1}';
INSERT INTO atago.projection_epoch_checkpoints (
  tenant_id, projector_name, epoch_seq, frontier_us, offline_window_us, last_server_seq,
  snapshot_hash, sealed_at_us, snapshot_hash_v2, snapshot_hash_v3, snapshot_hash_v4,
  snapshot_hash_v5, snapshot_hash_v6, mmr_leaf_count, mmr_root, mmr_peaks
) VALUES (
  '${D1_T1}', 'pos_m1_v6_chk', 1, 0, 100, 0,
  decode(repeat('11', 32), 'hex'), 8000000000000,
  decode(repeat('11', 32), 'hex'), decode(repeat('11', 32), 'hex'),
  decode(repeat('11', 32), 'hex'), decode(repeat('11', 32), 'hex'),
  decode(repeat('22', 32), 'hex'), 0, decode(repeat('33', 32), 'hex'), ''::bytea
);
INSERT INTO atago.projection_epoch_checkpoint_v6_rows (
  tenant_id, projector_name, epoch_seq, table_name, row_key, canonical_row
) VALUES (
  '${D1_T1}', 'pos_m1_v6_chk', 1, 'daily_account_rollups', '\x01'::bytea, '\x02'::bytea
);
COMMIT;
SQL

run_expect_fail "downgrade ke epoch V5-only setelah V6 ditolak trigger" "23514" "cannot downgrade epoch checkpoint after V6 has been sealed" "BEGIN; SET LOCAL app.current_session_id = '${SESSION_T1}'; INSERT INTO atago.projection_epoch_checkpoints (tenant_id, projector_name, epoch_seq, frontier_us, offline_window_us, last_server_seq, snapshot_hash, sealed_at_us, snapshot_hash_v2, snapshot_hash_v3, snapshot_hash_v4, snapshot_hash_v5) VALUES ('${D1_T1}', 'pos_m1_v6_chk', 2, 1, 100, 0, decode(repeat('11', 32), 'hex'), 8000000000001, decode(repeat('11', 32), 'hex'), decode(repeat('11', 32), 'hex'), decode(repeat('11', 32), 'hex'), decode(repeat('11', 32), 'hex')); COMMIT;"
run_expect_fail "tabel V6 di luar tujuh nama sah ditolak" "23514" "projection_epoch_checkpoint_v6_rows_table_name_check" "BEGIN; SET LOCAL app.current_session_id = '${SESSION_T1}'; INSERT INTO atago.projection_epoch_checkpoint_v6_rows (tenant_id, projector_name, epoch_seq, table_name, row_key, canonical_row) VALUES ('${D1_T1}', 'pos_m1_v6_chk', 1, 'cashier_shifts', '\x01'::bytea, '\x01'::bytea); COMMIT;"
run_expect_fail "row_key V6 kosong ditolak" "23514" "projection_epoch_checkpoint_v6_rows_row_key_check" "BEGIN; SET LOCAL app.current_session_id = '${SESSION_T1}'; INSERT INTO atago.projection_epoch_checkpoint_v6_rows (tenant_id, projector_name, epoch_seq, table_name, row_key, canonical_row) VALUES ('${D1_T1}', 'pos_m1_v6_chk', 1, 'daily_account_rollups', '\x'::bytea, '\x01'::bytea); COMMIT;"
run_expect_fail "canonical_row V6 kosong ditolak" "23514" "projection_epoch_checkpoint_v6_rows_canonical_row_check" "BEGIN; SET LOCAL app.current_session_id = '${SESSION_T1}'; INSERT INTO atago.projection_epoch_checkpoint_v6_rows (tenant_id, projector_name, epoch_seq, table_name, row_key, canonical_row) VALUES ('${D1_T1}', 'pos_m1_v6_chk', 1, 'daily_account_rollups', '\x02'::bytea, '\x'::bytea); COMMIT;"
run_expect_fail "UPDATE pada projection_epoch_checkpoint_v6_rows ditolak trigger immutable" "42501" "epoch compaction and expiration tables are append-only" "BEGIN; SET LOCAL app.current_session_id = '${SESSION_T1}'; UPDATE atago.projection_epoch_checkpoint_v6_rows SET canonical_row = '\x03'::bytea WHERE tenant_id = '${D1_T1}'::uuid AND projector_name = 'pos_m1_v6_chk' AND epoch_seq = 1; COMMIT;"
run_expect_fail "DELETE pada projection_epoch_checkpoint_v6_rows ditolak trigger immutable" "42501" "epoch compaction and expiration tables are append-only" "BEGIN; SET LOCAL app.current_session_id = '${SESSION_T1}'; DELETE FROM atago.projection_epoch_checkpoint_v6_rows WHERE tenant_id = '${D1_T1}'::uuid AND projector_name = 'pos_m1_v6_chk' AND epoch_seq = 1; COMMIT;"
# --- akhir blok V6-beta ---

# --- Fase 12B-4 irisan beta (migrasi 0048, pembayaran digital multi-kanal) ---
DP_TABLES="tenant_payment_profiles digital_payment_intents payment_webhook_deliveries digital_payment_settlements"
DP_PROF_ACTIVE='019a1101-0000-7000-8000-000000000d41'
DP_PROF_DRAIN='019a1101-0000-7000-8000-000000000d42'
DP_PROF_PENDING='019a1101-0000-7000-8000-000000000d43'
DP_PROF_SUSP='019a1101-0000-7000-8000-000000000d44'
DP_PROF_T2='019a1101-0000-7000-8000-000000000d45'
DP_PROF_NEW='019a1101-0000-7000-8000-000000000d46'
DP_INTENT1='019a1101-0000-7000-8000-000000000d51'
DP_INTENT2='019a1101-0000-7000-8000-000000000d52'
DP_INTENT3='019a1101-0000-7000-8000-000000000d53'
DP_EV1='019a1101-0000-7000-8000-000000000d61'
DP_EV2='019a1101-0000-7000-8000-000000000d62'
DP_EV3='019a1101-0000-7000-8000-000000000d63'
DP_EV4='019a1101-0000-7000-8000-000000000d64'
DP_EVN='019a1101-0000-7000-8000-000000000d6f'
DP_SESS_API='019a1101-0000-7000-8000-000000000101'
DP_SESS_CASHIER='019a1101-0000-7000-8000-000000000103'
DP_SESS_OWNER_T1='019a1101-0000-7000-8000-000000000104'
DP_SESS_OWNER_T2='019a1101-0000-7000-8000-000000000201'

dp_col_priv() {
  sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT has_column_privilege('$1', 'atago.$2', '$3', '$4')::text;"
}
dp_expect_col() {
  local got
  got=$(dp_col_priv "$1" "$2" "$3" "$4")
  [[ "$got" == "$5" ]] || { echo "GAGAL: hak kolom $4 $1 pada $2.$3 seharusnya $5 tetapi $got" >&2; exit 1; }
}
dp_settle_sql() { # event location channel bank mode ref gross mdr net intent_sql review
  echo "INSERT INTO atago.digital_payment_settlements (tenant_id, event_id, location_id, clearing_channel, settlement_bank_account, settlement_mode, external_ref, gross_minor, mdr_fee_minor, net_settled_minor, intent_id, note, occurred_at_us, needs_review) VALUES ('${D1_T1}', '$1', '$2', '$3', '$4', '$5', '$6', $7, $8, $9, ${10}, '', 1000, ${11});"
}
dp_intent_sql() { # tenant intent profile ref channel method gross
  echo "INSERT INTO atago.digital_payment_intents (tenant_id, intent_id, profile_id, location_id, provider_code, external_ref, channel_kind, method_code, gross_minor, provider_sub_account_id, payment_instruction, status, expires_at_us) VALUES ('$1', '$2', '$3', '${F3F_LOC1}', 'mock_sim', '$4', '$5', '$6', $7, NULL, 'x', 'PENDING', 1000);"
}
dp_owner_count() { # session table
  sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL | grep -E '^[0-9]+$'
BEGIN;
SET LOCAL ROLE atago_owner_reader;
SET LOCAL app.current_session_id = '$1';
SELECT count(*) FROM atago.$2;
COMMIT;
SQL
}
dp_expect_eq() { # description got want
  [[ "$2" == "$3" ]] || { echo "GAGAL: $1: didapat '$2', seharusnya '$3'" >&2; exit 1; }
}

for tbl in $DP_TABLES; do
  DP_RLS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = '${tbl}';")
  [[ "$DP_RLS" == "true|true" ]] || { echo "GAGAL: ${tbl} tidak ENABLE+FORCE RLS ($DP_RLS)" >&2; exit 1; }
  DP_POL=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT count(*) FROM pg_policies WHERE schemaname = 'atago' AND tablename = '${tbl}' AND policyname = 'tenant_isolation';")
  [[ "$DP_POL" == "1" ]] || { echo "GAGAL: ${tbl} tidak memiliki tenant_isolation" >&2; exit 1; }
  for role in atago_cashier_reader atago_api_user; do
    for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv "$role" "${tbl}" "$p" false; done
  done
  for role in atago_owner_reader atago_auditor; do
    for p in INSERT UPDATE DELETE; do d1_expect_priv "$role" "${tbl}" "$p" false; done
  done
  run_expect_fail "sesi kasir membaca ${tbl} ditolak" "42501" "permission denied for table ${tbl}" "BEGIN; SET LOCAL ROLE atago_cashier_reader; SET LOCAL app.current_session_id = '${DP_SESS_CASHIER}'; SELECT COUNT(*) FROM atago.${tbl}; COMMIT;"
  run_expect_fail "sesi API membaca ${tbl} ditolak" "42501" "permission denied for table ${tbl}" "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '${DP_SESS_API}'; SELECT COUNT(*) FROM atago.${tbl}; COMMIT;"
done

for tbl in digital_payment_intents payment_webhook_deliveries digital_payment_settlements; do
  for role in atago_owner_reader atago_auditor; do d1_expect_priv "$role" "${tbl}" SELECT true; done
done
for role in atago_owner_reader atago_auditor; do
  dp_expect_col "$role" tenant_payment_profiles provider_code SELECT true
  dp_expect_col "$role" tenant_payment_profiles lifecycle_status SELECT true
  dp_expect_col "$role" tenant_payment_profiles encrypted_credentials_blob SELECT false
done
run_expect_fail "Owner membaca encrypted_credentials_blob ditolak" "42501" "permission denied for table tenant_payment_profiles" "BEGIN; SET LOCAL ROLE atago_owner_reader; SET LOCAL app.current_session_id = '${DP_SESS_OWNER_T1}'; SELECT encrypted_credentials_blob FROM atago.tenant_payment_profiles; COMMIT;"
run_expect_fail "Owner SELECT * pada profil ditolak (kolom kredensial tertutup)" "42501" "permission denied for table tenant_payment_profiles" "BEGIN; SET LOCAL ROLE atago_owner_reader; SET LOCAL app.current_session_id = '${DP_SESS_OWNER_T1}'; SELECT * FROM atago.tenant_payment_profiles; COMMIT;"
run_expect_fail "Owner INSERT settlement ditolak" "42501" "permission denied for table digital_payment_settlements" "BEGIN; SET LOCAL ROLE atago_owner_reader; SET LOCAL app.current_session_id = '${DP_SESS_OWNER_T1}'; INSERT INTO atago.digital_payment_settlements (tenant_id, event_id, location_id, clearing_channel, settlement_bank_account, settlement_mode, external_ref, gross_minor, mdr_fee_minor, net_settled_minor, note, occurred_at_us) VALUES ('${D1_T1}', '${DP_EVN}', '${F3F_LOC1}', 'EDC_DEBIT', 'BANK_TRANSFER', 'CLEARING_SETTLEMENT', 'X', 1, 0, 1, '', 1); COMMIT;"

for tbl in tenant_payment_profiles digital_payment_intents payment_webhook_deliveries; do
  for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv atago_projector "${tbl}" "$p" false; done
done
for p in SELECT INSERT; do d1_expect_priv atago_projector digital_payment_settlements "$p" true; done
for p in UPDATE DELETE; do d1_expect_priv atago_projector digital_payment_settlements "$p" false; done
dp_expect_col atago_projector digital_payment_settlements needs_review UPDATE true
dp_expect_col atago_projector digital_payment_settlements gross_minor UPDATE false
dp_expect_col atago_projector digital_payment_settlements external_ref UPDATE false

DP_TRG=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT count(*) FROM pg_trigger WHERE NOT tgisinternal AND ((tgrelid = 'atago.digital_payment_settlements'::regclass AND tgname = 'trg_digital_payment_settlements_guard') OR (tgrelid = 'atago.digital_payment_intents'::regclass AND tgname = 'trg_digital_payment_intents_active_profile'));")
dp_expect_eq "pemicu 0048 lengkap" "$DP_TRG" "2"

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
INSERT INTO atago.tenant_payment_profiles (tenant_id, profile_id, location_id, routing_mode, provider_code, provider_sub_account_id, masked_payout_account, lifecycle_status, encrypted_credentials_blob) VALUES
  ('${D1_T1}', '${DP_PROF_ACTIVE}', NULL, 'PLATFORM_SUB_ACCOUNT', 'mock_sim', 'SUB-1', '****1234', 'ACTIVE', NULL),
  ('${D1_T1}', '${DP_PROF_DRAIN}', '${F3F_LOC1}', 'TENANT_OWNED_CREDENTIALS', 'mock_sim', NULL, NULL, 'DRAINING_ONLY', decode('0102', 'hex')),
  ('${D1_T1}', '${DP_PROF_PENDING}', NULL, 'PLATFORM_SUB_ACCOUNT', 'mock_sim', NULL, NULL, 'PENDING_KYC', NULL),
  ('${D1_T1}', '${DP_PROF_SUSP}', NULL, 'PLATFORM_SUB_ACCOUNT', 'mock_sim', NULL, NULL, 'SUSPENDED', NULL),
  ('${D1_T2}', '${DP_PROF_T2}', NULL, 'TENANT_OWNED_CREDENTIALS', 'mock_sim', NULL, NULL, 'ACTIVE', decode('0304', 'hex'));
INSERT INTO atago.digital_payment_intents (tenant_id, intent_id, profile_id, location_id, provider_code, external_ref, channel_kind, method_code, gross_minor, provider_sub_account_id, payment_instruction, status, expires_at_us) VALUES
  ('${D1_T1}', '${DP_INTENT1}', '${DP_PROF_ACTIVE}', '${F3F_LOC1}', 'mock_sim', 'INT-1', 'DYNAMIC_QRIS', 'BANK_QRIS', 100000, 'SUB-1', 'qr-string', 'PENDING', 1000);
INSERT INTO atago.payment_webhook_deliveries (tenant_id, provider_code, delivery_key, payload_sha256, source_kind, external_ref, received_at_us, processing_status) VALUES
  ('${D1_T1}', 'mock_sim', 'DLV-1', decode(repeat('ab', 32), 'hex'), 'WEBHOOK', 'INT-1', 1000, 'RECEIVED');
INSERT INTO atago.digital_payment_settlements (tenant_id, event_id, location_id, clearing_channel, settlement_bank_account, settlement_mode, external_ref, gross_minor, mdr_fee_minor, net_settled_minor, intent_id, note, occurred_at_us, needs_review) VALUES
  ('${D1_T1}', '${DP_EV1}', '${F3F_LOC1}', 'EDC_DEBIT', 'BANK_TRANSFER', 'CLEARING_SETTLEMENT', 'ED-1', 50000, 0, 50000, NULL, '', 1000, false),
  ('${D1_T1}', '${DP_EV2}', '${F3F_LOC1}', 'QRIS_STATIC', 'BANK_QRIS', 'STATIC_MDR_DEDUCTION', 'BATCH-S', 200000, 1400, 198600, NULL, '', 1001, false),
  ('${D1_T1}', '${DP_EV3}', '${F3F_LOC1}', 'VIRTUAL_ACCOUNT', 'BANK_TRANSFER', 'ORPHAN_OVERPAYMENT', 'VA-1', 30000, 300, 29700, '${DP_INTENT1}', '', 1002, true),
  ('${D1_T2}', '${DP_EV4}', '${F3F_LOC1}', 'EDC_DEBIT', 'BANK_TRANSFER', 'CLEARING_SETTLEMENT', 'ED-1', 7000, 0, 7000, NULL, '', 1003, false);
SQL

dp_expect_eq "Owner toko 1 melihat 3 settlement" "$(dp_owner_count "${DP_SESS_OWNER_T1}" digital_payment_settlements)" "3"
dp_expect_eq "Owner toko 2 melihat 1 settlement" "$(dp_owner_count "${DP_SESS_OWNER_T2}" digital_payment_settlements)" "1"
dp_expect_eq "Owner toko 1 melihat 4 profil" "$(dp_owner_count "${DP_SESS_OWNER_T1}" tenant_payment_profiles)" "4"
dp_expect_eq "Owner toko 2 melihat 1 profil" "$(dp_owner_count "${DP_SESS_OWNER_T2}" tenant_payment_profiles)" "1"
dp_expect_eq "Owner toko 1 melihat 1 intent" "$(dp_owner_count "${DP_SESS_OWNER_T1}" digital_payment_intents)" "1"
dp_expect_eq "Owner toko 2 melihat 0 intent" "$(dp_owner_count "${DP_SESS_OWNER_T2}" digital_payment_intents)" "0"
dp_expect_eq "Owner toko 1 melihat 1 pengiriman webhook" "$(dp_owner_count "${DP_SESS_OWNER_T1}" payment_webhook_deliveries)" "1"
dp_expect_eq "Owner toko 2 melihat 0 pengiriman webhook" "$(dp_owner_count "${DP_SESS_OWNER_T2}" payment_webhook_deliveries)" "0"

run_expect_fail "PLATFORM_SUB_ACCOUNT dengan blob kredensial ditolak" "23514" "chk_payment_profiles_platform_no_blob" "INSERT INTO atago.tenant_payment_profiles (tenant_id, profile_id, routing_mode, provider_code, lifecycle_status, encrypted_credentials_blob) VALUES ('${D1_T1}', '${DP_PROF_NEW}', 'PLATFORM_SUB_ACCOUNT', 'mock_sim', 'ACTIVE', decode('01', 'hex'));"
run_expect_fail "lifecycle_status tidak sah ditolak" "23514" "tenant_payment_profiles_lifecycle_status_check" "INSERT INTO atago.tenant_payment_profiles (tenant_id, profile_id, routing_mode, provider_code, lifecycle_status) VALUES ('${D1_T1}', '${DP_PROF_NEW}', 'PLATFORM_SUB_ACCOUNT', 'mock_sim', 'DELETED');"
run_expect_fail "routing_mode tidak sah ditolak" "23514" "tenant_payment_profiles_routing_mode_check" "INSERT INTO atago.tenant_payment_profiles (tenant_id, profile_id, routing_mode, provider_code, lifecycle_status) VALUES ('${D1_T1}', '${DP_PROF_NEW}', 'SHARED', 'mock_sim', 'ACTIVE');"
run_expect_fail "profile_id nol ditolak" "23514" "tenant_payment_profiles_profile_id_check" "INSERT INTO atago.tenant_payment_profiles (tenant_id, profile_id, routing_mode, provider_code, lifecycle_status) VALUES ('${D1_T1}', '${D1_ZERO}', 'PLATFORM_SUB_ACCOUNT', 'mock_sim', 'ACTIVE');"

run_expect_fail "intent pada profil DRAINING_ONLY ditolak" "23514" "requires an ACTIVE payment profile" "$(dp_intent_sql "${D1_T1}" "${DP_INTENT2}" "${DP_PROF_DRAIN}" INT-D DYNAMIC_QRIS BANK_QRIS 1000)"
run_expect_fail "intent pada profil PENDING_KYC ditolak" "23514" "requires an ACTIVE payment profile" "$(dp_intent_sql "${D1_T1}" "${DP_INTENT2}" "${DP_PROF_PENDING}" INT-P DYNAMIC_QRIS BANK_QRIS 1000)"
run_expect_fail "intent pada profil SUSPENDED ditolak" "23514" "requires an ACTIVE payment profile" "$(dp_intent_sql "${D1_T1}" "${DP_INTENT2}" "${DP_PROF_SUSP}" INT-S DYNAMIC_QRIS BANK_QRIS 1000)"
run_expect_fail "intent pada profil yang tidak ada ditolak" "23503" "violates foreign key constraint" "$(dp_intent_sql "${D1_T1}" "${DP_INTENT2}" "${DP_PROF_NEW}" INT-N DYNAMIC_QRIS BANK_QRIS 1000)"
run_expect_fail "intent toko 2 memakai profil toko 1 ditolak" "23503" "violates foreign key constraint" "$(dp_intent_sql "${D1_T2}" "${DP_INTENT2}" "${DP_PROF_ACTIVE}" INT-X DYNAMIC_QRIS BANK_QRIS 1000)"
run_expect_fail "external_ref intent ganda per penyedia ditolak" "23505" "duplicate key value violates unique constraint" "$(dp_intent_sql "${D1_T1}" "${DP_INTENT2}" "${DP_PROF_ACTIVE}" INT-1 DYNAMIC_QRIS BANK_QRIS 1000)"
run_expect_fail "gross_minor intent nol ditolak" "23514" "digital_payment_intents_gross_minor_check" "$(dp_intent_sql "${D1_T1}" "${DP_INTENT2}" "${DP_PROF_ACTIVE}" INT-Z DYNAMIC_QRIS BANK_QRIS 0)"
run_expect_fail "VIRTUAL_ACCOUNT dengan BANK_QRIS ditolak" "23514" "chk_payment_intents_va_bank" "$(dp_intent_sql "${D1_T1}" "${DP_INTENT2}" "${DP_PROF_ACTIVE}" INT-V VIRTUAL_ACCOUNT BANK_QRIS 1000)"
run_expect_fail "status intent tidak sah ditolak" "23514" "digital_payment_intents_status_check" "UPDATE atago.digital_payment_intents SET status = 'LOST' WHERE tenant_id = '${D1_T1}'::uuid;"

run_expect_fail "pengiriman webhook ganda ditolak (idempotensi)" "23505" "payment_webhook_deliveries_pkey" "INSERT INTO atago.payment_webhook_deliveries (tenant_id, provider_code, delivery_key, payload_sha256, source_kind, external_ref, received_at_us, processing_status) VALUES ('${D1_T1}', 'mock_sim', 'DLV-1', decode(repeat('ab', 32), 'hex'), 'ACTIVE_PULL', 'INT-1', 2000, 'RECEIVED');"
run_expect_fail "payload_sha256 bukan 32 byte ditolak" "23514" "payment_webhook_deliveries_payload_sha256_check" "INSERT INTO atago.payment_webhook_deliveries (tenant_id, provider_code, delivery_key, payload_sha256, source_kind, external_ref, received_at_us, processing_status) VALUES ('${D1_T1}', 'mock_sim', 'DLV-2', decode('abab', 'hex'), 'WEBHOOK', 'INT-1', 2000, 'RECEIVED');"
run_expect_fail "source_kind tidak sah ditolak" "23514" "payment_webhook_deliveries_source_kind_check" "INSERT INTO atago.payment_webhook_deliveries (tenant_id, provider_code, delivery_key, payload_sha256, source_kind, external_ref, received_at_us, processing_status) VALUES ('${D1_T1}', 'mock_sim', 'DLV-3', decode(repeat('ab', 32), 'hex'), 'EMAIL', 'INT-1', 2000, 'RECEIVED');"
run_expect_fail "processing_status huruf kecil ditolak" "23514" "payment_webhook_deliveries_processing_status_check" "INSERT INTO atago.payment_webhook_deliveries (tenant_id, provider_code, delivery_key, payload_sha256, source_kind, external_ref, received_at_us, processing_status) VALUES ('${D1_T1}', 'mock_sim', 'DLV-4', decode(repeat('ab', 32), 'hex'), 'WEBHOOK', 'INT-1', 2000, 'received');"

run_expect_fail "QRIS_STATIC pada CLEARING_SETTLEMENT ditolak" "23514" "chk_digital_settlements_matrix" "$(dp_settle_sql "${DP_EVN}" "${F3F_LOC1}" QRIS_STATIC BANK_QRIS CLEARING_SETTLEMENT R1 100 0 100 NULL false)"
run_expect_fail "STATIC_MDR_DEDUCTION dengan MDR 0 ditolak" "23514" "chk_digital_settlements_matrix" "$(dp_settle_sql "${DP_EVN}" "${F3F_LOC1}" QRIS_STATIC BANK_QRIS STATIC_MDR_DEDUCTION R2 100 0 100 NULL false)"
run_expect_fail "STATIC_MDR_DEDUCTION dengan intent_id ditolak" "23514" "chk_digital_settlements_matrix" "$(dp_settle_sql "${DP_EVN}" "${F3F_LOC1}" QRIS_STATIC BANK_QRIS STATIC_MDR_DEDUCTION R3 100 10 90 "'${DP_INTENT1}'" false)"
run_expect_fail "VIRTUAL_ACCOUNT dengan BANK_QRIS ditolak" "23514" "chk_digital_settlements_matrix" "$(dp_settle_sql "${DP_EVN}" "${F3F_LOC1}" VIRTUAL_ACCOUNT BANK_QRIS CLEARING_SETTLEMENT R4 100 0 100 NULL false)"
run_expect_fail "EDC_CREDIT dengan BANK_QRIS ditolak" "23514" "chk_digital_settlements_matrix" "$(dp_settle_sql "${DP_EVN}" "${F3F_LOC1}" EDC_CREDIT BANK_QRIS CLEARING_SETTLEMENT R5 100 0 100 NULL false)"
run_expect_fail "ORPHAN_OVERPAYMENT tanpa intent_id ditolak" "23514" "chk_digital_settlements_matrix" "$(dp_settle_sql "${DP_EVN}" "${F3F_LOC1}" QRIS_DYNAMIC BANK_QRIS ORPHAN_OVERPAYMENT R6 100 0 100 NULL true)"
run_expect_fail "ORPHAN_OVERPAYMENT tanpa needs_review ditolak" "23514" "chk_digital_settlements_orphan_review" "$(dp_settle_sql "${DP_EVN}" "${F3F_LOC1}" QRIS_DYNAMIC BANK_QRIS ORPHAN_OVERPAYMENT R7 100 0 100 "'${DP_INTENT1}'" false)"
run_expect_fail "gross tidak sama net + mdr ditolak" "23514" "chk_digital_settlements_gross_split" "$(dp_settle_sql "${DP_EVN}" "${F3F_LOC1}" EDC_DEBIT BANK_TRANSFER CLEARING_SETTLEMENT R8 100 0 50 NULL false)"
run_expect_fail "location_id nol pada settlement ditolak" "23514" "digital_payment_settlements_location_id_check" "$(dp_settle_sql "${DP_EVN}" "${D1_ZERO}" EDC_DEBIT BANK_TRANSFER CLEARING_SETTLEMENT R9 100 0 100 NULL false)"
run_expect_fail "external_ref settlement kosong ditolak" "23514" "digital_payment_settlements_external_ref_check" "$(dp_settle_sql "${DP_EVN}" "${F3F_LOC1}" EDC_DEBIT BANK_TRANSFER CLEARING_SETTLEMENT ' ' 100 0 100 NULL false)"

run_expect_fail "UPDATE gross_minor settlement ditolak pemicu" "42501" "only allows setting needs_review to true" "UPDATE atago.digital_payment_settlements SET gross_minor = gross_minor + 1 WHERE tenant_id = '${D1_T1}'::uuid AND event_id = '${DP_EV1}'::uuid;"
run_expect_fail "UPDATE needs_review ke false ditolak pemicu" "42501" "only allows setting needs_review to true" "UPDATE atago.digital_payment_settlements SET needs_review = false WHERE tenant_id = '${D1_T1}'::uuid AND event_id = '${DP_EV3}'::uuid;"
run_expect_fail "UPDATE note bersama needs_review ditolak pemicu" "42501" "only allows setting needs_review to true" "UPDATE atago.digital_payment_settlements SET needs_review = true, note = 'diubah' WHERE tenant_id = '${D1_T1}'::uuid AND event_id = '${DP_EV1}'::uuid;"
run_expect_fail "DELETE settlement ditolak pemicu" "42501" "digital_payment_settlements forbids DELETE" "DELETE FROM atago.digital_payment_settlements WHERE tenant_id = '${D1_T1}'::uuid;"

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null -c "UPDATE atago.digital_payment_settlements SET needs_review = true WHERE tenant_id = '${D1_T1}'::uuid AND event_id = '${DP_EV1}'::uuid;"
DP_FLAGGED=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT count(*) FROM atago.digital_payment_settlements WHERE tenant_id = '${D1_T1}'::uuid AND needs_review;")
dp_expect_eq "menyalakan needs_review diizinkan" "$DP_FLAGGED" "2"

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null -c "$(dp_intent_sql "${D1_T1}" "${DP_INTENT3}" "${DP_PROF_ACTIVE}" INT-OK DYNAMIC_QRIS BANK_QRIS 1000)"
# --- akhir blok 12B-4 beta ---
# --- Fase 12B-4 irisan gamma 1a (migrasi 0049, batas sesi Owner laporan, E-249) ---
OG_T1='019a1101-0000-7000-8000-000000000001'
OG_T2='019a1101-0000-7000-8000-000000000002'
OG_A1='019a1101-0000-7000-8000-0000000000a1'
OG_A2='019a1101-0000-7000-8000-0000000000a2'
og_priv() { # role
  sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT has_function_privilege('$1', 'atago.current_lane_b_session()', 'EXECUTE')::text;"
}
og_tenants() { # session_id -> tenant yang dikembalikan batas Owner bagi atago_owner_reader ('-' jika kosong)
  sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL | grep -E '^[0-9a-f-]+$'
BEGIN;
SET LOCAL ROLE atago_owner_reader;
SET LOCAL app.current_session_id = '$1';
SELECT COALESCE(string_agg(tenant_id::text, ','), '-') FROM atago.current_lane_b_session();
COMMIT;
SQL
}
og_expect() { # label got want
  [[ "$2" == "$3" ]] || { echo "GAGAL: $1 seharusnya $3 tetapi $2" >&2; exit 1; }
}
og_expect "EXECUTE current_lane_b_session atago_owner_reader" "$(og_priv atago_owner_reader)" "true"
og_expect "EXECUTE current_lane_b_session atago_cashier_reader" "$(og_priv atago_cashier_reader)" "false"
og_expect "EXECUTE current_lane_b_session atago_api_user" "$(og_priv atago_api_user)" "false"
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null -c "UPDATE atago.actors SET role_name = 'OWNER' WHERE tenant_id = '${OG_T1}'::uuid AND actor_id = '${OG_A1}'::uuid;"
og_expect "sesi OWNER tenant 1 hanya melihat tenant 1" "$(og_tenants "${DP_SESS_OWNER_T1}")" "${OG_T1}"
og_expect "sesi OWNER dengan aktor non-OWNER ditolak" "$(og_tenants "${DP_SESS_OWNER_T2}")" "-"
og_expect "sesi kasir ditolak batas Owner" "$(og_tenants "${DP_SESS_CASHIER}")" "-"
og_expect "sesi API ditolak batas Owner" "$(og_tenants "${DP_SESS_API}")" "-"
og_expect "sesi acak ditolak batas Owner" "$(og_tenants '019a1101-0000-7000-8000-00000000ffff')" "-"
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null -c "UPDATE atago.actors SET role_name = 'OWNER' WHERE tenant_id = '${OG_T2}'::uuid AND actor_id = '${OG_A2}'::uuid;"
og_expect "sesi OWNER tenant 2 hanya melihat tenant 2" "$(og_tenants "${DP_SESS_OWNER_T2}")" "${OG_T2}"
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null -c "UPDATE atago.sessions SET revoked_at = now() WHERE session_id = '${DP_SESS_OWNER_T1}'::uuid;"
og_expect "sesi OWNER yang dicabut ditolak" "$(og_tenants "${DP_SESS_OWNER_T1}")" "-"
# --- akhir blok 12B-4 gamma 1a ---
# --- Fase 12B-4 irisan gamma 1b (migrasi 0050, proyeksi laporan Owner, E-245..E-247) ---
G1B_TABLES="sales_return_line_costs sale_payment_legs"
G1B_SESS_OWNER_T1='019a1101-0000-7000-8000-0000000001e5'
G1B_RET1='019a1101-0000-7000-8000-000000000e11'
G1B_RET2='019a1101-0000-7000-8000-000000000e12'
G1B_RETN='019a1101-0000-7000-8000-000000000e1f'
G1B_SALE1='019a1101-0000-7000-8000-000000000e21'
G1B_SALE2='019a1101-0000-7000-8000-000000000e22'
G1B_SALEN='019a1101-0000-7000-8000-000000000e2f'
G1B_REV1='019a1101-0000-7000-8000-000000000e31'
G1B_SHIFT1='019a1101-0000-7000-8000-000000000e41'

for tbl in $G1B_TABLES; do
  G1B_RLS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = '${tbl}';")
  dp_expect_eq "${tbl} ENABLE+FORCE RLS" "$G1B_RLS" "true|true"
  G1B_POL=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT count(*) FROM pg_policies WHERE schemaname = 'atago' AND tablename = '${tbl}' AND policyname = 'tenant_isolation';")
  dp_expect_eq "${tbl} kebijakan tenant_isolation" "$G1B_POL" "1"
  for role in atago_cashier_reader atago_api_user; do
    for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv "$role" "${tbl}" "$p" false; done
  done
  for role in atago_owner_reader atago_auditor; do
    d1_expect_priv "$role" "${tbl}" SELECT true
    for p in INSERT UPDATE DELETE; do d1_expect_priv "$role" "${tbl}" "$p" false; done
  done
  for p in SELECT INSERT; do d1_expect_priv atago_projector "${tbl}" "$p" true; done
  for p in UPDATE DELETE; do d1_expect_priv atago_projector "${tbl}" "$p" false; done
  run_expect_fail "sesi kasir membaca ${tbl} ditolak" "42501" "permission denied for table ${tbl}" "BEGIN; SET LOCAL ROLE atago_cashier_reader; SET LOCAL app.current_session_id = '${DP_SESS_CASHIER}'; SELECT COUNT(*) FROM atago.${tbl}; COMMIT;"
  run_expect_fail "sesi API membaca ${tbl} ditolak" "42501" "permission denied for table ${tbl}" "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '${DP_SESS_API}'; SELECT COUNT(*) FROM atago.${tbl}; COMMIT;"
done

for col in status reversed_by_event_id shift_id needs_review; do
  dp_expect_col atago_projector sale_payment_legs "$col" UPDATE true
done
for col in tenant_id sale_event_id leg_no location_id actor_id method_code account_code amount_minor external_ref occurred_at_us; do
  dp_expect_col atago_projector sale_payment_legs "$col" UPDATE false
done
for col in cost_minor restocked needs_review; do
  dp_expect_col atago_projector sales_return_line_costs "$col" UPDATE false
done

G1B_TRG=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT count(*) FROM pg_trigger WHERE NOT tgisinternal AND ((tgrelid = 'atago.sales_return_line_costs'::regclass AND tgname = 'trg_sales_return_line_costs_immutable') OR (tgrelid = 'atago.sale_payment_legs'::regclass AND tgname = 'trg_sale_payment_legs_guard'));")
dp_expect_eq "pemicu 0050 lengkap" "$G1B_TRG" "2"

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES
  ('${G1B_SESS_OWNER_T1}', '${D1_T1}', '019a1101-0000-7000-8000-0000000000d1', '${OG_A1}', 'OWNER', now() + interval '1 hour');
INSERT INTO atago.sales_return_line_costs (tenant_id, return_event_id, return_line_no, location_id, occurred_at_us, cost_minor, restocked, needs_review) VALUES
  ('${D1_T1}', '${G1B_RET1}', 0, '${F3F_LOC1}', 1000, 12000, true, false),
  ('${D1_T1}', '${G1B_RET1}', 1, '${F3F_LOC1}', 1000, 0, false, false),
  ('${D1_T2}', '${G1B_RET2}', 0, '${F3F_LOC1}', 1001, 5000, true, false);
INSERT INTO atago.sale_payment_legs (tenant_id, sale_event_id, leg_no, location_id, actor_id, method_code, account_code, amount_minor, external_ref, occurred_at_us, status, reversed_by_event_id, shift_id, needs_review) VALUES
  ('${D1_T1}', '${G1B_SALE1}', 0, '${F3F_LOC1}', '${OG_A1}', 'CASH', 'CASH_DRAWER', 50000, '', 2000, 'ACTIVE', NULL, '${G1B_SHIFT1}', false),
  ('${D1_T1}', '${G1B_SALE1}', 1, '${F3F_LOC1}', '${OG_A1}', 'EDC_DEBIT', 'CLEARING_EDC_DEBIT', 25000, 'TRACE-1', 2000, 'ACTIVE', NULL, NULL, true),
  ('${D1_T2}', '${G1B_SALE2}', 0, '${F3F_LOC1}', '${OG_A2}', 'BANK_QRIS', 'BANK_QRIS', 15000, '', 2001, 'ACTIVE', NULL, NULL, true);
SQL

dp_expect_eq "Owner T1 melihat 2 sales_return_line_costs" "$(dp_owner_count "${G1B_SESS_OWNER_T1}" sales_return_line_costs)" "2"
dp_expect_eq "Owner T2 melihat 1 sales_return_line_costs" "$(dp_owner_count "${DP_SESS_OWNER_T2}" sales_return_line_costs)" "1"
dp_expect_eq "Owner T1 melihat 2 sale_payment_legs" "$(dp_owner_count "${G1B_SESS_OWNER_T1}" sale_payment_legs)" "2"
dp_expect_eq "Owner T2 melihat 1 sale_payment_legs" "$(dp_owner_count "${DP_SESS_OWNER_T2}" sale_payment_legs)" "1"

run_expect_fail "Owner INSERT sales_return_line_costs ditolak" "42501" "permission denied for table sales_return_line_costs" "BEGIN; SET LOCAL ROLE atago_owner_reader; SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}'; INSERT INTO atago.sales_return_line_costs (tenant_id, return_event_id, return_line_no, location_id, occurred_at_us, cost_minor, restocked) VALUES ('${D1_T1}', '${G1B_RETN}', 0, '${F3F_LOC1}', 1, 0, false); COMMIT;"
run_expect_fail "Owner INSERT sale_payment_legs ditolak" "42501" "permission denied for table sale_payment_legs" "BEGIN; SET LOCAL ROLE atago_owner_reader; SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}'; INSERT INTO atago.sale_payment_legs (tenant_id, sale_event_id, leg_no, location_id, actor_id, method_code, account_code, amount_minor, external_ref, occurred_at_us, shift_id, needs_review) VALUES ('${D1_T1}', '${G1B_SALEN}', 0, '${F3F_LOC1}', '${OG_A1}', 'CASH', 'CASH_DRAWER', 100, '', 1, NULL, true); COMMIT;"

run_expect_fail "sales_return_line_costs unrestocked dengan cost > 0 ditolak" "23514" "chk_sales_return_line_costs_unrestocked_zero" "INSERT INTO atago.sales_return_line_costs (tenant_id, return_event_id, return_line_no, location_id, occurred_at_us, cost_minor, restocked) VALUES ('${D1_T1}', '${G1B_RETN}', 0, '${F3F_LOC1}', 1, 100, false);"
run_expect_fail "sales_return_line_costs cost negatif ditolak" "23514" "sales_return_line_costs_cost_minor_check" "INSERT INTO atago.sales_return_line_costs (tenant_id, return_event_id, return_line_no, location_id, occurred_at_us, cost_minor, restocked) VALUES ('${D1_T1}', '${G1B_RETN}', 0, '${F3F_LOC1}', 1, -1, true);"
run_expect_fail "sales_return_line_costs location nol ditolak" "23514" "sales_return_line_costs_location_id_check" "INSERT INTO atago.sales_return_line_costs (tenant_id, return_event_id, return_line_no, location_id, occurred_at_us, cost_minor, restocked) VALUES ('${D1_T1}', '${G1B_RETN}', 0, '${D1_ZERO}', 1, 0, false);"

run_expect_fail "sale_payment_legs pasangan method/account salah ditolak" "23514" "chk_sale_payment_legs_method_account" "INSERT INTO atago.sale_payment_legs (tenant_id, sale_event_id, leg_no, location_id, actor_id, method_code, account_code, amount_minor, external_ref, occurred_at_us, shift_id, needs_review) VALUES ('${D1_T1}', '${G1B_SALEN}', 0, '${F3F_LOC1}', '${OG_A1}', 'CASH', 'BANK_QRIS', 100, '', 1, NULL, true);"
run_expect_fail "sale_payment_legs leg_no >= 8 ditolak" "23514" "sale_payment_legs_leg_no_check" "INSERT INTO atago.sale_payment_legs (tenant_id, sale_event_id, leg_no, location_id, actor_id, method_code, account_code, amount_minor, external_ref, occurred_at_us, shift_id, needs_review) VALUES ('${D1_T1}', '${G1B_SALEN}', 8, '${F3F_LOC1}', '${OG_A1}', 'CASH', 'CASH_DRAWER', 100, '', 1, NULL, true);"
run_expect_fail "sale_payment_legs amount_minor 0 ditolak" "23514" "sale_payment_legs_amount_minor_check" "INSERT INTO atago.sale_payment_legs (tenant_id, sale_event_id, leg_no, location_id, actor_id, method_code, account_code, amount_minor, external_ref, occurred_at_us, shift_id, needs_review) VALUES ('${D1_T1}', '${G1B_SALEN}', 0, '${F3F_LOC1}', '${OG_A1}', 'CASH', 'CASH_DRAWER', 0, '', 1, NULL, true);"
run_expect_fail "sale_payment_legs clearing tanpa external_ref ditolak" "23514" "chk_sale_payment_legs_clearing_ref" "INSERT INTO atago.sale_payment_legs (tenant_id, sale_event_id, leg_no, location_id, actor_id, method_code, account_code, amount_minor, external_ref, occurred_at_us, shift_id, needs_review) VALUES ('${D1_T1}', '${G1B_SALEN}', 0, '${F3F_LOC1}', '${OG_A1}', 'DIGITAL_CLEARING', 'CLEARING_DIGITAL_PAYMENT', 100, '   ', 1, NULL, true);"
run_expect_fail "sale_payment_legs tanpa shift dan needs_review false ditolak" "23514" "chk_sale_payment_legs_unattributed_review" "INSERT INTO atago.sale_payment_legs (tenant_id, sale_event_id, leg_no, location_id, actor_id, method_code, account_code, amount_minor, external_ref, occurred_at_us, shift_id, needs_review) VALUES ('${D1_T1}', '${G1B_SALEN}', 0, '${F3F_LOC1}', '${OG_A1}', 'CASH', 'CASH_DRAWER', 100, '', 1, NULL, false);"
run_expect_fail "sale_payment_legs REVERSED tanpa reversed_by ditolak" "23514" "chk_sale_payment_legs_reversal" "INSERT INTO atago.sale_payment_legs (tenant_id, sale_event_id, leg_no, location_id, actor_id, method_code, account_code, amount_minor, external_ref, occurred_at_us, status, reversed_by_event_id, shift_id, needs_review) VALUES ('${D1_T1}', '${G1B_SALEN}', 0, '${F3F_LOC1}', '${OG_A1}', 'CASH', 'CASH_DRAWER', 100, '', 1, 'REVERSED', NULL, NULL, true);"
run_expect_fail "sale_payment_legs REVERSED oleh diri sendiri ditolak" "23514" "chk_sale_payment_legs_reversal" "INSERT INTO atago.sale_payment_legs (tenant_id, sale_event_id, leg_no, location_id, actor_id, method_code, account_code, amount_minor, external_ref, occurred_at_us, status, reversed_by_event_id, shift_id, needs_review) VALUES ('${D1_T1}', '${G1B_SALEN}', 0, '${F3F_LOC1}', '${OG_A1}', 'CASH', 'CASH_DRAWER', 100, '', 1, 'REVERSED', '${G1B_SALEN}', NULL, true);"

run_expect_fail "UPDATE sales_return_line_costs ditolak pemicu" "42501" "epoch compaction and expiration tables are append-only" "UPDATE atago.sales_return_line_costs SET cost_minor = 1 WHERE tenant_id = '${D1_T1}'::uuid AND return_event_id = '${G1B_RET1}'::uuid AND return_line_no = 0;"
run_expect_fail "DELETE sales_return_line_costs ditolak pemicu" "42501" "epoch compaction and expiration tables are append-only" "DELETE FROM atago.sales_return_line_costs WHERE tenant_id = '${D1_T1}'::uuid;"

run_expect_fail "DELETE sale_payment_legs ditolak pemicu" "42501" "sale_payment_legs forbids DELETE" "DELETE FROM atago.sale_payment_legs WHERE tenant_id = '${D1_T1}'::uuid;"
run_expect_fail "UPDATE amount_minor sale_payment_legs ditolak pemicu" "42501" "sale_payment_legs immutable columns cannot be modified" "UPDATE atago.sale_payment_legs SET amount_minor = 99999 WHERE tenant_id = '${D1_T1}'::uuid AND sale_event_id = '${G1B_SALE1}'::uuid AND leg_no = 0;"

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null -c "UPDATE atago.sale_payment_legs SET shift_id = '${G1B_SHIFT1}', needs_review = false WHERE tenant_id = '${D1_T1}'::uuid AND sale_event_id = '${G1B_SALE1}'::uuid AND leg_no = 1;"
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null -c "UPDATE atago.sale_payment_legs SET status = 'REVERSED', reversed_by_event_id = '${G1B_REV1}' WHERE tenant_id = '${D1_T1}'::uuid AND sale_event_id = '${G1B_SALE1}'::uuid;"
G1B_REV_CNT=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT count(*) FROM atago.sale_payment_legs WHERE tenant_id = '${D1_T1}'::uuid AND sale_event_id = '${G1B_SALE1}'::uuid AND status = 'REVERSED' AND shift_id = '${G1B_SHIFT1}'::uuid;")
dp_expect_eq "transisi atribusi shift dan REVERSED sah" "$G1B_REV_CNT" "2"

run_expect_fail "mengembalikan REVERSED ke ACTIVE ditolak pemicu" "42501" "sale_payment_legs reversal is irreversible" "UPDATE atago.sale_payment_legs SET status = 'ACTIVE', reversed_by_event_id = NULL WHERE tenant_id = '${D1_T1}'::uuid AND sale_event_id = '${G1B_SALE1}'::uuid AND leg_no = 0;"
# --- akhir blok 12B-4 gamma 1b ---
# --- Fase 12B-4 irisan gamma 3 (migrasi 0051, RPC profil/intent/webhook & GATEWAY_SETTLER, E-250..E-257) ---
G3_PROF1='019a1101-0000-7000-8000-000000000f11'
G3_PROF2='019a1101-0000-7000-8000-000000000f12'
G3_INT1='019a1101-0000-7000-8000-000000000f21'
G3_INT2='019a1101-0000-7000-8000-000000000f22'
G3_INT3='019a1101-0000-7000-8000-000000000f23'
G3_INT4='019a1101-0000-7000-8000-000000000f24'
G3_DEV1='019a1101-0000-7000-8000-0000000000d1'
G3_DEV_VT='019a1101-0000-7000-8000-000000000fd9'
G3_ACT_NOCERT='019a1101-0000-7000-8000-000000000fa9'
G3_CERT1='019a1101-0000-7000-8000-000000000fc1'

G3_RLS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = 'tenant_gateway_settlers';")
dp_expect_eq "tenant_gateway_settlers ENABLE+FORCE RLS" "$G3_RLS" "true|true"
G3_POL=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT count(*) FROM pg_policies WHERE schemaname = 'atago' AND tablename = 'tenant_gateway_settlers' AND policyname = 'tenant_isolation';")
dp_expect_eq "tenant_gateway_settlers kebijakan tenant_isolation" "$G3_POL" "1"

for role in atago_cashier_reader atago_api_user atago_projector; do
  for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv "$role" tenant_gateway_settlers "$p" false; done
done
for role in atago_owner_reader atago_auditor; do
  d1_expect_priv "$role" tenant_gateway_settlers SELECT true
  for p in INSERT UPDATE DELETE; do d1_expect_priv "$role" tenant_gateway_settlers "$p" false; done
  dp_expect_col "$role" tenant_payment_profiles settlement_bank_account SELECT true
  dp_expect_col "$role" tenant_payment_profiles encrypted_credentials_blob SELECT false
done

g3_fn_priv() { # role sig
  sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT has_function_privilege('$1', '$2', 'EXECUTE')::text;"
}
g3_expect_fn() { # role sig want
  local got
  got=$(g3_fn_priv "$1" "$2")
  dp_expect_eq "EXECUTE $1 pada $2" "$got" "$3"
}

G3_AUTH_FNS=(
  "atago.dp_lane_b_upsert_profile(uuid,uuid,uuid,text,text,text,text,text,text,bytea)"
  "atago.dp_lane_b_configure_gateway_settler(uuid,uuid,uuid,text)"
  "atago.dp_resolve_intent_by_external_ref(text,text,text)"
  "atago.dp_evaluate_gateway_delivery(uuid,uuid,text,text,bytea,text,text,bigint,text,text,bigint,bigint,bigint)"
  "atago.dp_settler_commit_event(uuid,uuid,text,text,uuid,uuid,uuid,bytea,bytea,bigint,bytea,bytea,bytea,bytea,text,bigint,bigint)"
)
G3_API_FNS=(
  "atago.dp_api_prepare_intent(uuid,uuid,uuid,uuid,text,bigint)"
  "atago.dp_api_persist_intent(uuid,uuid,uuid,uuid,text,text,text,text,bigint,text,text,bigint)"
  "atago.dp_api_get_intent(uuid,uuid)"
  "atago.dp_api_cancel_intent(uuid,uuid)"
)

for fn in "${G3_AUTH_FNS[@]}"; do
  g3_expect_fn atago_auth_user "$fn" true
  for r in atago_api_user atago_cashier_reader atago_owner_reader atago_projector atago_auditor; do
    g3_expect_fn "$r" "$fn" false
  done
done
for fn in "${G3_API_FNS[@]}"; do
  g3_expect_fn atago_api_user "$fn" true
  for r in atago_auth_user atago_cashier_reader atago_owner_reader atago_projector atago_auditor; do
    g3_expect_fn "$r" "$fn" false
  done
done

# Keunikan lintas vendor external_ref per tenant (E-252).
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null -c "INSERT INTO atago.tenant_payment_profiles (tenant_id, profile_id, location_id, routing_mode, provider_code, provider_sub_account_id, masked_payout_account, settlement_bank_account, lifecycle_status) VALUES ('${D1_T1}', '${G3_PROF2}', '${F3F_LOC1}', 'PLATFORM_SUB_ACCOUNT', 'other_vendor', 'SUB-OTH', '****9999', 'BANK_TRANSFER', 'ACTIVE');"
run_expect_fail "external_ref ganda lintas vendor pada tenant sama ditolak (E-252)" "23505" "uq_digital_payment_intents_tenant_external_ref" "INSERT INTO atago.digital_payment_intents (tenant_id, intent_id, profile_id, location_id, provider_code, external_ref, channel_kind, method_code, gross_minor, provider_sub_account_id, payment_instruction, status, expires_at_us) VALUES ('${D1_T1}', '${G3_INT4}', '${G3_PROF2}', '${F3F_LOC1}', 'other_vendor', 'INT-1', 'VIRTUAL_ACCOUNT', 'BANK_TRANSFER', 50000, 'SUB-OTH', 'va-123', 'PENDING', 2000);"

# Uji RPC Owner profil: tolak TENANT_OWNED_CREDENTIALS (E-257), tolak sesi non-OWNER, sukses OWNER + DRAINING_ONLY.
run_expect_fail "dp_lane_b_upsert_profile dengan sesi API ditolak" "42501" "active Jalur B OWNER session required" "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '${DP_SESS_API}'; SELECT * FROM atago.dp_lane_b_upsert_profile('${D1_T1}', '${G3_PROF1}', '${F3F_LOC1}', 'PLATFORM_SUB_ACCOUNT', 'mock_sim', 'SUB-G3', '****4321', 'BANK_QRIS', 'ACTIVE', NULL); COMMIT;"
run_expect_fail "dp_lane_b_upsert_profile menolak TENANT_OWNED_CREDENTIALS (E-257)" "P0001" "TENANT_OWNED_CREDENTIALS is not supported" "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}'; SELECT * FROM atago.dp_lane_b_upsert_profile('${D1_T1}', '${G3_PROF1}', '${F3F_LOC1}', 'TENANT_OWNED_CREDENTIALS', 'mock_sim', 'SUB-G3', '****4321', 'BANK_QRIS', 'ACTIVE', decode('0102', 'hex')); COMMIT;"
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
BEGIN;
SET LOCAL ROLE atago_auth_user;
SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}';
SELECT * FROM atago.dp_lane_b_upsert_profile('${D1_T1}', '${G3_PROF1}', '${F3F_LOC1}', 'PLATFORM_SUB_ACCOUNT', 'mock_sim', 'SUB-G3', '****4321', 'BANK_QRIS', 'ACTIVE', NULL);
COMMIT;
SQL

# Uji RPC konfigurasi GATEWAY_SETTLER: tolak aktor tanpa cert, tolak WEB_VIRTUAL_TERMINAL, sukses OFFLINE_VAULT + cert.
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) VALUES ('${D1_T1}', '${G3_ACT_NOCERT}', decode('${ACT_PUB}', 'hex'), 'ACTIVE');
INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, device_kind, lease_expires_at) VALUES ('${D1_T1}', '${G3_DEV_VT}', decode('${DEV_PUB}', 'hex'), 'ACTIVE', 'WEB_VIRTUAL_TERMINAL', now() + interval '1 day');
INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519) VALUES ('${D1_T1}', '${G3_CERT1}', '${OG_A1}', decode('a0', 'hex'), decode(repeat('11', 64), 'hex'));
SQL
run_expect_fail "dp_lane_b_configure_gateway_settler tolak aktor tanpa sertifikat" "P0001" "requires an Owner-issued capability certificate" "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}'; SELECT * FROM atago.dp_lane_b_configure_gateway_settler('${D1_T1}', '${G3_DEV1}', '${G3_ACT_NOCERT}', 'ACTIVE'); COMMIT;"
run_expect_fail "dp_lane_b_configure_gateway_settler tolak perangkat WEB_VIRTUAL_TERMINAL" "P0001" "OFFLINE_VAULT" "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}'; SELECT * FROM atago.dp_lane_b_configure_gateway_settler('${D1_T1}', '${G3_DEV_VT}', '${OG_A1}', 'ACTIVE'); COMMIT;"
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
BEGIN;
SET LOCAL ROLE atago_auth_user;
SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}';
SELECT * FROM atago.dp_lane_b_configure_gateway_settler('${D1_T1}', '${G3_DEV1}', '${OG_A1}', 'ACTIVE');
COMMIT;
SQL

# Uji RPC API intent (create/persist/cancel/D5/E-252/DRAINING_ONLY).
run_expect_fail "dp_api_prepare_intent dengan sesi OWNER ditolak" "42501" "active API session required" "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}'; SELECT * FROM atago.dp_api_prepare_intent('${D1_T1}', '${G3_INT1}', '${G3_PROF1}', '${F3F_LOC1}', 'DYNAMIC_QRIS', 25000); COMMIT;"
run_expect_fail "dp_api_persist_intent payment_instruction > 1024 byte ditolak (D5)" "P0001" "1..=1024 bytes" "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '${DP_SESS_API}'; SELECT * FROM atago.dp_api_persist_intent('${D1_T1}', '${G3_INT1}', '${G3_PROF1}', '${F3F_LOC1}', 'mock_sim', 'atg_00000000000000000000000000000001', 'DYNAMIC_QRIS', 'BANK_QRIS', 25000, 'SUB-G3', repeat('q', 1025), 9999999999999); COMMIT;"
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
BEGIN;
SET LOCAL ROLE atago_api_user;
SET LOCAL app.current_session_id = '${DP_SESS_API}';
SELECT * FROM atago.dp_api_prepare_intent('${D1_T1}', '${G3_INT1}', '${G3_PROF1}', '${F3F_LOC1}', 'DYNAMIC_QRIS', 25000);
SELECT * FROM atago.dp_api_persist_intent('${D1_T1}', '${G3_INT1}', '${G3_PROF1}', '${F3F_LOC1}', 'mock_sim', 'atg_00000000000000000000000000000001', 'DYNAMIC_QRIS', 'BANK_QRIS', 25000, 'SUB-G3', 'QRIS-PAYLOAD-1', 9999999999999);
SELECT * FROM atago.dp_api_persist_intent('${D1_T1}', '${G3_INT2}', '${G3_PROF1}', '${F3F_LOC1}', 'mock_sim', 'atg_00000000000000000000000000000002', 'DYNAMIC_QRIS', 'BANK_QRIS', 30000, 'SUB-G3', 'QRIS-PAYLOAD-2', 9999999999999);
SELECT * FROM atago.dp_api_cancel_intent('${D1_T1}', '${G3_INT2}');
COMMIT;
SQL

# Transisi profil ke DRAINING_ONLY menolak intent baru tetapi tetap mengizinkan rekonsiliasi.
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
BEGIN;
SET LOCAL ROLE atago_auth_user;
SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}';
SELECT * FROM atago.dp_lane_b_upsert_profile('${D1_T1}', '${G3_PROF1}', '${F3F_LOC1}', 'PLATFORM_SUB_ACCOUNT', 'mock_sim', 'SUB-G3', '****4321', 'BANK_QRIS', 'DRAINING_ONLY', NULL);
COMMIT;
SQL
run_expect_fail "dp_api_prepare_intent pada profil DRAINING_ONLY ditolak" "P0001" "payment profile is not ACTIVE" "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '${DP_SESS_API}'; SELECT * FROM atago.dp_api_prepare_intent('${D1_T1}', '${G3_INT3}', '${G3_PROF1}', '${F3F_LOC1}', 'DYNAMIC_QRIS', 10000); COMMIT;"

# Uji RPC evaluasi delivery: PAID -> cancel ditolak (E-252), konflik payload_sha256 ditolak (23505), SETTLED tanpa sale -> HELD_PENDING_SALE.
G3_EVAL_PAID=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL | grep -E '^[A-Z_]+\|'
BEGIN;
SET LOCAL ROLE atago_auth_user;
SELECT action || '|' || intent_status FROM atago.dp_evaluate_gateway_delivery('${D1_T1}', '${G3_INT1}', 'mock_sim', 'g3-dlv-paid', decode(repeat('aa', 32), 'hex'), 'WEBHOOK', 'PAID', 5000, NULL, NULL, NULL, NULL, NULL);
COMMIT;
SQL
)
dp_expect_eq "dp_evaluate_gateway_delivery PAID" "$G3_EVAL_PAID" "STATUS_UPDATED|PAID"
run_expect_fail "dp_api_cancel_intent menolak intent PAID (E-252)" "23505" "cannot cancel PAID or SETTLED" "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '${DP_SESS_API}'; SELECT * FROM atago.dp_api_cancel_intent('${D1_T1}', '${G3_INT1}'); COMMIT;"
run_expect_fail "dp_evaluate_gateway_delivery konflik payload_sha256 ditolak" "23505" "different payload_sha256" "BEGIN; SET LOCAL ROLE atago_auth_user; SELECT * FROM atago.dp_evaluate_gateway_delivery('${D1_T1}', '${G3_INT1}', 'mock_sim', 'g3-dlv-paid', decode(repeat('bb', 32), 'hex'), 'WEBHOOK', 'PAID', 5001, NULL, NULL, NULL, NULL, NULL); COMMIT;"
G3_EVAL_HOLD=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL | grep -E '^[A-Z_]+\|'
BEGIN;
SET LOCAL ROLE atago_auth_user;
SELECT action || '|' || COALESCE(hold_reason, '-') FROM atago.dp_evaluate_gateway_delivery('${D1_T1}', '${G3_INT1}', 'mock_sim', 'g3-dlv-settled', decode(repeat('cc', 32), 'hex'), 'WEBHOOK', 'SETTLED', 6000, 'QRIS_DYNAMIC', 'BANK_QRIS', 25000, 175, 24825);
COMMIT;
SQL
)
dp_expect_eq "dp_evaluate_gateway_delivery SETTLED tanpa sale ditahan (E-254)" "$G3_EVAL_HOLD" "HELD_PENDING_SALE|PENDING_SALE"
# --- akhir blok 12B-4 gamma 3 ---
# --- Fase 12B-4 irisan delta 1 (migrasi 0052, PPOB Non-Custodial, FORCE RLS, & 8 RPC SECURITY DEFINER) ---
D1P_PROF1='019a1201-0000-7000-8000-000000000011'
D1P_INT1='019a1201-0000-7000-8000-000000000021'
D1P_INT2='019a1201-0000-7000-8000-000000000022'
D1P_INT3='019a1201-0000-7000-8000-000000000023'
D1P_SALE1='019a1201-0000-7000-8000-000000000031'
D1P_SET1='019a1201-0000-7000-8000-000000000032'
D1P_REF1='019a1201-0000-7000-8000-000000000033'
D1P_THASH="$(printf 'ab%.0s' {1..32})"

for tbl in tenant_ppob_profiles ppob_provider_sku_map ppob_intents ppob_transactions; do
  D1P_RLS=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT c.relrowsecurity::text || '|' || c.relforcerowsecurity::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'atago' AND c.relname = '${tbl}';")
  dp_expect_eq "${tbl} ENABLE+FORCE RLS" "$D1P_RLS" "true|true"
  D1P_POL=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" -c "SELECT count(*) FROM pg_policies WHERE schemaname = 'atago' AND tablename = '${tbl}' AND policyname = 'tenant_isolation';")
  dp_expect_eq "${tbl} kebijakan tenant_isolation" "$D1P_POL" "1"
  for role in atago_cashier_reader atago_api_user; do
    for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv "$role" "$tbl" "$p" false; done
  done
done

for role in atago_owner_reader atago_auditor; do
  dp_expect_col "$role" tenant_ppob_profiles topup_va_display SELECT true
  dp_expect_col "$role" tenant_ppob_profiles encrypted_credentials_blob SELECT false
  for tbl in ppob_provider_sku_map ppob_intents ppob_transactions; do
    d1_expect_priv "$role" "$tbl" SELECT true
    for p in INSERT UPDATE DELETE; do d1_expect_priv "$role" "$tbl" "$p" false; done
  done
done

for tbl in tenant_ppob_profiles ppob_provider_sku_map ppob_intents; do
  for p in SELECT INSERT UPDATE DELETE; do d1_expect_priv atago_projector "$tbl" "$p" false; done
done
d1_expect_priv atago_projector ppob_transactions SELECT true
d1_expect_priv atago_projector ppob_transactions INSERT true
d1_expect_priv atago_projector ppob_transactions DELETE false
dp_expect_col atago_projector ppob_transactions biller_status UPDATE true
dp_expect_col atago_projector ppob_transactions event_id UPDATE false

D1P_AUTH_FNS=(
  "atago.ppob_lane_b_upsert_profile(uuid,uuid,uuid,text,text,text,text,text,bytea)"
  "atago.ppob_lane_b_upsert_sku_map(uuid,text,text,text,text,bigint,bigint,bigint,boolean)"
  "atago.ppob_resolve_intent_by_external_ref(text,text,text)"
  "atago.ppob_evaluate_biller_delivery(uuid,uuid,text,text,bytea,text,text,bigint,bigint,text)"
  "atago.ppob_settler_commit_event(uuid,uuid,text,text,uuid,uuid,uuid,bytea,bytea,bigint,bytea,bytea,bytea,bytea,text)"
)
D1P_API_FNS=(
  "atago.ppob_api_prepare_intent(uuid,uuid,uuid,uuid,text,text)"
  "atago.ppob_api_persist_intent(uuid,uuid,uuid,uuid,text,text,text,text,text,text,bytea,bigint,bigint,bigint,bigint,text,bigint)"
  "atago.ppob_api_get_intent(uuid,uuid)"
)

for fn in "${D1P_AUTH_FNS[@]}"; do
  g3_expect_fn atago_auth_user "$fn" true
  for r in atago_api_user atago_cashier_reader atago_owner_reader atago_projector atago_auditor; do
    g3_expect_fn "$r" "$fn" false
  done
done
for fn in "${D1P_API_FNS[@]}"; do
  g3_expect_fn atago_api_user "$fn" true
  for r in atago_auth_user atago_cashier_reader atago_owner_reader atago_projector atago_auditor; do
    g3_expect_fn "$r" "$fn" false
  done
done
for r in atago_auth_user atago_api_user atago_cashier_reader atago_owner_reader atago_projector atago_auditor; do
  g3_expect_fn "$r" "atago.ppob_internal_require_session(uuid,boolean)" false
done

# Uji RPC Owner profil & SKU map: tolak sesi API, tolak TENANT_OWNED_CREDENTIALS (E-257), sukses OWNER.
run_expect_fail "ppob_lane_b_upsert_profile dengan sesi API ditolak" "42501" "active Jalur B OWNER session required" "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '${DP_SESS_API}'; SELECT * FROM atago.ppob_lane_b_upsert_profile('${D1_T1}', '${D1P_PROF1}', '${F3F_LOC1}', 'PLATFORM_SUB_ACCOUNT', 'mock_ppob', 'SUB-AGENT-1', 'VA ••••8899', 'ACTIVE', NULL); COMMIT;"
run_expect_fail "ppob_lane_b_upsert_profile menolak TENANT_OWNED_CREDENTIALS (E-257)" "P0001" "TENANT_OWNED_CREDENTIALS is not supported" "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}'; SELECT * FROM atago.ppob_lane_b_upsert_profile('${D1_T1}', '${D1P_PROF1}', '${F3F_LOC1}', 'TENANT_OWNED_CREDENTIALS', 'mock_ppob', 'SUB-AGENT-1', 'VA ••••8899', 'ACTIVE', decode('0102', 'hex')); COMMIT;"
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
BEGIN;
SET LOCAL ROLE atago_auth_user;
SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}';
SELECT * FROM atago.ppob_lane_b_upsert_profile('${D1_T1}', '${D1P_PROF1}', '${F3F_LOC1}', 'PLATFORM_SUB_ACCOUNT', 'mock_ppob', 'SUB-AGENT-1', 'VA ••••8899', 'ACTIVE', NULL);
SELECT * FROM atago.ppob_lane_b_upsert_sku_map('${D1_T1}', 'PLN_TOKEN_50K', 'PREPAID', 'mock_ppob', 'VND-PLN-50', 50150, 52500, 2500, true);
SELECT * FROM atago.ppob_lane_b_upsert_sku_map('${D1_T1}', 'PLN_LOSS_50K', 'PREPAID', 'mock_ppob', 'VND-PLN-LOSS', 53000, 52500, 2500, true);
COMMIT;
SQL

# Uji RPC API intent: pagar below-cost (0% HPP bocor), simpan intent, & DRAINING_ONLY.
run_expect_fail "ppob_api_prepare_intent dengan sesi OWNER ditolak" "42501" "active API session required" "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}'; SELECT * FROM atago.ppob_api_prepare_intent('${D1_T1}', '${D1P_INT1}', '${D1P_PROF1}', '${F3F_LOC1}', 'PLN_TOKEN_50K', 'PREPAID'); COMMIT;"
run_expect_fail "ppob_api_prepare_intent menolak SKU jual-rugi (below_cost_guard)" "P0001" "below_cost_guard" "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '${DP_SESS_API}'; SELECT * FROM atago.ppob_api_prepare_intent('${D1_T1}', '${D1P_INT2}', '${D1P_PROF1}', '${F3F_LOC1}', 'PLN_LOSS_50K', 'PREPAID'); COMMIT;"
run_expect_fail "ppob_api_persist_intent menolak quoted_biller_cost_minor > sell_price_minor" "P0001" "below_cost_guard" "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '${DP_SESS_API}'; SELECT * FROM atago.ppob_api_persist_intent('${D1_T1}', '${D1P_INT2}', '${D1P_PROF1}', '${F3F_LOC1}', 'mock_ppob', 'SUB-AGENT-1', 'ppob_ref_loss', 'PLN_TOKEN_50K', 'PREPAID', '5312••••7890', decode('${D1P_THASH}', 'hex'), 50000, 2500, 52500, 52501, NULL, 9999999999999); COMMIT;"
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
BEGIN;
SET LOCAL ROLE atago_api_user;
SET LOCAL app.current_session_id = '${DP_SESS_API}';
SELECT * FROM atago.ppob_api_prepare_intent('${D1_T1}', '${D1P_INT1}', '${D1P_PROF1}', '${F3F_LOC1}', 'PLN_TOKEN_50K', 'PREPAID');
SELECT * FROM atago.ppob_api_persist_intent('${D1_T1}', '${D1P_INT1}', '${D1P_PROF1}', '${F3F_LOC1}', 'mock_ppob', 'SUB-AGENT-1', 'ppob_ref_001', 'PLN_TOKEN_50K', 'PREPAID', '5312••••7890', decode('${D1P_THASH}', 'hex'), 50000, 2500, 52500, 50150, NULL, 9999999999999);
SELECT * FROM atago.ppob_api_get_intent('${D1_T1}', '${D1P_INT1}');
COMMIT;
SQL

# Transisi profil ke DRAINING_ONLY menolak intent baru tetapi tetap mengizinkan rekonsiliasi webhook.
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
BEGIN;
SET LOCAL ROLE atago_auth_user;
SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}';
SELECT * FROM atago.ppob_lane_b_upsert_profile('${D1_T1}', '${D1P_PROF1}', '${F3F_LOC1}', 'PLATFORM_SUB_ACCOUNT', 'mock_ppob', 'SUB-AGENT-1', 'VA ••••8899', 'DRAINING_ONLY', NULL);
COMMIT;
SQL
run_expect_fail "ppob_api_prepare_intent pada profil DRAINING_ONLY ditolak" "P0001" "ppob profile is not ACTIVE" "BEGIN; SET LOCAL ROLE atago_api_user; SET LOCAL app.current_session_id = '${DP_SESS_API}'; SELECT * FROM atago.ppob_api_prepare_intent('${D1_T1}', '${D1P_INT3}', '${D1P_PROF1}', '${F3F_LOC1}', 'PLN_TOKEN_50K', 'PREPAID'); COMMIT;"

# Uji webhook evaluasi: SUCCESS sebelum ppob_sale -> HELD_PENDING_SALE; setelah ppob_sale -> READY_TO_SETTLE; pemicu ppob_transactions.
D1P_HOLD=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL | grep -E '^[A-Z_]+\|'
BEGIN;
SET LOCAL ROLE atago_auth_user;
SELECT action || '|' || COALESCE(hold_reason, '-') FROM atago.ppob_evaluate_biller_delivery('${D1_T1}', '${D1P_INT1}', 'mock_ppob', 'ppob-dlv-1', decode(repeat('dd', 32), 'hex'), 'WEBHOOK', 'SUCCESS', 7000, 50150, '1111-2222-3333');
COMMIT;
SQL
)
dp_expect_eq "ppob_evaluate_biller_delivery sebelum ppob_sale ditahan HELD_PENDING_SALE" "$D1P_HOLD" "HELD_PENDING_SALE|PENDING_SALE"

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null -c "INSERT INTO atago.ppob_transactions (tenant_id, event_id, intent_id, location_id, product_code, product_kind, sell_price_minor, biller_status, occurred_at_us, needs_review) VALUES ('${D1_T1}', '${D1P_SALE1}', '${D1P_INT1}', '${F3F_LOC1}', 'PLN_TOKEN_50K', 'PREPAID', 52500, 'PENDING', 7100, true);"
run_expect_fail "DELETE ppob_transactions ditolak pemicu" "42501" "ppob_transactions forbids DELETE" "DELETE FROM atago.ppob_transactions WHERE tenant_id = '${D1_T1}'::uuid;"
run_expect_fail "menurunkan needs_review ppob_transactions ditolak pemicu" "42501" "needs_review cannot be cleared" "UPDATE atago.ppob_transactions SET needs_review = false WHERE tenant_id = '${D1_T1}'::uuid AND event_id = '${D1P_SALE1}'::uuid;"

D1P_READY=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL | grep -E '^[A-Z_]+\|'
BEGIN;
SET LOCAL ROLE atago_auth_user;
SELECT action || '|' || sale_event_id::text FROM atago.ppob_evaluate_biller_delivery('${D1_T1}', '${D1P_INT1}', 'mock_ppob', 'ppob-dlv-2', decode(repeat('ee', 32), 'hex'), 'ACTIVE_PULL', 'SUCCESS', 7200, 50150, '1111-2222-3333');
COMMIT;
SQL
)
dp_expect_eq "ppob_evaluate_biller_delivery sesudah ppob_sale menghasilkan READY_TO_SETTLE" "$D1P_READY" "READY_TO_SETTLE|${D1P_SALE1}"
# --- akhir blok 12B-4 delta 1 ---

# --- Fase 12B-4 delta 2 (0053): RPC ppob_api_verify_intent_target_hash (Opsi B) ---
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<'SQL' >/dev/null
DO $$
BEGIN
    IF NOT has_function_privilege('atago_api_user', 'atago.ppob_api_verify_intent_target_hash(uuid, uuid, bytea)', 'EXECUTE') THEN
        RAISE EXCEPTION 'atago_api_user missing EXECUTE on ppob_api_verify_intent_target_hash';
    END IF;
    IF has_function_privilege('atago_cashier_reader', 'atago.ppob_api_verify_intent_target_hash(uuid, uuid, bytea)', 'EXECUTE')
       OR has_function_privilege('public', 'atago.ppob_api_verify_intent_target_hash(uuid, uuid, bytea)', 'EXECUTE') THEN
        RAISE EXCEPTION 'unsafe EXECUTE privilege on ppob_api_verify_intent_target_hash';
    END IF;
END
$$;
SQL

D2P_HASH_MATCH=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL | grep -E '^(true|false)\|(true|false)$'
BEGIN;
SET LOCAL ROLE atago_api_user;
SET LOCAL app.current_session_id = '${DP_SESS_API}';
SELECT atago.ppob_api_verify_intent_target_hash('${D1_T1}', '${D1P_INT1}', decode('${D1P_THASH}', 'hex'))::text
    || '|' || atago.ppob_api_verify_intent_target_hash('${D1_T1}', '${D1P_INT1}', decode(repeat('cd', 32), 'hex'))::text;
COMMIT;
SQL
)
dp_expect_eq "ppob_api_verify_intent_target_hash cocok=true dan tidak-cocok=false" "$D2P_HASH_MATCH" "true|false"
# --- akhir blok 12B-4 delta 2 ---

# --- Fase 13B-gamma (0054): HeavyBrain Cloud VLM Opt-In, Kuota, & Dedup Cache Komposit ---
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<'SQL' >/dev/null
DO $$
DECLARE
    tbl text;
    fn text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'atago.tenant_ai_policies',
        'atago.tenant_ai_usage_daily',
        'atago.tenant_ai_dedup_cache'
    ] LOOP
        IF has_table_privilege('public', tbl, 'SELECT')
           OR has_table_privilege('atago_cashier_reader', tbl, 'SELECT')
           OR has_table_privilege('atago_api_user', tbl, 'SELECT') THEN
            RAISE EXCEPTION 'unsafe SELECT privilege on %', tbl;
        END IF;
    END LOOP;

    FOREACH fn IN ARRAY ARRAY[
        'atago.ai_lane_b_upsert_policy(uuid, boolean, text, integer, integer, integer, bigint)',
        'atago.ai_lane_b_get_usage_status(uuid, date)',
        'atago.ai_lane_b_begin_extract(uuid, integer, bytea, date, bigint)',
        'atago.ai_lane_b_commit_extract(uuid, text, integer, bytea, bytea, integer, date, bigint)'
    ] LOOP
        IF NOT has_function_privilege('atago_auth_user', fn, 'EXECUTE') THEN
            RAISE EXCEPTION 'atago_auth_user missing EXECUTE on %', fn;
        END IF;
        IF has_function_privilege('public', fn, 'EXECUTE')
           OR has_function_privilege('atago_cashier_reader', fn, 'EXECUTE')
           OR has_function_privilege('atago_api_user', fn, 'EXECUTE') THEN
            RAISE EXCEPTION 'unsafe EXECUTE privilege on %', fn;
        END IF;
    END LOOP;
END
$$;
SQL

run_expect_fail "atago_cashier_reader dilarang SELECT tenant_ai_policies" "42501" "permission denied" "BEGIN; SET LOCAL ROLE atago_cashier_reader; SELECT * FROM atago.tenant_ai_policies; COMMIT;"
run_expect_fail "atago_cashier_reader dilarang SELECT tenant_ai_dedup_cache" "42501" "permission denied" "BEGIN; SET LOCAL ROLE atago_cashier_reader; SELECT * FROM atago.tenant_ai_dedup_cache; COMMIT;"
run_expect_fail "ai_lane_b_begin_extract ditolak ketika opt-in bawaan MATI" "P0001" "tenant AI opt-in is disabled" "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}'; SELECT * FROM atago.ai_lane_b_begin_extract('${D1_T1}', 1, decode(repeat('ab', 32), 'hex'), '2026-12-18'::date, 1750000000000000); COMMIT;"

# Owner mengaktifkan opt-in (quota=2, max_output_tokens=256, ttl=3600)
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
BEGIN;
SET LOCAL ROLE atago_auth_user;
SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}';
SELECT * FROM atago.ai_lane_b_upsert_policy('${D1_T1}', true, 'mock_sim_vlm', 2, 256, 3600, 1750000000000000);
COMMIT;
SQL

# Miss pertama -> requests_used = 1, cache_hit = false
AI_MISS1=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL | grep -E '^(true|false)\|[0-9]+$'
BEGIN;
SET LOCAL ROLE atago_auth_user;
SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}';
SELECT cache_hit::text || '|' || requests_used::text
FROM atago.ai_lane_b_begin_extract('${D1_T1}', 1, decode(repeat('ab', 32), 'hex'), '2026-12-18'::date, 1750000000000100);
COMMIT;
SQL
)
dp_expect_eq "ai_lane_b_begin_extract miss pertama menaikkan requests_used=1" "$AI_MISS1" "false|1"

# Commit ditolak jika output_tokens > max_output_tokens (257 > 256)
run_expect_fail "ai_lane_b_commit_extract menolak output_tokens > max_output_tokens" "P0001" "max_output_tokens" "BEGIN; SET LOCAL ROLE atago_auth_user; SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}'; SELECT atago.ai_lane_b_commit_extract('${D1_T1}', 'mock_sim_vlm', 1, decode(repeat('ab', 32), 'hex'), decode('a1616101', 'hex'), 257, '2026-12-18'::date, 1750000000000200); COMMIT;"

# Commit sah -> hit kedua mengembalikan cache_hit=true dan requests_used tetap 1
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
BEGIN;
SET LOCAL ROLE atago_auth_user;
SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}';
SELECT atago.ai_lane_b_commit_extract('${D1_T1}', 'mock_sim_vlm', 1, decode(repeat('ab', 32), 'hex'), decode('a1616101', 'hex'), 120, '2026-12-18'::date, 1750000000000200);
COMMIT;
SQL

AI_HIT1=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL | grep -E '^(true|false)\|[0-9]+$'
BEGIN;
SET LOCAL ROLE atago_auth_user;
SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}';
SELECT cache_hit::text || '|' || requests_used::text
FROM atago.ai_lane_b_begin_extract('${D1_T1}', 1, decode(repeat('ab', 32), 'hex'), '2026-12-18'::date, 1750000000000300);
COMMIT;
SQL
)
dp_expect_eq "ai_lane_b_begin_extract hit cache tidak memangkas kuota" "$AI_HIT1" "true|1"

# Kedaluwarsa TTL -> miss lagi (requests_used=2) dan commit ulang sukses via ON CONFLICT DO UPDATE (anti-23505)
sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null -c "UPDATE atago.tenant_ai_dedup_cache SET expires_at = now() - interval '10 seconds' WHERE tenant_id = '${D1_T1}'::uuid;"
AI_MISS2=$(sudo -u postgres psql -tA -v ON_ERROR_STOP=1 -d "${TEST_DB}" <<SQL | grep -E '^(true|false)\|[0-9]+$'
BEGIN;
SET LOCAL ROLE atago_auth_user;
SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}';
SELECT cache_hit::text || '|' || requests_used::text
FROM atago.ai_lane_b_begin_extract('${D1_T1}', 1, decode(repeat('ab', 32), 'hex'), '2026-12-18'::date, 1750000000000400);
COMMIT;
SQL
)
dp_expect_eq "ai_lane_b_begin_extract setelah TTL kedaluwarsa miss dan requests_used=2" "$AI_MISS2" "false|2"

sudo -u postgres psql -v ON_ERROR_STOP=1 -d "${TEST_DB}" >/dev/null <<SQL
BEGIN;
SET LOCAL ROLE atago_auth_user;
SET LOCAL app.current_session_id = '${G1B_SESS_OWNER_T1}';
SELECT atago.ai_lane_b_commit_extract('${D1_T1}', 'mock_sim_vlm', 1, decode(repeat('ab', 32), 'hex'), decode('a1616102', 'hex'), 140, '2026-12-18'::date, 1750000000000500);
COMMIT;
SQL
# --- akhir blok 13B-gamma ---

echo "OK test_db_roles (anti-fork, segel Ed25519, RLS, isolasi HPP, ADR-0083, ADR-0111 0014, ADR-0112 0015, ADR-0114 0016, ADR-0117 0017, ADR-0135 0028, errata E-040..E-054 0030, stock_balances 0031, stock_cost_balances 0032, checkpoint V3 0033, item_boms 0034, serial_numbers 0035, checkpoint V4 0036, shift & treasury 0037, checkpoint V5 0038, sale_stock_allocations 0040, sales_return_lines 0041, ar_credit_and_ap 0042, ar_open_invoices_and_allocations 0043, supplier_ap_cash_vault 0044, returnable_containers 0045, daily_account_rollups 0046, checkpoint V6 + MMR 0047, pembayaran digital 0048, batas sesi Owner 0049, proyeksi laporan Owner 0050, gateway pembayaran digital 0051, PPOB Non-Custodial 0052 & verifikasi target_hash 0053, & HeavyBrain Cloud VLM 0054 lulus)"
