#!/usr/bin/env python3
"""Independent byte proof for body.entries (ADR-0019, ADR-0020).

Short deterministic CBOR encoder, cross-checked against cbor2 canonical. Prints the
hex used as fixtures by the Rust tests. Account codes are neutral test values, not a
chart of accounts (SAD section 5.3).
"""
import sys

try:
    import cbor2
except ImportError:
    sys.exit("cbor2 belum terpasang: pip install cbor2")


def head(major, n):
    base = major << 5
    if n <= 23:
        return bytes([base | n])
    if n <= 0xFF:
        return bytes([base | 24, n])
    if n <= 0xFFFF:
        return bytes([base | 25]) + n.to_bytes(2, "big")
    if n <= 0xFFFFFFFF:
        return bytes([base | 26]) + n.to_bytes(4, "big")
    return bytes([base | 27]) + n.to_bytes(8, "big")


def enc(value):
    if isinstance(value, bool):
        raise TypeError("bool tidak didukung")
    if isinstance(value, int):
        assert value >= 0
        return head(0, value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return head(3, len(raw)) + raw
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(enc(item) for item in value)
    if isinstance(value, dict):
        pairs = sorted((enc(k), enc(v)) for k, v in value.items())
        keys = [k for k, _ in pairs]
        assert len(set(keys)) == len(keys), "kunci ganda"
        return head(5, len(pairs)) + b"".join(k + v for k, v in pairs)
    raise TypeError(type(value))


def uuid_bytes(text):
    raw = bytes.fromhex(text.replace("-", ""))
    assert len(raw) == 16
    return raw


ACTOR_ID = uuid_bytes("019a1101-0000-7000-8000-0000000000a1")
ENTRY_1 = uuid_bytes("019a1101-0000-7000-8000-0000000000f1")
ENTRY_2 = uuid_bytes("019a1101-0000-7000-8000-0000000000f2")

# Regression: this encoder must reproduce the 51-byte payload of Vektor Emas 001.
GOLDEN_001_PAYLOAD = bytes.fromhex(
    "a364626f6479a1686163746f725f696450019a11010000700080000000000000a1"
    "64747970656473616c6566736368656d6101"
)
payload_001 = {"schema": 1, "type": "sale", "body": {"actor_id": ACTOR_ID}}
assert enc(payload_001) == GOLDEN_001_PAYLOAD, "encoder tidak cocok dengan Vektor Emas 001"


def row(entry_id, account_code, direction, amount_minor):
    return {
        "entry_id": entry_id,
        "account_code": account_code,
        "direction": direction,
        "amount_minor": amount_minor,
    }


ROW_1 = row(ENTRY_1, "ACC_A", "DEBIT", 1500)
ROW_2 = row(ENTRY_2, "ACC_B", "CREDIT", 1500)
ROWS = [ROW_1, ROW_2]
PAYLOAD = {"schema": 1, "type": "sale", "body": {"actor_id": ACTOR_ID, "entries": ROWS}}

debit = sum(r["amount_minor"] for r in ROWS if r["direction"] == "DEBIT")
credit = sum(r["amount_minor"] for r in ROWS if r["direction"] == "CREDIT")
assert debit == credit and debit > 0

raw = enc(PAYLOAD)
assert raw == cbor2.dumps(PAYLOAD, canonical=True), "encoder berbeda dari cbor2 canonical"
assert cbor2.loads(raw) == PAYLOAD

# Non-canonical variant: key order of ROW_1 changed (direction first). Same content, wrong bytes.
row_1_bytes = enc(ROW_1)
non_canonical_row_1 = (
    head(5, 4)
    + enc("direction") + enc("DEBIT")
    + enc("entry_id") + enc(ENTRY_1)
    + enc("account_code") + enc("ACC_A")
    + enc("amount_minor") + enc(1500)
)
assert raw.count(row_1_bytes) == 1
non_canonical = raw.replace(row_1_bytes, non_canonical_row_1, 1)
assert non_canonical != raw and len(non_canonical) == len(raw)
assert cbor2.loads(non_canonical) == PAYLOAD

print("payload (%d bytes):" % len(raw))
print(raw.hex())
print("entries array (%d bytes):" % len(enc(ROWS)))
print(enc(ROWS).hex())
print("row 1 (%d bytes):" % len(row_1_bytes))
print(row_1_bytes.hex())
print("row 2 (%d bytes):" % len(enc(ROW_2)))
print(enc(ROW_2).hex())
print("payload with non-canonical key order in row 1 (%d bytes):" % len(non_canonical))
print(non_canonical.hex())
print("OK vektor-jurnal-001")
