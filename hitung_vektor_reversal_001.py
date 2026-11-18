#!/usr/bin/env python3
"""Independent byte proof for body.reversal_of (ADR-0024).

Short deterministic CBOR encoder, cross-checked against cbor2 canonical. Prints the hex
used as fixtures by tests/admit_check_13.rs. check #13 touches no signature, so this is a
byte proof for body, not a numbered golden vector (precedent: hitung_vektor_jurnal_001.py).
Journal rows and the parent id are neutral test values, not a chart of accounts.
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


# Regression: this encoder must reproduce the 51-byte payload of Vektor Emas 001.
GOLDEN_001_PAYLOAD = bytes.fromhex(
    "a364626f6479a1686163746f725f696450019a11010000700080000000000000a1"
    "64747970656473616c6566736368656d6101"
)
ACTOR_ID = uuid_bytes("019a1101-0000-7000-8000-0000000000a1")
payload_001 = {"schema": 1, "type": "sale", "body": {"actor_id": ACTOR_ID}}
assert enc(payload_001) == GOLDEN_001_PAYLOAD, "encoder tidak cocok dengan Vektor Emas 001"

# Parent event id: 16 raw bytes, the event_id of the event being reversed (ADR-0024 item 1).
PARENT_ID = uuid_bytes("019a1101-0000-7000-8000-0000000000d1")
ENTRY_1 = uuid_bytes("019a1101-0000-7000-8000-0000000000f1")
ENTRY_2 = uuid_bytes("019a1101-0000-7000-8000-0000000000f2")


def row(entry_id, account_code, direction, amount_minor):
    return {
        "entry_id": entry_id,
        "account_code": account_code,
        "direction": direction,
        "amount_minor": amount_minor,
    }


# Reversal of the journal in hitung_vektor_jurnal_001.py: same amounts, sides swapped.
REVERSAL_ROWS = [
    row(ENTRY_1, "ACC_A", "CREDIT", 1500),
    row(ENTRY_2, "ACC_B", "DEBIT", 1500),
]

CASES = [
    (
        "reversal_of only",
        {"schema": 1, "type": "sale", "body": {"actor_id": ACTOR_ID, "reversal_of": PARENT_ID}},
    ),
    (
        "reversal_of with journal",
        {
            "schema": 1,
            "type": "sale",
            "body": {"actor_id": ACTOR_ID, "entries": REVERSAL_ROWS, "reversal_of": PARENT_ID},
        },
    ),
]

for name, payload in CASES:
    raw = enc(payload)
    assert raw == cbor2.dumps(payload, canonical=True), "encoder berbeda dari cbor2 canonical"
    assert cbor2.loads(raw) == payload
    assert raw.count(enc("reversal_of") + enc(PARENT_ID)) == 1
    print("%s (%d bytes):" % (name, len(raw)))
    print(raw.hex())

# Base payload without reversal_of must stay byte-identical to Vektor Emas 001 (control).
print("parent id (16 bytes):")
print(PARENT_ID.hex())
print("OK vektor-reversal-001")
