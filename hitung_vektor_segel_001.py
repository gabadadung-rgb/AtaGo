#!/usr/bin/env python3
"""Hitung & verifikasi byte segel proses ATAGO_ADMIT_SEAL_V1 (SAD 4.4) berbasis Vektor Emas 001.

Seed segel di bawah adalah vektor uji publik RFC 8032 Test 3 (NOT-SECRET).
Dilarang dipakai di luar uji.
"""
import sys
import uuid
from blake3 import blake3
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

# RFC 8032 Test 3 public test vector (NOT-SECRET)
SEAL_SEED = bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
EXPECTED_SEAL_PUB = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"

TENANT_ID = uuid.UUID("019a1101-0000-7000-8000-000000000001").bytes
DEVICE_ID = uuid.UUID("019a1101-0000-7000-8000-0000000000d1").bytes
EVENT_ID = uuid.UUID("019a1101-0000-7000-8000-0000000000e1").bytes
ACTOR_ID = uuid.UUID("019a1101-0000-7000-8000-0000000000a1").bytes
ZERO32 = bytes(32)
OCCURRED_AT_US = 1793491200000000

PAYLOAD_V1 = bytes.fromhex(
    "a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101"
)
EXPECTED_EVENT_HASH_V1 = "107c1dbc5808c1bcb521ef8ecc1cf9bc6f65d2a7a229e9555535154ddeed71aa"


def build_seal_preimage(
    decision: str,
    tenant_id: bytes,
    device_id: bytes,
    event_id: bytes,
    prev_event_hash: bytes,
    event_hash: bytes,
) -> bytes:
    if decision not in ("ADMIT_LEDGER", "PENDING_CAUSAL", "QUARANTINE"):
        raise ValueError(f"decision tidak boleh disegel: {decision}")
    return (
        b"ATAGO_ADMIT_SEAL_V1:"
        + decision.encode("utf-8")
        + b":"
        + tenant_id
        + device_id
        + event_id
        + prev_event_hash
        + event_hash
    )


def main() -> int:
    chain_preimage = (
        ZERO32
        + ZERO32
        + EVENT_ID
        + PAYLOAD_V1
        + OCCURRED_AT_US.to_bytes(8, "big", signed=True)
    )
    event_hash = blake3(chain_preimage).digest()
    if event_hash.hex() != EXPECTED_EVENT_HASH_V1:
        print("GAGAL: event_hash tidak cocok dengan Vektor Emas 001", file=sys.stderr)
        return 1

    sk = Ed25519PrivateKey.from_private_bytes(SEAL_SEED)
    pk_hex = sk.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()
    if pk_hex != EXPECTED_SEAL_PUB:
        print("GAGAL: kunci publik segel RFC 8032 Test 3 tidak cocok", file=sys.stderr)
        return 1

    seal_msg = build_seal_preimage(
        "ADMIT_LEDGER", TENANT_ID, DEVICE_ID, EVENT_ID, ZERO32, event_hash
    )
    if len(seal_msg) != 145:
        print(f"GAGAL: panjang seal_msg {len(seal_msg)} != 145", file=sys.stderr)
        return 1

    seal_sig = sk.sign(seal_msg)
    sk.public_key().verify(seal_sig, seal_msg)
    print(f"SEAL_PUB={pk_hex}")
    print(f"EVENT_HASH={event_hash.hex()}")
    print(f"SEAL_SIG={seal_sig.hex()}")
    print("OK vektor-segel-001")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
