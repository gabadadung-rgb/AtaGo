#!/usr/bin/env python3
"""Hitung Vektor Emas 002 (event kedua, K14 opsi B: dengan prefix domain).

Sebelum menghitung event 2, skrip mereproduksi Vektor Emas 001 dan
berhenti jika ada satu byte yang berbeda.

Pasang dulu:  pip install blake3 cryptography
"""
import sys
import uuid

from blake3 import blake3
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SEED_DEVICE = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
SEED_ACTOR = bytes.fromhex(
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")

DEVICE_ID = uuid.UUID("019a1101-0000-7000-8000-0000000000d1").bytes
ACTOR_ID = uuid.UUID("019a1101-0000-7000-8000-0000000000a1").bytes
ZERO32 = bytes(32)
HEAD_PREFIX = b"ATAGO_DEVICE_HEAD_V1:"  # K14 opsi B, 21 byte

# Nilai yang sudah dikunci di Vektor Emas 001
V1_EVENT_ID = uuid.UUID("019a1101-0000-7000-8000-0000000000e1").bytes
V1_OCCURRED_US = 1793491200000000
V1_EVENT_HASH = "107c1dbc5808c1bcb521ef8ecc1cf9bc6f65d2a7a229e9555535154ddeed71aa"
V1_SIG_DEVICE = (
    "7f7e33fc95aca3c41b9cf38a455e8987ea82fb8163f7d14c6b00d7706fb085b3"
    "b177d80ff90ef538e744b40f782719ae7ce36126041430f120d3ff2681bc5801")
V1_SIG_ACTOR = (
    "a1133cd36f909130478ed195b7a43211534d46c93db06cfd01d04ec03cc694ea"
    "c151fb8629d8f1ddeff6ff2360e6b12eb9f2476232b5199cb6f28ea9d8e7d206")


def head(major: int, n: int) -> bytes:
    """Kepala CBOR bentuk terpendek."""
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 256:
        return bytes([(major << 5) | 24, n])
    if n < 65536:
        return bytes([(major << 5) | 25]) + n.to_bytes(2, "big")
    raise ValueError("terlalu besar untuk skrip ini")


def c_uint(n): return head(0, n)
def c_bstr(b): return head(2, len(b)) + b
def c_text(s):
    raw = s.encode("utf-8")
    return head(3, len(raw)) + raw


def c_map(pairs):
    """pairs: daftar (kunci_teks, nilai_sudah_di_encode). Urut menurut encoding kunci."""
    enc = sorted(((c_text(k), v) for k, v in pairs), key=lambda kv: kv[0])
    return head(5, len(enc)) + b"".join(k + v for k, v in enc)


def payload() -> bytes:
    body = c_map([("actor_id", c_bstr(ACTOR_ID))])
    return c_map([("schema", c_uint(1)), ("type", c_text("sale")), ("body", body)])


def device_preimage(event_id, prev, occurred_us, pl):
    return DEVICE_ID + event_id + prev + occurred_us.to_bytes(8, "big") + pl


def chain_preimage(prev_event_hash, device_prev, event_id, pl, occurred_us):
    return (prev_event_hash + device_prev + event_id + pl
            + occurred_us.to_bytes(8, "big"))


def sign(seed, msg): return Ed25519PrivateKey.from_private_bytes(seed).sign(msg)
def b3(b): return blake3(b).digest()


def must(label, got, want):
    if got != want:
        print(f"GAGAL {label}\n  dapat : {got}\n  harus : {want}")
        sys.exit(1)


def main():
    pl = payload()
    must("panjang payload", len(pl), 51)

    # Uji diri: reproduksi Vektor Emas 001
    pre1 = device_preimage(V1_EVENT_ID, ZERO32, V1_OCCURRED_US, pl)
    must("panjang preimage perangkat 001", len(pre1), 123)
    must("sig perangkat 001", sign(SEED_DEVICE, pre1).hex(), V1_SIG_DEVICE)
    must("sig aktor 001", sign(SEED_ACTOR, pre1).hex(), V1_SIG_ACTOR)
    ch1 = chain_preimage(ZERO32, ZERO32, V1_EVENT_ID, pl, V1_OCCURRED_US)
    must("panjang preimage rantai 001", len(ch1), 139)
    event_hash_1 = b3(ch1)
    must("event_hash 001", event_hash_1.hex(), V1_EVENT_HASH)
    print("OK reproduksi vektor-emas-001")

    # Event 2 (K14 opsi B)
    event_id_2 = uuid.UUID("019a1101-0000-7000-8000-0000000000e2").bytes
    occurred_2 = V1_OCCURRED_US + 1_000_000  # +1 detik
    must("panjang prefix", len(HEAD_PREFIX), 21)
    device_prev_2 = b3(HEAD_PREFIX + pre1)
    pre2 = device_preimage(event_id_2, device_prev_2, occurred_2, pl)
    ch2 = chain_preimage(event_hash_1, device_prev_2, event_id_2, pl, occurred_2)
    event_hash_2 = b3(ch2)

    print("\n--- VEKTOR EMAS 002 ---")
    print("event_id           ", event_id_2.hex())
    print("occurred_at (us)   ", occurred_2, occurred_2.to_bytes(8, "big").hex())
    print("device_prev_hash   ", device_prev_2.hex(), "(= BLAKE3(prefix || preimage 001))")
    print("prev_event_hash    ", event_hash_1.hex(), "(= event_hash 001)")
    print("preimage perangkat ", len(pre2), "byte")
    print(pre2.hex())
    print("sig_ed25519        ", sign(SEED_DEVICE, pre2).hex())
    print("sig_actor_ed25519  ", sign(SEED_ACTOR, pre2).hex())
    print("preimage rantai    ", len(ch2), "byte")
    print(ch2.hex())
    print("event_hash         ", event_hash_2.hex())
    print("\nOK vektor-emas-002")


if __name__ == "__main__":
    main()
