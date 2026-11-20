#!/usr/bin/env python3
"""Vektor Emas 005: vault blob 102 byte (ADR-0063). Independen dari Rust.
Argon2id: cryptography. XChaCha20-Poly1305: PyNaCl (libsodium)."""
import struct, sys
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from nacl.bindings import (crypto_aead_xchacha20poly1305_ietf_encrypt as enc,
                           crypto_aead_xchacha20poly1305_ietf_decrypt as dec)

def kek(pw, secret, salt, m, t, p):
    return Argon2id(salt=salt, length=32, iterations=t, lanes=p,
                    memory_cost=m, secret=secret).derive(pw)

# Penjaga: KAT P1-B (ADR-0060) harus cocok sebelum apa pun dihitung.
S = bytes(range(0x20, 0x40)); SALT = bytes(range(16))
KAT = "eadee8192fdf9ac38d25d3378dd7c2d45df7690e9709ce58db960e6e590416bc"
if kek(b"1234", S, SALT, 65536, 3, 4).hex() != KAT:
    sys.exit("KAT P1-B tidak cocok")

PREFIX = b"ATAGO_VAULT_V1:"
VER, ALG = 1, 1
DEVICE = bytes.fromhex("019a11010000700080000000000000d1")
TENANT = bytes.fromhex("019a11010000700080000000000000b1")
PW = b"1234"; NONCE = bytes(range(0x40, 0x58)); DEK = bytes(range(0x80, 0xA0))

def header(m, t, p, salt):
    return bytes([VER, ALG]) + struct.pack(">III", m, t, p) + salt   # 30 byte

def seal(m, t, p, dev=DEVICE, ten=TENANT, pw=PW, secret=S):
    h = header(m, t, p, SALT)
    assert len(h) == 30
    aad = PREFIX + dev + ten + h
    ct = enc(DEK, aad, NONCE, kek(pw, secret, SALT, m, t, p))  # ct||tag, 48
    blob = h + NONCE + ct
    assert len(blob) == 102
    return blob, aad

def opens(blob, dev=DEVICE, ten=TENANT, pw=PW, secret=S):
    h = blob[:30]; m, t, p = struct.unpack(">III", h[2:14])
    try:
        return dec(blob[54:], PREFIX + dev + ten + h, blob[30:54],
                   kek(pw, secret, h[14:30], m, t, p)) == DEK
    except Exception:
        return False

out = []
for name, (m, t, p) in {"HARDWARE": (19456, 2, 1), "SOFTWARE": (65536, 3, 4)}.items():
    blob, aad = seal(m, t, p)
    assert opens(blob)
    # uji negatif independen
    assert not opens(blob, dev=DEVICE[:-1] + b"\xd2")
    assert not opens(blob, ten=TENANT[:-1] + b"\xb2")
    assert not opens(blob, pw=b"1235")
    assert not opens(blob, secret=S[:-1] + b"\x00")
    if name == "HARDWARE":
        # Byte 2..13 (m,t,p) dilewati: membaliknya bisa meminta GiB RAM. Di Rust
        # nilai itu ditolak batas D1 (InvalidKdfParams) sebelum Argon2id jalan.
        for i in range(len(blob)):
            if 2 <= i < 14:
                continue
            bad = bytearray(blob); bad[i] ^= 1
            assert not opens(bytes(bad)), i
    out.append((name, blob, aad))
    print(f"{name} blob({len(blob)}): {blob.hex()}")
    print(f"{name} aad({len(aad)}): {aad.hex()}")

with open("crates/atago-core/tests/vault_blob_data/mod.rs", "w") as f:
    f.write("// Dihasilkan hitung_vektor_005.py. Jangan diubah tangan.\n#![allow(dead_code)]\n")
    for name, blob, aad in out:
        f.write(f'pub const {name}_BLOB_HEX: &str = "{blob.hex()}";\n')
        f.write(f'pub const {name}_AAD_HEX: &str = "{aad.hex()}";\n')
print("OK vektor-emas-005")
