#!/usr/bin/env python3
"""Pemalsuan ML-DSA-65 untuk kunci publik dengan t1 = 0 (ADR-0035 butir 7 dan 8).

Dirakit dari FIPS 204 dengan hashlib saja: z = 0, tanpa hint, c~ = H(mu || w1Encode(0)).
Bukti bahwa rakitan ini benar: dilithium-py (implementasi independen) harus MENERIMA
tanda tangan palsu untuk kunci t1 = 0, dan MENOLAK tanda tangan yang sama untuk kunci jujur.
Menulis crates/atago-core/tests/mldsa_forgery_data/mod.rs. Jangan diubah tangan.
"""
import hashlib
import re
from pathlib import Path

from dilithium_py.ml_dsa import ML_DSA_65

ROOT = Path(__file__).resolve().parent
SPIKE = ROOT / "crates/atago-core/tests/mldsa_spike_data/mod.rs"
OUT = ROOT / "crates/atago-core/tests/mldsa_forgery_data/mod.rs"

K, L, N = 6, 5, 256          # ML-DSA-65 (FIPS 204)
CTILDE_LEN = 48              # lambda/4 = 192/4
GAMMA1 = 1 << 19
OMEGA = 55
Z_BITS, W1_BITS = 20, 4
RHO_LEN, PK_LEN, SIG_LEN = 32, 1952, 3309


def shake(data: bytes, n: int) -> bytes:
    return hashlib.shake_256(data).digest(n)


def pack(values, bits):
    """Little-endian bit packing (FIPS 204 BitsToBytes)."""
    acc = 0
    for i, v in enumerate(values):
        assert 0 <= v < (1 << bits)
        acc |= v << (i * bits)
    return acc.to_bytes(len(values) * bits // 8, "little")


def forge(pk: bytes, message: bytes) -> bytes:
    tr = shake(pk, 64)
    mu = shake(tr + b"\x00\x00" + message, 64)      # M' = 0 || len(ctx)=0 || M
    w1 = pack([0] * (K * N), W1_BITS)               # w1' = HighBits(A*0) = 0
    ctilde = shake(mu + w1, CTILDE_LEN)
    z = pack([GAMMA1] * (L * N), Z_BITS)            # z = 0 is stored as gamma1 - 0
    hint = bytes(OMEGA + K)                         # no hint
    sig = ctilde + z + hint
    assert len(sig) == SIG_LEN, len(sig)
    return sig


def const(name):
    text = SPIKE.read_text()
    match = re.search(rf'pub const {name}\s*:\s*&str\s*=\s*"([0-9a-f]+)"', text)
    assert match, f"{name} tidak ditemukan di {SPIKE}"
    return bytes.fromhex(match.group(1))


def main():
    honest_pk = const("PUBLIC_KEY_HEX")
    message = const("MESSAGE_HEX")
    assert len(honest_pk) == PK_LEN
    key_real_rho = honest_pk[:RHO_LEN] + bytes(PK_LEN - RHO_LEN)
    key_zero = bytes(PK_LEN)
    sig_real_rho = forge(key_real_rho, message)
    sig_zero_key = forge(key_zero, message)

    assert ML_DSA_65.verify(key_real_rho, message, sig_real_rho), "pembanding MENOLAK pemalsuan (rakitan salah)"
    assert ML_DSA_65.verify(key_zero, message, sig_zero_key), "pembanding MENOLAK pemalsuan kunci nol (rakitan salah)"
    assert not ML_DSA_65.verify(honest_pk, message, sig_real_rho), "kunci jujur menerima pemalsuan"
    assert not ML_DSA_65.verify(key_real_rho, message, bytes(SIG_LEN)), "tanda tangan nol diterima"

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(
        "//! Dihasilkan oleh `hitung_vektor_mldsa_5b.py`. Jangan diubah tangan.\n"
        "//! Tanda tangan palsu (z = 0, tanpa hint) untuk kunci dengan t1 = 0 (ADR-0035 butir 8).\n\n"
        f'pub const FORGED_SIG_REAL_RHO_HEX: &str = "{sig_real_rho.hex()}";\n'
        f'pub const FORGED_SIG_ZERO_KEY_HEX: &str = "{sig_zero_key.hex()}";\n'
    )
    print("OK vektor-mldsa-5b: pembanding independen menerima kedua pemalsuan, menolak kontrolnya")


main()
