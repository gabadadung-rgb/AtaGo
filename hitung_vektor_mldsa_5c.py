#!/usr/bin/env python3
"""Tanda tangan ML-DSA-65 untuk event fixture admit() (ADR-0036).

Pesan = preimage perangkat event sah dasar (argumen 1, hex, dicetak oleh uji Rust).
Pembuat tanda tangan: dilithium-py (independen dari ml-dsa). Seed adalah seed uji publik,
bukan rahasia, dilarang dipakai di luar uji.
Menulis crates/atago-core/tests/mldsa_5c_data/mod.rs. Jangan diubah tangan.
"""
import sys
from pathlib import Path

from dilithium_py.ml_dsa import ML_DSA_65

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "crates/atago-core/tests/mldsa_5c_data/mod.rs"
SEED = bytes.fromhex("0a7a60c0de00005c" * 4)
OTHER_CTX = b"ATAGO"
PK_LEN, SIG_LEN = 1952, 3309


def derive():
    try:
        pk, sk = ML_DSA_65.key_derive(SEED)
        return pk, sk, "key_derive (deterministik)"
    except AttributeError:
        pk, sk = ML_DSA_65.keygen()
        return pk, sk, "keygen (acak, tidak dapat diulang persis)"


def main():
    if len(sys.argv) != 2:
        sys.exit("pakai: hitung_vektor_mldsa_5c.py <preimage-hex>")
    preimage = bytes.fromhex(sys.argv[1])
    pk, sk, how = derive()
    sig = ML_DSA_65.sign(sk, preimage, deterministic=True)
    other = ML_DSA_65.sign(sk, preimage, ctx=OTHER_CTX, deterministic=True)
    assert len(pk) == PK_LEN and len(sig) == SIG_LEN and len(other) == SIG_LEN
    assert ML_DSA_65.verify(pk, preimage, sig), "tanda tangan sah ditolak"
    assert not ML_DSA_65.verify(pk, preimage, other), "konteks ATAGO diterima pada konteks kosong"
    assert ML_DSA_65.verify(pk, preimage, other, ctx=OTHER_CTX), "kontrol konteks gagal"
    assert not ML_DSA_65.verify(pk, preimage + b"\x00", sig), "pesan lain diterima"
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(
        "//! Dihasilkan oleh `hitung_vektor_mldsa_5c.py`. Jangan diubah tangan.\n"
        "//! ML-DSA-65 atas preimage perangkat event sah dasar (ADR-0036). Seed uji publik.\n\n"
        f'pub const PREIMAGE_HEX: &str = "{preimage.hex()}";\n'
        f'pub const PUBLIC_KEY_HEX: &str = "{pk.hex()}";\n'
        f'pub const SIG_HEX: &str = "{sig.hex()}";\n'
        f'pub const SIG_OTHER_CTX_HEX: &str = "{other.hex()}";\n'
    )
    print(f"OK vektor-mldsa-5c ({how})")


main()
