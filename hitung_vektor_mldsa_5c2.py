#!/usr/bin/env python3
"""Tanda tangan ML-DSA-65 per preimage untuk uji Production 5c-2 (ADR-0037).

Masukan: berkas teks berisi baris `PREIMAGE <nama> <hex>` yang dicetak uji Rust
(`print_production_preimages`). Pembuat tanda tangan: dilithium-py (independen dari ml-dsa).
Kunci diturunkan dari seed uji publik yang sama dengan hitung_vektor_mldsa_5c.py dan HARUS sama
dengan PUBLIC_KEY_HEX di mldsa_5c_data. Menulis crates/atago-core/tests/mldsa_5c2_data/mod.rs.
Jangan diubah tangan.
"""
import re
import sys
from pathlib import Path

from dilithium_py.ml_dsa import ML_DSA_65

ROOT = Path(__file__).resolve().parent
DATA_5C = ROOT / "crates/atago-core/tests/mldsa_5c_data/mod.rs"
OUT = ROOT / "crates/atago-core/tests/mldsa_5c2_data/mod.rs"
SEED = bytes.fromhex("0a7a60c0de00005c" * 4)
SIG_LEN = 3309


def const(src, name):
    m = re.search(rf'{name}: &str = "([0-9a-f]+)"', src)
    if m is None:
        sys.exit(f"GAGAL: {name} tidak ada di mldsa_5c_data")
    return m.group(1)


def read_preimages(path):
    found = {}
    for line in Path(path).read_text().splitlines():
        if line.startswith("PREIMAGE "):
            _, name, hexs = line.split(" ")
            found.setdefault(hexs, []).append(name)
    if not found:
        sys.exit("GAGAL: tidak ada baris PREIMAGE di masukan")
    return found


def main():
    if len(sys.argv) != 2:
        sys.exit("pakai: hitung_vektor_mldsa_5c2.py <berkas-preimage>")
    src = DATA_5C.read_text()
    base_pre = const(src, "PREIMAGE_HEX")
    base_pk = const(src, "PUBLIC_KEY_HEX")
    base_sig = const(src, "SIG_HEX")
    pk, sk = ML_DSA_65.key_derive(SEED)
    if pk.hex() != base_pk:
        sys.exit("GAGAL: kunci turunan tidak sama dengan PUBLIC_KEY_HEX 5c")
    preimages = read_preimages(sys.argv[1])
    if base_pre not in preimages:
        sys.exit("GAGAL: preimage dasar 5c tidak ada di masukan")
    rows = []
    for pre_hex in sorted(preimages):
        msg = bytes.fromhex(pre_hex)
        sig = ML_DSA_65.sign(sk, msg, deterministic=True)
        if len(sig) != SIG_LEN:
            sys.exit("GAGAL: panjang tanda tangan salah")
        if not ML_DSA_65.verify(pk, msg, sig):
            sys.exit("GAGAL: tanda tangan sah ditolak")
        if ML_DSA_65.verify(pk, msg + b"\x00", sig):
            sys.exit("GAGAL: pesan lain diterima")
        if pre_hex == base_pre and sig.hex() != base_sig:
            sys.exit("GAGAL: tanda tangan dasar tidak sama dengan SIG_HEX 5c")
        rows.append((pre_hex, sig.hex()))
    body = "".join(f'    (\n        "{p}",\n        "{s}",\n    ),\n' for p, s in rows)
    OUT.write_text(
        "//! Dihasilkan oleh `hitung_vektor_mldsa_5c2.py`. Jangan diubah tangan.\n"
        "//! Tanda tangan ML-DSA-65 per preimage perangkat (ADR-0037). Seed uji publik.\n\n"
        "/// Pasangan (preimage hex, tanda tangan hex).\n"
        "#[rustfmt::skip]\n"
        "pub const SIGNED: &[(&str, &str)] = &[\n" + body + "];\n"
    )
    print(f"OK vektor-mldsa-5c2: {len(rows)} preimage")


main()
