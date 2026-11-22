#!/usr/bin/env python3
"""Vektor Emas 006: preimage segel proses (SAD 4.4, ADR-0075).

Penghitung independen: hanya pustaka standar Python, tanpa memakai kode Rust.
Rumus (SAD 4.4, sama dengan apply_admitted() di db/migrations/0007):
  UTF-8 "ATAGO_ADMIT_SEAL_V1:" || decision || ":" || tenant_id(16) || device_id(16)
  || event_id(16) || prev_event_hash(32) || event_hash(32)

Menulis crates/atago-core/tests/vector_seal_006/mod.rs. Jalankan dari akar repo:
  python3 scripts/hitung_vektor_seal_006.py
Berkas vektor bersifat immutable (CLAUDE.md bagian 4): bila uji gagal, perbaiki kode, bukan vektor.
"""
import os
import sys
import uuid

PREFIX = b"ATAGO_ADMIT_SEAL_V1:"
ZERO32 = bytes(32)
TENANT = uuid.UUID("019a1101-0000-7000-8000-000000000001").bytes
DEVICE = uuid.UUID("019a1101-0000-7000-8000-0000000000d1").bytes
EVENT = uuid.UUID("019a1101-0000-7000-8000-0000000000e1").bytes
HASH_A = bytes(range(0x01, 0x21))
HASH_B = bytes(range(0x41, 0x61))

# (nama, decision, prev_event_hash, event_hash)
CASES = [
    ("admit_ledger_genesis", "ADMIT_LEDGER", ZERO32, HASH_A),
    ("admit_ledger_chained", "ADMIT_LEDGER", HASH_A, HASH_B),
    ("pending_causal_zero_hashes", "PENDING_CAUSAL", ZERO32, ZERO32),
    ("quarantine_zero_hashes", "QUARANTINE", ZERO32, ZERO32),
]


def preimage(decision, prev, event_hash):
    return PREFIX + decision.encode("utf-8") + b":" + TENANT + DEVICE + EVENT + prev + event_hash


def main():
    out = []
    out.append("//! Vektor Emas 006: preimage segel proses (SAD 4.4, ADR-0075). Immutable.")
    out.append("//! Dihasilkan oleh scripts/hitung_vektor_seal_006.py. Jangan disunting tangan.")
    out.append("")
    out.append("pub struct SealVector {")
    out.append("    pub name: &'static str,")
    out.append("    pub decision: &'static str,")
    out.append("    pub tenant_id_hex: &'static str,")
    out.append("    pub device_id_hex: &'static str,")
    out.append("    pub event_id_hex: &'static str,")
    out.append("    pub prev_event_hash_hex: &'static str,")
    out.append("    pub event_hash_hex: &'static str,")
    out.append("    pub expected_hex: &'static str,")
    out.append("}")
    out.append("")
    out.append(f"pub const VECTORS: [SealVector; {len(CASES)}] = [")
    for name, decision, prev, event_hash in CASES:
        pre = preimage(decision, prev, event_hash)
        assert len(pre) == len(PREFIX) + len(decision) + 1 + 16 * 3 + 32 * 2
        out.append("    SealVector {")
        out.append(f'        name: "{name}",')
        out.append(f'        decision: "{decision}",')
        out.append(f'        tenant_id_hex: "{TENANT.hex()}",')
        out.append(f'        device_id_hex: "{DEVICE.hex()}",')
        out.append(f'        event_id_hex: "{EVENT.hex()}",')
        out.append(f'        prev_event_hash_hex: "{prev.hex()}",')
        out.append(f'        event_hash_hex: "{event_hash.hex()}",')
        out.append(f'        expected_hex: "{pre.hex()}",')
        out.append("    },")
    out.append("];")
    path = os.path.join("crates", "atago-core", "tests", "vector_seal_006", "mod.rs")
    if len(sys.argv) > 1:
        path = sys.argv[1]
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(out) + "\n")
    print("ditulis:", path)


if __name__ == "__main__":
    main()
