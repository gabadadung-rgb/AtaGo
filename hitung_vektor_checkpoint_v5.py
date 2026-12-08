#!/usr/bin/env python3
"""Penghitung independen vektor emas checkpoint V5 (Fase 12B-2).

Menyusun byte langsung dari spesifikasi (errata E-104 dan seterusnya): awalan V5, peta hitungan,
lalu baris berurutan, dengan CBOR deterministik (kunci peta diurutkan menurut byte penyandiannya).
Tidak memakai kode Rust. Keluar dengan kode 1 bila hash tidak sama dengan nilai di
crates/atago-core/tests/checkpoint_v5_golden.rs.

Prasyarat: pustaka Python `blake3` (pip install blake3).
"""
import sys

import blake3

EXPECTED_EMPTY = "d267360804b36cbff374c1bf962eaa1d7e8173d1bb0241cb639e94166090cbbc"
EXPECTED_FOUR = "4886de221f364f968ff82850a0d519ad5062a07b2962594d93cb2ae55dad9226"
PREFIX = b"ATAGO_EPOCH_CHECKPOINT_V5:"
TABLES = ("cashier_shifts", "treasury_account_balances", "treasury_movements", "daily_closes")


def head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    if n < 256:
        return bytes([major << 5 | 24, n])
    if n < 65536:
        return bytes([major << 5 | 25]) + n.to_bytes(2, "big")
    if n < 2**32:
        return bytes([major << 5 | 26]) + n.to_bytes(4, "big")
    return bytes([major << 5 | 27]) + n.to_bytes(8, "big")


def text(value):
    raw = value.encode()
    return head(3, len(raw)) + raw


def bstr(raw):
    return head(2, len(raw)) + raw


def uint(n):
    return head(0, n)


def cbor_map(entries):
    encoded = sorted((text(k), v) for k, v in entries)
    if len({k for k, _ in encoded}) != len(encoded):
        raise SystemExit("kunci peta kembar")
    return head(5, len(encoded)) + b"".join(k + v for k, v in encoded)


def master_row(table, key, body):
    return cbor_map([("key", bstr(key)), ("row", bstr(body)), ("table", text(table))])


def digest(base_v4, rows):
    counts = {t: 0 for t in TABLES}
    for table, _, _ in rows:
        counts[table] += 1
    preimage = PREFIX + cbor_map([
        ("base_v4", bstr(base_v4)),
        ("cashier_shift_count", uint(counts["cashier_shifts"])),
        ("daily_close_count", uint(counts["daily_closes"])),
        ("treasury_balance_count", uint(counts["treasury_account_balances"])),
        ("treasury_movement_count", uint(counts["treasury_movements"])),
    ])
    for table, key, body in sorted(rows, key=lambda r: (r[0].encode(), r[1])):
        preimage += master_row(table, key, body)
    return blake3.blake3(preimage).hexdigest()


def main():
    base = bytes(range(32))
    rows = [
        ("cashier_shifts", bytes([1]), b"shift"),
        ("treasury_account_balances", bytes([2, 3]), b"balance"),
        ("treasury_movements", bytes([4]), b"movement"),
        ("daily_closes", bytes([5, 6]), b"close"),
    ]
    checks = (("kosong", digest(base, []), EXPECTED_EMPTY),
              ("empat tabel", digest(base, rows), EXPECTED_FOUR))
    failed = False
    for name, got, want in checks:
        status = "OK" if got == want else "BEDA"
        failed = failed or got != want
        print(f"{status}  {name}: {got}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
