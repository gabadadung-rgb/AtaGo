#!/usr/bin/env python3
"""Hitung Vektor Emas 003 (sertifikat kapabilitas; SAD 4.7, ADR-0006, ADR-0021).

Skrip ini menyusun byte sertifikat dengan encoder CBOR pendek, menandatanganinya
dengan kunci owner uji, lalu mencetak nilai untuk dikunci di docs/vektor-emas-003.md.

Sebelum menghitung, skrip berhenti jika pustaka tanda tangan tidak cocok dengan
nilai RFC 8032 tes 1 dan publik aktor Vektor Emas 001.

Kunci owner adalah seed uji berlabel, bukan rahasia. Dilarang dipakai di luar uji.

Pasang dulu:  pip install cryptography
"""
import calendar
import sys
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

SEED_DEVICE = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
SEED_ACTOR = bytes.fromhex(
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
SEED_OWNER = b"ATAGO-TEST-OWNER-SEED-NOT-SECRET"

RFC_TEST1_PUB = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
RFC_TEST1_EMPTY_SIG = (
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f"
    "b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
V1_ACTOR_PUB = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
V1_OCCURRED_US = 1793491200000000

TENANT_ID = uuid.UUID("019a1101-0000-7000-8000-0000000000b1").bytes
ACTOR_ID = uuid.UUID("019a1101-0000-7000-8000-0000000000a1").bytes
CERT_PREFIX = b"ATAGO_CAP_CERT_V1:"
APPROVE_PREFIX = b"ATAGO_APPROVE_V1:"


def ts_us(year, month, day):
    return calendar.timegm((year, month, day, 0, 0, 0)) * 1_000_000


def head(major, n):
    """Kepala CBOR bentuk terpendek."""
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 256:
        return bytes([(major << 5) | 24, n])
    if n < 65536:
        return bytes([(major << 5) | 25]) + n.to_bytes(2, "big")
    if n < 2**32:
        return bytes([(major << 5) | 26]) + n.to_bytes(4, "big")
    return bytes([(major << 5) | 27]) + n.to_bytes(8, "big")


def c_uint(n): return head(0, n)
def c_bstr(b): return head(2, len(b)) + b
def c_array(items): return head(4, len(items)) + b"".join(items)


def c_text(s):
    raw = s.encode("utf-8")
    return head(3, len(raw)) + raw


def c_map(pairs, sort=True):
    """pairs: (kunci_teks, nilai_sudah_di_encode). sort=False sengaja melanggar urutan."""
    enc = [(c_text(k), v) for k, v in pairs]
    if sort:
        enc.sort(key=lambda kv: kv[0])
    return head(5, len(enc)) + b"".join(k + v for k, v in enc)


def pub_of(seed):
    key = Ed25519PrivateKey.from_private_bytes(seed)
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def sign(seed, msg): return Ed25519PrivateKey.from_private_bytes(seed).sign(msg)


def verifies(pub, msg, sig):
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except InvalidSignature:
        return False


def must(label, got, want):
    if got != want:
        sys.exit(f"GAGAL {label}: dapat {got!r}, seharusnya {want!r}")


NOT_BEFORE = ts_us(2026, 10, 1)
NOT_AFTER = ts_us(2026, 12, 1)


def build(over=None, drop=(), extra=(), sort=True):
    fields = {
        "schema": c_uint(1),
        "tenant_id": c_bstr(TENANT_ID),
        "actor_id": c_bstr(ACTOR_ID),
        "actions": c_array([c_text("sale")]),
        "not_before": c_uint(NOT_BEFORE),
        "not_after": c_uint(NOT_AFTER),
    }
    fields.update(over or {})
    for key in drop:
        del fields[key]
    return c_map(list(fields.items()) + list(extra), sort)


def variants():
    """Setiap varian mengubah satu hal dari sertifikat dasar."""
    base = build()
    return {
        "actions_kosong": build({"actions": c_array([])}),
        "actions_dua_urut_a": build({"actions": c_array([c_text("sale"), c_text("void")])}),
        "actions_dua_urut_b": build({"actions": c_array([c_text("void"), c_text("sale")])}),
        "actions_ganda": build({"actions": c_array([c_text("sale"), c_text("sale")])}),
        "actions_isi_angka": build({"actions": c_array([c_uint(1)])}),
        "kunci_lebih": build(extra=[("role", c_text("Owner"))]),
        "kunci_kurang": build(drop=("not_after",)),
        "schema_2": build({"schema": c_uint(2)}),
        "schema_tidak_terpendek": build({"schema": b"\x18\x01"}),
        "tenant_15_byte": build({"tenant_id": c_bstr(TENANT_ID[:15])}),
        "actor_17_byte": build({"actor_id": c_bstr(ACTOR_ID + b"\x00")}),
        "not_after_teks": build({"not_after": c_text("x")}),
        "waktu_terbalik": build({"not_before": c_uint(NOT_AFTER), "not_after": c_uint(NOT_BEFORE)}),
        "waktu_di_atas_i64": build({"not_after": c_uint(2**63)}),
        "kunci_tidak_terurut": build(sort=False),
        "byte_sisa": base + b"\x00",
    }


def main():
    must("RFC 8032 tes 1 publik", pub_of(SEED_DEVICE).hex(), RFC_TEST1_PUB)
    must("RFC 8032 tes 1 pesan kosong", sign(SEED_DEVICE, b"").hex(), RFC_TEST1_EMPTY_SIG)
    must("publik aktor Vektor 001", pub_of(SEED_ACTOR).hex(), V1_ACTOR_PUB)
    must("occurred_at Vektor 001", ts_us(2026, 11, 1), V1_OCCURRED_US)
    must("panjang seed owner", len(SEED_OWNER), 32)
    must("panjang prefix sertifikat", len(CERT_PREFIX), 18)
    owner_pub = pub_of(SEED_OWNER)
    base = build()
    try:
        import cbor2
        must("cbor2 canonical", cbor2.dumps(cbor2.loads(base), canonical=True), base)
    except ImportError:
        print("CATATAN cbor2 tidak terpasang, pembanding canonical dilewati")
    sig = sign(SEED_OWNER, CERT_PREFIX + base)
    must("tanda tangan owner sah", verifies(owner_pub, CERT_PREFIX + base, sig), True)
    wrong = {
        "tanpa_prefix": sign(SEED_OWNER, base),
        "prefix_approver": sign(SEED_OWNER, APPROVE_PREFIX + base),
        "oleh_kunci_aktor": sign(SEED_ACTOR, CERT_PREFIX + base),
        "oleh_kunci_perangkat": sign(SEED_DEVICE, CERT_PREFIX + base),
    }
    for name, bad in wrong.items():
        must("tanda tangan salah harus gagal: " + name,
             verifies(owner_pub, CERT_PREFIX + base, bad), False)
    print("OWNER_PUB", owner_pub.hex())
    print("TENANT_ID", TENANT_ID.hex())
    print("ACTOR_ID", ACTOR_ID.hex())
    print("NOT_BEFORE_US", NOT_BEFORE, "NOT_AFTER_US", NOT_AFTER)
    print("CERT_LEN", len(base), "PESAN_TANDA_TANGAN_LEN", len(CERT_PREFIX + base))
    print("CERT", base.hex())
    print("SIG", sig.hex())
    for name, bad in wrong.items():
        print("SIG_SALAH", name, bad.hex())
    for name, cert in variants().items():
        cert_sig = sign(SEED_OWNER, CERT_PREFIX + cert)
        print("VARIAN", name, "CERT", cert.hex(), "SIG", cert_sig.hex())
    print("OK vektor-emas-003")


main()
