#!/usr/bin/env python3
"""Hitung fixture irisan D admit() (reversal, role palsu, approver di body; ADR-0031).

Menyusun enam event bertanda tangan sah (perangkat dan aktor), tiap kasus berbeda satu hal, masing-masing
bertanda tangan perangkat dan aktor yang sah atas preimage perangkat. Lalu MENULIS sendiri:

    crates/atago-core/tests/vector_tahap_d/mod.rs

Sebelum menghitung, skrip berhenti jika salah satu dari ini tidak cocok:
  - RFC 8032 tes 1 dan tes 2, dan Vektor Emas 001 (payload 51 byte dan tanda tangannya);
  - pembanding kedua: PyNaCl untuk Ed25519 dan cbor2 untuk CBOR kanonik.
Pustaka yang belum terpasang = berhenti, bukan dilewati.

Seed di sini adalah seed uji RFC 8032 yang publik, bukan rahasia. Dilarang dipakai di luar uji.

Pasang dulu:   pip install cryptography cbor2 pynacl
Jalankan dari akar repo:   python3 hitung_vektor_tahap_d.py
"""
import pathlib
import sys
import uuid

try:
    import cbor2
    import nacl.exceptions
    import nacl.signing
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey)
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError as exc:
    sys.exit(f"GAGAL pustaka wajib belum terpasang ({exc.name}). "
             "Jalankan: pip install cryptography cbor2 pynacl")

ROOT = pathlib.Path(__file__).resolve().parent
OUT = ROOT / "crates" / "atago-core" / "tests" / "vector_tahap_d" / "mod.rs"

SEED_DEVICE = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
SEED_ACTOR = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
RFC1_PUB = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
RFC2_PUB = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
RFC1_EMPTY_SIG = ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f"
                  "b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
RFC2_R_SIG = ("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
              "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")

# Vektor Emas 001 (docs/vektor-emas-001.md): pembanding independen untuk encoder dan tanda tangan.
GOLDEN_001_PAYLOAD = bytes.fromhex(
    "a364626f6479a1686163746f725f696450019a11010000700080000000000000a1"
    "64747970656473616c6566736368656d6101")
GOLDEN_001_SIG_DEVICE = (
    "7f7e33fc95aca3c41b9cf38a455e8987ea82fb8163f7d14c6b00d7706fb085b3"
    "b177d80ff90ef538e744b40f782719ae7ce36126041430f120d3ff2681bc5801")
GOLDEN_001_SIG_ACTOR = (
    "a1133cd36f909130478ed195b7a43211534d46c93db06cfd01d04ec03cc694ea"
    "c151fb8629d8f1ddeff6ff2360e6b12eb9f2476232b5199cb6f28ea9d8e7d206")


def uid(tail):
    return uuid.UUID(f"019a1101-0000-7000-8000-0000000000{tail}").bytes


DEVICE_ID, ACTOR_ID = uid("d1"), uid("a1")
E1 = uid("e1")
ENTRY_1, ENTRY_2 = uid("f1"), uid("f2")
ZERO32 = bytes(32)
OCCURRED_AT = 1793491200000000  # 2026-11-01T00:00:00Z, sama dengan Vektor Emas 001


def head(major, n):
    if n < 24:
        return bytes([(major << 5) | n])
    for extra, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 2 ** (8 * size):
            return bytes([(major << 5) | extra]) + n.to_bytes(size, "big")
    raise ValueError("terlalu besar")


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


def must(label, got, want):
    if got != want:
        sys.exit(f"GAGAL {label}\n  dapat : {got!r}\n  harus : {want!r}")


def sign(seed, msg):
    mine = Ed25519PrivateKey.from_private_bytes(seed).sign(msg)
    other = nacl.signing.SigningKey(seed).sign(msg).signature
    must("PyNaCl dan cryptography menghasilkan tanda tangan sama", other, mine)
    return mine


def pub_of(seed):
    key = Ed25519PrivateKey.from_private_bytes(seed)
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def verifies(pub, msg, sig):
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        first = True
    except InvalidSignature:
        first = False
    try:
        nacl.signing.VerifyKey(pub).verify(msg, sig)
        second = True
    except nacl.exceptions.BadSignatureError:
        second = False
    must("PyNaCl dan cryptography sepakat soal verifikasi", second, first)
    return first


def device_pre(event_id, prev, occurred, payload):
    return DEVICE_ID + event_id + prev + occurred.to_bytes(8, "big") + payload


def encode_checked(tree):
    raw = enc(tree)
    must("encoder sama dengan cbor2 canonical", raw, cbor2.dumps(tree, canonical=True))
    return raw


def self_check():
    must("RFC 8032 tes 1 publik", pub_of(SEED_DEVICE).hex(), RFC1_PUB)
    must("RFC 8032 tes 1 pesan kosong", sign(SEED_DEVICE, b"").hex(), RFC1_EMPTY_SIG)
    must("RFC 8032 tes 2 publik", pub_of(SEED_ACTOR).hex(), RFC2_PUB)
    must("RFC 8032 tes 2 pesan r", sign(SEED_ACTOR, b"r").hex(), RFC2_R_SIG)
    tree = {"schema": 1, "type": "sale", "body": {"actor_id": ACTOR_ID}}
    must("payload Vektor Emas 001", encode_checked(tree), GOLDEN_001_PAYLOAD)
    pre = device_pre(E1, ZERO32, OCCURRED_AT, GOLDEN_001_PAYLOAD)
    must("tanda tangan perangkat Vektor Emas 001", sign(SEED_DEVICE, pre).hex(),
         GOLDEN_001_SIG_DEVICE)
    must("tanda tangan aktor Vektor Emas 001", sign(SEED_ACTOR, pre).hex(),
         GOLDEN_001_SIG_ACTOR)


PARENT = uid("90")
APPROVER_ID = uid("a2")
ENTRY_3, ENTRY_4 = uid("f3"), uid("f4")


def sale_entries():
    return [
        {"entry_id": ENTRY_3, "account_code": "ACC_B", "direction": "DEBIT", "amount_minor": 1500},
        {"entry_id": ENTRY_4, "account_code": "ACC_A", "direction": "CREDIT", "amount_minor": 1500},
    ]


def unbalanced_entries():
    rows = sale_entries()
    rows[1] = {**rows[1], "amount_minor": 1400}
    debit = sum(r["amount_minor"] for r in rows if r["direction"] == "DEBIT")
    credit = sum(r["amount_minor"] for r in rows if r["direction"] == "CREDIT")
    assert debit != credit, "jurnal harus tak seimbang"
    return rows


def case_specs():
    """(nama, event_id, tipe, body). Tiap kasus hanya berbeda satu hal dari dasar."""
    base = {"actor_id": ACTOR_ID}
    own = uid("94")
    return [
        ("reversal_valid", uid("91"), "sale",
         {**base, "entries": sale_entries(), "reversal_of": PARENT}),
        ("reversal_of_text", uid("92"), "sale", {**base, "reversal_of": PARENT.hex()}),
        ("reversal_of_15_bytes", uid("93"), "sale", {**base, "reversal_of": PARENT[:15]}),
        ("reversal_of_self", own, "sale", {**base, "reversal_of": own}),
        ("price_change_owner_role", uid("95"), "price_change", {**base, "role": "Owner"}),
        ("void_approver_in_body", uid("96"), "void", {**base, "approver_actor_id": APPROVER_ID}),
        ("reversal_unbalanced", uid("97"), "sale",
         {**base, "entries": unbalanced_entries(), "reversal_of": PARENT}),
    ]


def build_cases():
    cases = []
    for name, event_id, kind, body in case_specs():
        tree = {"schema": 1, "type": kind, "body": body}
        payload = encode_checked(tree)
        must(f"cbor2 membaca ulang {name}", cbor2.loads(payload), tree)
        pre = device_pre(event_id, ZERO32, OCCURRED_AT, payload)
        sig_device, sig_actor = sign(SEED_DEVICE, pre), sign(SEED_ACTOR, pre)
        must(f"{name}: perangkat memverifikasi", verifies(pub_of(SEED_DEVICE), pre, sig_device), True)
        must(f"{name}: aktor memverifikasi", verifies(pub_of(SEED_ACTOR), pre, sig_actor), True)
        must(f"{name}: tanda tangan aktor bukan milik perangkat",
             verifies(pub_of(SEED_DEVICE), pre, sig_actor), False)
        cases.append((name, event_id, payload, sig_device, sig_actor))
    return cases


def render(cases):
    lines = [
        "//! Data fixture irisan D (reversal, role palsu, approver di body), dihasilkan dari",
        "//! `hitung_vektor_tahap_d.py`. Jangan diubah tangan: jalankan ulang pembuatnya.",
        "//! device_prev_hash nol, occurred_at Vektor Emas 001. Sertifikat dan record dari tes.",
        "",
        "#![allow(dead_code)]",
        "",
        f"pub const OCCURRED_AT_US: i64 = {OCCURRED_AT};",
        f'pub const DEVICE_ID_HEX: &str = "{DEVICE_ID.hex()}";',
        f'pub const ACTOR_ID_HEX: &str = "{ACTOR_ID.hex()}";',
        f'pub const PARENT_ID_HEX: &str = "{PARENT.hex()}";',
        f'pub const APPROVER_ID_HEX: &str = "{APPROVER_ID.hex()}";',
        "",
        "/// (nama, event_id, payload, sig perangkat, sig aktor), semua hex.",
        "pub const CASES: &[(&str, &str, &str, &str, &str)] = &[",
    ]
    for name, event_id, payload, sig_device, sig_actor in cases:
        lines += [
            "    (",
            f'        "{name}",',
            f'        "{event_id.hex()}",',
            f'        "{payload.hex()}",',
            f'        "{sig_device.hex()}",',
            f'        "{sig_actor.hex()}",',
            "    ),",
        ]
    lines.append("];")
    return "\n".join(lines) + "\n"


def main():
    self_check()
    cases = build_cases()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(render(cases), encoding="utf-8")
    print(f"menulis {OUT.relative_to(ROOT)} ({len(cases)} kasus)")
    print("OK vektor-tahap-d")


main()
