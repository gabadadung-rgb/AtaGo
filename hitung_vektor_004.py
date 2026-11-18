#!/usr/bin/env python3
"""Hitung Vektor Emas 004 (event step-up; SAD 4.8, 5.2, ADR-0007, ADR-0021).

Skrip ini menyusun satu event `void` bertanda tangan perangkat, aktor, dan approver,
dua sertifikat kapabilitas (aktor dan approver), serta varian tolak. Lalu ia MENULIS
sendiri dua berkas, tanpa diketik tangan:

    docs/vektor-emas-004.md
    crates/atago-core/tests/vector_004/mod.rs

Sebelum menghitung, skrip berhenti jika salah satu dari ini tidak cocok:
  - RFC 8032 tes 1 dan tes 2, BLAKE3("") dan BLAKE3("abc");
  - Vektor Emas 001 dan 003 (dibandingkan dengan docs/vektor-emas-001.md dan -003.md);
  - Vektor Emas 002 (dibandingkan dengan crates/atago-core/tests/golden_vector_002*.rs);
  - pembanding kedua: PyNaCl untuk Ed25519 dan cbor2 untuk CBOR kanonik.
Pustaka yang belum terpasang = berhenti, bukan dilewati.

Seed di sini adalah seed uji berlabel, bukan rahasia. Dilarang dipakai di luar uji.

Pasang dulu:   pip install blake3 cryptography cbor2 pynacl
Jalankan dari akar repo:   python3 hitung_vektor_004.py
Opsi darurat:  --tanpa-cek-002  (melewati pencocokan Vektor 002; cocokkan nilai cetakannya
               dengan golden_vector_002*.rs secara manual).
"""
import calendar
import datetime
import hashlib
import pathlib
import sys
import types
import uuid

try:
    import cbor2
    import nacl.exceptions
    import nacl.signing
    from blake3 import blake3
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey)
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError as exc:
    sys.exit(f"GAGAL pustaka wajib belum terpasang ({exc.name}). "
             "Jalankan: pip install blake3 cryptography cbor2 pynacl")

ROOT = pathlib.Path(__file__).resolve().parent
DOC_001 = ROOT / "docs" / "vektor-emas-001.md"
DOC_003 = ROOT / "docs" / "vektor-emas-003.md"
DOC_004 = ROOT / "docs" / "vektor-emas-004.md"
MOD_004 = ROOT / "crates" / "atago-core" / "tests" / "vector_004" / "mod.rs"
TESTS_DIR = ROOT / "crates" / "atago-core" / "tests"
SKIP_002 = "--tanpa-cek-002" in sys.argv

# --- Seed uji (bukan rahasia) -------------------------------------------------------
SEED_DEVICE = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
SEED_ACTOR = bytes.fromhex(
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
SEED_OWNER = b"ATAGO-TEST-OWNER-SEED-NOT-SECRET"
SEED_APPROVER = b"ATAGO-TEST-APPROVER-NOT-SECRET-1"

# --- Nilai terkunci untuk uji diri ---------------------------------------------------
RFC1_PUB = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
RFC1_EMPTY_SIG = (
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f"
    "b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
RFC2_PUB = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
RFC2_R_SIG = (
    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
    "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
BLAKE3_EMPTY = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
BLAKE3_ABC = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"

# --- Id, prefix, waktu ---------------------------------------------------------------
def uid(tail): return uuid.UUID(f"019a1101-0000-7000-8000-0000000000{tail}").bytes


DEVICE_ID, ACTOR_ID, APPROVER_ID = uid("d1"), uid("a1"), uid("a2")
TENANT_ID, OTHER_TENANT_ID = uid("b1"), uid("b2")
E1, E2, E3 = uid("e1"), uid("e2"), uid("e3")
ZERO32 = bytes(32)
HEAD_PREFIX = b"ATAGO_DEVICE_HEAD_V1:"
CERT_PREFIX = b"ATAGO_CAP_CERT_V1:"
APPROVE_PREFIX = b"ATAGO_APPROVE_V1:"


def ts_us(year, month, day):
    return calendar.timegm((year, month, day, 0, 0, 0)) * 1_000_000


O1 = ts_us(2026, 11, 1)
O2 = O1 + 1_000_000
O3 = O1 + 2_000_000
NOT_BEFORE = ts_us(2026, 10, 1)
NOT_AFTER = ts_us(2026, 12, 1)


# --- CBOR deterministik minimal (sama dengan skrip 001 sampai 003) -------------------
def head(major, n):
    if n < 24:
        return bytes([(major << 5) | n])
    for extra, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 2 ** (8 * size):
            return bytes([(major << 5) | extra]) + n.to_bytes(size, "big")
    raise ValueError("terlalu besar")


def c_uint(n): return head(0, n)
def c_bstr(b): return head(2, len(b)) + b
def c_array(items): return head(4, len(items)) + b"".join(items)


def c_text(s):
    raw = s.encode("utf-8")
    return head(3, len(raw)) + raw


def c_map(pairs):
    enc = sorted(((c_text(k), v) for k, v in pairs), key=lambda kv: kv[0])
    return head(5, len(enc)) + b"".join(k + v for k, v in enc)


def payload(event_type):
    body = c_map([("actor_id", c_bstr(ACTOR_ID))])
    return c_map([("schema", c_uint(1)), ("type", c_text(event_type)), ("body", body)])


def cert(actor=APPROVER_ID, tenant=TENANT_ID, actions=("approve",),
         not_before=NOT_BEFORE, not_after=NOT_AFTER, schema=1, extra=()):
    fields = [
        ("schema", c_uint(schema)), ("tenant_id", c_bstr(tenant)),
        ("actor_id", c_bstr(actor)),
        ("actions", c_array([c_text(a) for a in actions])),
        ("not_before", c_uint(not_before)), ("not_after", c_uint(not_after)),
    ]
    return c_map(fields + list(extra))


# --- Kripto: dua pustaka harus sepakat -----------------------------------------------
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


def b3(data): return blake3(data).digest()


def must(label, got, want):
    if got != want:
        sys.exit(f"GAGAL {label}\n  dapat : {got!r}\n  harus : {want!r}")


def device_pre(event_id, prev, occurred, pl):
    return DEVICE_ID + event_id + prev + occurred.to_bytes(8, "big") + pl


def chain_pre(prev_event_hash, device_prev, event_id, pl, occurred):
    return prev_event_hash + device_prev + event_id + pl + occurred.to_bytes(8, "big")


# --- Uji diri primitif ---------------------------------------------------------------
def self_check_primitives():
    must("RFC 8032 tes 1 publik", pub_of(SEED_DEVICE).hex(), RFC1_PUB)
    must("RFC 8032 tes 1 pesan kosong", sign(SEED_DEVICE, b"").hex(), RFC1_EMPTY_SIG)
    must("RFC 8032 tes 2 publik", pub_of(SEED_ACTOR).hex(), RFC2_PUB)
    must("RFC 8032 tes 2 pesan r", sign(SEED_ACTOR, b"r").hex(), RFC2_R_SIG)
    must("BLAKE3 kosong", b3(b"").hex(), BLAKE3_EMPTY)
    must("BLAKE3 abc", b3(b"abc").hex(), BLAKE3_ABC)
    must("panjang seed owner", len(SEED_OWNER), 32)
    must("panjang seed approver", len(SEED_APPROVER), 32)
    must("panjang prefix kepala", len(HEAD_PREFIX), 21)
    must("panjang prefix sertifikat", len(CERT_PREFIX), 18)
    must("panjang prefix approver", len(APPROVE_PREFIX), 17)
    seeds = [SEED_DEVICE, SEED_ACTOR, SEED_OWNER, SEED_APPROVER]
    must("seed tidak ada yang kembar", len(set(seeds)), 4)


def canonical_ok(label, data):
    must(f"cbor2 canonical {label}", cbor2.dumps(cbor2.loads(data), canonical=True), data)


# --- Rantai event 001, 002, 003(=event step-up) --------------------------------------
def build_chain():
    sale, void = payload("sale"), payload("void")
    canonical_ok("payload sale", sale)
    canonical_ok("payload void", void)
    pre1 = device_pre(E1, ZERO32, O1, sale)
    hash1 = b3(chain_pre(ZERO32, ZERO32, E1, sale, O1))
    dprev2 = b3(HEAD_PREFIX + pre1)
    pre2 = device_pre(E2, dprev2, O2, sale)
    hash2 = b3(chain_pre(hash1, dprev2, E2, sale, O2))
    dprev3 = b3(HEAD_PREFIX + pre2)
    pre3 = device_pre(E3, dprev3, O3, void)
    ch3 = chain_pre(hash2, dprev3, E3, void, O3)
    return types.SimpleNamespace(
        sale=sale, void=void, pre1=pre1, hash1=hash1, dprev2=dprev2, pre2=pre2,
        hash2=hash2, dprev3=dprev3, pre3=pre3, ch3=ch3, hash3=b3(ch3))


# --- Pencocokan dengan vektor yang sudah terkunci ------------------------------------
def squash(text):
    for junk in ('"', ",", "\\", "'"):
        text = text.replace(junk, "")
    return "".join(text.split()).lower()


def require_in(label, hexstr, text):
    if hexstr.lower() not in squash(text):
        sys.exit(f"GAGAL tidak cocok dengan vektor terkunci: {label}\n  hex: {hexstr}")


def read_or_die(path):
    if not path.is_file():
        sys.exit(f"GAGAL berkas terkunci tidak ditemukan: {path}. "
                 "Jalankan skrip dari akar repo.")
    return path.read_text(encoding="utf-8")


def check_locked_001(c):
    text = read_or_die(DOC_001)
    sig_dev = sign(SEED_DEVICE, c.pre1).hex()
    sig_act = sign(SEED_ACTOR, c.pre1).hex()
    must("panjang preimage perangkat 001", len(c.pre1), 123)
    require_in("001 payload", c.sale.hex(), text)
    require_in("001 preimage perangkat", c.pre1.hex(), text)
    require_in("001 sig perangkat", sig_dev, text)
    require_in("001 sig aktor", sig_act, text)
    require_in("001 event_hash", c.hash1.hex(), text)
    print("OK reproduksi vektor-emas-001")


def check_locked_003(owner_pub):
    text = read_or_die(DOC_003)
    base = cert(actor=ACTOR_ID, actions=("sale",))
    require_in("003 kunci publik owner", owner_pub.hex(), text)
    require_in("003 sertifikat dasar", base.hex(), text)
    require_in("003 tanda tangan owner", sign(SEED_OWNER, CERT_PREFIX + base).hex(), text)
    print("OK reproduksi vektor-emas-003")


def check_locked_002(c):
    sigs = (sign(SEED_DEVICE, c.pre2).hex(), sign(SEED_ACTOR, c.pre2).hex())
    print("NILAI 002 (untuk pencocokan manual bila perlu):")
    print("  device_prev_hash 002", c.dprev2.hex())
    print("  event_hash 002      ", c.hash2.hex())
    if SKIP_002:
        print("PERINGATAN pencocokan Vektor 002 DILEWATI (--tanpa-cek-002). "
              "Cocokkan nilai di atas dengan golden_vector_002*.rs.")
        return
    files = sorted(TESTS_DIR.glob("golden_vector_002*.rs"))
    if not files:
        sys.exit("GAGAL golden_vector_002*.rs tidak ditemukan. Jalankan dari akar repo, "
                 "atau pakai --tanpa-cek-002 dan cocokkan manual.")
    text = "\n".join(f.read_text(encoding="utf-8") for f in files)
    for label, value in (("device_prev_hash", c.dprev2.hex()),
                         ("event_hash", c.hash2.hex()),
                         ("sig perangkat", sigs[0]), ("sig aktor", sigs[1])):
        require_in(f"002 {label}", value, text)
    print("OK reproduksi vektor-emas-002")


# --- Isi vektor 004 ------------------------------------------------------------------
def build_vector(c):
    pubs = types.SimpleNamespace(
        device=pub_of(SEED_DEVICE), actor=pub_of(SEED_ACTOR),
        owner=pub_of(SEED_OWNER), approver=pub_of(SEED_APPROVER))
    approve_msg = APPROVE_PREFIX + c.pre3
    must("panjang preimage perangkat 004", len(c.pre3), 123)
    must("panjang pesan approver", len(approve_msg), 140)
    must("panjang preimage rantai 004", len(c.ch3), 139)
    sigs = types.SimpleNamespace(
        device=sign(SEED_DEVICE, c.pre3), actor=sign(SEED_ACTOR, c.pre3),
        approver=sign(SEED_APPROVER, approve_msg))
    must("sig perangkat sah", verifies(pubs.device, c.pre3, sigs.device), True)
    must("sig aktor sah", verifies(pubs.actor, c.pre3, sigs.actor), True)
    must("sig approver sah", verifies(pubs.approver, approve_msg, sigs.approver), True)
    return pubs, sigs, approve_msg


def signed_cert(data, seed=SEED_OWNER):
    return data, sign(seed, CERT_PREFIX + data)


def wrong_approver_signatures(c, sigs, pubs, approve_msg):
    flipped = bytearray(c.pre3)
    flipped[-1] ^= 0x01
    cases = [
        ("tanpa_prefix", sign(SEED_APPROVER, c.pre3)),
        ("prefix_sertifikat", sign(SEED_APPROVER, CERT_PREFIX + c.pre3)),
        ("prefix_tanpa_titik_dua", sign(SEED_APPROVER, b"ATAGO_APPROVE_V1" + c.pre3)),
        ("oleh_kunci_aktor", sign(SEED_ACTOR, approve_msg)),
        ("oleh_kunci_perangkat", sign(SEED_DEVICE, approve_msg)),
        ("oleh_kunci_owner", sign(SEED_OWNER, approve_msg)),
        ("dari_event_lain", sign(SEED_APPROVER, APPROVE_PREFIX + c.pre2)),
        ("sig_aktor_dipakai_ulang", sigs.actor),
        ("sig_perangkat_dipakai_ulang", sigs.device),
        ("satu_bit_preimage_berubah", sign(SEED_APPROVER, APPROVE_PREFIX + bytes(flipped))),
    ]
    must("jumlah tanda tangan approver yang ditolak", len(cases), 10)
    for name, sig in cases:
        must(f"tanda tangan salah harus gagal: {name}",
             verifies(pubs.approver, approve_msg, sig), False)
    return cases


def approver_cert_variants():
    """(nama, diterima, sertifikat, penanda tangan, kanonik). Satu perubahan per varian."""
    accepted = [
        ("actions_approve_dan_void", cert(actions=("approve", "void"))),
        ("actions_void_lalu_approve", cert(actions=("void", "approve"))),
        ("actions_approve_ganda", cert(actions=("approve", "approve"))),
        ("masa_berlaku_tepat_di_occurred_at", cert(not_before=O3, not_after=O3)),
    ]
    rejected = [
        ("actions_kosong", cert(actions=())),
        ("aksi_huruf_besar", cert(actions=("Approve",))),
        ("aksi_spasi_belakang", cert(actions=("approve ",))),
        ("aksi_hanya_void", cert(actions=("void",))),
        ("aksi_wildcard", cert(actions=("*",))),
        ("aksi_awalan", cert(actions=("approve_all",))),
        ("aktor_lain", cert(actor=ACTOR_ID)),
        ("tenant_lain", cert(tenant=OTHER_TENANT_ID)),
        ("belum_berlaku", cert(not_before=O3 + 1)),
        ("sudah_kedaluwarsa", cert(not_after=O3 - 1)),
        ("kunci_lebih", cert(extra=[("role", c_text("Owner"))])),
        ("schema_2", cert(schema=2)),
    ]
    out = [(n, True, d, SEED_OWNER) for n, d in accepted]
    out += [(n, False, d, SEED_OWNER) for n, d in rejected]
    out.append(("ditandatangani_approver_sendiri", False, cert(), SEED_APPROVER))
    must("jumlah varian sertifikat approver", len(out), 17)
    must("jumlah varian yang diterima", sum(1 for v in out if v[1]), 4)
    return out


def collect(c, pubs, sigs, approve_msg):
    actor_cert, actor_cert_sig = signed_cert(cert(actor=ACTOR_ID, actions=("void",)))
    appr_cert, appr_cert_sig = signed_cert(cert())
    for label, data, sig in (("sertifikat aktor", actor_cert, actor_cert_sig),
                             ("sertifikat approver", appr_cert, appr_cert_sig)):
        canonical_ok(label, data)
        must(f"{label}: tanda tangan owner sah",
             verifies(pubs.owner, CERT_PREFIX + data, sig), True)
    variants = []
    for name, accepted, data, signer in approver_cert_variants():
        sig = sign(signer, CERT_PREFIX + data)
        owner_ok = verifies(pubs.owner, CERT_PREFIX + data, sig)
        must(f"varian {name}: tanda tangan owner", owner_ok, signer == SEED_OWNER)
        if accepted:
            canonical_ok(f"varian {name}", data)
        variants.append((name, accepted, data, sig))
    same_cert, same_cert_sig = signed_cert(cert(actor=ACTOR_ID, actions=("void", "approve")))
    same_actor_sig = sign(SEED_ACTOR, approve_msg)
    same_key_sig = sign(SEED_ACTOR, approve_msg)
    must("kasus kunci sama: sig sah dengan publik aktor",
         verifies(pubs.actor, approve_msg, same_key_sig), True)
    return types.SimpleNamespace(
        actor_cert=actor_cert, actor_cert_sig=actor_cert_sig,
        appr_cert=appr_cert, appr_cert_sig=appr_cert_sig, variants=variants,
        wrong=wrong_approver_signatures(c, sigs, pubs, approve_msg),
        same_cert=same_cert, same_cert_sig=same_cert_sig, same_actor_sig=same_actor_sig,
        same_key_sig=same_key_sig)


# --- Penulis berkas ------------------------------------------------------------------
def iso(us):
    moment = datetime.datetime.fromtimestamp(us // 1_000_000, datetime.timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def block(text): return f"```text\n{text}\n```"


def render_mod(c, pubs, sigs, v):
    def s(name, value): return f'pub const {name}: &str = "{value}";'
    lines = [
        "//! Data Vektor Emas 004 (event step-up), dihasilkan dari",
        "//! `hitung_vektor_004.py`. Jangan diubah tangan: jalankan ulang pembuatnya.",
        "//! Dipakai bersama oleh `golden_vector_004.rs` dan `admit_check_12.rs`.",
        "", "#![allow(dead_code)]", "",
        s("DEVICE_ID_HEX", DEVICE_ID.hex()), s("EVENT_ID_HEX", E3.hex()),
        s("ACTOR_ID_HEX", ACTOR_ID.hex()), s("APPROVER_ID_HEX", APPROVER_ID.hex()),
        s("TENANT_ID_HEX", TENANT_ID.hex()),
        s("DEVICE_PUB_HEX", pubs.device.hex()), s("ACTOR_PUB_HEX", pubs.actor.hex()),
        s("APPROVER_PUB_HEX", pubs.approver.hex()), s("OWNER_PUB_HEX", pubs.owner.hex()),
        f"pub const OCCURRED_AT_US: i64 = {O3};",
        f"pub const NOT_BEFORE_US: i64 = {NOT_BEFORE};",
        f"pub const NOT_AFTER_US: i64 = {NOT_AFTER};",
        s("DEVICE_PREV_HASH_HEX", c.dprev3.hex()), s("PREV_EVENT_HASH_HEX", c.hash2.hex()),
        f"pub const PAYLOAD_LEN: usize = {len(c.void)};", s("PAYLOAD_HEX", c.void.hex()),
        f"pub const DEVICE_PREIMAGE_LEN: usize = {len(c.pre3)};",
        s("DEVICE_PREIMAGE_HEX", c.pre3.hex()),
        f"pub const CHAIN_PREIMAGE_LEN: usize = {len(c.ch3)};",
        s("CHAIN_PREIMAGE_HEX", c.ch3.hex()), s("EVENT_HASH_HEX", c.hash3.hex()),
        s("SIG_DEVICE_HEX", sigs.device.hex()), s("SIG_ACTOR_HEX", sigs.actor.hex()),
        s("SIG_APPROVER_HEX", sigs.approver.hex()),
        s("ACTOR_CERT_HEX", v.actor_cert.hex()), s("ACTOR_CERT_SIG_HEX", v.actor_cert_sig.hex()),
        s("APPROVER_CERT_HEX", v.appr_cert.hex()),
        s("APPROVER_CERT_SIG_HEX", v.appr_cert_sig.hex()),
        "", "/// Tanda tangan approver 64 byte atas event ini yang wajib ditolak: (sebab, hex).",
        "pub const WRONG_APPROVER_SIGNATURES: &[(&str, &str)] = &[",
    ]
    lines += [f'    ("{n}", "{g.hex()}"),' for n, g in v.wrong]
    lines += ["];", "",
              "/// Varian sertifikat approver, ditandatangani sesuai namanya:",
              "/// (nama, diterima, sertifikat hex, tanda tangan hex).",
              "pub const APPROVER_CERT_VARIANTS: &[(&str, bool, &str, &str)] = &["]
    lines += [f'    ("{n}", {str(a).lower()}, "{d.hex()}", "{g.hex()}"),'
              for n, a, d, g in v.variants]
    lines += ["];", "",
              "/// Approver bukan orang lain: approver_actor_id = actor_id (ADR-0007 butir 2).",
              s("SAME_ACTOR_CERT_HEX", v.same_cert.hex()),
              s("SAME_ACTOR_CERT_SIG_HEX", v.same_cert_sig.hex()),
              s("SAME_ACTOR_APPROVER_SIG_HEX", v.same_actor_sig.hex()), "",
              "/// TODO(spec): id approver beda, kunci publik approver = kunci publik aktor.",
              "/// Perilaku saat ini: lolos. Bukan keputusan.",
              s("SAME_KEY_APPROVER_SIG_HEX", v.same_key_sig.hex()), ""]
    return "\n".join(lines)


DECISIONS = [
    ("A1", "Event ini adalah event ketiga perangkat, sesudah Vektor Emas 002. "
           "`device_prev_hash` = BLAKE3(`ATAGO_DEVICE_HEAD_V1:` || preimage perangkat 002) "
           "(SAD 4.6). `prev_event_hash` = `event_hash` 002."),
    ("A2", "Tipe `void`, `body` hanya `actor_id` (aktor Vektor 001). Tanpa `entries` dan "
           "`reversal_of`, supaya #10 dan #13 tidak ikut campur. Nama tipe hanyalah fixture "
           "(sama seperti K5)."),
    ("A3", "Perangkat dan aktor menandatangani preimage perangkat yang sama (K10). Approver "
           "menandatangani UTF-8 `ATAGO_APPROVE_V1:` (17 byte) || preimage perangkat "
           "(SAD 4.8, ADR-0007). Prefix hanya berlaku pada tanda tangan approver."),
    ("A4", "Seed approver adalah ASCII `ATAGO-TEST-APPROVER-NOT-SECRET-1` (32 karakter), "
           "bukan rahasia, dilarang dipakai di luar uji. `approver_actor_id` = `...a2`."),
    ("A5", "Sertifikat aktor `[\"void\"]` dan sertifikat approver `[\"approve\"]`: tenant "
           "`...b1`, masa berlaku sama dengan Vektor 003, ditandatangani seed owner Vektor 003. "
           "Nama aksi hanyalah fixture (SAD 14: nama aksi belum dikunci)."),
    ("A6", "Kunci publik approver sama dengan kunci publik aktor (id berbeda) tidak dilarang "
           "SAD. Vektor hanya mencatat byte-nya. `TODO(spec)`, bukan keputusan."),
    ("A7", "Event tanpa approver sama sekali, dan event non-step-up yang membawa field approver, "
           "tidak butuh byte baru: uji merakitnya dari event ini."),
]


def render_md(c, pubs, sigs, v):
    out = [
        "# Vektor Emas 004", "",
        "**Status:** byte satu event step-up (`void`) dengan tiga tanda tangan, dua sertifikat "
        "kapabilitas, dan varian tolak, untuk pemeriksaan #12 (SAD 4.8, 5.2, ADR-0007).",
        "**Bukan:** revisi arsitektur, daftar tipe berisiko, daftar nama aksi, atau jurnal.",
        "**Profil:** `foundation-ed25519`. Sumber rumus: SAD 4.2, 4.6, 4.7, 4.8, 4.9.", "",
        "Dihasilkan oleh `hitung_vektor_004.py` (Python, independen dari kode Rust), bukan "
        "diketik tangan. Skrip mereproduksi Vektor 001, 002, dan 003 lebih dulu dan berhenti "
        "jika satu byte berbeda. Setelah dikunci, nilai di bawah tidak boleh diubah untuk "
        "menyesuaikan kode.", "", "---", "",
        "## Keputusan yang dikunci di sini", "", "| Id | Keputusan |", "|---|---|"]
    out += [f"| {i} | {t} |" for i, t in DECISIONS]
    out += ["", "---", "", "## Fixture", "", "| Field | Nilai |", "|---|---|",
            f"| device_id | `{DEVICE_ID.hex()}` |", f"| event_id | `{E3.hex()}` |",
            f"| actor_id | `{ACTOR_ID.hex()}` |", f"| approver_actor_id | `{APPROVER_ID.hex()}` |",
            f"| tenant_id | `{TENANT_ID.hex()}` |", "| tipe | `void` |",
            f"| occurred_at | `{iso(O3)}` = `{O3}` = `{O3.to_bytes(8, 'big').hex()}` |",
            f"| device_prev_hash | `{c.dprev3.hex()}` |",
            f"| prev_event_hash | `{c.hash2.hex()}` (= event_hash 002) |", "",
            "Kunci publik:", "",
            block(f"perangkat  {pubs.device.hex()}\naktor      {pubs.actor.hex()}\n"
                  f"approver   {pubs.approver.hex()}\nowner      {pubs.owner.hex()}"),
            "", "---", "", f"## Payload CBOR, {len(c.void)} byte", "", block(c.void.hex()), "",
            f"## Preimage perangkat, {len(c.pre3)} byte", "", block(c.pre3.hex()), "",
            "### Tiga tanda tangan (64 byte, Ed25519 murni)", "",
            "sig_ed25519 (perangkat, atas preimage perangkat):", "", block(sigs.device.hex()), "",
            "sig_actor_ed25519 (aktor, atas preimage perangkat):", "", block(sigs.actor.hex()), "",
            f"sig_approver_ed25519 (approver, atas `ATAGO_APPROVE_V1:` || preimage, "
            f"{len(APPROVE_PREFIX) + len(c.pre3)} byte):", "", block(sigs.approver.hex()), "",
            f"## Preimage rantai dan event_hash, {len(c.ch3)} byte", "", block(c.ch3.hex()), "",
            "event_hash = BLAKE3-256(preimage rantai):", "", block(c.hash3.hex()), "",
            "---", "", "## Sertifikat kapabilitas", "",
            f"Sertifikat aktor `[\"void\"]`, {len(v.actor_cert)} byte:", "",
            block(v.actor_cert.hex()), "", "Tanda tangan owner:", "",
            block(v.actor_cert_sig.hex()), "",
            f"Sertifikat approver `[\"approve\"]`, {len(v.appr_cert)} byte:", "",
            block(v.appr_cert.hex()), "", "Tanda tangan owner:", "",
            block(v.appr_cert_sig.hex()), "", "---", "",
            "## Tanda tangan approver yang wajib ditolak", "",
            "Semuanya 64 byte dan wajib gagal diverifikasi dengan kunci publik approver atas "
            "pesan approver event ini.", "", "| Sebab | Tanda tangan |", "|---|---|"]
    out += [f"| `{n}` | `{g.hex()}` |" for n, g in v.wrong]
    out += ["", "---", "", "## Varian sertifikat approver", "",
            "Tiap varian mengubah satu hal dari sertifikat approver dasar dan ditandatangani "
            "owner dengan prefix yang benar (kecuali `ditandatangani_approver_sendiri`). "
            "Penolakan hanya bisa datang dari bentuk, tenant, aktor, waktu, aksi, atau "
            "penandatangan. Nama varian adalah nama uji.", ""]
    for name, accepted, data, sig in v.variants:
        out += [f"### `{name}` ({'diterima' if accepted else 'ditolak'})", "",
                "CERT:", "", block(data.hex()), "", "SIG:", "", block(sig.hex()), ""]
    out += ["---", "", "## Approver sama dengan aktor", "",
            "`approver_actor_id` = `actor_id`. Sertifikat dan tanda tangan approver sah, hanya "
            "identitasnya sama. Wajib `STEP_UP_REQUIRED` (ADR-0007 butir 2).", "",
            "Sertifikat (aktor `...a1`, `[\"void\", \"approve\"]`):", "", block(v.same_cert.hex()),
            "", "Tanda tangan owner:", "", block(v.same_cert_sig.hex()), "",
            "Tanda tangan approver (kunci aktor):", "", block(v.same_actor_sig.hex()), "",
            "## Kunci publik approver sama dengan aktor (TODO(spec))", "",
            "`approver_actor_id` = `...a2` dengan sertifikat approver dasar, tetapi kunci "
            "publik yang dipakai adalah kunci aktor. Perilaku saat ini: lolos. Uji hanya "
            "mencatatnya.", "", block(v.same_key_sig.hex()), "", "---", "", "## Cek ulang", "",
            block("python3 hitung_vektor_004.py"), "",
            "Keluaran yang sah berakhir `OK vektor-emas-004`. Skrip berhenti jika RFC 8032, "
            "BLAKE3, Vektor 001, 002, atau 003 tidak cocok, jika PyNaCl atau cbor2 tidak "
            "terpasang, atau jika dua pustaka tidak sepakat.", "",
            "## Sengaja belum ada", "",
            "- daftar tipe berisiko dan penandanya di registri (ADR-0023)",
            "- nama aksi resmi dan pencabutan sertifikat (SAD 14)",
            "- aturan untuk kunci publik yang sama antara aktor dan approver",
            "- event step-up dengan jurnal atau reversal", ""]
    return "\n".join(out)


def main():
    self_check_primitives()
    c = build_chain()
    check_locked_001(c)
    owner_pub = pub_of(SEED_OWNER)
    check_locked_003(owner_pub)
    check_locked_002(c)
    pubs, sigs, approve_msg = build_vector(c)
    v = collect(c, pubs, sigs, approve_msg)
    md, rs = render_md(c, pubs, sigs, v), render_mod(c, pubs, sigs, v)
    again = collect(c, pubs, sigs, approve_msg)
    must("hasil identik pada hitungan kedua (md)", render_md(c, pubs, sigs, again), md)
    must("hasil identik pada hitungan kedua (rs)", render_mod(c, pubs, sigs, again), rs)
    MOD_004.parent.mkdir(parents=True, exist_ok=True)
    DOC_004.write_text(md, encoding="utf-8")
    MOD_004.write_text(rs, encoding="utf-8")
    for path in (DOC_004, MOD_004):
        print("sha256", hashlib.sha256(path.read_bytes()).hexdigest(), path.relative_to(ROOT))
    print("event_hash 004", c.hash3.hex())
    print("OK vektor-emas-004")


if __name__ == "__main__":
    main()
