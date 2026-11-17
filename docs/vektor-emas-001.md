# Vektor Emas 001

**Status:** byte satu event genesis, untuk langkah 12.1 SAD v0.4.0.
**Bukan:** revisi arsitektur, katalog tipe, bagan akun, atau modul POS.
**Profil:** `foundation-ed25519`. Produksi wajib menolak vektor ini karena `sig_mldsa65` nol.

Sumber rumus: SAD bagian 4.1, 4.2, 4.3, dan 4.5. Segel bagian 4.4 tidak ikut.

---

## Keputusan yang dikunci di sini

Bagian 4 belum menulis byte untuk butir berikut. Tanpa keputusan ini, dua implementasi tidak menghasilkan preimage yang sama. Angka di bawah ini mengikuti keputusan ini. Mengubah satu butir membatalkan tanda tangan.

| Id | Keputusan |
|---|---|
| K1 | Ed25519 murni, RFC 8032. Pesan = preimage perangkat utuh. Bukan Ed25519ph. Bukan BLAKE3 lalu tanda tangan. Tidak ada prefix domain pada preimage perangkat. |
| K2 | UUID di dalam CBOR adalah bstr 16 byte, tanpa tag, tanpa teks. Sama dengan "16 byte mentah, bukan string" di bagian 4.1. |
| K3 | Payload adalah map CBOR deterministik, RFC 8949 §4.2.1. Kunci diurutkan menurut encoding kuncinya. Pada event ini urutannya `body`, `type`, `schema`. |
| K4 | `schema` = integer CBOR bentuk terpendek. Nilai 1 dikodekan `0x01`, bukan int64 lebar 8. |
| K5 | `type` = teks `sale`. Empat byte itu fixture preimage, bukan daftar tipe yang `admit()` kenal. |
| K6 | `body` hanya `actor_id`. Tidak ada `entries`. Nama akun tidak dikunci di vektor ini. |
| K7 | Genesis tenant: `prev_event_hash` = 32 byte `0x00`. Ini kalimat SAD bagian 4.3. |
| K8 | Genesis perangkat: `device_prev_hash` = 32 byte `0x00`. SAD mengunci nol untuk kepala tenant, bukan untuk kepala perangkat. Vektor ini menyamakan keduanya. **Kalau genesis perangkat bukan nol, tanda tangan di bawah batal.** |
| K9 | `occurred_at` di preimage = int64 big-endian, mikrodetik Unix UTC. Fixture: `2026-11-01T00:00:00.000000Z` = `1793491200000000` = `00065f2bb5e24000`. Tidak ada HLC di event ini. |
| K10 | Perangkat dan aktor menandatangani preimage perangkat yang sama. Aktor tidak menandatangani preimage rantai. |
| K11 | `event_hash` = BLAKE3, keluaran 32 byte, atas preimage rantai bagian 4.3. Urutan di sana: payload, lalu `occurred_at`. Kebalikan dari preimage perangkat. |
| K12 | `tenant_id` tidak masuk preimage perangkat dan tidak masuk preimage rantai. |
| K13 | `sig_mldsa65` = 3309 byte `0x00`. Hanya profil uji. |
| K14 | Nilai `device_prev_hash` untuk event berikutnya tidak dikunci. Perangkat tidak bisa memakai `event_hash` sebagai kepala sendiri, karena perangkat tidak memegang `prev_event_hash` global. Rumus kepala perangkat masih kosong. |

Benih tanda tangan adalah vektor uji publik RFC 8032, bukan rahasia. Dilarang dipakai di luar uji.

| Peran | Seed | Publik |
|---|---|---|
| Perangkat | RFC 8032 tes 1: `9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60` | `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a` |
| Aktor | RFC 8032 tes 2: `4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb` | `3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c` |

---

## Fixture

| Field | Nilai |
|---|---|
| device_id | `019a1101-0000-7000-8000-0000000000d1` |
| event_id | `019a1101-0000-7000-8000-0000000000e1` |
| actor_id | `019a1101-0000-7000-8000-0000000000a1` |
| device_prev_hash | 32 byte nol |
| prev_event_hash | 32 byte nol |
| occurred_at | `2026-11-01T00:00:00.000000Z` |

Nibble versi UUID diset 7 dan varian RFC 4122 supaya bentuknya sah. Bukan keluaran generator UUIDv7. Byte mentah, urutan network:

```text
device_id  019a11010000700080000000000000d1
event_id   019a11010000700080000000000000e1
actor_id   019a11010000700080000000000000a1
```

---

## Dua untai yang tidak boleh ditukar

| | Preimage perangkat, 123 byte, yang ditandatangani | Preimage rantai, 139 byte, masukan BLAKE3 |
|---|---|---|
| 1 | device_id, 16 | prev_event_hash, 32 |
| 2 | event_id, 16 | device_prev_hash, 32 |
| 3 | device_prev_hash, 32 | event_id, 16 |
| 4 | occurred_at, 8 | payload, 51 |
| 5 | payload, 51 | occurred_at, 8 |

Perangkat tidak menandatangani `prev_event_hash`.

---

## Payload CBOR, 51 byte

```text
a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101
```

```text
a3                                   # map(3)
   64 626f6479                       # "body"
   a1                                # map(1)
      68 6163746f725f6964            # "actor_id"
      50                             # bstr(16)
         019a11010000700080000000000000a1
   64 74797065                       # "type"
   64 73616c65                       # "sale"
   66 736368656d61                   # "schema"
   01                                # 1
```

Tidak ada float, tidak ada indefinite length, tidak ada tag, tidak ada tanda tangan di dalam payload.

---

## Preimage perangkat, 123 byte

```text
019a11010000700080000000000000d1019a11010000700080000000000000e1000000000000000000000000000000000000000000000000000000000000000000065f2bb5e24000a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101
```

| Offset | Panjang | Isi |
|---|---|---|
| 0 | 16 | device_id |
| 16 | 16 | event_id |
| 32 | 32 | device_prev_hash |
| 64 | 8 | occurred_at `00065f2bb5e24000` |
| 72 | 51 | payload |

```text
0000  01 9a 11 01 00 00 70 00  80 00 00 00 00 00 00 d1
0010  01 9a 11 01 00 00 70 00  80 00 00 00 00 00 00 e1
0020  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00
0030  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00
0040  00 06 5f 2b b5 e2 40 00  a3 64 62 6f 64 79 a1 68
0050  61 63 74 6f 72 5f 69 64  50 01 9a 11 01 00 00 70
0060  00 80 00 00 00 00 00 00  a1 64 74 79 70 65 64 73
0070  61 6c 65 66 73 63 68 65  6d 61 01
```

Offset `0x40` sampai `0x47` adalah `occurred_at`. Payload mulai di `0x48` (`a3`).

### Tanda tangan atas 123 byte itu

Keduanya Ed25519 murni, 64 byte, atas preimage di atas. Bukan atas `event_hash`.

**sig_ed25519** (perangkat, RFC 8032 tes 1):

```text
7f7e33fc95aca3c41b9cf38a455e8987ea82fb8163f7d14c6b00d7706fb085b3b177d80ff90ef538e744b40f782719ae7ce36126041430f120d3ff2681bc5801
```

**sig_actor_ed25519** (aktor, RFC 8032 tes 2):

```text
a1133cd36f909130478ed195b7a43211534d46c93db06cfd01d04ec03cc694eac151fb8629d8f1ddeff6ff2360e6b12eb9f2476232b5199cb6f28ea9d8e7d206
```

---

## Preimage rantai dan event_hash, 139 byte

```text
00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000019a11010000700080000000000000e1a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d610100065f2bb5e24000
```

| Offset | Panjang | Isi |
|---|---|---|
| 0 | 32 | prev_event_hash |
| 32 | 32 | device_prev_hash |
| 64 | 16 | event_id |
| 80 | 51 | payload |
| 131 | 8 | occurred_at |

```text
0000  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00
0010  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00
0020  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00
0030  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00
0040  01 9a 11 01 00 00 70 00  80 00 00 00 00 00 00 e1
0050  a3 64 62 6f 64 79 a1 68  61 63 74 6f 72 5f 69 64
0060  50 01 9a 11 01 00 00 70  00 80 00 00 00 00 00 00
0070  a1 64 74 79 70 65 64 73  61 6c 65 66 73 63 68 65
0080  6d 61 01 00 06 5f 2b b5  e2 40 00
```

Pada offset `0x80`: tiga byte pertama (`6d 61 01`) menutup payload. Delapan byte berikutnya (`00 06 5f 2b b5 e2 40 00`) adalah `occurred_at`.

**event_hash** = BLAKE3-256(preimage rantai):

```text
107c1dbc5808c1bcb521ef8ecc1cf9bc6f65d2a7a229e9555535154ddeed71aa
```

---

## Amplop vektor ini

| Field | Isi |
|---|---|
| event_id | 16 byte di atas |
| device_id | 16 byte di atas |
| device_prev_hash | 32 byte nol |
| occurred_at | `1793491200000000` µs |
| payload | 51 byte di atas |
| sig_ed25519 | 64 byte di atas |
| sig_mldsa65 | 3309 byte `0x00` |
| sig_actor_ed25519 | 64 byte di atas |

Bukan event step-up: tidak ada `sig_approver_ed25519`, tidak ada `approver_actor_id`.

SAD tidak mendefinisikan satu untai gabungan untuk seluruh amplop. Jangan menggabungkan field di atas menjadi preimage ketiga.

---

## Cek ulang

`hitung_vektor_001.py` menyusun CBOR dengan encoder pendek, mencocokkannya dengan `cbor2` canonical, menandatangani dengan pyNaCl dan `cryptography`, lalu membandingkan BLAKE3 dengan byte di dokumen ini.

Sebelum menghitung event ini, skrip itu juga menolak jalannya sendiri jika:

- BLAKE3(`""`) bukan `af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262`
- BLAKE3(`abc`) bukan `6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85`
- tanda tangan RFC 8032 tes 1 (pesan kosong) dan tes 2 (pesan `r`) tidak cocok

Perintah:

```text
python3 hitung_vektor_001.py
```

Keluaran yang sah: `OK vektor-emas-001`.

---

## Sengaja belum ada

- DDL, termasuk kolom v0.4.0 pada `sync_inbox`
- signature Rust `admit()`, `record()`, `journal()`, dan enum hasil
- byte sertifikat kapabilitas dan aturan step-up
- diagram state outbox dan inbox
- segel `ATAGO_ADMIT_SEAL_V1`
- rumus kepala rantai perangkat untuk event kedua
- HLC
- ML-DSA-65 sungguhan

Coding pondasi belum mulai. Vektor ini hanya langkah 1 dari 7.