# ADR-0063: Port vault, format blob DEK terbungkus, dan pemetaan K5

## Status

> **Catatan (ADR-0065, 2026-11-21):** P5 dijawab oleh ADR-0065 (diimplementasikan dan diverifikasi, 2026-11-21). Butir 4 (K5) tetap berlaku untuk `WrongCredentials`; kalimat "`Err` tetap menghabiskan satu percobaan" disupersede untuk pra-verifikasi. Byte blob, AAD, dan Vektor 005 tidak berubah.
**Diterima** (2026-11-21). Diimplementasikan dan diverifikasi di mesin pengembang: build, clippy `-D warnings`, `scripts/gates.sh` 8/8, dan 11 dari 11 mutan terbunuh. Keputusan P5 tetap terbuka.
Tidak mengubah `admit()`, Vektor Emas 001 sampai 004, sidik jari korpus, atau ADR-0059.

## Konteks
ADR-0060 memutuskan P1-B (K4-A), K2, K3-A, tetapi menahan pembekuan byte K3 sampai ada vektor independen
(syarat penutup #4) dan tinjauan (#6). ADR-0062 menyelesaikan `derive_kek`. ADR ini menetapkan bentuk port
(K1), layout blob, aturan AAD, dan pemetaan hasil buka ke `OpenOutcome` (K5), serta dependensi AEAD.

## Keputusan
1. **K1-A, dua port** di `ports.rs`. `DeviceSecretPort::device_secret() -> Result<Zeroizing<[u8;32]>>` dan
   `EntropyPort::fill(&mut self, &mut [u8])`. Inti tidak memakai `getrandom` (SAD 4.1). Kontrak entropi: nonce
   tidak boleh berulang pada satu kunci; inti tidak dapat mendeteksinya.
2. **Layout blob, 102 byte** (konstanta bernama di `constants.rs`):

| Offset | Len | Isi |
|---|---|---|
| 0 | 1 | versi = 1 |
| 1 | 1 | algoritma = 1 (Argon2id 0x13 + XChaCha20-Poly1305) |
| 2 | 4 | m_cost_kib, u32 BE |
| 6 | 4 | t_cost, u32 BE |
| 10 | 4 | p_cost, u32 BE |
| 14 | 16 | salt |
| 30 | 24 | nonce |
| 54 | 32 | DEK terenkripsi |
| 86 | 16 | tag Poly1305 |

3. **AAD** = `"ATAGO_VAULT_V1:"` (15 byte) || device_id (16) || tenant_id (16) || header byte 0..30. Lebih ketat
   daripada sketsa ADR-0060 K3 (yang hanya menyebut prefix, device_id, tenant_id, versi): parameter KDF dan
   salt ikut terikat, sehingga mengubahnya di disk gagal di tag. Prefix menjadi kontrak beku.
4. **K5.** Tag tidak cocok = `Ok(OpenOutcome::WrongCredentials)`. Panjang salah, versi/algoritma tak dikenal,
   parameter KDF di luar batas D1, atau port gagal = `Err` (`InvalidVaultBlob`, `InvalidKdfParams`,
   `DeviceSecretUnavailable`). Parsing dan batas D1 dicek **sebelum** port rahasia dipanggil dan sebelum
   Argon2id jalan, jadi blob berbahaya tidak memakan RAM atau waktu. Pemanggil membungkusnya ke verifier
   `VaultGate`; `Err` tetap menghabiskan satu percobaan (ADR-0059 butir 6). **P5 tetap terbuka**; ADR ini
   tidak mengamandemen ADR-0059.
5. **Dependensi:** `chacha20poly1305 = { version = "=0.11.0", default-features = false, features = ["alloc", "zeroize"] }`.
   Deviasi dari rencana awal: fitur `zeroize` ditambahkan. Dari sumber 0.11.0, struct cipher menyimpan salinan
   kunci dan hanya menghapusnya saat drop bila fitur ini aktif. Tidak ada `getrandom`. Nilai kunci, nonce, dan
   tag dipetakan lewat referensi (`<&Key>::try_from(slice)`), bukan salinan. API in-place:
   `AeadInOut::{encrypt,decrypt}_inout_detached` (aead 0.6.1, diperiksa di sumbernya).
6. **Tipe id:** `VaultContext` memakai `&[u8;16]` mentah (SAD 4.1), bukan tipe `ids`, karena aksesor byte tipe
   itu belum saya periksa. `TODO(spec)`: ganti bila sudah dikonfirmasi.
7. **Vektor Emas 005** dihitung oleh `hitung_vektor_005.py` (Argon2id: `cryptography`; XChaCha20-Poly1305:
   PyNaCl/libsodium), berhenti bila KAT P1-B tidak cocok. Fixture: device `...d1`, tenant `...b1` (Vektor 001),
   PIN `1234`, secret 0x20..0x3f, salt 0x00..0x0f, nonce 0x40..0x57, DEK 0x80..0x9f.
   Hardware tier (19456, 2, 1):
   `010100004c000000000200000001000102030405060708090a0b0c0d0e0f404142434445464748494a4b4c4d4e4f505152535455565785eae53aafac39a9da798bbee50bb3791f1e150705cfc07cf16d6492a29a5526a38b01d507bb83e97929937f0d259a5f`
   Software tier (65536, 3, 4):
   `0101000100000000000300000004000102030405060708090a0b0c0d0e0f404142434445464748494a4b4c4d4e4f50515253545556577cbc4da0651c6dfb59c7b86b2c103d6184d238a38bd4562c701dfec9d452a56558ac52d7c0166f3f207cc0190cdc4f5c`

## Bukti
| Hal | Tingkat | Catatan |
|---|---|---|
| Vektor 005 dihitung independen, KAT P1-B cocok | T | skrip Python, sandbox. |
| Uji negatif independen di Python (device, tenant, PIN, secret, satu bit per byte di luar m/t/p, tier hardware) | T | semua gagal buka. |
| API `chacha20poly1305` 0.11.0 dan `aead` 0.6.1 | D | dibaca dari kode sumber crate. |
| Kode Rust kompilasi, clippy `-D warnings`, `scripts/gates.sh` | T | 8/8 LULUS (2026-11-21). 9 uji di `vault_blob_golden.rs` hijau; `seal_vault` menghasilkan blob byte-identik dengan vektor Python pada kedua tier. |
| `cargo tree -d` kosong, `getrandom` tetap 0, `check_deny.sh` hijau | T | 7 crate baru di lock: aead 0.6.1, chacha20 0.10.2, chacha20poly1305 0.11.0, cipher 0.5.2, inout 0.2.6, poly1305 0.9.1, universal-hash 0.6.1. `deny.toml` tidak diubah. |
| Zeroize nyata setelah drop | B | seperti ADR-0062: butuh `unsafe`/`miri`. Salinan stack sementara (`Zeroizing::new(*dek)`) tidak dapat dibuktikan terhapus. |
| Mutasi manual (11 mutan di `vault_blob.rs`) | T | 11 terbunuh, 0 selamat: tukar urutan AAD (device/tenant), AAD tanpa header, offset nonce, offset tag, versi tidak dicek, tukar m dan t di header, tag salah menjadi Err, port dipanggil sebelum parse, panjang tidak dicek, AAD kosong saat seal, AAD kosong saat open. Belum dimutasi: byte algoritma, urutan salt dan nonce dari entropi, batas D1 (dijaga ADR-0062). M5 hanya dibunuh satu uji. |

## Terbuka (`TODO(spec)`)
P5; salt formal di SAD; panjang PIN; enum tingkat perlindungan; adapter platform nyata; integrasi ke `VaultGate`;
tipe `ids` pada `VaultContext`; #4(b) RFC 9106 §5.3; tinjauan kripto (#6).

## Konsekuensi
- Empat varian `DomainError` baru dipetakan fail-closed di `payload_shape::map_decode_error` dan
  `capability_check::map_cert_error` (ADR-0012).
- Byte blob dan prefix AAD beku setelah ADR ini Diterima; mengubahnya membuat vault lama tidak terbuka tanpa migrasi.
