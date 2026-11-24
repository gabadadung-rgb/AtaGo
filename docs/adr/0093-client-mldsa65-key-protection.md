# ADR-0093: Perlindungan Kunci ML-DSA-65 Klien dan Penandatanganan Nyata pada Irisan 4E-3

## Status
Diterima — 2026-11-24

## Konteks
Pada Irisan 4E-3 (ADR-0086), amplop event lokal sudah menandatangani Ed25519 perangkat, aktor, dan *approver*, tetapi field `sig_mldsa65` masih diisi 3309 byte nol karena perlindungan kunci privat ML-DSA-65 perangkat lunak di klien masih berstatus `TODO(spec)` (ADR-0034, SAD Bagian 4.10 & 14). Akibatnya, amplop yang dihasilkan `record_signed` belum dapat lolos pemeriksaan #5 pada `atago_core::admit()` profil `AdmitProfile::Production`.

Karena keystore perangkat keras klien (Android Keystore, iOS Secure Enclave, Windows TPM CNG) umumnya belum menyediakan kunci ML-DSA-65, diperlukan desain perlindungan kunci perangkat lunak yang konsisten dengan model vault DEK serta aturan *core purity* (`atago-core` bebas `getrandom`).

## Keputusan
1. **Penyimpanan Benih Terbungkus DEK (`atago-core::mldsa_blob`)**: Kunci privat perangkat lunak ML-DSA-65 direpresentasikan sebagai benih 32-byte (FIPS 204). Benih tersebut dibungkus XChaCha20-Poly1305 (`MldsaSeedBlob`, 73 byte) menggunakan kunci turunan `BLAKE3 derive_key("ATAGO_MLDSA65_WRAP_V1", dek)` dengan AAD `"ATAGO_MLDSA65_BLOB_V1:" || device_id`, dan disimpan di dalam SQLCipher (`local_meta`).
2. **Port Terpisah & Penandatangan Perangkat Lunak (`atago-core::signer`)**: Menambahkan *trait* `DeviceMldsaSignerPort` di samping `DeviceSignerPort` dan implementasi `SoftwareMldsa65DeviceSigner` yang membungkus benih 32-byte di dalam `Zeroizing<[u8; 32]>` serta mengaktifkan fitur `"zeroize"` pada crate `ml-dsa` agar kunci kerja sementara ikut dibersihkan saat di-`Drop`. Konstruktor menolak kunci publik *degenerate* (`t1` semua nol, SAD §8.1).
3. **Mode Penandatanganan FIPS 204 (*Hedged*, Pure ML-DSA-65)**: Penandatanganan memakai `ExpandedSigningKey::sign_internal(&[&[0x00, 0x00], preimage], &rnd)` — yakni ML-DSA-65 murni (bukan HashML-DSA), *context string* kosong (`0x00 || 0x00`), menandatangani *preimage* perangkat utuh (SAD §4.2), dan menerima 32 byte acak `rnd` dari `EntropyPort` sehingga `atago-core` tetap bebas dari `getrandom`.
4. **Pengikatan Siklus Hidup di `GuardedDb`**: `GuardedDb<A, M>` memegang penanda tangan ML-DSA-65 aktif bersama koneksi SQLCipher dan kunci aktor. Saat *idle lock* 5 menit, `lock_on_shift_change()`, `sync_lock()` terkunci, `take_key_wipe_request()`, maupun `Drop`, seluruhnya dijatuhkan bersamaan.

## Konsekuensi
- Setiap amplop yang dicatat oleh `GuardedDb::record` kini membawa `sig_mldsa65` 3309 byte yang sah dan lolos `atago_core::admit()` profil `AdmitProfile::Production`.
- Ketergantungan terhadap `getrandom` di `atago-core` tetap nol.
- Saat dukungan ML-DSA-65 perangkat keras tersedia di masa depan, adapter cukup mengimplementasikan `DeviceMldsaSignerPort` tanpa mengubah `GuardedDb` maupun `record_signed`.

## Batas Jujur
- Selama sesi vault terbuka (sebelum *idle lock* atau ganti *shift*), benih ML-DSA-65 perangkat lunak dan `LocalDb` berada di RAM proses aplikasi; perangkat lunak tetap tunduk pada batas model ancaman *casual/software protection* (SAD §8.1) terhadap penyerang berhak administrator atau akses memori proses hidup.
- Pembersihan memori mengandalkan `zeroize` pada Rust aman (`#![forbid(unsafe_code)]`) tanpa bukti pembacaan ulang RAM mentah.

## Rujukan
SAD v0.4.4 Bagian 4.2, 4.5, 4.10, 5 (#5), 6, 8.1, 9 (Skenario 15), 14; ADR-0034, ADR-0035, ADR-0036, ADR-0060, ADR-0063, ADR-0086.
