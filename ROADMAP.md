# Roadmap AtaGO (mengikuti SAD v0.4.0 Bagian 12)

Aturan: status hanya diubah menjadi **Selesai** setelah bukti kompilasi dan pengujian lulus 100% (CLAUDE.md Bagian 6). Satu langkah satu sesi.

| Langkah | Isi | Status |
|---|---|---|
| 1 | Vektor emas Bagian 4 (preimage, hash rantai, tanda tangan) | **Selesai** (fmt, clippy, test hijau) |
| 2 | `admit()` Bagian 5 dan uji Bagian 9 | Belum mulai |
| 3 | Mesin jurnal tanpa bagan akun | Belum mulai |
| 4 | Vault, kunci aktor, idle lock (tanpa HTTP) | Belum mulai |
| 5 | Migrasi skema Bagian 7, uji role, uji harga pokok | Belum mulai |
| 6 | Worker, KMS (atau kunci uji), retry, pending | Belum mulai |
| 7 | `atago-sim` hijau | Belum mulai |

## Pertanyaan spesifikasi yang masih terbuka
- K14: rumus `device_prev_hash` untuk event kedua. Harus diputuskan sebelum Langkah 2 (pemeriksaan #8 `DEVICE_CHAIN_GAP`).
- K8: genesis perangkat = 32 byte nol hanya keputusan Vektor Emas 001. SAD belum menulisnya.
- `occurred_at` negatif: belum ditentukan SAD (`TODO(spec)` di `preimage.rs`).
- Mode verifikasi Ed25519 (standar vs ketat): belum ditentukan SAD (`TODO(spec)` di `signature.rs`).
- Skema v0.3.2 (Bagian 7.5) belum tersedia sebagai teks. Dibutuhkan untuk Langkah 5.
