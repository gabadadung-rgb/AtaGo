# ADR-0075: Preimage segel proses dan baris jurnal sebagai fungsi murni di atago-core

## Status
Diterima (2026-11-22). Irisan 6A di-commit dan di-push (`185b986`), `scripts/gates.sh` 12/12 LULUS.
Mutasi pada `seal.rs` dan `journal_rows.rs` serta kecocokan byte dengan SQL tetap tingkat B (lihat tabel bukti).

## Konteks
Langkah 6 (worker) harus menandatangani segel proses (SAD 4.4) dan memberi `p_entries` kepada
`atago.apply_admitted()` (SAD 5.3, 7.3). Sebelum ADR ini, preimage segel hanya ada di SQL
(migrasi 0007) dan skrip Python, sedangkan `check_journal` hanya memvalidasi dan tidak
mengembalikan baris. Menyalin kedua aturan itu ke worker melanggar CLAUDE.md 5.3 (satu sumber
kebenaran) dan membuka kemungkinan worker dan SQL menghitung byte yang berbeda.

## Keputusan
1. `atago_core::seal::seal_preimage(decision, tenant_id, device_id, event_id, prev_event_hash,
   event_hash) -> Option<Vec<u8>>` membangun byte: `"ATAGO_ADMIT_SEAL_V1:" || decision || ":" ||
   tenant_id (16) || device_id (16) || event_id (16) || prev_event_hash (32) || event_hash (32)`.
   Mengembalikan `None` untuk `Reject`, karena REJECT tidak pernah disegel (SAD 4.4).
2. Fungsi ini tidak memutuskan isi hash. Untuk `PENDING_CAUSAL` dan `QUARANTINE`, pemanggil
   memberi `Hash32::ZERO` (SAD 4.4: "32 atau 32 nol"). Tidak ada penandatanganan, kunci, SQL,
   atau jam di `atago-core`.
3. `atago_core::journal_rows::extract_journal_rows(root)` menjalankan `check_journal` lebih dulu,
   lalu membaca empat kunci baris yang sudah lolos. Aturan jurnal tetap hanya di #10. Event tanpa
   `body.entries` menghasilkan vektor kosong.
4. Konstanta baru: `ADMIT_SEAL_PREFIX`, `ADMIT_SEAL_LABEL_END`, `SEAL_PREIMAGE_FIXED_LEN`.
5. Vektor Emas 006 mengunci byte segel untuk empat kasus. Dihitung oleh
   `scripts/hitung_vektor_seal_006.py` (pustaka standar Python, tanpa kode Rust) dan bersifat
   immutable.

## Konsekuensi
- Kontrak byte Bagian 4, `admit()`, Vektor Emas 001 sampai 005, dan sidik jari korpus tidak berubah.
- Worker (Langkah 6) memakai kedua fungsi ini, bukan salinan.
- Terbuka (`TODO(spec)`): `apply_admitted()` menolak ADMIT_LEDGER dengan kurang dari 2 baris
  jurnal (migrasi 0007), sedangkan SAD tidak mendefinisikan event tanpa jurnal. Worker tidak
  boleh menebak hasilnya.
- Terbuka: kalimat SAD "mengirim digest ke KMS" berbeda dengan DB yang memverifikasi atas preimage
  utuh (ADR-0073). Diluruskan saat KMS asli dibuat.

## Bukti (mesin pengembang, WSL, 2026-11-22)
| Hal | Tingkat | Catatan |
|---|---|---|
| `seal_preimage` cocok dengan 4 vektor Python independen | T | 7 uji `seal_preimage.rs` |
| `extract_journal_rows` menolak persis yang ditolak #10 | T | 12 uji `journal_rows.rs` + 1 doctest |
| fmt, clippy `-D warnings`, seluruh suite `atago-core` | T | tanpa FAILED |
| `scripts/gates.sh` | T | 12/12 LULUS |
| Kecocokan byte dengan preimage yang dibangun SQL `apply_admitted()` | B | baru terbukti di uji DB Langkah 6 |
| Mutasi pada `seal.rs` dan `journal_rows.rs` | B | belum dijalankan |

## Batas bukti (jujur)
- Kode dan uji ditulis dalam satu fase, bukan red-green murni.
- Vektor dibuat sendiri dari rumus SAD, sehingga tidak membuktikan SQL menghitung byte yang sama.
- Satu mesin, satu build.
