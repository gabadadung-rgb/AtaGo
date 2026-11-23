# ADR-0085: Keputusan loop batch worker (Irisan 6D-3)

**Status:** Diterima (2026-11-23). Pemilik menyetujui D1, D2, D6, dan D7.
**Konteks:** Langkah 6, SAD v0.4.4 Bagian 5.5, 7.2 sampai 7.5 dan 14.
**Terkait:** ADR-0004, ADR-0040, ADR-0041, ADR-0081, ADR-0082, ADR-0083, ADR-0084.

## Konteks
Irisan 6D-1 dan 6D-2 menyediakan pembaca database dan perakitan `AdmitInput`. Yang belum
ada: loop yang mengklaim baris `sync_inbox`, memutuskan, menerapkan, lalu menandai baris
selesai. SAD 7.2 sampai 7.5 menetapkan klaim, penerapan, dan retry, tetapi tidak menetapkan
nasib baris yang tidak dapat diselesaikan dan tidak menetapkan tempat kode tolak dicatat.

## Keputusan (sebagaimana diimplementasikan di `process_batch.rs` dan `process_event.rs`)
1. Satu pass: klaim sampai `CLAIM_BATCH_LIMIT` baris, lalu per baris: baca bahan, `admit()`,
   `plan_disposition`, terapkan atau tolak, tandai selesai. Fungsi tidak berputar sendiri.
2. **D1, kode tolak.** Pada `REJECT`, worker mencatat kode lewat port `RejectLog` lebih dulu,
   baru memanggil `mark_processed`. Bila pencatatan gagal, baris menjadi `Stuck(LogFailed)`
   dan tidak ditandai. `sync_inbox` tidak punya kolom kode tolak (SAD 7.3 butir 2).
3. **D2, halt per perangkat.** Baris yang `Stuck` menandai perangkatnya untuk sisa pass.
   Baris berikutnya dari perangkat itu menjadi `SkippedDeviceHalted` dan tidak ditandai.
   Perangkat lain tetap diproses. Alasan: melewati event N lalu memproses N+1 dari perangkat
   yang sama menghasilkan `DEVICE_CHAIN_GAP` yang permanen.
   Urutan klaim di `inbox.rs`: `claimed_at NULLS FIRST, received_at, event_id`, agar baris
   yang macet dan diklaim ulang tidak menghalangi baris baru.
4. **D6, jurnal kosong.** `ADMIT_LEDGER` tanpa baris jurnal menjadi `Stuck(NoJournalRows)`
   sebelum memanggil apply, karena database menolak ADMIT_LEDGER kurang dari dua baris.
5. **D7, bentrok `entry_id` antar-event.** Menjadi `Stuck(EntryIdCollision)`, tidak diulang
   (ADR-0040 butir 3) dan tidak ditolak, karena REJECT akan memutus rantai perangkat.
6. Galat tingkat batch (menghentikan seluruh pass dengan `Err`): `SessionNotActive`,
   `SessionTenantMismatch`, `InvalidWorkerId`, `DatabaseUnavailable`,
   `DatabasePermissionDenied`. Galat lain bersifat per event dan memicu D2.
7. `DuplicateReversal` diklasifikasi `Stuck(DuplicateReversal)`. Karantina miliknya
   dikerjakan di Irisan 6E (ADR-0041).

## Konsekuensi
- Baris `Stuck` tidak pernah ditandai selesai dan diklaim ulang setelah 2 menit (SAD 7.2).
- Bila `mark_processed` gagal setelah kode tolak tercatat, pass berhenti dan pengulangan
  dapat mencatat kode tolak dua kali. Port `RejectLog` harus idempoten atau toleran ganda.
- Galat dari `plan_disposition` saat ini dilabeli `Stuck(Lookup)`. Pelabelan ini kurang
  tepat dan hanya memengaruhi diagnosis, bukan perilaku.
- Bukti: `db_process` (11 uji basis data), `process_outcome_pure`, `db_worker`
  (urutan klaim), `scripts/mut6d3.sh` (11 mutan; M1 sampai M5 dan M9 sampai M11 terbunuh uji
  basis data, M6 sampai M8 terbunuh uji murni).
- Batas bukti: `EventAlreadyStored` tidak terjangkau uji basis data karena `apply_admitted()`
  mengembalikan `ALREADY_APPLIED` lebih dulu. `EntryIdCollision` dan `NoJournalRows` tidak
  punya fixture bertanda tangan untuk uji basis data.

## TODO(spec) tetap terbuka
- Hasil akhir event berjurnal kosong dan event dengan `entry_id` bentrok (REJECT atau
  karantina), SAD Bagian 14.
- Asumsi `event_id` naik per perangkat agar urutan klaim sama dengan urutan rantai perangkat.
- Implementasi produksi `RejectLog` dan `ServerClock`.
- Pencabutan hak klaim bagi baris yang macet tanpa batas dan tanpa alarm (SAD 14).
