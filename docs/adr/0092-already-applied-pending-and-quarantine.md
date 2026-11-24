# ADR-0092: ALREADY_APPLIED untuk event pending dan karantina (Irisan 6F-2c)

**Status:** Diterima (2026-11-24). Pemilik menyetujui perluasan Skenario 11 ke `pending_causal_events`
dan `quarantined_deltas`. `scripts/gates.sh` 13/13 dan `scripts/test_db_worker.sh` hijau.
**Konteks:** Langkah 6, SAD v0.4.4 Bagian 7.3 butir 5, Bagian 9.2 baris 11.
**Terkait:** ADR-0083, ADR-0089, ADR-0090; skrip `scripts/mut6f2c.sh`.

## Konteks
ADR-0090 (Irisan 6F-2b) memeriksa `event_id` di `atago.append_only_ledger` sebelum `admit()`, tetapi
sengaja membatasi cakupan hanya pada ledger. Padahal migrasi `0010` dan `0011` (ADR-0083) juga
menggeser `tenant_devices.device_head_hash` saat event dicatat ke `pending_causal_events` atau
`quarantined_deltas`. Bila worker berhenti setelah `apply_admitted()` commit (`PENDING_CAUSAL` atau
`QUARANTINE`) dan sebelum `mark_processed`, baris `sync_inbox` diklaim ulang, melewati pemeriksaan
ledger, lalu ditolak `#8` dengan `REJECT/DEVICE_CHAIN_GAP` dan mengotori `RejectLog`.

## Keputusan
1. Menambah `lookup_event::read_event_already_recorded` (baca-saja lewat `VerifiedTx`), yang
   memeriksa keberadaan `(tenant_id, event_id)` pada ketiga tabel hasil `apply_admitted()`:
   `atago.append_only_ledger`, `atago.pending_causal_events`, dan `atago.quarantined_deltas`.
2. `read_event_in_ledger` dipertahankan agar kontrak dan `scripts/mut6f2b.sh` tetap utuh.
3. `process_batch` (`finish_if_already_recorded` / `event_already_recorded`) memanggil
   `read_event_already_recorded` sebelum `admit()`. Bila ada: baris `sync_inbox` ditandai selesai,
   hasilnya `Completion::AlreadyApplied`, tanpa `admit()`, tanpa segel, tanpa `apply_admitted()`,
   tanpa catatan `RejectLog`, tanpa menggeser kepala perangkat/rantai, dan tanpa menghapus baris di
   `pending_causal_events` atau `quarantined_deltas`.
4. Galat pembacaan tidak pernah dianggap "tidak ada"; tetap mengalir lewat `stuck_or_fatal`
   (galat sesi menghentikan batch, galat lain menjadi `Stuck`).
5. Tidak ada migrasi baru: `atago_admit` sudah memiliki `SELECT` dan `FORCE ROW LEVEL SECURITY`
   pada ketiga tabel (`0008_rls_and_grants.sql`). Filter `tenant_id` eksplisit tetap ditulis pada
   setiap klausa `EXISTS` sebagai pertahanan berlapis.

## Konsekuensi
- Tanpa migrasi, tanpa perubahan `atago-core`, tanpa perubahan signature publik `process_batch`.
- Satu kueri baca-saja dengan tiga `EXISTS` per baris yang diklaim di `process_batch`.
- Skenario 11 (SAD 9.2 baris 11) kini terbukti hijau lewat loop untuk `append_only_ledger`,
  `pending_causal_events`, dan `quarantined_deltas`.
- Penjaga konkurensi tetap aturan SAD 7.2 (satu proses per tenant) dan idempotensi
  `apply_admitted()` (pemeriksaan dan penerapan tetap tidak atomik).

## Bukti (dijalankan pemilik di WSL, 2026-11-24)
- `scripts/test_db_worker.sh` hijau: `db_lookup` 22/22 (+4 uji baru), `db_process` 19/19 (+2 uji
  baru), `db_pending_causal` 20/20, `db_pending_sweep` 7/7; ditutup `WORKER DATABASE TEST PASSED`.
- `scripts/gates.sh`: 13/13 LULUS (`OK gates`).
- Keluaran loop replay:
  - `6F-2c pending replay after crash: result=Some(Done { completion: AlreadyApplied, mark: Marked, replayed_pending: [], reprocess_error: None }) rejects=[]`
  - `6F-2c quarantine replay after crash: result=Some(Done { completion: AlreadyApplied, mark: Marked, replayed_pending: [], reprocess_error: None }) rejects=[]`
- `scripts/mut6f2c.sh` (mutasi manual):

| Mutan | Isi | Hasil |
|---|---|---|
| M1 | cek `pending_causal_events` dimatikan | terbunuh (`db_lookup`: `absent_event_is_false_even_with_ledger_pending_and_quarantine_rows`, `event_pending_is_recorded_and_reading_writes_nothing`, `pending_and_quarantined_events_of_another_tenant_are_not_visible`; `db_process` belum sempat jalan) |
| M2 | cek `quarantined_deltas` dimatikan | terbunuh (`db_lookup`: `absent_event_is_false_even_with_ledger_pending_and_quarantine_rows`, `event_quarantined_is_recorded_and_reading_writes_nothing`, `pending_and_quarantined_events_of_another_tenant_are_not_visible`; `db_process` belum sempat jalan) |
| M3 | `read_event_already_recorded` selalu `true` | terbunuh (`db_lookup`: `absent_event_is_false_even_with_ledger_pending_and_quarantine_rows`, `pending_and_quarantined_events_of_another_tenant_are_not_visible`) |
| M4 | `process_batch` kembali memanggil `read_event_in_ledger` | terbunuh (`db_process`: `loop_replay_after_crash_on_pending_is_already_applied_without_reject`, `loop_replay_after_crash_on_quarantine_is_already_applied_without_reject`) |
| M5 | filter `tenant_id` eksplisit pada cabang pending & karantina dihapus | **selamat** |

## Batas bukti (jujur)
- M5 selamat; konsisten dengan `FORCE ROW LEVEL SECURITY` lewat `current_tenant()`, tetapi
  kesetaraan tanpa RLS tidak dibuktikan terpisah.
- Empat uji `db_lookup` baru tidak pernah merah karena perilaku (fungsi langsung benar saat
  ditulis; buktinya mutan M1–M3).
- Kedua uji `db_process` baru terbukti gagal bila logika kembali ke hanya memeriksa ledger (M4).
- Cabang galat baca (`stuck_or_fatal` dari `event_already_recorded`) tidak terjangkau uji.
- Crash disimulasikan (`simulate_crash_before_mark`), bukan crash proses OS sungguhan.
- Mutasi dijalankan manual, bukan alat mutasi otomatis.

## TODO(spec)
- Revisi teks SAD 7.3 untuk urutan pemeriksaan ketiga tabel sebelum `admit()` dan penegasan arti
  "sudah ada" pada butir 5 (wewenang pemilik dokumen).
