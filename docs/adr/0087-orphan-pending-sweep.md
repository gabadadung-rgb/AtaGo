# ADR-0087: Sapuan pending yatim dan jeda ulang (Irisan 6E-2)

**Status:** Diterima (2026-11-24) untuk B, jeda 2 menit, dan batas sapuan (disetujui pemilik).
Tiga keputusan prosedur di butir 5 belum dikonfirmasi satu per satu oleh pemilik.
`scripts/test_db_worker.sh` hijau dan `scripts/gates.sh` 13/13.
**Konteks:** Irisan 6E-2, SAD v0.4.4 Bagian 5.5 butir 5, 7.4, 7.5, dan 14.
**Terkait:** ADR-0078 (butir D4), ADR-0083, ADR-0085; migrasi `0012_pending_last_attempt.sql`.

## Konteks
ADR-0078 memicu pemrosesan ulang hanya sekali, yaitu tepat setelah induk berstatus `Applied`.
Pending bisa tertinggal (yatim) bila worker mati di antara dua langkah itu, atau bila reversal
masuk `pending_causal_events` sesudah induknya diterapkan (SAD 7.2 membatasi satu proses per
tenant, tetapi itu aturan proses, bukan penjaga SQL). Pending yatim menahan event sah tanpa batas
dan tanpa alarm.

Satu sapuan yang mencoba ulang semua yatim di setiap pass punya dua akibat buruk: yatim yang
macet permanen (misalnya `CLOCK_DRIFT`, yang tidak sembuh karena jam hanya maju) memverifikasi
ML-DSA-65 lagi di setiap pass, dan bila jumlahnya melebihi batas, yatim sehat di belakangnya
tidak pernah tersentuh.

## Keputusan
1. **Sapuan.** `sweep_orphan_pendings` memproses pending tenant sesi yang induknya sudah ada di
   `append_only_ledger` (arti "ditemukan" di SAD 5.5 butir 5: sudah diterapkan, bukan karantina
   atau pending). Tiap yatim memakai jalur yang sama dengan pemicu induk (`report_for`): aturan K1,
   `Stuck` bila ditolak, tanpa aturan admisi baru.
2. **Pilihan B (disetujui pemilik).** Kolom baru `last_attempt_at_us bigint NULL` di
   `pending_causal_events` (migrasi 0012, tanpa default; baris lama tetap NULL).
3. **Penulis tunggal.** `atago.note_pending_attempt(tenant, event, waktu)`, `SECURITY DEFINER`,
   `REVOKE ... FROM PUBLIC`, `EXECUTE` hanya untuk `atago_admit`. `atago_admit` tetap hanya
   `SELECT` pada tabel itu (SAD 7.5). `apply_admitted()` tidak diubah.
4. **Urutan dan jeda.** `ORDER BY last_attempt_at_us NULLS FIRST, parked_at, event_id`.
   Jeda `SWEEP_RETRY_AFTER_MICROS` = 2 menit (sama dengan batas klaim basi SAD 7.2) disaring
   **di SQL** (`last_attempt_at_us IS NULL OR <= cutoff`), bukan di Rust setelah `LIMIT`, supaya
   yatim yang sedang istirahat tidak menghabiskan jatah dan mengulang kelaparan. Batas jumlah
   `SWEEP_LIMIT` = `CLAIM_BATCH_LIMIT`. Kedua nilai adalah keputusan implementasi, bukan kalimat SAD.
   `sweep_cutoff(now)` = `now - jeda` dengan `checked_sub`; bila meluap, tidak ada yang disapu.
   `sweep_due` tetap menjadi acuan aturan, dan uji memastikan keduanya sepakat untuk semua tanda
   yang bisa tersimpan (>= 0).
5. **Keputusan prosedur (perlu konfirmasi pemilik).** Argumen NULL atau waktu negatif ditolak
   (`P0001`). `p_tenant_id` harus sama dengan `atago.current_tenant()`, bila tidak ditolak.
   `GREATEST` supaya tanda tidak pernah mundur. Baris yang sudah hilang (diterapkan atau
   dikarantina sementara itu) bukan galat.
6. **Kapan dicatat.** Hanya saat hasil `Stuck`, di `report_for`, sehingga jalur pemicu induk dan
   jalur sapuan sama-sama ikut. `Applied` dan `Quarantined` menghapus barisnya.
7. **Galat tidak ditelan.** Kegagalan mencatat dibawa di `PendingEventReport.mark_error`. Kegagalan
   membaca daftar dibawa di `SweepReport.sweep_error`. Hanya galat batch-fatal yang menghentikan.
8. **Penyambungan.** `process_batch` menyapu di awal tiap pass, sebelum klaim, supaya yatim lama
   tidak menunggu antrean baru. Hasilnya di `BatchReport.sweep`. Galat fatal dari sapuan
   menghentikan pass. Galat non-fatal tidak menahan klaim (event baru yang sah tidak boleh
   tertahan karena daftar yatim gagal dibaca) dan tetap tampil di laporan.

## Alternatif yang ditolak
- A (tanpa kolom): tidak menyelesaikan kelaparan, hanya mencatatnya.
- C (tanpa batas jumlah): biaya satu pass tidak terbatas.
- Jeda disaring di Rust setelah `LIMIT`: yatim yang istirahat menghabiskan jatah.
- `atago_admit` diberi `UPDATE` langsung: bertentangan dengan SAD 7.5.

## Bukti (dijalankan pemilik di WSL, 2026-11-24)
- `scripts/gates.sh`: 13/13 LULUS, `OK gates`, termasuk `deny`.
- `scripts/test_db_worker.sh`: `db_pending_causal` 17, `db_pending_sweep` 7, `db_process` 11,
  `db_material` 13, `db_lookup` 15, `db_apply` 8; ditutup `WORKER DATABASE TEST PASSED`.
  Dijalankan ulang setelah semua mutasi dan tetap hijau. `scripts/test_db_roles.sh` hijau
  setelah migrasi 0012.
- Uji murni: `pending_sweep_pure` 9, `pending_sweep_cutoff_pure` 3, `pending_reprocess_pure` 7.
- `scripts/mut6e2.sh`: S1 sampai S11 semuanya terbunuh oleh uji yang gagal sungguhan.

| Mutan | Isi | Dibunuh oleh |
|---|---|---|
| S1 | filter jeda di SQL dihapus | `a_stuck_orphan_is_marked_...` |
| S2 | `NULLS FIRST` menjadi `NULLS LAST` | `the_sweep_is_bounded_...` |
| S3 | `LIMIT` dilonggarkan | `the_sweep_is_bounded_...` |
| S4a | `EXISTS` ledger dibalik | `a_stuck_orphan_is_marked_...` |
| S4b | `EXISTS` tidak lagi menunjuk induk ini | `the_sweep_ignores_an_orphan_when_only_some_other_event_is_in_the_ledger` |
| S5 | `Stuck` tidak mencatat percobaan | `a_stuck_orphan_is_marked_...` |
| S6 | `process_batch` tidak menyapu | `one_pass_sweeps_an_orphan_before_claiming` |
| S7 | batas jeda salah 1 mikrodetik | `the_cutoff_is_now_minus_one_cooldown` |
| S8 | `>=` menjadi `>` | `the_cutoff_filter_agrees_with_sweep_due_...` |
| S9 | tanda bisa mundur | `the_mark_never_moves_backwards_but_moves_forward` |
| S10 | cek tenant sesi dimatikan | `another_tenant_session_cannot_mark_this_pending` |
| S11 | `REVOKE FROM PUBLIC` dihapus | `a_role_without_execute_cannot_call_the_procedure` |

## Batas bukti (jujur)
- Ini bukan red-green murni untuk uji database: kodenya ada sebelum sebagian uji. Uji
  `the_sweep_ignores_an_orphan_when_only_some_other_event_is_in_the_ledger` lulus pada kode asli
  sejak ditulis. Buktinya adalah S4b, yang selamat sebelum uji itu ada lalu terbunuh sesudahnya.
- Baris pending di uji batas dan urutan adalah baris tiruan tanpa baris `sync_inbox`, sehingga
  hasilnya selalu `Stuck(Lookup)`. Itu membuktikan penjadwalan (urutan, batas, jeda), bukan
  pemrosesan penuh banyak yatim. Kaskade tetap tidak terjangkau uji (fixture satu reversal
  bertanda tangan).
- Tidak ada uji perilaku untuk: galat fatal dari sapuan menghentikan pass; `sweep_error`
  non-fatal tidak menahan klaim; `mark_error` berisi galat nyata. Mutan yang menelan galat itu
  akan selamat.
- Filter tenant pada query sapuan (`p.tenant_id = $1`) tidak dimutasi, dan fixture satu tenant
  tidak bisa menguji "induk di tenant lain" secara perilaku. Penjaga lainnya: RLS dan
  `current_tenant()`.
- Mutasi manual, bukan alat mutasi otomatis. `pending_sweep.rs` belum dilacak git saat mutasi,
  jadi pemulihannya dibuktikan lewat uji ulang dan gerbang, bukan `git diff`.

## TODO(spec)
- Yatim macet permanen (misalnya `CLOCK_DRIFT`) tetap dicoba tiap 2 menit selamanya: lebih
  jarang, tetapi tanpa alarm dan tanpa penghentian. Alarm baris macet tetap terbuka di SAD 14.
- `apply_admitted()` tampaknya tidak membandingkan `p_tenant_id` dengan tenant sesi (pengamatan
  atas hasil `grep`, bukan pembacaan penuh). Dicatat, tidak diubah (kontrak beku).
- Batas jumlah pending per tenant, pelepasan karantina `DUPLICATE_REVERSAL`, dan pelepasan
  karantina saat perangkat kembali ACTIVE (SAD 14).
- Butuh revisi SAD (wewenang pemilik dokumen): kolom `last_attempt_at_us` dan prosedur
  `note_pending_attempt` di Bagian 7.5, sapuan di Bagian 7.4, dan penutupan butir sapuan di
  Bagian 14.
- Migrasi 0012 dibuat setelah Langkah 5 berstatus Selesai. Langkah 5 tidak dibuka kembali, tetapi
  skemanya kini punya satu migrasi lanjutan.

## Konsekuensi
- ADR-0078 butir D4 (sapuan pending yatim) diselesaikan oleh ADR ini.
- Modul baru `pending_sweep.rs`. `report_for` menjadi `pub(crate)`. `PendingEventReport` mendapat
  `mark_error`, `BatchReport` mendapat `sweep`.
- Tiap pass kini mulai dengan satu transaksi baca tambahan, juga saat tidak ada yatim.
- Uji baru: `db_pending_sweep.rs` (7), 7 uji sapuan di `db_pending_causal.rs`,
  `pending_sweep_pure.rs`, `pending_sweep_cutoff_pure.rs`. Skrip: `scripts/mut6e2.sh`.
