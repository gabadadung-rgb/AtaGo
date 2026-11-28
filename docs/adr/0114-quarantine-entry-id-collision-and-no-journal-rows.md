# ADR-0114: Karantina Permanen untuk `ENTRY_ID_COLLISION` dan `NO_JOURNAL_ROWS`

- **Status:** Diterima (2026-11-28)
- **Acuan SAD:** `docs/SAD-v0.4.5.md` Bagian 5.3, 7.3, 7.4, 7.5, 14; `ADR-0040`; `ADR-0041`; `ADR-0078`; `ADR-0083`; `ADR-0111`; `ADR-0112`

## Konteks

Pada `docs/SAD-v0.4.5.md` Bagian 14 (*Belum diputuskan*), dua kondisi terminal tingkat pemrosesan *worker* masih berstatus `TODO(spec)`:

1. **Bentrok `entry_id` antar-event (`EntryIdCollision`, `ADR-0040` butir 3):** Sebuah *event* yang lolos seluruh pemeriksaan murni `admit()` membawa `entry_id` yang sudah tercatat pada *event* lain di `atago.ledger_entries` dalam tenant yang sama (`uq_ledger_entries_tenant_entry_id`). `ADR-0040` melarang pengulangan (*retry*) rantai global atas bentrok ini, tetapi nasib akhir baris *inbox* masih menahan baris sebagai `Stuck(EntryIdCollision)` sehingga antrean perangkat berhenti.
2. **`ADMIT_LEDGER` tanpa baris jurnal (`NoJournalRows`, `ADR-0084` D5):** Sebuah *event* dengan tipe yang terdaftar sebagai peristiwa buku besar lolos `admit()`, tetapi muatannya tidak menghasilkan baris pada `body.entries` (`rows.is_empty()`). Skema `atago.apply_admitted()` menolak jurnal kosong (`SQLSTATE 23514`), sehingga *worker* sebelumnya menahan baris sebagai `Stuck(NoJournalRows)` dan menghentikan seluruh antrean perangkat tersebut.

Menahan kedua kondisi ini sebagai `Stuck` memblokir seluruh *event* berikutnya dari perangkat yang sama secara permanen sampai campur tangan manual pada basis data, sementara jalur sinkronisasi klien Jalur A (`ADR-0112`) telah menyediakan kontrak status `ACKED` (untuk baris yang masuk `quarantined_deltas` dengan pergeseran kepala rantai `device_head_hash`) versus `REJECTED` (untuk penolakan kriptografis/struktural di `inbox_rejections` yang mewajibkan pemulihan rantai lokal).

## Keputusan

1. **Arahkan `ENTRY_ID_COLLISION` dan `NO_JOURNAL_ROWS` ke `QUARANTINE` permanen di `atago.quarantined_deltas`:**
   - Memperluas konstrain `chk_quarantined_deltas_reason` pada `atago.quarantined_deltas` melalui migrasi `db/migrations/0016_quarantine_entry_id_collision_and_no_journal_rows.sql` agar menerima `'ENTRY_ID_COLLISION'` dan `'NO_JOURNAL_ROWS'`.
   - Tidak mengubah `atago.release_quarantined_to_ledger()` (migrasi `0014`), sehingga kedua alasan ini tetap ditolak secara gagal-tertutup (`ERRCODE = 'P0001'`) bila ada upaya pelepasan ke buku besar. Pemulihan nilai akuntansi dilakukan dengan mencatat *event* koreksi baru yang memiliki `event_id` dan `entry_id` baru.
2. **Pembekuan penuh `crates/atago-core`:**
   - Tidak ada perubahan pada kontrak byte Bagian 4, vektor emas, urutan pemeriksaan `#1`–`#15` pada `atago_core::admit()`, maupun enum tertutup `Decision` dan `RejectCode`.
3. **Penanganan tanpa pemborosan segel KMS pada `NO_JOURNAL_ROWS`:**
   - Pada `crates/atago-admit` (`apply_plan::normalize_empty_ledger_plan`), rencana `Decision::AdmitLedger` dengan `rows.is_empty()` diubah menjadi `plan_as_quarantine(plan, QuarantineReason::NoJournalRows)` **sebelum** meminta tanda tangan segel KMS dan sebelum memanggil `atago.apply_admitted()`. Dengan demikian, *event* hanya disegel satu kali sebagai `ATAGO_ADMIT_SEAL_V1:QUARANTINE:...` (`prev_event_hash = 0^32`, `event_hash = 0^32`).
   - Presedensi pemeriksaan `#1`–`#14` tetap utuh: *event* dengan kriptografi rusak (`#4`–`#6`), jurnal tidak seimbang (`#10`), atau perangkat `REVOKED`/`STALE` (`#14a`) tetap diputuskan lebih dulu oleh `admit()`.
4. **Pengalihan tanpa *retry* rantai pada `ENTRY_ID_COLLISION`:**
   - Pada `crates/atago-admit` (`process::apply_with_duplicate_reversal_fallback`), galat `UniqueViolationKind::EntryIdCollision` dari percobaan pertama `ADMIT_LEDGER` (setelah transaksi di-*rollback* dan tanpa pernah masuk siklus *retry* rantai 8 kali) dikonversi menjadi `plan_as_quarantine(plan, QuarantineReason::EntryIdCollision)` dan diterapkan satu kali ke `quarantined_deltas`.
   - Bila *worker* lain secara bersamaan sudah lebih dulu mengkarantina atau menerapkan `event_id` yang sama di sela transaksi, `atago.apply_admitted()` tetap idempoten (`QUARANTINED` atau `ALREADY_APPLIED`).
5. **Kelangsungan rantai perangkat dan jalur `PendingReprocess`:**
   - Pada jalur *inbox* normal, `new_device_head` tetap dikirim ke `apply_admitted()` sehingga `device_head_hash` dan `last_accepted_occurred_at` bergeser maju dan klien POS menerima status `ACKED` melalui `/v1/sync/status`.
   - Pada jalur `PendingReprocess` (`ADR-0078`), `new_device_head` tetap `None` dan baris pada `pending_causal_events` dihapus secara atomik dalam transaksi yang sama dengan penyisipan ke `quarantined_deltas`.

## Konsekuensi

- Antrean sinkronisasi perangkat kasir POS tidak lagi macet permanen akibat duplikasi `entry_id` atau peristiwa buku besar tanpa baris jurnal, sambil mempertahankan bukti kriptografis yang tidak dapat diubah di `atago.quarantined_deltas` untuk audit.
- Varian `StuckReason::NoJournalRows` dan `StuckReason::EntryIdCollision` dihapus dari `atago-admit` karena kedua kondisi tersebut kini diselesaikan sebagai `Completion::Quarantined` / `PendingResult::Quarantined`.
- `docs/SAD-v0.4.5.md` Bagian 14 perlu diselaraskan pada rekonsiliasi dokumentasi berikutnya untuk menandai penutupan dua butir ini oleh `ADR-0114`.

### Bukti verifikasi dan temuan implementasi (2026-11-28)

- **Bukti hijau:** `scripts/gates.sh` lulus 13 dari 13 gerbang; `clippy` bersih; 4 tes ADR-0114 lulus; `db_server` 5/5 lulus; `scripts/test_db_worker.sh` penuh berakhir `WORKER DATABASE TEST PASSED`; `scripts/test_db_roles.sh` lulus.
- **Tiga temuan fixture pada tes DB ADR-0114** (bukan cacat kode produksi):
  1. `entries: None` kini menghilangkan kunci `entries` dari muatan, tidak lagi menuliskan nilai kosong.
  2. `parked_at` pada tes *reprocess* disetel ke `T0_US + 15`, karena jalur *reprocess* memakai `parked_at` (`DEFAULT now()`, jam asli server) sebagai jam acuan.
  3. Perintah rilis karantina ditandatangani kunci aktor (`f.actor_key`), bukan kunci *owner*.
- **Fixture segel Uji 7 pada `scripts/test_db_roles.sh`** semula ditandatangani dengan kunci yang tidak terdaftar di `server_seal_keys`; kini memakai kunci segel uji yang sudah terdaftar.
- **PostgreSQL 18** membuka bug lama pada tes `db_server` (ADR-0113); diperbaiki dengan menjalankan tes sebagai `#[test]` biasa berpenjalan `tokio::runtime` sendiri dan membaca balasan sebagai CBOR mentah (hanya permintaan yang `zstd`, sesuai ADR-0113).
- **Uji mutasi:** mutan murni M5 (`scripts/mut_adr0114.sh`) dan mutan DB M6 (`NO_JOURNAL_ROWS` tidak dikarantina), M7 (`parked_at` diganti jam sekarang), M8 (rilis diverifikasi dengan kunci *owner*) pada `scripts/mut_adr0114_db.sh` seluruhnya terbunuh oleh tes yang merah.
- **Keterbatasan yang diketahui:**
  - Tes `pending_causal_reprocess_uses_parked_at_days_later` melindungi arah "jangan memakai jam sekarang", tetapi tidak menangkap mutasi `parked_at_micros: 0` (pemeriksaan jendela *offline* menjadi lebih longgar). Belum ada bukti hal ini menimbulkan galat pada kode produksi.
  - `run_expect_fail` pada `scripts/test_db_roles.sh` menganggap lulus untuk galat apa pun, dan `eval "$(...)"` pada pembangkit vektor tidak menghentikan skrip bila pembangkit gagal. Perbaikan dicatat sebagai pekerjaan terpisah.
