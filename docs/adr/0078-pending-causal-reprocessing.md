# ADR-0078: Pemrosesan ulang event PENDING_CAUSAL

**Status:** Diterima (2026-11-24). `scripts/test_db_worker.sh` hijau dan `scripts/gates.sh` 13/13.
**Konteks:** Irisan 6E-1, SAD v0.4.4 Bagian 5.1, 5.5, 7.4, 9.2 baris 7.
**Terkait:** ADR-0004, ADR-0017, ADR-0024, ADR-0031, ADR-0041, ADR-0074, ADR-0082, ADR-0083, ADR-0084, ADR-0085; migrasi `0011_apply_admitted_nullable_device_head.sql`.

## Konteks
`apply_admitted()` memasukkan reversal yang induknya belum ada ke `pending_causal_events` dan
menggeser kepala perangkat ke `next_device_head` event itu (ADR-0083). Tidak ada mekanisme yang
memicu pemrosesan ulang saat induk tiba, padahal SAD 7.4 menetapkannya.

`pending_causal_events` tidak menyimpan `sig_ed25519`, `sig_mldsa65`, `sig_actor_ed25519`,
`approver_actor_id`, dan `sig_approver_ed25519`. Karena `admit()` butuh kelimanya, sumber
pemrosesan ulang adalah `sync_inbox`.

Dua cacat ditemukan saat meninjau rancangan awal dan diperbaiki sebelum ADR ini diterima:
1. Kepala perangkat yang tersimpan sudah maju melewati event pending. Memberikannya ke `admit()`
   membuat #8 menolak event sah dengan `DEVICE_CHAIN_GAP` yang permanen (Celah 1).
2. `REJECT` saat pemrosesan ulang (misalnya `CLOCK_DRIFT` karena jam sudah lewat 15 menit)
   bersifat permanen, padahal rantai perangkat sudah melewati event itu (Celah 2).

## Keputusan
1. **Pemicu.** Setelah event E berstatus `Applied` dan baris inboxnya ditandai selesai, worker
   mencari `pending_causal_events` dengan `reversal_of = E.event_id`.
2. **Sumber baris.** Tanda tangan asli dibaca dari `sync_inbox` berdasarkan `event_id` pending.
3. **Aturan K1.** Kepala perangkat yang diberikan ke `admit()` adalah `device_prev_hash` event
   itu sendiri (`for_pending_reprocess`), bukan kepala tersimpan. Hanya dipakai untuk baris yang
   terdaftar di `pending_causal_events`.
4. **Transaksi dan kepala.** Tiap pending diproses dalam transaksi baru, dengan
   `p_new_device_head = NULL`. NULL tidak pernah menggeser atau mereset kepala tersimpan
   (`COALESCE`, dan cabang karantina hanya menggeser bila kepala tidak NULL).
   Penghapusan baris pending dilakukan `apply_admitted()` di transaksi yang sama dengan sisipan
   ledger atau karantina.
5. **D3 = A (disetujui pemilik).** NULL hanya sah untuk event yang sedang pending. Migrasi 0011
   menolak NULL bila keputusannya `PENDING_CAUSAL`, atau bila tidak ada baris pending untuk
   `event_id` itu.
6. **Celah 2 = A.** `REJECT` saat pemrosesan ulang menjadi `Stuck(ReprocessRejected(kode))`.
   Baris pending tetap ada dan `RejectLog` tidak dipanggil. `PendingResult::Rejected` dihapus.
7. **Rekursi.** Pending yang menjadi `Applied` dapat melepas pending lain, sampai
   `MAX_REPROCESS_DEPTH = 8` tingkat (tingkat 0 sampai 7, fungsi `depth_allowed`).
8. **DUPLICATE_REVERSAL.** Fallback karantina `DUPLICATE_REVERSAL` (ADR-0041) ada di satu fungsi,
   `apply_with_duplicate_reversal_fallback` (`process.rs`), dipakai jalur normal dan jalur
   pemrosesan ulang. Tidak masuk ke retry tabrakan rantai.
9. **Galat tidak ditelan.** Galat batch-fatal menghentikan pass. Galat lain per pending menjadi
   `Stuck`, dan galat tingkat daftar dibawa di `reprocess_error` (`EventResult::Done`) dan
   `cascade_error` (`PendingEventReport`). Galat satu pending tidak menggagalkan batch induk.
10. **Baris inbox hilang.** Pending tanpa baris `sync_inbox` menjadi
    `Stuck(Lookup(InvalidDatabaseValue))`, pending tetap.

## Alternatif yang ditolak
- Pemicu terjadwal: tidak menjamin "segera" dan hilang bila worker mati.
- Kolom tanda tangan baru di `pending_causal_events`: perubahan skema Langkah 5.
- `apply_admitted()` menulis kepala dari nilai saat pending dibuat: bisa memundurkan kepala
  bila event berikutnya sudah diterapkan, bertentangan dengan ADR-0083.
- NULL longgar tanpa penjaga (D3 = B): membuka jalan menimpa kepala tanpa alasan.

## Bukti (dijalankan pemilik di WSL, 2026-11-24)
- `scripts/gates.sh`: 13/13 LULUS, `OK gates`, termasuk `deny`.
- `scripts/test_db_worker.sh`: `db_pending_causal` 10 lulus, `db_process` 11, `db_lookup` 15,
  `db_material` 13, `db_apply` 8; ditutup `WORKER DATABASE TEST PASSED`. Dijalankan ulang setelah
  semua mutasi dan tetap hijau.
- `pending_reprocess_pure` (aturan K1, batas kedalaman, bentuk laporan) lulus.
- `scripts/mut6e.sh`: N1 sampai N10 semuanya terbunuh oleh uji yang gagal sungguhan.

| Mutan | Isi | Dibunuh oleh |
|---|---|---|
| N1 | aturan K1 dihapus | `parent_arrival_applies_...`, `a_reject_on_reprocess_...`, `a_revoked_device_...`, `a_second_reversal_...` |
| N2 | pemrosesan ulang menulis kepala | `reprocessing_never_writes_the_device_head` |
| N3 | reject dicatat sebagai final | `a_reject_on_reprocess_is_stuck_...` |
| N4 | fallback duplikat dimatikan | `a_second_reversal_...` |
| N5 | batas kedalaman geser satu | `depth_at_and_above_the_bound_is_refused` |
| N6 | penjaga D3 dimatikan | dua uji NULL (ADMIT_LEDGER, QUARANTINE) |
| N7 | karantina menulis kepala NULL | `a_revoked_device_...`, `a_second_reversal_...` |
| N8 | ADMIT_LEDGER menimpa kepala dengan NULL | `parent_arrival_...`, `reprocessing_never_writes_...` |
| N9 | karantina dilaporkan Applied | `a_revoked_device_...`, `a_second_reversal_...` |
| N10 | inbox hilang dianggap berhasil | `a_pending_without_its_inbox_row_is_stuck_and_stays` |

## Batas bukti (jujur)
- Ini bukan red-green murni untuk uji database: kodenya ada sebelum uji. Bukti yang sebenarnya
  adalah mutasi, dan mutasi dijalankan manual, bukan dengan alat mutasi otomatis.
- Uji `a_new_pending_with_a_null_head_is_refused` lulus tetapi tidak membunuh mutan mana pun.
  Penjaga "PENDING_CAUSAL baru dengan kepala NULL" belum terbukti bisa gagal.
- Kaskade pending (satu pending melepas pending lain) tidak terjangkau uji: fixture hanya punya
  satu reversal bertanda tangan.
- `reprocess_error` dan `cascade_error` berisi galat nyata tidak terjangkau uji database. Uji
  murni hanya membuktikan bentuknya. Mutan yang menelan galat itu akan selamat.
- Cabang penjaga `inbox.device_id != pending.device_id` tidak terjangkau uji.
- Induk dan reversal pertama ditanam langsung ke ledger. Itu membuktikan perilaku worker dan
  skema, bukan bahwa `admit()` menerima event sintetis.
- Mutasi menimpa `pending_reprocess.rs` yang belum dilacak git, jadi pemulihannya dibuktikan
  lewat uji ulang, bukan `git diff`.

## TODO(spec)
- **D4 = A (disetujui pemilik):** pemicu pemrosesan ulang hanya berjalan setelah induk berstatus
  `Applied` dan sudah ditandai selesai. Bila worker mati di antara dua langkah itu, atau induk
  sudah diterapkan lebih dari satu siklus batch yang lalu, pending menggantung. Sapuan pending
  yatim dikerjakan di Irisan 6E-2. Pemicu pada `AlreadyApplied` sengaja tidak ditambahkan.
- Batas jumlah pending per tenant, pelepasan karantina `DUPLICATE_REVERSAL`, dan pelepasan
  karantina saat perangkat kembali ACTIVE (SAD Bagian 14).
- Ulangan `admit()` pada pending masih bisa ditolak #9 (jam) atau #8. Kini menjadi `Stuck`,
  bukan hilang, tetapi tetap menahan pending tanpa alarm.
- Baris kepala perangkat di SAD Bagian 14 tetap `TODO(spec)` sampai SAD direvisi.

## Konsekuensi
- Modul baru `pending_reprocess.rs`. Migrasi baru `0011_apply_admitted_nullable_device_head.sql`
  (migrasi 0010 tidak diubah).
- `AdmittedEvent.new_device_head` menjadi `Option<Hash32>`. `EventResult::Done` mendapat
  `reprocess_error`, `PendingEventReport` mendapat `cascade_error`.
- Uji baru: `db_pending_causal.rs` (10), `pending_reprocess_pure.rs`. Skrip: `scripts/mut6e.sh`.

Diselesaikan oleh ADR-0087 (butir D4): sapuan pending yatim dan jeda ulang.
