# ADR-0071: record_event Atomik pada Basis Data Lokal

## Status
Diusulkan — 2026-11-21

## Konteks
Setelah Irisan 4D, `LocalDb` dapat membuka SQLCipher dengan DEK dan memiliki skema lokal SAD Bagian 6. Alur `record_*` (SAD Bagian 6) menuntut satu transaksi lokal: tulis event, geser kepala rantai perangkat, masukkan ke outbox. Jaringan tidak ikut. Beberapa detail belum tertulis di SAD, sehingga dicatat di sini sebagai keputusan kerja (`TODO(spec)`).

## Keputusan
1. **Modul `record` di `atago-vault-sql`**, bukan crate baru. `LocalDb.conn` bersifat privat, sehingga transaksi hanya dapat dibuat dari dalam crate yang sama.
2. **Kepala rantai perangkat memakai `next_device_head`** (SAD 4.6, ADR-0004), bukan `compute_event_hash`. Hash rantai global (SAD 4.3) membutuhkan `prev_event_hash` milik server dan bukan urusan perangkat.
3. **Satu transaksi** (`unchecked_transaction`, karena API menerima `&LocalDb`) dengan urutan: sisip `local_events`, upsert `device_head`, sisip `sync_outbox`, lalu `commit`. Kegagalan di langkah mana pun membatalkan semuanya saat `Transaction` dilepas.
4. **Preimage lebih pendek dari `DEVICE_PREIMAGE_FIXED_LEN` ditolak** dengan `InvalidLength` sebelum transaksi dibuka.
5. **Tanpa parameter `dek`**: kunci sudah dipegang `LocalDb`, dan DEK salah gagal di `open()` dengan `DatabaseUnavailable`.
6. **Keputusan kerja (`TODO(spec)`)**: kunci `local_meta` bernama `device_head`, bernilai hex huruf kecil 64 karakter; `sync_outbox.status` 0 berarti PENDING; `local_events.cbor` berisi amplop utuh; `created_at` berasal dari argumen pemanggil (tanpa jam tersembunyi).

## Konsekuensi
- Event, kepala rantai, dan outbox selalu sinkron: bukti lewat 7 tes integrasi dan 9 mutan (8 terbunuh, 1 setara).
- Mutan M1 (outbox disisipkan sebelum kepala) selamat dan dinilai setara perilaku, karena rollback membatalkan semua tulisan apa pun urutannya. Atomisitas dibuktikan oleh M9 (tanpa transaksi), yang terbunuh.
- Pemanggil masih dipercaya penuh (lihat Batas Jujur).

## Batas Jujur
- `record_event` belum memeriksa bahwa `device_prev_hash` di dalam preimage sama dengan kepala tersimpan, maupun bahwa `event_id` di preimage sama dengan `RecordInput::event_id`. Kepala yang tersimpan hanya ditimpa, tidak dibaca.
- Belum ada penandatanganan (kunci aktor di keystore belum ada) dan belum ada gerbang idle lock. Memanggil `record_event` pada vault yang terkunci belum ditolak oleh API ini. Skenario Bagian 9 nomor 15 belum terbukti.
- Tidak ada mutan khusus untuk nilai `event_id` di kedua tabel; asersinya ada di `recorded_row_values_are_exact`.
- Durabilitas bergantung pada pengaturan SQLite/SQLCipher bawaan; tidak ada uji crash untuk jalur ini.

## Rujukan
SAD Bagian 4.6, Bagian 6; ADR-0004, ADR-0063, ADR-0070.
