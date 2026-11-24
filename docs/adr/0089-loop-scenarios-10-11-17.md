# ADR-0089: Skenario 10, 11, dan 17 lewat loop worker (Irisan 6F-2)

**Status:** Diterima (2026-11-24). Pemilik menyetujui rencana 6F-2 dan memilih opsi B untuk
temuan skenario 11 (diperbaiki di irisan terpisah 6F-2b, ADR-0090). `scripts/gates.sh` 13/13.
**Konteks:** Irisan 6F-2, SAD v0.4.4 Bagian 5 (#8, #9), 7.1, 7.3 butir 4 dan 5, 9.2 baris 10, 11, 17.
**Terkait:** ADR-0004, ADR-0083, ADR-0085, ADR-0088.

## Konteks
Skenario 10 (retry rantai), 11 (replay), dan sisi "kepala tidak bergerak" dari skenario 17
sudah terbukti pada fungsi `apply` (`db_apply.rs`) dan pada `admit()` (Langkah 2), tetapi belum
lewat loop `process_batch`. Irisan ini menambah uji lewat loop, tanpa perubahan kode produksi.

## Keputusan
1. **Skenario 17 lewat loop.** Jam server `OCCURRED_AT + 15 menit + 1 µs` menghasilkan
   `REJECT/CLOCK_DRIFT`: tercatat satu kali di `RejectLog`, baris ditandai, ledger kosong, kepala
   perangkat tidak bergerak. Tepat 15 menit tetap diterapkan (SAD 5: "Drift > 15 menit").
2. **Skenario 10 lewat loop.** Satu rival yang disisipkan penanda tangan segel tepat sebelum
   `apply_admitted()` menghasilkan satu retry dan rantai linear. Rival pada setiap percobaan
   (`MAX_CHAIN_RETRIES + 1`) menghasilkan `Stuck(RetriesExhausted)`: baris tidak ditandai, event
   tidak masuk ledger, kepala perangkat tidak bergerak. Retry habis bukan `REJECT`, karena REJECT
   memutus rantai perangkat (SAD 7.3 butir 2).
3. **Skenario 11, temuan.** Bila worker mati setelah `apply_admitted()` commit dan sebelum
   `mark_processed`, baris diklaim ulang. `admit()` berjalan lebih dulu (SAD 7.3 butir 1), #8
   membandingkan `device_prev_hash` dengan kepala yang sudah digeser event itu sendiri, dan
   hasilnya `REJECT/DEVICE_CHAIN_GAP` tercatat di log, bukan `ALREADY_APPLIED` (SAD 7.3 butir 5).
   Ledger dan kepala tetap benar; yang menyimpang adalah hasil yang dilaporkan dan baris log.
   Pemilik memilih **opsi B**: worker memeriksa keberadaan `event_id` di ledger sebelum `admit()`.
   Karena mengubah urutan SAD 7.3 dan menambah kode produksi, B dikerjakan di Irisan 6F-2b
   (ADR-0090). Uji karakterisasi di irisan ini mencetak hasil sebenarnya dan hanya mengunci
   invarian: ledger tetap satu baris, hash tidak berubah, kepala tidak bergerak, baris ditandai.
4. **Rival tidak boleh mengirim kepala `NULL`.** Migrasi 0011 menolak `p_new_device_head = NULL`
   kecuali pada pemrosesan ulang pending (`P0001`). Rival uji mengirim `Some(Hash32::ZERO)`,
   yaitu kepala awal perangkat, sehingga event yang diuji tetap melihat kepala nol.
5. **Alat uji.** `scripts/test_db_worker.sh` menerima `ATAGO_DB_TESTS` (opsional, dipisah spasi)
   untuk membatasi berkas uji. Tanpa nilai, seluruh daftar berjalan dengan urutan dan flag yang
   sama. Nama tidak dikenal ditolak (`ABORT`, kode keluar 1). Alasannya: skrip berhenti di berkas
   pertama yang gagal, sehingga mutan yang dibunuh `db_apply` menyembunyikan `db_process`.
   `scripts/mut6f2.sh` mencetak nama uji yang gagal, bukan hanya jumlahnya.

## Konsekuensi
- Tidak ada perubahan kode produksi dan tidak ada migrasi.
- `db_process` naik dari 11 ke 16 uji: 2 uji jam, 2 uji retry, 1 uji karakterisasi replay.
- Skenario 11 **belum terbukti penuh** lewat loop. Langkah 6 tetap Berjalan.

## Bukti (dijalankan pemilik di WSL, 2026-11-24)
- `scripts/gates.sh`: 13/13 LULUS, `OK gates`, termasuk `deny`.
- `scripts/test_db_worker.sh`: `db_process` 16, `db_apply` 8, `db_lookup` 15, `db_material` 13,
  `db_pending_causal` 20, `db_pending_sweep` 7; ditutup `WORKER DATABASE TEST PASSED`.
- Hasil uji karakterisasi: `Rejected(DeviceChainGap)`, `mark: Marked`, satu entri `RejectLog`.
- `ATAGO_DB_TESTS=db_tidak_ada`: `ABORT`, kode keluar 1, tanpa `WORKER DATABASE TEST PASSED`.
- `scripts/mut6f2.sh`: 5 mutan, semuanya terbunuh, `git status` sama sebelum dan sesudah.

| Mutan | Isi | Dibunuh oleh |
|---|---|---|
| S17-1 | batas drift `>` menjadi `>=` | `clock_forward_exactly_15_minutes_is_still_applied` |
| S17-2 | batas drift 15 menjadi 16 menit | `clock_forward_16_minutes_rejects_and_nothing_moves` |
| S10-1 | retry rantai dimatikan | `loop_retries_a_chain_collision_without_forking`, `loop_marks_stuck_when_every_chain_attempt_forks` |
| S10-2 | hitungan retry melompat dua | `loop_marks_stuck_when_every_chain_attempt_forks` |
| S10-3 | `RetriesExhausted` dianggap selesai | `loop_marks_stuck_when_every_chain_attempt_forks` |

S10-1 dan S10-2 pertama kali dijalankan lewat skrip penuh dan hanya terbunuh oleh `db_apply`
(`db_process` tidak sempat jalan). Setelah `ATAGO_DB_TESTS` ada, keduanya dijalankan terhadap
`db_process` saja dan terbunuh oleh uji loop yang dituju.

## Batas bukti
- Uji skenario 10 dan 17 tidak pernah merah karena perilaku: kodenya sudah benar saat ditulis.
  Buktinya adalah mutan, bukan siklus Red lalu Green.
- Asersi "kepala perangkat tidak bergerak" (skenario 10 dan 17) tidak punya mutan sendiri.
- Kepala rantai global tidak dibaca langsung (nama kolom `tenant_chain_heads` belum dilihat);
  uji memakai jumlah dan hash baris `append_only_ledger`.
- Replay setelah crash disimulasikan dengan mengosongkan `processed_at`, `claimed_at`, dan
  `claimed_by`, bukan dengan crash sungguhan.
- Skenario 16 (dua worker, satu rantai) belum disentuh (6F-3). Mutasi manual.

## TODO(spec)
- Log `REJECT/DEVICE_CHAIN_GAP` untuk event yang sudah diterapkan menyesatkan diagnosis sampai
  6F-2b selesai.
- Replay setelah crash pada event `PENDING_CAUSAL` atau `QUARANTINE`: kepala perangkat juga
  sudah bergeser (ADR-0083), kemungkinan hasil yang sama. SAD 7.3 butir 5 hanya menyebut
  "sudah ada". Cakupan 6F-2b dibatasi pada ledger.
- Revisi teks SAD 7.3 untuk urutan baru (pemeriksaan `event_id` sebelum `admit()`).
