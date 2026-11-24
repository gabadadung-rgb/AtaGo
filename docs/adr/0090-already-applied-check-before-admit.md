# ADR-0090: Pemeriksaan ledger sebelum admit() untuk ALREADY_APPLIED (Irisan 6F-2b)

**Status:** Diterima (2026-11-24). Pemilik memilih opsi B pada ADR-0089 butir 3.
**Konteks:** Langkah 6, SAD v0.4.4 Bagian 7.3 butir 5, Bagian 9.2 baris 11.
**Terkait:** ADR-0005, ADR-0017, ADR-0085, ADR-0089; skrip `scripts/mut6f2b.sh`.

## Konteks
SAD 7.3 butir 5 menetapkan bahwa event yang `event_id`-nya sudah ada menjadi `ALREADY_APPLIED`
dan kepala tidak bergeser. ADR-0089 menemukan bahwa lewat loop hal ini tidak terjadi. Bila worker
berhenti setelah `apply_admitted()` tetapi sebelum `mark_processed`, baris diklaim ulang. `admit()`
berjalan lebih dulu, dan #8 melihat kepala perangkat yang sudah digeser oleh event itu sendiri,
sehingga hasilnya `REJECT/DEVICE_CHAIN_GAP` tercatat di log. Ledger dan kepala tetap benar, tetapi
hasilnya salah dan menyesatkan.

## Keputusan
1. Sebelum membaca bahan dan memanggil `admit()`, loop memeriksa apakah `event_id` baris sudah ada
   di `atago.append_only_ledger` (`lookup_event::read_event_in_ledger`, baca-saja lewat `VerifiedTx`,
   transaksi sendiri).
2. Bila ada: baris langsung ditandai selesai dan hasilnya `Completion::AlreadyApplied`. Tanpa
   `admit()`, tanpa segel, tanpa apply, tanpa catatan kode tolak.
3. Galat pembacaan tidak pernah dibaca sebagai "tidak ada". Jalurnya sama dengan `read_material`:
   galat sesi menghentikan batch, galat lain menjadi `Stuck` lewat `stuck_or_fatal`.
4. Hanya ledger yang dihitung. Event yang hanya ada di `pending_causal_events` atau
   `quarantined_deltas` dianggap belum ada (konsisten dengan ADR-0082 butir 6).
5. Filter `tenant_id` eksplisit di SQL dipertahankan sebagai pertahanan berlapis (ADR-0082 butir 8).

## Alternatif yang ditolak
- Opsi A: menerima `REJECT/DEVICE_CHAIN_GAP` pada replay dan mengubah teks SAD. Ditolak pemilik:
  hasilnya salah secara makna dan mengotori log.
- Memeriksa setelah `admit()`: tidak membantu, karena `admit()` sudah menolak lebih dulu.

## Konsekuensi
- Satu transaksi baca tambahan per baris yang diklaim.
- Pemeriksaan dan penerapan tidak atomik. Worker lain pada tenant yang sama bisa menerapkan event
  di antaranya. Penjaganya aturan SAD 7.2 (satu proses per tenant) dan idempotensi
  `apply_admitted()` pada `event_id`, bukan pemeriksaan ini.
- Modul baru `lookup_event.rs`. Tanpa migrasi, tanpa perubahan `atago-core`.
- Urutan "periksa ledger sebelum `admit()`" belum tertulis di SAD 7.3. Revisinya wewenang pemilik
  dokumen. Sampai itu, SAD 7.3 butir 1 ("admit() di luar transaksi", urutan pertama) dan perilaku
  kode berbeda.

## Bukti (dijalankan pemilik di WSL, 2026-11-24)
- Red lebih dulu: `loop_replay_after_crash_is_already_applied_without_reject` gagal sebelum
  perbaikan dengan `Rejected(DeviceChainGap)` dan satu baris di log tolak. Hijau sesudah perbaikan
  (`AlreadyApplied`, `rejects=[]`).
- `scripts/test_db_worker.sh` hijau: `db_lookup` 18 (tiga uji baru), `db_process` 16, suite lain
  tetap hijau. `scripts/gates.sh` 13/13.
- Cacat fixture ditemukan dan diperbaiki: tag tenant `0xE1` sampai `0xE4` bentrok dengan
  `db_worker.rs` (`tenants_pkey` duplikat). Tag diganti `0x31` sampai `0x34`. Kode produksi tidak
  berubah. Klaster uji dipakai bersama semua biner, jadi tag harus unik lintas berkas.
- `scripts/mut6f2b.sh` (mutasi manual):

| Mutan | Isi | Hasil |
|---|---|---|
| M-a | pemeriksaan di loop dimatikan | terbunuh: `loop_replay_after_crash_is_already_applied_without_reject` |
| M-b | filter tenant eksplisit dihapus | **selamat** |
| M-c | pembaca selalu `false` | terbunuh: ketiga uji `db_lookup` baru |
| M-d | pembaca selalu `true` | terbunuh: `absent_event_is_false_even_when_the_tenant_has_other_events`, `event_of_another_tenant_is_not_visible` |

## Batas bukti (jujur)
- M-b selamat. Itu konsisten dengan `FORCE ROW LEVEL SECURITY` lewat `current_tenant()`, tetapi
  kesetaraan tidak dibuktikan terpisah (butuh sesi tanpa RLS).
- Tiga uji `db_lookup` baru tidak pernah merah karena perilaku (pembaca benar sejak ditulis). Bukti
  bahwa mereka bisa gagal hanya mutan M-c dan M-d.
- Cabang galat baca (`stuck_or_fatal` dari `event_already_in_ledger`) tidak terjangkau uji.
- Crash disimulasikan (baris dibiarkan tidak ditandai), bukan crash proses sungguhan.
- Mutasi dijalankan manual, bukan alat mutasi otomatis.

## TODO(spec)
- Skenario 11 untuk event yang hanya pending atau terkarantina (ADR-0089).
- Revisi teks SAD 7.3 untuk urutan pemeriksaan ini.
