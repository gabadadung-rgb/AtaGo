# ADR-0083: Kepala perangkat pada PENDING_CAUSAL dan QUARANTINE

**Status:** Diterima (2026-11-23). `test_db_roles.sh` dan `test_db_worker.sh` hijau.
**Konteks:** Irisan 6D-3, SAD v0.4.4 Bagian 7.5 dan 14.
**Terkait:** ADR-0004, ADR-0017, ADR-0041, ADR-0074, ADR-0081.

## Konteks
`apply_admitted()` (migrasi 0007) hanya menggeser `tenant_devices.device_head_hash`
pada `ADMIT_LEDGER`. Event berikutnya dari perangkat yang eventnya `PENDING_CAUSAL`
atau `QUARANTINE` kena `REJECT/DEVICE_CHAIN_GAP`, karena #8 berjalan sebelum #14 dan
REJECT permanen (SAD 7.3 butir 2). Perangkat yang sah bisa berhenti selamanya.
Pemilik proyek menyetujui arah penyelesaian pada 22 November 2026 (SAD Bagian 14):
migrasi baru menggeser kepala perangkat pada kedua keputusan itu, dengan worker
mengirim `p_new_device_head` berisi hasil `next_device_head` event itu.

## Keputusan
Opsi A. Migrasi `0010_apply_admitted_device_head.sql` menambahkan, di cabang
`PENDING_CAUSAL` dan `QUARANTINE`, pembaruan `device_head_hash = p_new_device_head`
hanya bila `INSERT ... ON CONFLICT DO NOTHING` benar-benar menambah baris
(`GET DIAGNOSTICS ... = ROW_COUNT`, lalu `IF ... = 1`). Tanda tangan fungsi, cabang
`ADMIT_LEDGER`, dan pemeriksaan segel tidak berubah. `last_seen_at` tidak disentuh.

Alternatif yang ditolak:
- B: pembaruan bersyarat `device_head_hash = device_prev_hash`. Fungsi tidak menerima
  `device_prev_hash`, dan menambahkannya mengubah tanda tangan fungsi.
- C: pembaruan tanpa penjaga. Pada pengiriman ulang event lama, kepala bisa mundur
  dan event sah berikutnya ditolak #8 secara permanen.

## Konsekuensi
- Pengiriman ulang tidak memundurkan kepala. Dibuktikan oleh uji
  `r91_replay_after_manual_shift_does_not_regress_head` dan
  `quarantine_replay_after_manual_shift_does_not_regress_head` (`db_process.rs`),
  serta asersi pergeseran kepala di `scripts/test_db_roles.sh`.
- Migrasi 0007 tidak diubah (pola `CREATE OR REPLACE`).
- Bagian 14 SAD tetap `TODO(spec)` sampai ADR ini berstatus Diterima dan dicatat
  di revisi SAD berikutnya.
- Tidak menyelesaikan: ulangan `admit()` pada event pending yang bisa ditolak #8
  atau #9 setelah kepala bergeser, pelepasan karantina, dan batas jumlah pending.
