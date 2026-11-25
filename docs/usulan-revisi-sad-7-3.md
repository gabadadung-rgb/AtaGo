# Usulan revisi SAD v0.4.4 (bagian 7.2, 7.3, dan 14)

**Status:** usulan, bukan SAD. `docs/SAD-v0.4.4.md` tidak diubah dan versinya tidak dinaikkan.
Menaikkan versi dan meratifikasi adalah wewenang pemilik dokumen, lewat ADR rekonsiliasi
seperti ADR-0038.
**Dasar:** ADR-0083, ADR-0085, ADR-0090, ADR-0092 (semua Diterima), ADR-0097 (Diterima),
ADR-0099 (Diusulkan).
**Cara baca:** tiap butir memuat teks SAD saat ini, teks usulan, alasan, dan bukti. Kalimat baru
memakai penanda `(Asal: ...)` seperti SAD.

## U1. Bagian 7.3: pemeriksaan keberadaan event sebelum admit()
**Saat ini:** butir 1 "admit() di luar transaksi" dan butir 5 "event_id sudah ada:
ALREADY_APPLIED, kepala tidak bergeser."
**Usulan:** tambahkan butir 0 sebelum butir 1, dan ganti butir 5.
- Butir 0: "Sebelum admit(), worker memeriksa apakah `(tenant_id, event_id)` sudah tercatat di
  `append_only_ledger`, `pending_causal_events`, atau `quarantined_deltas` (baca-saja, transaksi
  sendiri). Bila sudah, baris ditandai selesai dengan hasil ALREADY_APPLIED: tanpa admit(), tanpa
  segel, tanpa apply_admitted(), tanpa catatan kode tolak, kepala tidak bergeser, dan baris di
  pending atau karantina tidak dihapus. Galat pembacaan tidak pernah dibaca sebagai 'tidak ada'."
  (Asal: ADR-0090, ADR-0092)
- Butir 5: "ALREADY_APPLIED adalah hasil worker menurut butir 0. apply_admitted() tetap idempoten
  pada event_id sebagai pertahanan kedua." (Asal: ADR-0092)
**Alasan:** bila worker berhenti setelah apply_admitted() commit dan sebelum baris ditandai,
klaim ulang menjalankan admit() lagi. #8 melihat kepala yang sudah digeser event itu sendiri dan
menolaknya sebagai DEVICE_CHAIN_GAP. Hasilnya salah dan mengotori log.
**Catatan:** ADR-0090 butir 4 (hanya ledger yang dihitung) digantikan ADR-0092 butir 1.
Pemeriksaan dan penerapan tidak atomik: worker lain pada tenant yang sama bisa menerapkan event
di antaranya. Penjaganya aturan 7.2 dan idempotensi apply_admitted().
**Bukti:** skenario 11 hijau lewat loop untuk tiga tabel (ADR-0092; mutan M1 sampai M4 terbunuh,
M5 selamat dan konsisten dengan RLS).

## U2. Bagian 7.3 butir 2: urutan pencatatan kode tolak
**Saat ini:** "REJECT: set processed_at, jangan tulis ledger atau karantina. Kode tolak di log
worker."
**Usulan:** tambahkan: "Kode tolak dicatat ke log lebih dulu, baru processed_at diisi. Bila
pencatatan gagal, baris tidak ditandai dan diklaim ulang setelah 2 menit. Pencatatan ganda
mungkin terjadi, sehingga log wajib idempoten atau toleran ganda." (Asal: ADR-0085 butir 2)
**Alasan:** REJECT permanen. Baris yang ditandai tanpa kode tolak tercatat menghilangkan jejak
penolakan.

## U3. Bagian 7.2: urutan klaim dan perangkat yang macet
**Saat ini:** teks 7.2 tidak menyebut urutan klaim dan tidak menyebut nasib baris yang macet.
**Usulan:** tambahkan: "Klaim berurutan menurut `received_at`, lalu `event_id`. Baris tidak
diklaim bila ada baris yang lebih awal dari perangkat yang sama yang belum selesai dan klaimnya
masih segar. Baris yang macet tidak ditandai selesai dan menahan baris lanjutan perangkatnya
selama pass; perangkat lain tetap diproses." (Asal: ADR-0085 butir 3, dikoreksi 2026-11-23)
**Alasan:** melewati event N lalu memproses N+1 dari perangkat yang sama menghasilkan
DEVICE_CHAIN_GAP permanen.
**Catatan jujur:** (1) ADR-0085 mencatat asumsi bahwa `event_id` naik per perangkat. (2) Subkueri
penjaga tidak melihat klaim worker lain yang belum commit. (3) Baris macet menahan perangkatnya
lintas pass tanpa alarm. Ketiganya tetap `TODO(spec)` di bagian 14 dan tidak diselesaikan usulan
ini.

## U4. Bagian 14: baris "Kepala rantai perangkat untuk PENDING_CAUSAL dan QUARANTINE"
**Saat ini:** baris itu menulis "Tetap TODO(spec) sampai ADR sendiri dan migrasinya
diimplementasikan" dan "belum ada ADR penyelesaian".
**Usulan:** hapus baris dari bagian 14 dan tambahkan di bagian 7.5: "apply_admitted() menggeser
`tenant_devices.device_head_hash` pada PENDING_CAUSAL dan QUARANTINE selain ADMIT_LEDGER,
memakai `p_new_device_head` dari worker, hanya bila baris pending atau karantina benar-benar
ditambahkan (`ON CONFLICT DO NOTHING` dengan `ROW_COUNT`). Pengiriman ulang tidak memundurkan
kepala." (Asal: ADR-0083)
**Alasan:** ADR-0083 Diterima dan migrasinya ada. Baris saat ini sudah tidak benar.
**Nomor migrasi sudah dicocokkan (2026-11-25, `ls db/migrations`):** `0010_apply_admitted_device_head.sql` milik ADR-0083 dan itulah yang dicakup teks U4 di atas. `0011_apply_admitted_nullable_device_head.sql` (kepala perangkat boleh NULL hanya untuk event yang sedang pending) tampak sesuai keputusan D3 ADR-0078, bukan ADR-0083, sehingga ADR-0092 menyebut asal keduanya secara longgar. Isi ADR-0078 dibaca dulu sebelum 0011 dikutip di SAD. Sisa yang tetap terbuka (ulangan admit() pada
event pending, pelepasan karantina, batas pending) sudah tercakup baris "Pending dan karantina".

## U5. Bagian 14: baris "Sumber kunci owner, pemilihan sertifikat, dan sesi worker"
**Usulan (setelah ADR-0099 berstatus Diterima):** ganti bagian sesi worker dengan keputusan
ADR-0097: satu proses melayani banyak tenant dari daftar `(tenant_id, session_id)` dari
konfigurasi, diproses berurutan. Bagian kunci publik owner mengikuti ADR-0099 (berkas konfigurasi
read-only, dibaca saat proses mulai, gagal tertutup). Aturan pemilihan sertifikat dan rotasi kunci
owner tetap `TODO(spec)`.
**Catatan:** teks bagian 7.2 sudah konsisten dengan ADR-0097 ("satu proses tidak memproses tenant
yang sama secara paralel"). Tidak ada perubahan di 7.2 untuk butir ini.

## Bukan perubahan SAD
- Frasa "satu proses per tenant" di ADR-0085, ADR-0090, dan ADR-0092 adalah parafrase 7.2. ADR itu
  berstatus Diterima dan tidak diubah; ADR-0097 meluruskannya.
- Baris "Event offline lama dan #9" tidak disentuh. Koreksi alasan di ADR-0096 tidak memengaruhi
  teks SAD.
