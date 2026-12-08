# ADR-0156: Checkpoint Epoch V5 untuk Tabel 12B-2 dan Batas `last_server_seq`

- Status: Diratifikasi pemilik 2026-12-08.
- Terkait: errata E-104 s.d. E-109, `SPEC-12B2-005`, `SPEC-12B1B-014`, `ADR-0153`, `ADR-0154`, `ADR-0155`.

## Konteks

Checkpoint epoch V4 (`ADR-0154`) menyegel state master, stok, HPP, resep, dan nomor seri. Empat tabel
Fase 12B-2 (`cashier_shifts`, `treasury_account_balances`, `treasury_movements`, `daily_closes`; migrasi
`0037`) belum ikut disegel (`SPEC-12B2-005`). Pada 2026-12-08 pemilik memutuskan checkpoint V5 dikerjakan
sebelum `12B-3`, bersama `SPEC-12B1B-014`.

`SPEC-12B1B-014` mencatat bahwa potret tabel hidup diambil di transaksi `REPEATABLE READ` yang sama
dengan potret checkpoint, tetapi belum terbukti sesuai dengan `last_server_seq` yang disegel ketika
proyektor tertinggal dari buku besar. Tes V5 pertama menunjukkan celah itu nyata: seq yang disegel lebih
besar satu dari posisi yang sudah diproyeksikan.

## Keputusan

1. Checkpoint V5 membungkus V4 dan mengikat empat tabel 12B-2 dengan format byte pada errata E-104 s.d.
   E-106. Tanpa fallback dan tanpa turun versi (E-107). Migrasi `0038` menambah kolom header dan tabel baris
   V5 dengan RLS, larangan `UPDATE`/`DELETE`, dan hak per peran (E-108).
2. `last_server_seq` yang disegel oleh penyegel V3, V4, dan V5 dibatasi oleh posisi yang sudah diproyeksikan
   (E-109). Batas dipasang di satu tempat, `build_next_v2_in_tx`, yang hanya dipanggil oleh tiga penyegel
   yang memotret tabel hidup. Tenant tanpa baris offset dihitung offset `0`. Bila seq epoch sebelumnya lebih
   tinggi dari batas, tidak ada epoch baru yang disegel sampai proyektor mengejar.

## Alternatif yang Ditolak

- Memasang klem di penyegel V1 dan V2: ditolak karena keduanya tidak memotret tabel hidup dan punya jalur
  `decide_epoch_seal` sendiri; menyentuhnya melanggar kunci cakupan irisan (CLAUDE.md §7).
- Menulis checkpoint V5 buatan tangan di tes tamper: ditolak; tes mengambil checkpoint valid dari penyegel
  nyata lalu merusaknya di memori, sehingga tidak bergantung pada tebakan bentuk konstruktor.
- Menunda penyegelan tabel 12B-2 sampai sesudah `12B-3`: tidak dipilih; pemilik memilih V5 lebih dahulu
  (2026-12-08).

## Konsekuensi

- Seluruh tabel 12B-2 kini terikat pada hash checkpoint; perubahan satu byte pada baris, hash V5, atau
  lapisan V4 menghasilkan galat integritas.
- Tenant lama yang pernah tersegel di ujung buku besar akan menunggu (tidak menyegel) sampai proyektor
  mengejar; perilaku ini aman dan pulih sendiri.
- Setelah V5 ada, penyegelan versi yang lebih lama untuk tenant itu ditolak.
- Jumlah baris V5 per tenant tidak dibatasi, mengikuti data (pola `SPEC-12B1B-015`).

## Bukti

- `crates/atago-projector/tests/db_checkpoint_v5.rs`: 9 tes lulus dengan klaster PostgreSQL 18
  (`scripts/test_db_projector.sh`, kode keluar 0), termasuk:
  - `f2_sealed_last_server_seq_follows_projected_state_when_projector_lags` dan
    `f2_v3_and_v4_sealers_clamp_to_the_projected_position_when_projector_lags`: merah dulu (selisih satu seq,
    272 vs 271 dan 281 vs 280), hijau setelah perbaikan; tidak ada ekspektasi tes lama yang diubah.
  - `f2_tampered_v5_checkpoints_fail_verification`: kontrol positif lolos; byte baris diubah, baris dihapus,
    hash V5 diganti, dan hash V4 diganti semuanya ditolak sebagai galat integritas.
  - `f2_older_sealers_are_rejected_once_a_v5_checkpoint_exists`, `f2_v5_row_table_is_append_only`,
    `f2_same_shift_id_in_two_tenants_never_leaks_across_checkpoints`.
- `cargo clippy -p atago-projector --all-targets -- -D warnings`: bersih.
- `scripts/test_db_roles.sh` (termasuk migrasi `0038`): kode keluar 0.
- `scripts/gates.sh`: 13/13 lulus pada perubahan kode V5.
- Vektor emas `checkpoint_v5_golden.rs` dan `hitung_vektor_checkpoint_v5.py`.
- `cargo test -p atago-sim`: lulus (`2 passed; 0 failed`, deterministik).

## Batas Bukti

- Tenant kosong (tanpa data 12B-2) tidak diuji lewat database karena penyegelan butuh minimal satu event;
  keadaan kosong hanya terbukti di sisi `atago-core` lewat hash dan vektor emas.
- Klem `last_server_seq` terbukti untuk jalur V3, V4, dan V5; V1 dan V2 sengaja tidak diubah.
- Urutan `batch_code` pada query muat stok V3 tetap terbuka (`SPEC-12B1B-016`).
- Uji beban dan kapasitas produksi belum dilakukan.
