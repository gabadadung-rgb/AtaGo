# ADR-0154: Checkpoint Epoch V4 untuk Resep (BOM) dan Nomor Seri Fase 12B-1B

- **Status:** Diusulkan 2026-12-08, menunggu ratifikasi pemilik
- **Tanggal:** 2026-12-08
- **Irisan:** Fase 12B-1B E4 (`db/migrations/0036_fase12b1b_checkpoint_v4.sql`)
- **Terkait:** `ADR-0153`, errata E-073 s.d. E-077, `SPEC-12B1B-008`, `SPEC-12B1B-014`, `SPEC-12B1B-015`, `SPEC-12B1B-016`

## Konteks

Checkpoint V3 (`ADR-0153`) mengikat data master, saldo stok, dan HPP MAC. Irisan E1–E3
menambahkan tiga tabel proyeksi baru: `item_boms`, `item_bom_components` (resep), dan
`serial_numbers` (pelacakan nomor seri 1:1). Tanpa pengikatan ke checkpoint, perubahan
pada tabel itu tidak terdeteksi oleh segel epoch. SAD v0.4.7 dan kontrak 12B-0 v5 belum
mendefinisikan format byte untuk keadaan ini; format dicatat pada errata E-074 s.d. E-077.

Saat implementasi, uji end-to-end menemukan bahwa hasil muat checkpoint V3 mengurutkan
baris master dengan `ORDER BY table_name` tanpa kolasi tetap, sedangkan hasil segel
mengikuti urutan pengambilan. Perbandingan `Some(checkpoint)` di memori meleset (hash tidak
terpengaruh karena fungsi hash mengurutkan sendiri). Errata E-073 sebenarnya sudah
menyatakan urutan bytewise.

## Keputusan

1. Migrasi `0036` menambahkan `snapshot_hash_v4` nullable ke header checkpoint, dengan
   batasan panjang 32 byte dan batasan bahwa hash V4 tidak boleh ada tanpa hash V3.
   Tabel `projection_epoch_checkpoint_v4_rows` menyimpan baris kanonik, dengan RLS
   (`ENABLE` dan `FORCE`), larangan `UPDATE`/`DELETE`, dan hak per peran (E-077).
2. Hash V4 adalah BLAKE3 atas preimage `ATAGO_EPOCH_CHECKPOINT_V4:` diikuti peta
   metadata (hash V3 dan jumlah per tabel) dan seluruh baris dalam urutan bytewise
   (E-074). Kolom `updated_at` nomor seri tidak ikut.
3. Verifikasi dua lapis: lapisan V3 diperiksa dengan fungsi V3 yang ada, lalu hash V4
   dihitung ulang dari isi. Segel yang tidak cocok atau tabel asing menghasilkan galat
   integritas tanpa mundur ke versi lama; pesan galat tidak memuat isi baris (E-076).
4. Penjaga turun versi ditaruh di satu pintu penulisan header
   (`checkpoint_header.rs`): setelah tenant memiliki header V4, penyegelan V1–V3 ditolak.
5. Potret resep dan nomor seri diambil dalam transaksi `REPEATABLE READ` yang sama
   dengan potret V3, lalu diurutkan bytewise.
6. Urutan master V3 diseragamkan: sisi segel mengurutkan `(table_name, key)` secara
   bytewise, dan query muat memakai `COLLATE "C"` (E-075). Byte dan hash V3 tidak berubah.
7. Penyegelan V3 dipecah menjadi pembantu bersama (`build_next_v2_in_tx`,
   `build_v2_through`, `previous_v2_for_seal`) agar V3 dan V4 memakai kode yang sama, dan
   dua parameter `Option` pada penulis header diganti satu struct `CheckpointHashes`.
   Pembantu capture V3 dinaikkan ke `pub(crate)` tanpa mengubah isinya.

## Alternatif yang Ditolak

- Menurunkan versi secara diam-diam ke V3 bila V4 gagal diverifikasi: ditolak karena
  menyamarkan kerusakan data sebagai jalur kompatibilitas.
- Memasang penjaga turun versi pada tiap fungsi penyegel V1–V3: ditolak karena penyegel
  baru dapat lupa memasangnya; satu pintu penulisan header menutup semua jalur.
- Menyertakan `updated_at` pada baris kanonik: ditolak karena jam tembok berbeda pada
  tiap salinan sehingga hash tidak stabil.
- Menyamakan urutan hanya di sisi segel tanpa `COLLATE "C"` pada query muat: ditolak karena
  bergantung pada kolasi database dan dapat meleset lagi di lingkungan lain.
- Membiarkan urutan V3 dan membuat tes tidak bergantung urutan: ditolak karena
  ketidakkonsistenan segel dan muat tetap ada.

## Konsekuensi

- Checkpoint baru dapat memverifikasi resep dan nomor seri secara deterministik tanpa
  mengubah kontrak event atau preimage event.
- Checkpoint historis tetap terbaca; transisi hanya terjadi saat checkpoint V4 pertama
  disegel, dan sesudahnya penyegel versi lama ditolak untuk tenant itu.
- Ukuran penyimpanan checkpoint bertambah sebanding dengan jumlah resep, bahan, dan
  nomor seri per tenant (lihat `SPEC-12B1B-015`).
- Satu ketidakkonsistenan V3 yang sebelumnya tidak terlihat sekarang tertutup untuk baris
  master; urutan baris stok V3 belum diperiksa dengan cara yang sama (`SPEC-12B1B-016`).

## Bukti

- Hash murni V4 pada `crates/atago-core/src/checkpoint_12b1b.rs` dan verifikasi dua
  lapis pada `crates/atago-projector/src/checkpoint_v4.rs` (lima tes unit).
- Capture, store, dan penyegel pada `checkpoint_v4_capture.rs`, `checkpoint_v4_store.rs`,
  `checkpoint_v4_seal.rs`, dan penjaga pada `checkpoint_header.rs`.
- E2E `crates/atago-projector/tests/db_checkpoint_v4.rs`: enam tes lulus (simpan dan muat,
  `updated_at` tidak memengaruhi segel, checkpoint V3 historis terbaca `None` untuk V4,
  penyegel lama ditolak setelah V4, keadaan kosong dan isolasi antar tenant, tabel
  append-only). Tes ini merah dulu (kerangka menolak), lalu merah karena urutan master V3,
  lalu hijau setelah urutan diseragamkan.
- `cargo test -p atago-projector --lib` 40 lulus; seluruh E2E proyektor lulus;
  `scripts/test_db_roles.sh` lulus (termasuk migrasi 0036); `cargo test -p atago-sim`
  2 lulus; `scripts/gates.sh` 13/13; clippy workspace dengan `--features foundation-ed25519`
  tanpa peringatan.

## Batas Bukti

- E2E mengisi satu barang bernomor seri dengan dua nomor seri dan satu resep dengan dua
  bahan; belum ada uji beban atau kapasitas produksi.
- Belum terbukti bahwa potret tabel hidup sesuai dengan `last_server_seq` yang disegel bila
  proyektor tertinggal dari buku besar; ini berlaku juga untuk V3 (`SPEC-12B1B-014`).
- Jumlah baris V4 per tenant tidak dibatasi dan `load_v4_rows` memuat seluruh baris satu
  epoch ke memori (`SPEC-12B1B-015`).
- Query muat stok V3 masih mengurutkan `batch_code` tanpa `COLLATE "C"` (`SPEC-12B1B-016`).
- Errata untuk aturan E1–E3 (resep, produksi, nomor seri) belum ditulis; errata ini hanya
  mencakup checkpoint V4.
- Fungsi `insert_v1_checkpoint_rows` (59 baris) di `worker.rs` tetap menjadi utang lama.
