# ADR-0153: Checkpoint Epoch V3 untuk Proyeksi Fase 12B-1A

- **Status:** Diratifikasi pemilik 2026-12-07
- **Tanggal:** 2026-12-07
- **Irisan:** Fase 12B-1A D4 (`db/migrations/0033_fase12b1a_checkpoint_v3.sql`)
- **Terkait:** `ADR-0134`, `ADR-0150`, `ADR-0151`, `ADR-0152`, `SPEC-12B1A-029`

## Konteks

ADR-0152 menunda pengikatan data master D1, saldo stok D2, dan HPP MAC D3 ke
checkpoint epoch. Tipe event Fase 12B-1A juga belum dirakit bersama pada
`TypeRegistry` klien, server admisi, dan simulator. Tanpa cakupan checkpoint,
checkpoint V2 tidak mengikat data cabang, UoM/varian, price book/promo, batch stok,
atau saldo HPP MAC.

SAD v0.4.7 dan kontrak 12B-0 v5 belum mendefinisikan representasi byte/hash untuk
snapshot proyeksi V3. Format tersebut diratifikasi pemilik pada 2026-12-07 dan
dicatat sebagai errata E-073.

## Keputusan

1. Migrasi `0033` menambahkan `snapshot_hash_v3` nullable ke header checkpoint.
   Nilai `NULL` menandai checkpoint historis V1/V2; V3 baru menyimpan hash 32 byte.
2. Checkpoint V3 mengikat hash V2 serta seluruh baris dari delapan tabel master D1,
   `stock_balances`, dan `stock_cost_balances`. Baris master memakai kunci byte dan
   `canonical_row` deterministik. Komponen teks yang berdampingan pada kunci
   `catalog_uom_price_tiers` memakai panjang byte `u32` big-endian sebelum teks
   UTF-8 untuk mencegah dua kunci alami berbeda menghasilkan kunci byte yang sama.
   Saldo stok/HPP MAC mempertahankan kuantitas `NUMERIC(18,4)` sebagai teks
   berskala tetap empat digit.
3. Hash V3 adalah BLAKE3 atas preimage `ATAGO_EPOCH_CHECKPOINT_V3:` diikuti peta
   metadata dan seluruh baris dalam urutan deterministik CBOR yang dirinci pada
   errata E-073. Perubahan nilai, duplikasi kunci, atau nilai desimal nonkanonis
   ditolak atau menghasilkan hash berbeda.
4. Penyegelan mengambil proyeksi hidup dalam transaksi `REPEATABLE READ`, sehingga
   data master, stok, dan HPP MAC berasal dari satu snapshot PostgreSQL yang konsisten.
5. Pembacaan checkpoint lama boleh beralih ke checkpoint V2 hanya jika header
   terbaru belum memiliki hash V3. Hash V3 yang ada tetapi gagal diverifikasi
   merupakan galat integritas dan tidak boleh diperlakukan sebagai checkpoint lama.
6. Tabel anak V3 menerapkan `ENABLE` dan `FORCE ROW LEVEL SECURITY` dengan
   `tenant_isolation`, serta larangan `UPDATE`/`DELETE`. `atago_projector` hanya
   mendapat `SELECT, INSERT`; `atago_owner_reader` dan `atago_auditor` hanya
   `SELECT`; kasir dan `PUBLIC` tidak mendapat hak.
7. Seluruh 11 tipe event Fase 12B-1A didaftarkan melalui satu helper, digunakan
   bersama oleh `pos_type_registry()`, `atago-admit`, dan `atago-sim`. Kebijakan
   waktu, jurnal, dan step-up tetap berasal dari pendaftar tipe masing-masing.
   `admit()` dan preimage event tidak diubah.

## Alternatif yang Ditolak

- Mengubah hash V1/V2 atau menulis ulang checkpoint historis: ditolak karena
  checkpoint append-only dan checksum yang telah diterbitkan harus tetap stabil.
- Menganggap kegagalan verifikasi V3 sebagai versi lama: ditolak karena akan
  menyamarkan kerusakan data sebagai jalur kompatibilitas.
- Mengambil tabel V3 melalui beberapa snapshot `READ COMMITTED`: ditolak karena
  commit proyektor yang terjadi di antara query dapat menghasilkan gabungan state
  dari waktu yang berbeda.
- Mendaftarkan tipe baru sebelum migrasi, proyektor, dan checkpoint tersedia:
  ditolak karena event dapat diterima tanpa efek proyeksi yang konsisten.

## Konsekuensi

- Checkpoint baru membawa state lengkap D1-D3 dan dapat diverifikasi secara
  deterministik tanpa mengubah kontrak event.
- Migrasi historis tetap kompatibel melalui kolom V3 nullable; transisi hanya
  berlangsung saat checkpoint V3 berikutnya disegel.
- Ukuran penyimpanan checkpoint bertambah sebanding dengan jumlah baris master,
  batch, dan saldo HPP MAC pada tenant.
- Format hash V3 diratifikasi pemilik dan dicatat pada errata E-073; keputusan ini
  tidak mengubah kontrak event atau preimage event.

## Bukti

- `db/migrations/0033_fase12b1a_checkpoint_v3.sql` dan pengujian role/RLS D4 pada
  `scripts/test_db_roles.sh`.
- Hash murni V3 pada `crates/atago-core/src/checkpoint_12b1a.rs`.
- Capture/store dan verifikasi checkpoint pada `crates/atago-projector/src/`.
- E2E transisi checkpoint V2 ke V3 serta deteksi perubahan isi pada
  `crates/atago-projector/tests/db_stock_cost_fefo.rs`.
- Uji kunci komposit `catalog_uom_price_tier_key_preserves_text_component_boundaries`,
  clippy ketat `atago-projector`, `scripts/test_db_projector.sh`, dan
  `sudo -A ./scripts/test_db_roles.sh` lulus.
- `cargo test -p atago-core --features foundation-ed25519` lulus. `scripts/gates.sh`
  lulus 13/13; uji lokal yang membuat bare repository memakai konfigurasi
  `safe.bareRepository=all` hanya untuk proses gerbang karena lingkungan sesi
  menetapkan `explicit`.

## Batas Bukti

- Snapshot besar belum diuji dengan beban produksi atau batas kapasitas operasional.
- Uji E2E menguji saldo stok/HPP MAC, tetapi belum mengisi seluruh delapan tabel
  master dalam satu snapshot.
- Pelacakan nomor seri 1:1 tetap berada pada 12B-1B.
