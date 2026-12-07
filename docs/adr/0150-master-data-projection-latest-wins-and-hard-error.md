# ADR-0150: Proyeksi Data Master 12B-1A D1: Yang Terbaru Menang, Peringatan Barcode, dan Galat Keras

- **Status:** Diterima. Errata `E-040` s.d. `E-052`, `E-054`, dan `E-055` diratifikasi pemilik 2026-12-07. `E-053` menunggu penegasan cakupan (butir 10).
- **Tanggal:** 2026-12-07
- **Terkait:** `docs/rfc/12B-0-v5-errata.md` (`E-040` s.d. `E-055`), `docs/rfc/multi-industry-kernel-and-sembako-contract.md` bagian 10.3, `SPEC-12B1A-012`, `ADR-0120`, `ADR-0121`, `docs/SAD-v0.4.7.md` Bagian 7.5 dan 10

## 1. Konteks

Irisan D1 dari 12B-1A membawa empat jenis event data master ke database: `location_upsert`, `catalog_uom_upsert`, `price_book_upsert`, dan `promo_upsert`. Sebelum irisan ini, proyektor melewati keempat jenis itu tanpa mengubah data apa pun. Event dari kasir luring boleh tiba tidak berurutan dan boleh bertabrakan: dua perangkat dapat mengubah record yang sama, dan barcode yang sama dapat dipakai dua barang.

## 2. Keputusan

1. Satu record data master (kepala beserta seluruh anaknya) diperlakukan sebagai satu kesatuan "yang terbaru menang" (`E-046`). Urutan pembanding: `occurred_at_us`, lalu `actor_id`, lalu `event_id`, dengan dua ID terakhir dibandingkan sebagai 16 byte mentah. Pembanding ada di modul baru `master_lww.rs`. `is_newer_lww` yang lama tidak diubah.
2. Bila baris kepala belum ada, penulis selalu melakukan INSERT tanpa perbandingan. Pembanding hanya dipakai terhadap baris yang sudah ada, supaya event bernilai serba nol tidak dianggap sudah diterapkan.
3. Event yang menang menghapus anak lama dari yang terdalam (tier harga, lalu opsi satuan), menulis kepala dan anak baru, lalu menghitung ulang `duplicate_barcode_warning` untuk gabungan barcode lama dan baru. Semua dalam transaksi batch yang sama. Event yang kalah tidak mengubah data, tetapi tetap dicatat di `projected_events`.
4. Barcode yang sama pada dua barang berbeda lolos dan hanya menyalakan `duplicate_barcode_warning` (`E-048`). Barcode kosong tidak pernah ditandai.
5. Cabang kosong di event ("pusat" atau semua cabang) disimpan sebagai uuid nol (`E-049`, `E-054`). Tidak ada foreign key antar-tabel master, hanya induk ke anak (`E-054`).
6. Event data master yang payload-nya tidak lolos parser, berkebijakan jurnal selain `FORBIDDEN`, membawa baris jurnal, atau membawa `reversal_of` menghasilkan galat keras. Transaksi batch dibatalkan dan offset tidak maju, sama seperti jalur katalog (`E-055`). Tidak ada karantina pada irisan ini.
7. Semua SQL data master berada di berkas baru `master_writer.rs`. `worker.rs` hanya bertambah satu cabang `match`, satu penghitung `master_events_projected` pada laporan batch, dan `push_json_escaped` menjadi `pub(crate)`.
8. Daftar jenis event yang tidak boleh dibalik di `project_general_journal_event` tidak diubah. Event data master selalu berkebijakan `FORBIDDEN`, dan pemeriksaan kebijakan induk `REQUIRED` yang sudah ada menolak pembalikannya dengan `InvalidReversalTarget`.
9. Hak baca `atago_cashier_reader` pada tabel D1 tidak diberikan (`E-051`). Tampilan kasir dibuat di `12B-3`.
10. Angka berskala pada tabel D1 disimpan sebagai `bigint` (`E-053`). Kolom itu adalah konfigurasi (ambang tier, faktor konversi satuan, langkah jual), bukan saldo atau mutasi stok. SAD v0.4.7 dan CLAUDE.md Bagian 5 butir 1 menetapkan stok sebagai `NUMERIC(18,4)`, sehingga tabel saldo dan mutasi stok pada irisan berikutnya tetap memakai `NUMERIC(18,4)`. Pembacaan cakupan ini menunggu penegasan pemilik.

## 3. Alternatif yang Ditolak

- Indeks unik barcode per tenant ditolak karena event kasir luring yang sah dapat tertahan. Peringatan dipilih sebagai gantinya (`E-048`).
- Karantina untuk event data master yang rusak ditolak pada irisan ini karena merupakan mekanisme baru di luar cakupan D1. Karantina dapat dibuat lewat irisan dan errata tersendiri.
- Melewati event rusak secara diam-diam ditolak karena menyembunyikan data rusak atau bug.
- Foreign key antar-tabel master ditolak karena event dapat tiba tidak berurutan (`E-054`).
- Membandingkan record baru dengan watermark nol ditolak karena event ber-waktu nol dapat dianggap sudah diterapkan padahal barisnya belum ada.
- Menambah empat jenis data master ke daftar guard pembalikan ditolak karena tidak perlu: pemeriksaan kebijakan induk sudah menolaknya, dan tes pengunci ditulis sebagai gantinya.
- Memindah pembantu tes ke modul bersama ditolak karena mengubah berkas tes lama di luar cakupan irisan. Pembantu disalin ke `tests/db_master_data.rs`.

## 4. Konsekuensi

- Satu event data master yang rusak atau melanggar aturan `E-055` menghentikan proyeksi seluruh toko itu sampai penyebabnya ditangani. Ini sengaja dipilih agar data rusak terlihat, dan karantina menjadi pekerjaan irisan berikutnya.
- `master_events_projected` menghitung semua event data master yang diproses, termasuk yang kalah dan diabaikan.
- Hasil akhir tabel data master tidak bergantung pada urutan event tiba.
- `run_projection_batch` di `worker.rs` sudah panjang sebelum irisan ini. Irisan ini tidak merombaknya.

## 5. Bukti

- `tests/db_master_data.rs`: 12 tes database lulus. Cakupannya: pembuatan record beserta anak, idempotensi, penggantian oleh event lebih baru, event lebih lama tidak menimpa, urutan datang dibalik menghasilkan isi 8 tabel yang identik, pemutus seri waktu-aktor-event, `location_upsert`, barcode kembar menyala dan padam, payload rusak, event master ber-`reversal_of`, event master berjurnal `REQUIRED`, pembalikan jurnal umum atas event master, dan isolasi antar-toko.
- 25 tes pustaka `atago-projector` lulus, termasuk 3 tes unit baru di `master_writer.rs`.
- Uji mutasi: mematikan cabang data master di `worker.rs` membuat 8 tes gagal karena nilai tidak cocok. Mematikan pemeriksaan kebijakan jurnal membuat tes berjurnal gagal. Melonggarkan syarat kebijakan induk pada guard pembalikan membuat tes pembalikan gagal. Setelah tiap mutasi, `worker.rs` dipulihkan dan dibandingkan byte per byte.
- `scripts/test_db_roles.sh` lulus untuk migrasi `0030` (RLS, hak `DELETE` hanya pada tabel anak, kasir ditolak `42501`, 12 batasan data) dan `atago-sim` lulus, keduanya pada commit `be90b92`.
- `scripts/gates.sh` penuh lulus dengan 0 peringatan pada commit `28b70f9`.

## 6. Batas Bukti

- Tabel data master belum ikut checkpoint epoch (bagian D4). Determinisme dibuktikan dengan membandingkan isi tabel secara langsung, bukan lewat replay checkpoint.
- Keempat jenis event belum tersambung ke registri tipe (`SPEC-12B1A-029`). Penulis dibuktikan lewat baris buku besar yang disisipkan langsung dalam tes, belum lewat `admit()`.
- Cabang `reversal_of` pada `E-055` dikunci oleh tes perilaku, tetapi tidak terbukti lewat uji mutasi. Payload ber-`reversal_of` kemungkinan sudah ditolak parser dengan galat yang sama, sehingga mematikan cabang itu tidak mengubah hasil.
- Proyektor tidak membaca kolom `reversal_of` di tabel buku besar; sumber kebenarannya adalah `body.reversal_of` di payload, seperti jalur katalog.
- `scripts/test_db_roles.sh` dan `atago-sim` tidak dijalankan ulang setelah refaktor `upsert_catalog_parent`. Refaktor itu hanya mengubah bagian dalam `master_writer.rs`, dan gerbang penuh serta tes database dijalankan ulang sesudahnya.
- Stok lama yang belum punya cabang dipetakan pada irisan D2 (`E-050`).
- `E-053` menunggu penegasan cakupan dari pemilik (butir 10). Butir errata lainnya sudah diratifikasi.
