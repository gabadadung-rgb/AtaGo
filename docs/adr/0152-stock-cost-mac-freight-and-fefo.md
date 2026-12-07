# ADR-0152: Buku Modal HPP MAC per Cabang, Alokasi Ongkir, dan Pemotongan FEFO (`stock_cost_balances`, Fase 12B-1A Irisan D3)

- **Status:** Diterima
- **Tanggal:** 2026-12-07
- **Irisan:** Fase 12B-1A, Irisan D3 (`db/migrations/0032_fase12b1a_stock_cost_balances.sql`, `atago-projector`)

## Konteks

Irisan D2 (`ADR-0151`) memproyeksikan kuantitas fisik per cabang, batch, dan tanggal kedaluwarsa ke `atago.stock_balances`, tetapi belum menghitung nilai modal persediaan (*Moving Average Cost* / HPP MAC), belum membagi ongkos kirim (`freight_minor`) ke baris pembelian, dan belum memilih batch secara otomatis berdasarkan kedaluwarsa terdekat (*First-Expired, First-Out* / FEFO) saat pengeluaran stok tidak menyebut kode batch.

## Keputusan

1. **Tabel `atago.stock_cost_balances` (Migrasi `0032`):** Menyimpan buku modal milik toko per `(tenant_id, location_id, item_id)` dengan kolom `owned_qty NUMERIC(18,4)`, `total_cost_minor BIGINT CHECK (total_cost_minor >= 0)`, `avg_unit_cost_minor BIGINT CHECK (avg_unit_cost_minor >= 0)`, dan `needs_review BOOLEAN`.
2. **Aritmetika Bilangan Bulat Tanpa *Floating-Point*:** Seluruh perhitungan MAC, alokasi ongkir, dan konversi skala kuantitas (`10_000`) menggunakan aritmetika bulat `u128`/`i128` terukur (`checked_*`) di `crates/atago-projector/src/cost_mac.rs`.
3. **Alokasi Ongkos Kirim Proporsional (`SPEC-12B1A-026`):** Pada `stock_in`, `freight_minor` dibagi proporsional terhadap `line_cost_minor` tiap baris. Sisa pembulatan bilangan bulat ditambahkan ke baris dengan `line_cost_minor` terbesar (pemecah seri: indeks baris paling awal).
4. **Perlakuan Jenis Penerimaan terhadap HPP MAC:**
   - `initial_stock` dan `stock_in`: menambah `owned_qty` dan `total_cost_minor` (`line_cost_minor + alokasi_ongkir`), lalu memperbarui `avg_unit_cost_minor`.
   - `stock_in_bonus`: menambah `owned_qty` dengan modal `0` sehingga mengencerkan `avg_unit_cost_minor` pada total unit milik sendiri.
   - `consignment_stock_in`: dikecualikan sepenuhnya dari `stock_cost_balances` karena barang titip jual bukan aset milik toko (tidak mengubah `owned_qty`, `total_cost_minor`, maupun `avg_unit_cost_minor`).
5. **Pembersihan Receh Pembulatan (*Ghost-Dust Zeroing*):** Saat `owned_qty` tepat kembali menjadi `0`, `total_cost_minor` dinolkan menjadi `0` agar sisa receh pembulatan tidak tertinggal pada stok kosong, sementara `avg_unit_cost_minor` mempertahankan nilai rata-rata terakhir sebagai referensi.
6. **Pemulihan *Offline Oversell* Tanpa Gelembung HPP:** Jika pengeluaran mendahului penerimaan (`owned_qty < 0`), `total_cost_minor` tertahan di `0` dan `needs_review = true` dinyalakan. Saat barang masuk berikutnya tiba, pemulihan saldo minus tidak menggelembungkan `avg_unit_cost_minor` di atas harga beli wajar.
7. **Transfer Antarcabang (`stock_transfer`):** Unit keluar dari cabang asal dinilai memakai `avg_unit_cost_minor` cabang asal dan masuk ke buku modal cabang tujuan untuk dihitung ulang rata-rata bergeraknya. Transfer dari cabang yang stok miliknya belum tercatat atau minus menyalakan `needs_review = true`.
8. **Pemotongan FEFO Otomatis:** Ketika pengeluaran (`stock_transfer`, `stock_adjustment` `OUT`, atau `purchase_return`) dikirim dengan `batch_code = ''`, proyektor memotong baris `stock_balances` pada `(tenant_id, location_id, item_id)` secara berurutan menurut `expiry_date ASC` (termasuk tanggal yang sudah lewat kedaluwarsa lebih dulu, `'infinity'` paling akhir) lalu `batch_code ASC`. Jika `batch_code` eksplisit diisi, aturan pencocokan batch tunggal (`E-061`) tetap berlaku.
9. **Isolasi *Zero-HPP* Kasir & RLS:** `ENABLE` dan `FORCE ROW LEVEL SECURITY` (`tenant_isolation`). `atago_cashier_reader` tidak diberi hak akses apa pun (`42501` *permission denied*) agar harga modal tidak pernah terbaca di sesi kasir. `atago_owner_reader` dan `atago_auditor` hanya dapat melakukan `SELECT` pada tenant-nya sendiri; `atago_projector` hanya memiliki `SELECT, INSERT, UPDATE` tanpa `DELETE`.

## Alternatif yang Ditolak

- **Menyimpan HPP MAC per batch (`batch_code`) alih-alih per cabang (`location_id`):** Ditolak karena akuntansi ritel warung/sembako memakai rata-rata bergerak per cabang sementara pelacakan kedaluwarsa dan nomor batch tetap dijaga per baris di `stock_balances`.
- **Memasukkan barang konsinyasi ke dalam buku modal HPP:** Ditolak karena mencampur barang titip jual bermodal Rp0 akan merusak nilai aset persediaan dan mendistorsi HPP barang milik sendiri.
- **Menolak pengeluaran FEFO saat batch sudah kedaluwarsa:** Ditolak karena barang kedaluwarsa yang keluar untuk pemusnahan (`stock_adjustment` `OUT`) atau retur pemasok (`purchase_return`) justru harus memotong batch yang paling awal kedaluwarsa terlebih dahulu.

## Konsekuensi

- Buku fisik (`stock_balances`) dan buku modal (`stock_cost_balances`) kini diperbarui atomik dalam satu transaksi batch proyektor.
- Sesi kasir tetap terisolasi penuh dari data modal (`Zero-HPP Isolation`), sedangkan pemilik dan auditor dapat memeriksa HPP rata-rata serta penanda `needs_review` per cabang.

## Bukti

- Migrasi `db/migrations/0032_fase12b1a_stock_cost_balances.sql` dan blok uji peran/RLS D3 di `scripts/test_db_roles.sh`.
- Modul aritmetika `crates/atago-projector/src/cost_mac.rs` dan integrasi proyektor di `crates/atago-projector/src/stock_writer.rs`.
- 32 unit tes `atago-projector`, 3 skenario E2E PostgreSQL 18 di `crates/atago-projector/tests/db_stock_cost_fefo.rs` (total 32 tes E2E lewat `scripts/test_db_projector.sh`), dan 13/13 gerbang CI `scripts/gates.sh`.

## Batas Bukti

- **Penyambungan ke registri tipe (`SPEC-12B1A-029`) & checkpoint epoch:** Pendaftaran event D1–D3 ke `pos_type_registry()` pada jalur `admit()` serta pengikatan `stock_balances` dan `stock_cost_balances` ke `projection_epoch_checkpoints` dikerjakan pada irisan penutup D4.
- **Penjualan kasir (`pos_sale`) & pelacakan nomor seri (`serial_numbers`):** Pemotongan FEFO dan pencatatan COGS saat transaksi kasir merupakan cakupan `12B-2`–`12B-3`, sedangkan pelacakan nomor seri 1:1 merupakan cakupan `12B-1B`.
