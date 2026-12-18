# RFC Vertikal: Preset `IndustryPreset::SembakoGrosir` — *Master Blueprint* 15 Pilar Sistem Operasi Grosir Sembako

- **Status:** Disetujui (Kontrak Pra-Implementasi — `ADR-0175`)
- **Tanggal:** 2026-12-18
- **Fondasi Platform:** `docs/rfc/12B-5-platform-preset-and-pilot-foundation.md` (`ADR-0174`)
- **Acuan Terkait:** `docs/rfc/multi-industry-kernel-and-sembako-contract.md`, `ADR-0163`, `ADR-0169`, `ADR-0170`, `ADR-0171`, `ADR-0172`, `ADR-0173`

---

## 1. Tujuan & Pemisahan Keras Wajah Kasir vs Wajah Owner

Dokumen ini mengunci kontrak domain vertikal pertama AtaGO: **`IndustryPreset::SembakoGrosir`**, dirancang khusus untuk operasional toko grosir sembako (volume tinggi, margin tipis 2–4%, satuan bertingkat, pelanggan warung kecil kulakan rutin) tanpa menambah satu pun beban ke layar kasir dan tanpa menyentuh `atago_core::admit()`.

| Sisi Aplikasi | Pilar & Titik Sentuh Operasional | Invarian Pengalaman & Keamanan |
| :--- | :--- | :--- |
| **Wajah Kasir** (`Session<Cashier>`, Zero-HPP Mutlak) | Hanya **3 titik sentuh operasional** tambahan di atas inti `3I` & `12B-4` (Jualan, Pembayaran Lengkap, Keranjang Parkir, Shift/Laci):<br>1. **Dual-Mode Satuan** (`dus`/`slop`/`pcs` otomatis potong stok dasar).<br>2. **Cetak *Picking Slip* Tanpa Harga** + `[SALINAN #N]` + QR Struk Offline otomatis keluar bersama struk.<br>3. **Tombol darurat *Quick SKU*** berpagar & **4 tombol cepat `cash_payout` laci**. | Jual tunai normal tetap **maksimal 2 ketuk**; fitur khusus (tempo/bon, retur, wadah tukar, kas kecil) di balik *progressive disclosure*; **PPOB tersembunyi bawaan (Opsi B)** sampai diaktifkan Owner; **0 grafik, 0 laporan, 0 HPP/modal, 0 menu kulakan**. |
| **Wajah Owner / Backoffice** (`Session<Owner>`) | **12 pilar manajemen bisnis, margin, kas, & forensik:** *BootstrapAndStockIn*, *Merge Quick SKU*, *Live Margin Gravity* + *Dual-Basis Commodity Shield* + *Batch Reprice*, *Supplier Price-Creep & Missing-Bonus Guard*, Antrean Cek Mutasi Transfer/QRIS Statis, *Rolling 30-Detik Audit*, serta Gelombang 2 (`12B-6`): *Morning Action Brief*, *Shrinkage & Anti-Collusion Radar*, *Profit-to-Cash Bridge*, *Mix-and-Match Tier*, *Cryptographic Running Tab*, *Bad-Stock Quarantine & Escrow*, dan *Capital-Velocity / Float Engine*. | Seluruh kecerdasan berjalan di belakang layar dalam integer murni dan naik sebagai kartu keputusan 1-ketuk di sisi Owner; **0 byte HPP** pernah dikirim ke perangkat kasir maupun gudang. |

---

## 2. Gelombang 1 — Kontrak Implementasi `12B-5` (`S1`–`S5`)

### `S1` — Profil Bawaan `IndustryPreset::SembakoGrosir` & 4 Tombol Cepat `cash_payout`

1. **`EnabledCapabilities` bawaan:**
   - `uom_packaging = true`
   - `fractional_scale_qty = true`
   - `wholesale_price_tiers = true`
   - `split_and_credit_payments = true`
   - `returnable_containers = true`
   - `fulfillment_picking_slip = true`
   - `quick_sku_enabled = true`
   - `ppob_enabled = false` (**Opsi B**: otomatis aktif begitu Owner menyalakan & mengonfigurasi akun PPOB non-kustodialnya).
2. **Kebijakan Pajak, Pembulatan, & Prior AI:**
   - Pajak (PPN/PB1) mati secara bawaan (dapat diaktifkan untuk toko PKP).
   - Pembulatan tunai bawaan mendukung langkah kelipatan `Rp 100` atau `Rp 500` (integer minor).
   - Prior `atago-neuro-core`: `BusinessCluster::Sembako` + `BusinessCluster::ReturnableContainer`.
3. **Daftar Satuan (UoM) Siap Pakai:**
   - Ecer & ikatan (`WholeUnitOnly`, *auto-unpack*): `pcs`, `bks`, `btl`, `sct`, `rcg`, `pak`, `slop`, `lsn`.
   - Grosir (`WholeUnitOnly`, *auto-unpack*): `dus`, `krt`, `bal`, `krg`, `peti`, `krat`.
   - Curah / timbang (`FractionalScaled`, `QTY_SCALE = 10_000`): `kg`, `ons`, `gr`, `ltr`.
4. **Preset Kategori Cepat `cash_payout` Laci (Kunci Pengoperasian Harian):**
   - **`Kuli Bongkar`**
   - **`Plastik/Rafia`**
   - **`Uang Jalan Sopir`**
   - **`Tukar Receh`**

### `S2` — *Live Margin Gravity* + *Dual-Basis Commodity Shield* (Pilar #2 & #11, Eksklusif Owner)

1. **Metadata Kebijakan Margin Owner-Only:**
   - Disimpan khusus di ruang penyimpanan Owner (`OwnerMemoryStore` / tabel Owner): `min_margin_bps: u16`, `rounding_step_minor: i64` (`100` atau `500`), `volatile_commodity: bool`, dan `allow_loss_leader: bool`.
2. **Perhitungan Lantai Biaya Integer Murni (`0` *float*):**
   - Barang reguler (`volatile_commodity = false`): `cost_floor_minor = mac_cost_minor`.
   - Komoditas fluktuatif (`volatile_commodity = true`, mis. minyak goreng, beras, gula, telur):
     `cost_floor_minor = max(mac_cost_minor, last_supplier_cost_minor)`
     untuk melindungi daya beli kulakan ulang saat harga pasar melonjak, sementara `atago-core` tetap memakai MAC murni untuk pembukuan Laba Rugi. Ketika harga kulakan turun di bawah MAC, sistem menampilkan peringatan *clearance exposure* tanpa memaksa jual rugi.
3. **Paket *Batch Reprice* 1-Ketuk & Pagar Anti-*Alert Fatigue*:**
   - Saat `stock_in` menaikkan `cost_floor_minor` sehingga harga jual menembus `min_margin_bps`, sistem menyusun paket *Batch Reprice* (`modal lama -> modal baru -> saran harga terbulatkan`).
   - **Pagar 1:** SKU dengan `allow_loss_leader = true` tidak memicu alarm paksa.
   - **Pagar 2:** Nota bertanda **`kulakan_darurat = true`** (beli talangan di agen sebelah) dikecualikan dari pemicu *reprice* toko; tiap baris di paket juga menyediakan **1-ketuk Abaikan/Tunda**.
   - **Pagar 3:** Opsi pemisahan **harga umum/grosir** vs **harga kontrak warung langganan** agar pelanggan tetap tidak mengalami kenaikan mendadak tanpa pemberitahuan.
   - **Zero-HPP di Jaringan:** Setelah Owner menyetujui, hanya pembaruan harga jual (`price_book_upsert` / harga jual katalog) yang disebarkan via LAN P2P ke perangkat kasir.

### `S3` — *Supplier Price-Creep* & *Missing-Bonus Guard* (Pilar #7, Eksklusif Owner)

1. **Normalisasi Satuan Dasar (Anti-Perangkap Beda Kemasan):**
   - Sebelum Owner menyetujui `stock_in`, setiap baris dinormalisasi ke **`cost_per_base_unit`** menggunakan aritmetika `u128` *half-up* $\rightarrow$ `i64` sehingga perbandingan antara `dus 40 bks` vs `bal 20 bks` tetap eksak.
2. **Deteksi Kenaikan Harga & Bonus Hilang:**
   - Membandingkan `cost_per_base_unit` terhadap (a) nota terakhir distributor tersebut dan (b) harga termurah 30 hari terakhir lintas seluruh distributor, lalu menampilkan selisih eksak integer (`+Rp.../unit`, `+... bps`).
   - Memeriksa riwayat `stock_in_bonus` rutin distributor terkait dan menandai jika bonus biasa tidak tercantum, disertai tombol **1-ketuk "Promo Selesai / Abaikan"** agar promo musiman tidak memicu alarm permanen.
3. **Bukti Nota Tak Terbantahkan (Nol Ubah `admit()`):**
   - Hash `BLAKE3` foto/artefak nota kulakan diikat ke `event_id` milik `stock_in` di `OwnerMemoryStore` sebagai bukti fisik saat penagihan utang (AP) 14 hari kemudian.

### `S4` — *Zone-Split Picking Slip* & *Total-Koli Checksum* (Pilar #4 & #12)

1. **Bebas Harga & Bebas HPP Secara Tipe Data:**
   - `PickingSlipView` (dan cermin FFI/ESC-POS 32-kolomnya) **secara tipe data tidak memiliki field harga jual, subtotal uang, maupun HPP**, sehingga kuli gudang/sopir tidak pernah melihat harga kontrak pelanggan maupun modal toko.
2. **Pemecahan Zona Otomatis & Checksum Fisik:**
   - Metadata SKU opsional: `fulfillment_zone` (`HeavyWarehouse` default vs `HighValueCounter` untuk rokok/susu/barang kecil bernilai tinggi), `koli_label`, dan `gross_weight_grams: Option<u32>`.
   - Satu transaksi yang memuat kedua zona otomatis melahirkan 2 *Picking Slip* terpisah per zona.
   - Setiap tiket mencetak baris checksum raksasa **`TOTAL KOLI: <N> (<rincian satuan>)`** (dan estimasi berat total hanya ditampilkan jika data berat tersedia, tidak memaksa input berat di Hari ke-1).
3. **Ergonomi Gudang:**
   - Mendukung **jalur kertas dulu** (cetak *Picking Slip* + stempel `[SALINAN #N]`) untuk gudang yang belum memakai HP.
   - Pada layar gudang: aksi default **1-ketuk Serahkan Semua**, plus opsi **Ambil Sebagian / Titip Sisa** yang tunduk pada invarian pengurangan stok 100% saat `sale` *commit* dan aturan *append-only* `fulfillment_handover_events` + *per-device G-Counter* `[SALINAN #N]` (`ADR-0174` `P3`).

### `S5` — *Zero-Downtime Rolling Audit* 30-Detik & *Dual-Mode* Satuan (Pilar #3)

1. **Generator Antrean Mikro *"5 Barang Cek Cepat Hari Ini"*:**
   - Dibangkitkan secara deterministik setiap hari (maksimal 5 item/hari) dari prioritas:
     1. SKU pasca-*oversell* (`oversell_flag = true`).
     2. SKU yang stoknya menyentuh titik rendah `0..=3` satuan utama (*low-water mark*).
     3. **Aturan Cadangan:** SKU bernilai stok tertinggi yang belum pernah diaudit **`> 30 hari`** agar barang laris yang selalu cepat di-*restock* tidak pernah lolos dari audit.
   - Hasil hitung selisih masuk lewat `stock_adjustment` dengan pagar *step-up* eksisting.
2. ***Dual-Mode* Satuan:**
   - Kemasan pabrikan tanpa susut (`dus` $\leftrightarrow$ `pcs`, `slop` $\leftrightarrow$ `bks`) memakai `auto_unpack_from_parent = true` (otomatis potong satuan dasar tanpa langkah manual kasir).
   - Barang curah / *repack* bersusut (karung beras $\rightarrow$ plastik `1 kg`, peti telur) memakai `stock_assembly` eksisting dengan pencatatan susut (*waste*).

---

## 3. Garis Batas Tegas Gelombang 2 (`12B-6`) & Gelombang 3 (`12B-7` / Fase 14) (`S6`)

Seluruh pilar berikut **dikunci keluar dari cakupan kode `12B-5`** agar pilot Hari ke-1 tetap ramping, dan dijadwalkan secara eksplisit pada gelombang berikutnya:

### Gelombang 2 — `12B-6` (Kecerdasan Finansial, Forensik, & Karantina BS — Pasca-Pilot Awal)

1. **#5 *Deterministic Morning Action Brief*:** 4 kartu keputusan pagi integer-murni di sisi Owner (Jaga Margin, *Cash Runway* 7 hari + Radar Bon melambat, *Velocity Reorder* 14 hari per distributor, Kesehatan Gudang). **Pagar *cold-start*:** memisahkan tegas fakta Hari ke-1 (Margin, Kas vs AP jatuh tempo, *Oversell*/FEFO/Opname) dari prediksi pola (`>= 14 hari` transaksi untuk *Velocity Reorder*, `>= 3 siklus` bayar untuk Radar Bon — sebelum cukup tampilkan jujur `"sedang mempelajari pola (hari X/14)"`).
2. **#6 *Deterministic Shrinkage & Anti-Collusion Radar*:** Bendera forensik *void*/retur tunai `> 5 menit` tanpa memindai QR struk asli (`P3`), deteksi *threshold-hugging* & rasio *void* dengan syarat sampel shift minimum + perbandingan terhadap *self-baseline* kasir (adil untuk toko 1–2 kasir), bahasa netral forensik, dan metrik laci kas hanya aktif jika laci RJ11 terpasang.
3. **#8 *Profit-to-Cash Bridge* (*Working Capital Physics*):** Jembatan 6 baris di sisi Owner (`Laba Bersih ± Stok ± Bon Warung ± Utang Distributor ± Prive/Modal ± Pos Modal Kerja Lainnya [Uang Muka, Titipan Wadah, QRIS/EDC Clearing] = Perubahan Kas & Bank`) yang cocok **100% hingga Rp 1**.
4. **#9 *Mix-and-Match Wholesale Tier Solver*:** *Family Tier Group* lintas varian dengan syarat **kelas harga sama** (atau potongan nominal/`bps` per dus) serta urutan prioritas deterministik terhadap Harga Kontrak Pelanggan; keluaran tetap baris `sale` v2 standar.
5. **#10 *Cryptographic Running Tab* Warung Langganan:** Kartu Mutasi Mini Berantai Hash per nota tempo/cicilan; sinkron LAN P2P dulu sebelum cetak, atau cetak penanda jujur **`[Estimasi Lokal — Menunggu Sinkron]`** jika terisolasi total; Skor Kelayakan Kredit Internal (`>= 3 siklus`) murni rekomendasi advisori untuk Owner.
6. **#13 *Bad-Stock Quarantine & Tukar-Guling Escrow*:**
   - **Batas Akuntansi Wajib:** Barang BS dipindah keluar dari stok jual aktif ke **lokasi/bin karantina non-jual** sehingga **mustahil muncul atau terjual di kasir**.
   - Memisahkan tegas antara **BS Bisa Diklaim ke Distributor** (*Escrow* + Slip Klaim ber-hash + intersepsi peringatan merah otomatis saat Owner membuka `ap_settlement` atau nota baru distributor tersebut) vs **Rusak Tanggungan Toko** (langsung `stock_adjustment` beban susut).
7. **#14 *Capital-Velocity & Distributor-Float Engine*:** Kuadran GMROI integer-murni (*Mesin Uang*, *Sapi Perah*, *Uang Beku `> 45 hari`*, *Distributor Pendana / Positive Float*) dengan syarat sampel minimum **`>= 30 hari` data transaksi**.

### Gelombang 3 — `12B-7` / Fase 14 (Ekosistem B2B Grosir $\leftrightarrow$ Warung Kecil & Kios)

1. **#15 *Offline B2B Cryptographic Receipt Protocol*:** Payload terkompresi bertanda tangan Ed25519 (100% Zero-HPP) pada struk/lampiran belanja warung kecil untuk `stock_in` 0,2 detik tanpa OCR dan pesan ulang ke `ParkedCart` + *Zone-Split Picking Slip*. **Pagar fisik thermal 58mm:** 1 QR cetak hanya untuk nota pendek (`<= 10–12` baris); nota grosir panjang (30–50 baris) menggunakan payload teks/berkas terkompresi via WhatsApp atau multi-QR berurutan.
2. **Kios Layar Besar (ala McD) & Layar Gudang / Konveyor:** Menunggangi #1, #4/#12, dan #15 di atas LAN P2P lokal tanpa mengubah mesin transaksi inti.
