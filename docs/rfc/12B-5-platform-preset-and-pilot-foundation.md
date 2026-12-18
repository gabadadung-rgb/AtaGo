# RFC 12B-5 (Lapis Platform): Fondasi Preset Industri Generik, *Onboarding* Tanpa Gesekan, *Closed-Loop Fulfillment*, *Sandbox* Latihan, & *90-Second Phone Rescue*

- **Status:** Disetujui (Kontrak Pra-Implementasi — `ADR-0174`)
- **Tanggal:** 2026-12-18
- **Acuan Inti:** `docs/SAD-v0.5.0.md`, `docs/rfc/multi-industry-kernel-and-sembako-contract.md`, `docs/rfc/12B-4-digital-payment-and-owner-reports-contract.md`, `docs/rfc/atago-neuro-v1.md`, `docs/rfc/exoskeleton-extreme-and-frontier-v1.md` (`ADR-0171`), `ADR-0163`, `ADR-0164`, `ADR-0169`, `ADR-0170`, `ADR-0172`, `ADR-0173`
- **Kontrak Vertikal Pertama:** `docs/rfc/12B-5-preset-sembako-grosir-contract.md` (`ADR-0175`)

---

## 1. Tujuan & Zona Beku (*Frozen Zones*)

RFC ini mengunci lapisan **platform lintas-industri** untuk Fase `12B-5` agar setiap vertikal usaha (`SembakoGrosir`, kelak `F&B`, `TokoBangunan`, `Apotek`, `KonterPPOB`, dll.) cukup menancap sebagai modul deklaratif tanpa menduplikasi mesin *onboarding*, *fulfillment*, *sandbox*, atau pemulihan perangkat.

### Invarian Besi (Wajib di Seluruh Sub-Irisan `12B-5α`–`12B-5δ`)

1. **Nol perubahan pada inti akuntansi:** `SAD §4.1`–`§4.10`, `atago_core::admit()`, format wire CBOR buku besar eksisting, dan Golden Vectors `001–005` tetap beku 100%.
2. **Nol *float*, nol cloud wajib:** Seluruh kalkulasi uang (`i64` minor), kuantitas (`QTY_SCALE = 10_000`), bobot/margin (`bps`), dan verifikasi kriptografis menggunakan aritmetika integer murni serta bekerja penuh *offline* + LAN P2P.
3. **Isolasi Zero-HPP Mutlak (`ADR-0163`, `R2`):** Data modal (`MAC`, harga beli terakhir, `min_margin_bps`, verifikasi mutasi Owner) tidak boleh masuk ke `Session<Cashier>`, `AppViewState` kasir, `atago-ffi` kasir, *Picking Slip*, maupun QR struk.
4. **Layar Kasir Suci (`SAD §6.2` #5, `ADR-0169`):** Jalur jual tunai reguler tetap maksimal **2 aksi** (*pindai/pilih barang* $\rightarrow$ *bayar*); seluruh alur khusus tetap di balik *progressive disclosure*.
5. **Kepatuhan Mutu Rust:** `#![forbid(unsafe_code)]`, nol `#[allow(` di `src/`, berkas baru `< 500` baris, fungsi `<= 40` baris, nol dependensi eksternal baru tanpa justifikasi eksplisit.

---

## 2. Keputusan Normatif Platform (`P1`–`P7`)

### `P1` — Skema Generik `IndustryPreset` & Aturan Opsi B untuk PPOB

1. **Kontrak `IndustryPresetSpec` (*read-only*):**
   - Mendefinisikan `IndustryPresetId` (`SembakoGrosir`, plus *slot* ekstensi non-monolitik bagi vertikal mendatang).
   - Membawa nilai bawaan: `EnabledCapabilities`, daftar `BusinessCluster` prior untuk `atago-neuro-core`, kebijakan pembulatan tunai & pajak bawaan, template UoM *dual-mode*, preset kategori cepat `cash_payout` laci, serta ambang bawaan verifikasi mutasi transfer/QRIS statis.
2. **Perluasan Aditif `EnabledCapabilities`:**
   - Mempertahankan 5 bendera eksisting (`uom_packaging`, `fractional_scale_qty`, `wholesale_price_tiers`, `split_and_credit_payments`, `returnable_containers`).
   - Menambahkan secara aditif (cermin 1:1 di `atago-ffi` via modul baru):
     - `ppob_enabled: bool`
     - `fulfillment_picking_slip: bool`
     - `quick_sku_enabled: bool`
3. **Aturan Profesional Opsi B (Nol Tombol Mati di Wajah Kasir):**
   - Pada preset non-PPOB (termasuk `SembakoGrosir`), `ppob_enabled` bernilai bawaan **`false`**.
   - Tab/menu PPOB **disembunyikan penuh** di Wajah Kasir sampai Owner mengaktifkan sakelar PPOB dan menyambungkan profil akun non-kustodial miliknya di Wajah Owner (atau saat *onboarding* Owner).
4. **Nilai Bawaan, Bukan Penjara:**
   - Setiap bendera kapabilitas tetap dapat dihidupkan/dimatikan oleh `Session<Owner>` tanpa mengganti `IndustryPresetId`.

### `P2` — *Zero-Friction Onboarding*, *Quick/Provisional SKU*, & Penutupan `SPEC-12B1B-006`

1. **Migrasi Saldo Awal Bertahap (*Sell First, Reconcile Later*):**
   - Menyambungkan `DraftApplyOutcome::OwnerBootstrapHandoff` (`DraftTicket::BootstrapAndStockIn`, `13B`) ke alur *onboarding* bertahap Owner: saldo kas awal, `initial_stock` (termasuk *batch/expiry* opsional), saldo awal piutang/utang, dan pembentukan katalog dari foto nota/kemasan.
   - Mendukung pementasan draf pesanan teks/foto WhatsApp pelanggan melalui `atago-neuro` langsung ke `parked_carts` (tanpa menulis buku besar sebelum *checkout* manusia).
2. **Kontrak *Quick / Provisional SKU* Berpagar:**
   - Sebelum membuat *Quick SKU*, jalur kasir wajib menjalankan pencocokan instan via `atago-neuro` lokal untuk menampilkan saran duplikat yang sudah ada di katalog.
   - Dibatasi kuota harian **per aktor per `utc_day_bucket`** (reset `00:00 UTC` / `07:00 WIB`, dengan pagar anti-rollback `MAX(utc_day_bucket)`, default `<= 20`/hari) agar katalog tidak kotor tanpa membuka celah manipulasi zona waktu OS.
   - Sertifikat kapabilitas perangkat kasir wajib menyertakan `catalog_item_upsert` agar penerbitan *Quick SKU* sah di `admit()` tanpa menambah cabang khusus (`E-270`).
   - Secara buku besar, kasir tetap menerbitkan `ItemId` sah secara lokal disertai baris lokal `provisional_skus` (`PENDING_MERGE`) sehingga `atago_core::admit()` tetap utuh.
   - Seluruh *Quick SKU* otomatis masuk **Antrean Tinjauan Owner (`OwnerReviewInbox`)**. Tindakan *merge* 1-ketuk Owner bersifat ***append-only***: buku besar lama tidak pernah dimutasi; sistem menonaktifkan SKU sementara, mendaftarkan alias ke kedua *store* `atago-neuro` (Owner & Kasir), dan menandai `stock_review_needed = true` bila saldo fisik non-nol agar Owner menerbitkan `stock_adjustment` eksplisit.
3. **Penutupan `SPEC-12B1B-006` (`OwnerReviewInbox`):**
   - `OwnerReviewInbox` menyatukan 3 antrean tinjauan Owner dalam satu kontrak baca terstruktur: (a) *Quick/Provisional SKU* menunggu *merge*, (b) item dengan `oversell_flag` belum direkonsiliasi, dan (c) anomali nomor seri `needs_review` (`SPEC-12B1B-006`).

### `P3` — *Closed-Loop Fulfillment*, *Append-Only Handover* LAN P2P, `[SALINAN #N]`, & QR Struk Offline

1. **Pemisahan Status Operasional dari Buku Besar Akuntansi:**
   - Menambahkan tabel SQLCipher lokal `fulfillment_tickets` dan tabel *append-only* `fulfillment_handover_events` di `atago-vault-sql` (terikat ke `sale_id` atau `parked_cart_id`) beserta kanal replikasi ringan di LAN P2P. Tidak ada perubahan skema event akuntansi `admit()`.
2. **Siklus Status, Serah Terima *Append-Only*, & Per-Device G-Counter Lintas LAN P2P (Kunci Normatif):**
   - Urutan tahap gerbang:
     `AwaitingPaymentCheck (0) < PendingPickup (1) < PartiallyCollected (2) < HandedOver (3)`
   - **Larangan `max()` untuk kuantitas serah terima parsial:** setiap pengambilan barang (baik 1-ketuk *Serahkan Semua* maupun *Titip Sisa*) direkam sebagai baris *append-only* di `fulfillment_handover_events` berkunci `(ticket_id, handover_id)` berisi `(line_item_id, qty_delta_scaled, actor_id, device_id, occurred_at_us, sig_ed25519)`. Total terambil dihitung sebagai **`SUM(qty_delta_scaled)`** (*G-Set* / `PN-Counter`), sehingga pengambilan parsial paralel di dua perangkat gudang sebelum sinkron LAN (mis. `40 + 40` dari `100` sak) terakumulasi menjadi `80`, bukan `max(40, 40) = 40`. Apabila akibat *offline race* total melampaui `sold_qty_scaled`, sistem **tidak** memotong diam-diam dengan `min()`, melainkan menyalakan bendera **`over_collected = true`** dan memasukkannya ke `OwnerReviewInbox`.
   - Transisi `AwaitingPaymentCheck -> PendingPickup` hanya boleh diterima bila membawa bukti tanda tangan Owner sesuai `P4`; sesudahnya status diturunkan deterministik dari jumlah serah terima (`0` $\rightarrow$ `PendingPickup`, `0 < sum < sold` $\rightarrow$ `PartiallyCollected`, `sum >= sold` $\rightarrow$ `HandedOver`).
   - **Per-Device G-Counter `[SALINAN #N]`:** penghitung cetak ulang disimpan sebagai peta `print_copy_counts: BTreeMap<DeviceId, u32>`. Saat *merge* LAN, tiap entri mengambil `max(local[dev], peer[dev])` dan nomor salinan aktif adalah **`SUM(print_copy_counts.values())`**, sehingga cetak ulang serentak di dua perangkat tetap terakumulasi.
3. **Invarian Akuntansi *Ambil Sebagian / Titip Sisa*:**
   - Begitu `sale` / `sale_authorized` di-*commit*, stok dagang langsung berkurang penuh sesuai kuantitas terjual.
   - Sisa barang yang belum diambil (`sold_qty_scaled - SUM(qty_delta_scaled)`) hanya dilacak di `fulfillment_tickets` + `fulfillment_handover_events`, sehingga tidak pernah kembali ke stok tersedia dan tidak terjual dua kali ke pembeli lain.
4. **Stempel Wajib `[SALINAN #N]`:**
   - Cetakan pertama (total `print_copy_counts == 1`) adalah cetakan asli. Setiap cetak ulang struk maupun *Picking Slip* wajib menaikkan penghitung perangkat lokal secara persisten terlebih dahulu dan mencetak penanda **`[SALINAN #N]`** (untuk total `>= 2`) yang tidak dapat disembunyikan oleh UI.
5. **QR Struk Kriptografis Offline (Zero-HPP, selaras `ADR-0171` `F4`):**
   - Setiap struk penjualan memuat muatan QR ringkas dan deterministik `(sale_id, total_minor, hash_8byte)` dengan preimage normatif:
     `hash_8byte = BLAKE3("ATAGO_RECEIPT_QR_V1:" || tenant_id(16) || sale_id(16) || total_minor_i64_be(8) || sig_ed25519(64))[0..8]`
     tanpa memerlukan internet dan tanpa memuat HPP. Di `12B-5`, QR ini berfungsi sebagai *commitment* anti-*ghost-void* yang diverifikasi terhadap buku besar/perangkat toko; verifikasi mandiri oleh pihak ketiga eksternal (membawa tanda tangan penuh) adalah perluasan `F4`.

### `P4` — Antrean Cek Mutasi Transfer Manual / QRIS Statis (Eksklusif `Session<Owner>`)

1. **Penahanan Otomatis Tiket Ambil:**
   - Penjualan dengan kaki pembayaran `TransferManual` atau `StaticQris` (di atas ambang nominal yang dikonfigurasi preset/Owner; default `> 0` untuk barang bernilai tinggi atau sesuai ambang preset) membuat `fulfillment_tickets` pada status awal **`AwaitingPaymentCheck`** dan menempatkan item antrean ke **`OwnerPaymentVerificationInbox`**.
2. **Batas Otorisasi Keras & Bukti Kriptografis LAN P2P (Kunci Normatif):**
   - Transisi status **`AwaitingPaymentCheck` $\rightarrow$ `PendingPickup`** bersifat **eksklusif `Session<Owner>`**.
   - Setiap percobaan melakukan transisi ini melalui `Session<Cashier>` (maupun melalui rute FFI/IPC kasir) **wajib ditolak *fail-closed*** dengan galat otorisasi eksplisit.
   - **Penguncian Replikasi LAN P2P:** pesan pelepasan `PendingPickup` di LAN wajib menyertakan tanda tangan Ed25519 Owner (atau delegasi Owner sah) atas preimage `ATAGO_FULFILLMENT_RELEASE_V1: || tenant_id(16) || ticket_id(16) || sale_id(16) || approved_at_us_be(8) || owner_actor_id(16)`. Perangkat penerima LAN wajib memverifikasi tanda tangan dan status kunci `ACTIVE`/`GRACE` terhadap `StoreRosterSnapshot` (*fail-closed*) sebelum menerapkan *merge*.
   - Jalur penjualan tunai reguler tidak pernah melewati `AwaitingPaymentCheck` sehingga kecepatan 2-ketuk kasir tidak terpengaruh.

### `P5` — *Sandbox Training Mode* (Mode Latihan Kasir Terisolasi)

1. **Isolasi Fisik & Kriptografis:**
   - Mode latihan membuka berkas SQLCipher sementara di **direktori sandbox terpisah** (bukan direktori vault produksi dan bukan direktori `neuro_*.db`), diisi salinan katalog aktif yang 100% Zero-HPP.
   - Jalur penulisan ke `sync_outbox` produksi, siaran/sinkronisasi LAN P2P produksi, mutasi buku besar produksi, **panggilan gateway pembayaran digital / ECR EDC / biller PPOB eksternal**, serta **sinyal buka laci kas RJ11 nyata** diblokir secara *fail-closed* di level tipe/runtime.
   - Seluruh struk dan *Picking Slip* yang dicetak dari mode sandbox wajib memuat *watermark* **`[LATIHAN — BUKAN STRUK RESMI]`** di bagian *header* dan *footer*.
2. **Pembersihan Otomatis Tiga Jalur (*Auto-Cleanup*, Kunci Normatif):**
   - Berkas SQLCipher sandbox beserta artefak `-wal` dan `-shm`-nya wajib dibersihkan secara otomatis pada ketiga kondisi berikut:
     1. Saat pengguna keluar dari mode latihan secara normal.
     2. Saat **startup aplikasi pasca-crash** (sapu bersih direktori sandbox sebelum membuka sesi apa pun).
     3. Saat **`PinWipe`** dieksekusi (selaras pembersihan `parked_carts` & `deferred_queue`).

### `P6` — *90-Second Panic-Free Phone Rescue* (`ADR-0171`)

1. **Alur Orkestrasi `< 90 Detik`:**
   - **Langkah 1 (Pencabutan Atomik & Pendaftaran Baru):** Owner menandatangani pembaruan `StoreRosterSnapshot` yang mencabut perangkat rusak secara atomik dan mendaftarkan kunci perangkat pengganti.
   - **Langkah 2 (Rehidrasi Snapshot `rkyv`):** Perangkat pengganti menarik & memverifikasi integritas `CatalogSnapshot` (`rkyv`, Zero-HPP untuk Kasir; ditambah `OwnerSnapshot` hanya ketika `Session<Owner>` dibuka) dari server atau *peer* LAN tepercaya.
   - **Langkah 3 (Rekonstruksi Shift, Preset, & Status):** Mengembalikan status shift terbuka terakhir, merehidrasi `tenant_preset_state` (preset aktif, 8 bendera kapabilitas, langkah pembulatan, status PPOB) secara terverifikasi/bertanda tangan Owner, dan menyinkronkan `fulfillment_tickets` serta `StoreRosterSnapshot` terbaru.
2. **Batas Kejujuran Normatif:**
   - Status hasil pemulihan wajib melaporkan secara jujur apabila terdapat `parked_carts` lokal di perangkat lama yang belum sempat tersinkron ke *peer* LAN sebelum perangkat rusak—sistem tidak pernah mengklaim pemulihan data yang secara fisika sudah hilang.

### `P7` — Modularitas Berkas & Penjaga Isolasi `R2`

1. Karena `crates/atago-ffi/src/convert.rs` telah mencapai `498` baris, seluruh tipe, konversi, dan alur baru `12B-5` di `atago-vault-sql`, `atago-client-engine`, `atago-ffi`, dan `atago-agent` **wajib** ditempatkan di modul baru terpisah (`< 500` baris/berkas, fungsi `<= 40` baris).
2. Suite uji `R2` diperluas untuk memverifikasi secara statis & runtime bahwa tidak ada field HPP/modal (`mac_cost`, `last_supplier_cost`, `min_margin_bps`, `cost_per_base_unit`) maupun kemampuan persetujuan mutasi Owner yang terekspos di tipe `Cashier` atau `atago-ffi` kasir.

---

## 3. Rencana Sub-Irisan & Verifikasi (`12B-5α`–`12B-5δ`)

| Sub-Irisan | Fokus Utama | Bukti Wajib |
| :--- | :--- | :--- |
| **`12B-5α`** | `IndustryPresetSpec` + perluasan `EnabledCapabilities` (Opsi B PPOB) + preset `SembakoGrosir` (`S1`) + *onboarding* bertahap + *Quick SKU* berpagar + `OwnerReviewInbox` (tutup `SPEC-12B1B-006`). | Uji kontrak unit & integrasi + `./scripts/gates.sh` 13/13. |
| **`12B-5β`** | Modul Owner-only `SembakoGrosir`: *Live Margin Gravity* + *Dual-Basis Commodity Shield* + *Batch Reprice* LAN (`S2`), *Supplier Price-Creep & Missing-Bonus Guard* (`S3`), dan *Rolling 30-Detik Audit* (`S5`). | Uji integer-only & isolasi Zero-HPP `R2` + `./scripts/gates.sh` 13/13. |
| **`12B-5γ`** | `fulfillment_tickets` + `fulfillment_handover_events` (*append-only* + `over_collected`, per-device G-Counter `[SALINAN #N]`), *Zone-Split Picking Slip* bebas harga + `TOTAL KOLI` + *Titip Sisa* + QR `ATAGO_RECEIPT_QR_V1:` (`S4`/`P3`), Antrean Cek Mutasi Owner-only + bukti Ed25519 LAN P2P (`P4`), *Sandbox Training Mode* (*watermark* + blokir gateway/EDC/PPOB/RJ11 + *auto-cleanup*, `P5`), *90-Second Phone Rescue* (`P6`), serta cermin `atago-ffi` & `atago-agent`. | Uji serah terima parsial paralel `40+40=80` & `over_collected`, cetak paralel `[SALINAN #N]`, uji negatif `Cashier` & *peer* LAN tanpa sig Owner, uji *sandbox* crash/`PinWipe`/blokir hardware, FFI/agent Zero-HPP + `./scripts/gates.sh` 13/13. |
| **`12B-5δ`** | **`Scenario 33`** deterministik 2-seed di `atago-sim` (siklus penuh 1 hari toko grosir sembako + uji blokir ambil dobel `[SALINAN #2]` + *Phone Rescue* + *Sandbox* + *R2* penuh) + ratifikasi `ADR-0174` & `ADR-0175`. | Digest BLAKE3 bit-identik lintas 2 seed, `sim_all` lulus, `check_secrets.sh`, `./scripts/gates.sh` 13/13. |
