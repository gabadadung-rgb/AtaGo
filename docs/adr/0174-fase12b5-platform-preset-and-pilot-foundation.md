# ADR-0174: Fase `12B-5` — Fondasi Platform Preset Industri, *Closed-Loop Fulfillment*, *Sandbox* Latihan, & *90-Second Phone Rescue*

- **Status:** Disetujui (Kontrak Pra-Implementasi — Menunggu Bukti `12B-5α`–`12B-5δ`)
- **Tanggal:** 2026-12-18
- **Kontrak Normatif:** `docs/rfc/12B-5-platform-preset-and-pilot-foundation.md`
- **Acuan Terkait:** `docs/SAD-v0.5.0.md`, `ADR-0163`, `ADR-0164`, `ADR-0169`, `ADR-0170`, `ADR-0171`, `ADR-0172`, `ADR-0173`, `ADR-0175`

---

## 1. Konteks

Setelah `12B-4` (`ADR-0170`), `13A` (`ADR-0172`), dan `13B` (`ADR-0173`) tuntas, seluruh kernel akuntansi, pembayaran digital/PPOB non-kustodial, dan mesin *neuro-symbolic* `BootstrapAndStockIn` telah siap. Untuk masuk ke pilot lapangan nyata tanpa menjadikan dokumen arsitektur monolitik antar-industri, lapisan **platform lintas-industri `12B-5`** dipisahkan tegas dari kontrak vertikal masing-masing jenis usaha (dimulai dengan `ADR-0175` untuk `SembakoGrosir`, sementara F&B, Toko Bangunan, dan vertikal lain kelak berdiri di ADR vertikal masing-masing).

---

## 2. Keputusan

Meratifikasi **`docs/rfc/12B-5-platform-preset-and-pilot-foundation.md`** (`P1`–`P7`) dengan **0 perubahan** pada `SAD §4`, `atago_core::admit()`, maupun Golden Vectors `001–005`:

1. **`P1` (`IndustryPresetSpec` & Opsi B PPOB):** Preset industri hanya bertindak sebagai konfigurasi bawaan *read-only* di lapisan klien (`EnabledCapabilities` diperluas aditif dengan `ppob_enabled`, `fulfillment_picking_slip`, `quick_sku_enabled`). Pada preset non-PPOB, `ppob_enabled = false` bawaan dan tab PPOB disembunyikan penuh di Wajah Kasir sampai diaktifkan serta dikonfigurasi oleh Owner (nol tombol mati).
2. **`P2` (*Zero-Friction Onboarding*, *Quick SKU*, & `SPEC-12B1B-006`):** `OwnerBootstrapHandoff` diikat ke migrasi saldo awal bertahap; *Quick/Provisional SKU* dipagari saran duplikat `atago-neuro` pra-buat, kuota harian per shift, dan antrean *merge* *append-only* Owner di `OwnerReviewInbox` (yang sekaligus menutup `SPEC-12B1B-006` untuk anomali nomor seri `needs_review`). **Catatan operasional:** sertifikat kapabilitas perangkat kasir wajib menyertakan `catalog_item_upsert` agar kasir dapat menerbitkan *Quick SKU* sah tanpa mengubah `atago_core::admit()`.
3. **`P3` (*Closed-Loop Fulfillment*, Merge Monoton LAN P2P, `[SALINAN #N]`, & QR Struk Offline):**
   - Tabel SQLCipher lokal `fulfillment_tickets` melacak serah terima terpisah dari buku besar akuntansi.
   - **Penguncian Merge Monoton LAN P2P:** Status hanya bergerak maju monoton (`AwaitingPaymentCheck < PendingPickup < PartiallyCollected < HandedOver`); `collected_qty_scaled` per baris memakai `max()` (terbatas `<= sold_qty_scaled`); penghitung cetak ulang `[SALINAN #N]` memakai `max()` agar sinkronisasi LAN mustahil memundurkan status atau me-reset nomor salinan.
   - **Invarian Titip Sisa:** Stok dagang berkurang 100% saat `sale` *commit*; sisa belum diambil hanya dicatat di `fulfillment_tickets`.
   - Setiap cetak ulang wajib membawa stempel `[SALINAN #N]` tak tersembunyikan; setiap struk penjualan mencetak QR kriptografis offline `(sale_id, total_minor, hash_8byte)` Zero-HPP.
4. **`P4` (Antrean Cek Mutasi Transfer Manual / QRIS Statis — Eksklusif `Session<Owner>`):**
   - Transaksi transfer manual / QRIS statis di atas ambang menahan `fulfillment_tickets` di `AwaitingPaymentCheck` dan mengirim tugas verifikasi ke sesi Owner.
   - **Penguncian Otorisasi:** Transisi `AwaitingPaymentCheck -> PendingPickup` eksklusif **`Session<Owner>`** dan **ditolak *fail-closed* pada `Session<Cashier>`** agar pagar anti-bukti-transfer-palsu tidak dapat dilewati sendiri oleh kasir.
5. **`P5` (*Sandbox Training Mode* & *Auto-Cleanup* 3 Jalur):**
   - DB latihan SQLCipher hidup di direktori sandbox terpisah dari vault produksi & `neuro_*.db`, dengan pemblokiran *fail-closed* atas `sync_outbox` dan LAN P2P produksi.
   - **Penguncian Pembersihan Otomatis:** Sisa berkas SQLCipher sandbox (termasuk `-wal`/`-shm`) wajib dibersihkan otomatis saat (a) keluar mode latihan, (b) **startup pasca-crash**, dan (c) **`PinWipe`**.
6. **`P6` (*90-Second Panic-Free Phone Rescue*, `ADR-0171`):** Orkestrasi pencabutan atomik perangkat lama di `StoreRosterSnapshot` + rehidrasi snapshot `rkyv` (`CatalogSnapshot` untuk Kasir; + `OwnerSnapshot` khusus Owner) + pelaporan jujur jika ada *parked cart* lokal yang belum tersinkron ke *peer* LAN sebelum HP lama rusak.
7. **`P7` (Modularitas & Penjaga `R2`):** Modul baru `12B-5` dipisah ke berkas `< 500` baris (fungsi `<= 40` baris) dengan perluasan penjaga isolasi Zero-HPP `R2`.

---

## 3. Alternatif yang Ditolak

- **Menggabungkan spesifikasi semua industri (Sembako, F&B, TB) dalam satu RFC/ADR monolitik:** Ditolak; memaksa pembukaan ulang ADR final setiap menambah vertikal baru.
- **Menampilkan tab PPOB terkunci (*disabled*) di layar kasir (Opsi A):** Ditolak; melanggar prinsip *nol tombol mati* dan kebersihan layar kasir 2-ketuk.
- **Memasukkan status `fulfillment_tickets` atau penanda `provisional` sebagai event baru di `atago_core::admit()`:** Ditolak; memecah zona beku `SAD §4` dan tidak dibutuhkan oleh integritas pembukuan ganda.
- **Mengizinkan kasir melepas status `AwaitingPaymentCheck` sendiri:** Ditolak; membuka celah kolusi bukti transfer *m-Banking* editan.

---

## 4. Daftar Bukti Verifikasi (Diisi Saat Eksekusi `12B-5α`–`12B-5δ`)

- [x] **`12B-5α`:** Kontrak `IndustryPreset`, Opsi B PPOB, *onboarding* bertahap, *Quick SKU* berpagar, penutupan `SPEC-12B1B-006`, & `./scripts/gates.sh` 13/13.
- [ ] **`12B-5β`:** Verifikasi integrasi platform dengan modul Owner-only `ADR-0175` & penjaga `R2`.
- [ ] **`12B-5γ`:** `fulfillment_tickets` + uji merge monoton LAN P2P, uji negatif `Cashier` tolak `AwaitingPaymentCheck -> PendingPickup`, uji *auto-cleanup* sandbox (keluar / crash startup / `PinWipe`), *90-Second Phone Rescue*, & cermin `atago-ffi`/`atago-agent` (`< 500` baris/berkas).
- [ ] **`12B-5δ`:** `Scenario 33` deterministik 2-seed (`atago-sim`), `check_secrets.sh`, `./scripts/gates.sh` 13/13, dan ratifikasi final `ADR-0174`.
