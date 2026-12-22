# ADR-0174: Fase `12B-5` — Fondasi Platform Preset Industri, *Closed-Loop Fulfillment*, *Sandbox* Latihan, & *90-Second Phone Rescue*

- **Status:** Disetujui (Kontrak Pra-Implementasi — Bukti **`[K]`** `12B-5α`–`12B-5δ` lulus di host Linux; **ratifikasi fisik final ditahan hingga `H8` / `G-FIELD-1` & `A-1` (`H7`) lulus**)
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
2. **`P2` (*Zero-Friction Onboarding*, *Quick SKU*, & `SPEC-12B1B-006`):** `OwnerBootstrapHandoff` diikat ke migrasi saldo awal bertahap; *Quick/Provisional SKU* dipagari saran duplikat `atago-neuro` pra-buat, kuota harian per aktor per `utc_day_bucket` (reset `00:00 UTC` / `07:00 WIB`, anti-rollback jam), dan antrean *merge* *append-only* Owner di `OwnerReviewInbox` (yang sekaligus menutup `SPEC-12B1B-006` untuk anomali nomor seri `needs_review`). **Catatan operasional:** sertifikat kapabilitas perangkat kasir wajib menyertakan `catalog_item_upsert` agar kasir dapat menerbitkan *Quick SKU* sah tanpa mengubah `atago_core::admit()`.
3. **`P3` (*Closed-Loop Fulfillment*, *Append-Only Handover* LAN P2P, `[SALINAN #N]`, & QR Struk Offline):**
   - Tabel SQLCipher lokal `fulfillment_tickets` dan `fulfillment_handover_events` melacak serah terima terpisah dari buku besar akuntansi.
   - **Penguncian *Merge* LAN P2P:** serah terima parsial dicatat sebagai event *append-only* `(ticket_id, handover_id)` yang dijumlahkan sebagai *G-Set* (`SUM(qty_delta_scaled)`, bendera `over_collected = true` ke `OwnerReviewInbox` bila melampaui `sold_qty_scaled`, bukan `max()`/`min()`); penghitung cetak ulang `[SALINAN #N]` memakai *per-device G-Counter* (`BTreeMap<DeviceId, u32>`, total = `SUM(per_device_max)`).
   - **Invarian Titip Sisa:** stok dagang berkurang penuh saat `sale` *commit*; sisa belum diambil hanya dilacak melalui `fulfillment_tickets` + `fulfillment_handover_events`.
   - Setiap cetak ulang (total `>= 2`) wajib membawa stempel `[SALINAN #N]`; setiap struk mencetak *commitment* QR `ATAGO_RECEIPT_QR_V1:` (`(sale_id, total_minor, hash_8byte)`, Zero-HPP).
4. **`P4` (Antrean Cek Mutasi Transfer Manual / QRIS Statis — Eksklusif `Session<Owner>`):**
   - Transaksi transfer manual / QRIS statis di atas ambang menahan `fulfillment_tickets` di `AwaitingPaymentCheck` dan mengirim tugas verifikasi ke sesi Owner.
   - **Penguncian Otorisasi & LAN P2P:** Transisi `AwaitingPaymentCheck -> PendingPickup` eksklusif **`Session<Owner>`**, ditolak *fail-closed* pada `Session<Cashier>`, dan saat direplikasi lewat LAN wajib membawa tanda tangan Ed25519 Owner (`ATAGO_FULFILLMENT_RELEASE_V1:`) yang diverifikasi terhadap `StoreRosterSnapshot` di perangkat penerima.
5. **`P5` (*Sandbox Training Mode* & *Auto-Cleanup* 3 Jalur):**
   - DB latihan SQLCipher hidup di direktori sandbox terpisah dari vault produksi & `neuro_*.db`, dengan pemblokiran *fail-closed* atas `sync_outbox`, LAN P2P produksi, gateway pembayaran digital / ECR EDC / biller PPOB eksternal, sinyal laci kas RJ11 nyata, serta *watermark* wajib `[LATIHAN — BUKAN STRUK RESMI]` di *header*/*footer*.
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
- [x] **`12B-5β`:** Modul domain Owner-only `ADR-0175` (`S2`/`S3`/`S5`), persistensi `owner_margin_policies`/`owner_audit_queue`/`OwnerMemoryStore` v3 (+ `purge_tenant` & `prune` 365 hari), penjaga `R2` (23 token), errata `E-271`–`E-273`, & `./scripts/gates.sh` 13/13 (commit `13a5047`, `88713f1`, `ddfbb35`). *Wiring* `engine_core`/LAN/`atago-ffi`/`atago-agent` tetap di `12B-5γ`.
- [ ] **`12B-5γ`:** `fulfillment_tickets` + `fulfillment_handover_events` (*append-only* + `over_collected`), per-device G-Counter `[SALINAN #N]`, QR `ATAGO_RECEIPT_QR_V1:`, uji negatif `Cashier` & LAN tanpa sig Owner, uji *sandbox* (blokir hardware/gateway + *watermark* + *auto-cleanup* keluar/crash/`PinWipe`), *90-Second Phone Rescue*, & cermin `atago-ffi`/`atago-agent` (`< 500` baris/berkas).
- [ ] **`12B-5δ`:** `Scenario 33` deterministik 2-seed (`atago-sim`), `check_secrets.sh`, `./scripts/gates.sh` 13/13, dan ratifikasi final `ADR-0174`.
