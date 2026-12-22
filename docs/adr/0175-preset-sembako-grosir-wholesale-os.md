# ADR-0175: Preset Vertikal `IndustryPreset::SembakoGrosir` — *Master Blueprint* 15 Pilar Sistem Operasi Grosir Sembako

- **Status:** Disetujui (Kontrak Pra-Implementasi — Bukti **`[K]`** `12B-5α`–`12B-5δ` lulus di host Linux; **ratifikasi fisik final ditahan hingga `H8` / `G-FIELD-1` & `A-1` (`H7`) lulus**)
- **Tanggal:** 2026-12-18
- **Kontrak Normatif:** `docs/rfc/12B-5-preset-sembako-grosir-contract.md`
- **Fondasi Platform:** `docs/adr/0174-fase12b5-platform-preset-and-pilot-foundation.md` (`ADR-0174`)
- **Acuan Terkait:** `docs/SAD-v0.5.0.md`, `ADR-0163`, `ADR-0169`, `ADR-0170`, `ADR-0171`, `ADR-0172`, `ADR-0173`

---

## 1. Konteks

Warung grosir sembako (dengan pelanggan utama warung-warung kecil kulakan rutin) menjadi target pilot nyata pertama AtaGO. Operasional grosir memiliki risiko kebocoran khas—margin tipis 2–4% yang tergerus saat harga komoditas melonjak, selisih muat area gudang, harga beli sales yang merayap diam-diam, dan perdebatan kasbon—yang membutuhkan rekayasa presisi di sisi Owner tanpa membebani kecepatan kasir 2-ketuk.

Agar dokumen tetap bersih lintas industri, seluruh spesifikasi domain sembako grosir dipisahkan ke ADR vertikal ini (`ADR-0175`) di atas kontrak platform generik `ADR-0174`. Vertikal mendatang (`F&B`, `TokoBangunan`, `Apotek`, `KonterPPOB`, dll.) akan memiliki RFC dan ADR vertikal masing-masing tanpa membuka ulang `ADR-0175`.

---

## 2. Keputusan

Meratifikasi **`docs/rfc/12B-5-preset-sembako-grosir-contract.md`** (`S1`–`S6`) dengan **0 perubahan** pada `SAD §4`, `atago_core::admit()`, maupun Golden Vectors `001–005`:

1. **`S1` (Profil Bawaan `SembakoGrosir`):** Mengaktifkan kapabilitas grosir (`uom_packaging`, `fractional_scale_qty`, `wholesale_price_tiers`, `split_and_credit_payments`, `returnable_containers`, `fulfillment_picking_slip`, `quick_sku_enabled`), menjaga `ppob_enabled = false` bawaan (Opsi B `ADR-0174`), menonaktifkan pajak bawaan, mengikat prior `BusinessCluster::Sembako` + `ReturnableContainer`, menyediakan daftar UoM grosir *dual-mode*, serta menanamkan **4 preset kategori cepat `cash_payout` laci** (`Kuli Bongkar`, `Plastik/Rafia`, `Uang Jalan Sopir`, `Tukar Receh`). **Catatan operasional:** agar `quick_sku_enabled` bekerja pada perangkat kasir, sertifikat kapabilitas kasir wajib menyertakan `catalog_item_upsert` (`ADR-0174` `P2`, `E-270`).
2. **`S2` (*Live Margin Gravity* + *Dual-Basis Commodity Shield*, Owner-Only):** Melindungi margin dengan `min_margin_bps`, pembulatan grosir, dan lantai biaya `max(mac_cost, last_supplier_cost)` untuk `volatile_commodity = true`, dipagari bendera `allow_loss_leader`, opsi `kulakan_darurat`, serta pemisahan harga kontrak warung dari harga umum. *Batch Reprice* 1-ketuk hanya menyiarkan harga jual ke kasir via LAN P2P (Zero-HPP).
3. **`S3` (*Supplier Price-Creep* & *Missing-Bonus Guard*, Owner-Only):** Normalisasi pembanding harga ke `cost_per_base_unit` (`u128` *half-up*), deteksi kenaikan harga lintas distributor & bonus rutin hilang (+ tombol 1-ketuk *"Promo Selesai / Abaikan"*), serta pengikatan hash `BLAKE3` nota ke `event_id` `stock_in` di `OwnerMemoryStore`.
4. **`S4` (*Zone-Split Picking Slip* & *Total-Koli Checksum*):** Tipe `PickingSlipView` bebas harga & bebas HPP secara kompilasi, memecah tiket otomatis ke zona `HeavyWarehouse` vs `HighValueCounter`, mencetak `TOTAL KOLI` (+ berat opsional), mendukung jalur kertas dulu, serta default 1-ketuk *Serahkan Semua* + *Titip Sisa* (patuh pada invarian stok & *append-only* `fulfillment_handover_events` + per-device G-Counter `[SALINAN #N]` `ADR-0174` `P3`).
5. **`S5` (*Zero-Downtime Rolling Audit* 30-Detik & *Dual-Mode* Satuan):** Generator *"5 Barang Cek Cepat Hari Ini"* (pasca-*oversell*, *low-water* `0..=3`, + cadangan bernilai tertinggi belum diaudit `> 30 hari`) serta pemisahan *auto-unpack* kemasan pabrikan vs `stock_assembly` + *waste* untuk barang curah.
6. **`S6` (Batas Gelombang 2 `12B-6` & Gelombang 3 `12B-7` / Fase 14):** Memisahkan secara eksplisit pilar yang membutuhkan riwayat data `>= 14–30 hari` atau ekosistem lanjutan ke `12B-6` (#5 *Morning Brief*, #6 *Shrinkage Radar*, #8 *Profit-to-Cash Bridge* 6 baris eksak, #9 *Mix-and-Match Tier*, #10 *Cryptographic Running Tab*, #13 *Bad-Stock Quarantine* pada **bin non-jual** & *Tukar-Guling Escrow*, #14 *Capital-Velocity & Float*) dan `12B-7`/Fase 14 (#15 *Offline B2B Receipt Protocol* + Kios Layar Besar).

---

## 3. Alternatif yang Ditolak

- **Memasukkan seluruh 15 pilar ke `12B-5` sekaligus:** Ditolak; fitur prediktif/analitik (#5, #6, #14) rawan bias *cold-start* tanpa data lapangan `>= 14–30 hari` dan menunda pilot Hari ke-1.
- **Memakai MAC murni tanpa *Dual-Basis* untuk komoditas fluktuatif:** Ditolak; memicu erosi daya beli modal kerja saat harga minyak/beras/telur melonjak tajam.
- **Mencetak harga kontrak pelanggan pada *Picking Slip* gudang:** Ditolak; membocorkan strategi harga kontrak ke kuli muat/sopir dan tidak dibutuhkan untuk mengambil barang.
- **Menyimpan barang *Bad Stock* di stok jual aktif (`12B-6` #13):** Ditolak; berisiko terjual ulang di kasir atau menggelembungkan stok tersedia.

---

## 4. Daftar Bukti Verifikasi (Diisi Saat Eksekusi `12B-5α`–`12B-5δ`)

- [x] **`12B-5α`:** Profil `IndustryPreset::SembakoGrosir` (`S1`), 4 preset `cash_payout`, UoM *dual-mode*, & `./scripts/gates.sh` 13/13.
- [x] **`12B-5β`:** *Live Margin Gravity* + *Dual-Basis Commodity Shield* + draf *Batch Reprice* Zero-HPP (`S2`, `13a5047`), *Supplier Price-Creep & Missing-Bonus Guard* + `BLAKE3` nota (`S3`, `88713f1`, `purge_tenant`/`prune` `ddfbb35`), *Rolling 30-Detik Audit* (`S5`, `ddfbb35`), penjaga Zero-HPP `R2` (23 token), errata `E-271`–`E-273`, & `./scripts/gates.sh` 13/13. *(Catatan: *wiring* `engine_core`, siaran LAN `Batch Reprice`, cermin FFI/agent, & `SPEC-12B5-003` tetap di `12B-5γ`.)*
- [ ] **`12B-5γ`:** *Zone-Split Picking Slip* bebas harga + `TOTAL KOLI` + `[SALINAN #N]` + *Titip Sisa* (`S4`), & cermin `atago-ffi`/`atago-agent`.
- [ ] **`12B-5δ`:** `Scenario 33` deterministik 2-seed (`atago-sim`) menyimulasikan siklus harian penuh toko grosir sembako, `./scripts/gates.sh` 13/13, & ratifikasi final `ADR-0175`.
