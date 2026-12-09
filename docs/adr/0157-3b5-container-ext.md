# ADR-0157: `body.ext.container` pada `sale` / `sale_authorized` (Irisan 3B-5)

- **Status:** Diusulkan (menunggu ratifikasi pemilik).
- **Tanggal:** 2026-12-09.
- **Konteks SAD:** SAD v0.4.7 §4.1 (kontrak byte deterministik CBOR), §5 (admit murni).
- **Konteks RFC:** `docs/rfc/multi-industry-kernel-and-sembako-contract.md` §6 & §10.7.
- **Irisan:** Fase 12B-3, sub-irisan `3B-5`.

## Konteks

RFC 12B-0 v5 §6 dan §10.7 mendefinisikan `body.ext.container` untuk lima `event_type`: `sale`, `sale_authorized`, `container_loan_return`, `container_deposit_refund`, `supplier_container_exchange`. Irisan `3B-5` hanya menangani dua tipe pertama (tiga sisanya ada di `3H`).

Sebelum irisan ini, `parse_sale_v2` pada `crates/atago-core/src/sale_v2.rs` menolak setiap kunci `body.ext` selain `sembako_pack` (dan `step_up` untuk `sale_authorized`) melalui `require_closed_keys`. Akibatnya, payload `sale` atau `sale_authorized` yang sah menurut RFC namun membawa `body.ext.container` akan ditolak sebagai `InvalidPosPayload`.

## Keputusan

1. **Parser terpisah.** Modul baru `crates/atago-core/src/sale_container.rs` memuat `ContainerExt`, `ContainerRow`, `parse_container_ext`, dan `validate_sale_container`. Modul ini tidak menyentuh `admit()`, `pos_m1.rs`, atau `sale_step_up.rs`.
2. **Konstanta namespace.** `EXT_NS_CONTAINER = "container"` ditambahkan di `crates/atago-core/src/constants.rs`, berdampingan dengan `EXT_NS_SEMBAKO_PACK` dan `EXT_NS_STEP_UP`.
3. **Integrasi ke `sale_v2`.** `SaleV2` mendapat field baru `container: Option<ContainerExt>`. `check_ext_envelope` memperbolehkan `EXT_NS_CONTAINER` pada kedua tipe event; `parse_sale_v2` memanggil `parse_container_ext` sebelum `build_sale_v2`, lalu memanggil `validate_sale_container` setelah objek `SaleV2` terbentuk.
4. **Aturan semantik** sesuai `E-133..E-137`:
   - Kehadiran opsional; bila ada, wajib 1..=64 baris.
   - `location_id` container == `location_id` sembako_pack.
   - Invarian per baris `empty + bought + loan == sold_full` (dua arah).
   - `container_item_id` tidak boleh kembar.
   - `loan > 0` mewajibkan `customer_id`.
   - Closed-keys 5 kunci sale; field agen ditolak.

## Alternatif yang Ditolak

1. **Meletakkan parser di `sale_v2.rs` langsung.** Ditolak karena fungsi parser utama sudah mendekati 40 baris; menambah 100+ baris akan melanggar `CLAUDE.md §2`.
2. **Mengizinkan `container_item_id` kembar.** Ditolak karena membuka celah klien menyembunyikan ketidakseimbangan wadah dengan memecah baris.
3. **Mengabaikan field agen (`sent_empty_qty_scaled` / `received_full_qty_scaled`) alih-alih menolaknya.** Ditolak karena melanggar doktrin strict reader (`SAD §4.1`): klien yang salah harus tahu, bukan diam-diam dibuang.
4. **Menambah `EXT_NS_CONTAINER` di `ext_common.rs`.** Ditolak setelah inspeksi: semua `EXT_NS_*` tinggal di `constants.rs`; menempatkan di tempat berbeda akan membingungkan pembaca berikutnya.
5. **Batas `MAX_CONTAINER_ROWS = 256`** (mengikuti `ADR-0123` batas koleksi umum). Ditolak: transaksi wadah tukar realistis <= 10 tipe per penjualan; 64 sudah longgar. Batas yang lebih ketat dicatat di `E-137`.

## Konsekuensi

- **Kontrak byte:** tidak ada byte baru yang ditandatangani; `body.ext.container` sudah ada di RFC 12B-0 v5 §10.7, irisan ini hanya mengaktifkan pembacaannya di kernel.
- **Golden Vectors:** tidak tersentuh; `001..004` tetap bit-identik.
- **`admit()`:** tidak tersentuh; irisan ini murni validasi parser.
- **Migrasi SQL:** tidak ada.
- **Crate yang terdampak:** hanya `atago-core` (`constants.rs`, `lib.rs`, `sale_container.rs`, `sale_v2.rs`).
- **`atago-projector` / `atago-server`:** belum tersentuh; proyeksi wadah dijadwalkan di `3C` (FEFO & HPP MAC) atau `3H` (`container_*`).

## Bukti

- `crates/atago-core/tests/sale_v2_container_contract.rs` — 17 kasus hijau.
- `scripts/mut_12b3_3b5_container.sh` — 10 dari 10 mutan KILLED.
- `cargo test -p atago-core --features foundation-ed25519 --locked` — seluruh suite hijau, termasuk regresi 3B-1..3B-4.
- `cargo clippy -p atago-core --all-targets --features foundation-ed25519 --locked -- -D warnings` — bersih.
- `./scripts/gates.sh` — 13 dari 13 gerbang LULUS.
- `git diff --stat` — hanya 3 file tracked berubah (`constants.rs +1`, `lib.rs +1`, `sale_v2.rs +18/-6`) ditambah 3 file baru (`sale_container.rs`, `sale_v2_container_contract.rs`, `mut_12b3_3b5_container.sh`).

## Batas Bukti

- **Proyektor & E2E DB:** irisan ini tidak menyentuh `atago-projector`, jadi E2E PostgreSQL untuk `sale` schema 2 dengan `body.ext.container` belum dibuktikan. Proyeksi stok `FULL`/`EMPTY`/pinjaman pelanggan dijadwalkan di `3C`/`3H`.
- **Tiga tipe event lain** (`container_loan_return`, `container_deposit_refund`, `supplier_container_exchange`) di luar cakupan; akan ditangani di `3H`.
- **Uji `atago-sim`:** simulator belum menjalankan skenario `body.ext.container`; akan ditambahkan saat `3C`/`3H` saat proyektor wadah mendarat.
- **Kepatuhan klien:** irisan ini hanya memvalidasi payload di kernel. Klien (Android/iOS/Web) belum mengirim `body.ext.container` sampai UI wadah dijadwalkan (di luar `3B-5`).
