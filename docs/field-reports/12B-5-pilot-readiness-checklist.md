# Paket Kesiapan Pilot Lapangan Fase `12B-5` (`G-FIELD-1` & `G-FIELD-2`)

- **Tanggal:** 2026-12-22
- **Status Kode:** **`[K]`** — implementasi `12B-5α`–`12B-5δ`, `Scenario 33` (deterministik 2-seed), dan perluasan penjaga isolasi Zero-HPP `R2` selesai di host Linux & simulator.
- **Status Ratifikasi:** **BELUM DIRATIFIKASI FISIK FINAL** (`ADR-0176` Rev. 3) — ratifikasi final `ADR-0174` dan `ADR-0175` **wajib menunggu** kelulusan **`H8` (`G-FIELD-1` perangkat keras + audit `[K]/[T]`)** dan **`A-1` (`H7`)** sebelum uang sungguhan.

---

## 1. Pemetaan Artefak Kode `12B-5α`–`12B-5δ`

| Pilar | Artefak Utama | Penjaga / Uji |
|---|---|---|
| `P1`/`S1` Preset `SembakoGrosir` (Opsi B PPOB off, 4 `cash_payout`, 18 UoM) | `crates/atago-client-engine/src/industry_preset/` | `fase12b5_alpha_preset`, `scenario_33` |
| `P2` *Quick SKU* (`QSKU-<8hex>`), kuota harian, *merge* Owner | `engine_core/provisional_sku_flows.rs`, `review_inbox.rs` | `fase12b5_alpha_quick_sku_and_wa`, `scenario_33` |
| `S2` *Live Margin Gravity*, *Dual-Basis Commodity Shield*, *Batch Reprice* | `src/grosir/`, `engine_core/grosir_flows.rs` | `fase12b5_gamma3b_grosir`, `fase12b5_beta_r2_guard` |
| `S3` *Supplier Price-Creep* & *Missing-Bonus Guard* (`OwnerMemoryStore` v3) | `engine_core/grosir_audit_flows.rs`, `atago-neuro-memory` | `fase12b5_gamma3b_grosir`, `scenario_33` |
| `S5` *Zero-Downtime Rolling Audit* 30-detik & `SPEC-12B5-003` | `src/grosir/rolling_audit.rs`, `engine_core/grosir_audit_flows.rs` | `fase12b5_gamma3b_grosir`, `scenario_33` |
| `P3`/`P4`/`S4` Fulfillment, Cek Mutasi Owner, LAN `verify_strict`, Picking Slip, `[SALINAN #N]` | `atago-core/src/fulfillment.rs`, `picking_slip.rs`, `fulfillment_lan.rs`, `engine_core/fulfillment_flows.rs` | `fase12b5_gamma3a_fulfillment`, `scenario_33` |
| `P5` *Sandbox Training Mode* & *auto-cleanup* 3 jalur | `sandbox.rs`, `engine_core/sandbox_flows.rs` | `fase12b5_gamma4_sandbox_rescue`, `scenario_33` |
| `P6` *90-Second Phone Rescue* (`rkyv` Zero-HPP + `StoreRosterSnapshot`) | `engine_core/phone_rescue.rs` | `fase12b5_gamma4_sandbox_rescue`, `scenario_33` |
| Cermin Tipis Zero-HPP `atago-ffi`/`atago-agent` & Worker `Gamma5` | `fulfillment_sandbox_types.rs`, `fulfillment_sandbox_convert.rs`, `fulfillment_sandbox_codec.rs`, `fulfillment_sandbox_ipc.rs`, `worker_gamma5.rs` | `fase12b5_gamma5_ffi_contract`, `fase12b5_gamma5_agent_ipc`, `fase12b5_gamma_r2_guard` |

---

## 2. *Checklist* Eksekusi `G-FIELD-1` (Wajib Sebelum Ratifikasi Final `ADR-0174`/`ADR-0175`)

### A. Matriks Perangkat Keras
- [ ] **3 HP Android** dengan RAM **2 GB, 3 GB, dan 4 GB** (melengkapi bukti awal `G-FIELD-0` pada Samsung SM-A085F).
- [ ] **1 iPhone lama** (verifikasi Keychain, `Secure Enclave` / fallback, & batas memori).
- [ ] **Desktop TPM** (Windows TPM; Linux TPM bila digunakan di kasir/backoffice).
- [ ] **3 perangkat LAN bersamaan** dalam satu jaringan Wi-Fi/hotspot toko (Kasir 1, Kasir 2/Gudang, Owner) — validasi mTLS + `verify_strict` lintas `StoreRosterSnapshot`.

### B. Anggaran Ukur & Skenario Wajib
- [ ] **Latensi & Memori:** cold start, unlock PIN, cetak *Zone-Split Picking Slip* 32 kolom ESC/POS (`HeavyWarehouse` & `HighValueCounter`), dan pemulihan *90-Second Phone Rescue* pada HP RAM 2 GB.
- [ ] **Batas `RLIMIT_MEMLOCK`:** verifikasi tidak ada gagal alokasi/kunci halaman rahasia (`mlock`) di bawah beban penuh.
- [ ] **Kertas & QR Offline:** cetak fisik QR `ATAGO_RECEIPT_QR_V1:`, cek keterbacaan scanner kamera, `TOTAL KOLI`, *Titip Sisa*, serta stempel `[SALINAN #2]` saat cetak ulang.
- [ ] **Sengaja Merusak (*Chaos/Fault Injection*):**
  - Cabut baterai / paksa tutup (*kill -9*) di tengah *Sandbox Training Mode* -> restart wajib menyapu bersih `sandbox_training/` tanpa residu dan 0 perubahan di `vault.db` & `owner_vault.db`.
  - Putus Wi-Fi saat `AwaitingPaymentCheck` -> Kasir tetap gagal rilis (*fail-closed*), lalu Owner rilis setelah LAN kembali -> peer naik ke `PendingPickup`.
  - Serah terima dobel lintas 2 perangkat (`40 + 40 > 50`) -> `over_collected = true` + pemicu atomik `ATAGO_OVER_COLLECTED_KEY_V1:` muncul di `OwnerReviewInbox`.
  - Uji tolak tanda tangan roster palsu / `roster_seq` mundur pada *90-Second Phone Rescue*.
  - Uji `SYNC_OVERDUE >= 80%` memunculkan notifikasi wire LAN `notify_owner_recommended` yang bebas PII/HPP.
- [ ] **Verifikasi Isolasi Fisik:** tidak ada tabel `owner_%` maupun nilai HPP/margin di `vault.db` hasil dump perangkat lapangan (`LEGACY_OWNER_TABLES_MAX = 0`).

---

## 3. *Checklist* Eksekusi `G-FIELD-2` (14 Hari Mode Bayangan Warung — Wajib Sebelum Pilot *Live*)

- [ ] Jalankan berdampingan dengan pembukuan manual warung selama **14 hari penuh** tanpa memengaruhi uang sungguhan pelanggan.
- [ ] Rekonsiliasi harian kas laci, 4 preset `cash_payout`, *Quick SKU* (`QSKU-<8hex>` -> merge Owner), dan `Rolling Audit` 5 barang/hari (30 detik).
- [ ] Catat seluruh kejadian *false positive*/*false negative* pada *Supplier Price-Creep* & *Missing-Bonus Guard*, selisih *Titip Sisa*, serta kasus `over_collected`.
- [ ] Pastikan 0 insiden kehilangan data transaksi lokal, 0 kebocoran HPP ke layar kasir/struk gudang, dan waktu pemulihan perangkat pengganti `< 90` detik.

---

## 4. Batas Bukti Jujur (Yang Masih Menunggu)

1. **`H8` (`G-FIELD-1` & audit `[K]/[T]`):** seluruh hasil `12B-5γ` dan `Scenario 33` saat ini merupakan bukti host Linux & simulator (**`[K]`**). Bukti perangkat keras lintas OS (`[T]`: 3 Android RAM 2/3/4 GB, iPhone lama, TPM desktop, printer thermal fisik, 3-node Wi-Fi LAN) belum dijalankan penuh.
2. **`H7` (Audit Kripto Terbatas `A-1`):** wajib selesai sebelum pilot memakai uang sungguhan.
3. **Catatan *harness* `G-FIELD-0`:** uji `h3_vault_db_r2_dump_probe` di perangkat Android tetap dipisahkan sebagai pemeriksaan jalur berkas host (tidak membaca path host di filesystem perangkat).
4. **Status Ratifikasi:** `ADR-0174` dan `ADR-0175` tetap berstatus menunggu `H8`/`G-FIELD-1` sebelum diratifikasi final.
