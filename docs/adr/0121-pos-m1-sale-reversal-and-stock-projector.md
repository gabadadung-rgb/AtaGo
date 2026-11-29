# ADR-0121: Kontrak POS M-1 (`sale`, `sale_reversal`), proyektor stok PN-Counter, jam server Jalur A, dan cache lokal

- **Status:** Diimplementasikan — Tahap 1 Terverifikasi (2026-11-29, commit `d53dcc7`)
- **Acuan SAD:** `docs/SAD-v0.4.6.md` Bagian 3.1, 4.1, 4.8, 5, 5.1, 5.2, 5.3, 6, 7.1, 7.5, 8.2, 9, 13, 14
- **Berkaitan dengan:** `ADR-0007`, `ADR-0011`, `ADR-0019`, `ADR-0023`, `ADR-0024`, `ADR-0040`, `ADR-0041`, `ADR-0111`, `ADR-0112`, `ADR-0113`, `ADR-0119`, `ADR-0120`

## Konteks

ADR-0119 dan ADR-0120 mengunci `JournalPolicy`, skema proyeksi migrasi `0019`, dan *role* basis data `atago_projector`, sambil meninggalkan butir `TODO(spec)` yang diperlukan untuk membangun modul operasional POS pertama (`M-1`):

1. Nama resmi `event_type`, versi `schema`, kebijakan registrasi (`StepUpPolicy`, `TimePolicy`, `JournalPolicy`), serta struktur `body` CBOR deterministik dan akun jurnal minimal untuk transaksi penjualan dan pembatalannya.
2. Representasi kuantitas stok dalam CBOR deterministik yang melarang *float* maupun integer negatif, serta pemetaannya ke `NUMERIC(18,4)`, PN-Counter, dan `oversell_flag`.
3. Penegakan larangan kuantitas independen dan pembalikan arah jurnal pada event reversal tanpa mengubah fungsi inti `atago_core::admit()` maupun urutan pemeriksaan `#1`–`#15`.
4. *Crate* runtime pemegang sesi `atago_projector` beserta pencatatan status siklus hidup event proyeksi (`ACTIVE` / `REVERSED`).
5. Bentuk penyaringan baris `cashier_catalog_projections` yang belum lengkap (`sku`, `item_name`, atau `selling_price_minor` masih `NULL`).
6. Penyertaan `server_now_micros` pada respons CBOR Jalur A (`/v1/sync/ingest` dan `/v1/sync/status`) serta implementasi `rebuild_projection_cache` di `atago-vault-sql`.

## Keputusan

### 1. Kontrak Event M-1 (`atago-core`)
1. **Nama tipe & kebijakan (`schema = 1`):**
   - `"sale"` (transaksi penjualan): `StepUpPolicy::NotRequired`, `TimePolicy::OfflinePos`, `JournalPolicy::Required`.
   - `"sale_reversal"` (pembatalan penjualan): `StepUpPolicy::Required` (wajib tanda tangan kedua dari aktor berkapabilitas `approve` sesuai SAD Bagian 5.2), `TimePolicy::OfflinePos`, `JournalPolicy::Required`.
   - Helper `register_pos_m1_types(&mut TypeRegistry)` mendaftarkan kedua tipe ini di atas `TypeRegistry` yang ada.
2. **Bentuk `body` CBOR & template jurnal minimal `"sale"`:**
   - Kunci langsung di bawah `body`: `actor_id` (`Bytes(16)`), `items` (`MapList`, minimal 1 baris), `total_minor` (`Uint(u64 > 0)`), dan `entries` (`MapList`).
   - Setiap elemen `items` memiliki tepat 4 kunci: `item_id` (`Bytes(16)`), `qty_scaled` (`Uint(u64 > 0)`), `unit_price_minor` (`Uint(u64)`), dan `subtotal_minor` (`Uint(u64)`).
   - **Invarian aritmetika bilangan bulat eksak (tanpa *float*):** untuk setiap baris item, hasil kali `qty_scaled * unit_price_minor` harus habis dibagi `10_000` (`QTY_SCALE = 10_000`) dengan hasil sama dengan `subtotal_minor`, dan jumlah seluruh `subtotal_minor` harus sama dengan `total_minor` (`> 0`).
   - **Jurnal minimal M-1 (tanpa HPP/pajak/diskon):** `entries` berisi tepat 2 baris seimbang dengan `entry_id` unik (`Bytes(16)`): `DEBIT` pada akun `"CASH"` senilai `total_minor` dan `CREDIT` pada akun `"SALES"` senilai `total_minor`.
3. **Bentuk `body` CBOR & template jurnal minimal `"sale_reversal"`:**
   - Kunci langsung di bawah `body`: `actor_id` (`Bytes(16)`), `reversal_of` (`Bytes(16)` = `event_id` induk), dan `entries` (`MapList`).
   - Kunci `items`, `qty_scaled`, `unit_price_minor`, `subtotal_minor`, dan `total_minor` dilarang hadir.
   - `entries` berisi tepat kebalikan baris jurnal induk (`DEBIT <-> CREDIT`, `account_code` dan `amount_minor` identik dengan induk, `entry_id` baru).
4. **Keterbatasan perubahan inti:** Kontrak byte Bagian 4, vektor emas, `Decision`, `RejectCode`, `atago_core::admit()`, dan urutan pemeriksaan `#1`–`#15` tidak diubah.

### 2. Kuantitas Stok Berskala Tetap & Reduktor PN-Counter
1. Kuantitas dalam CBOR disimpan sebagai `qty_scaled: Uint(u64)` dengan skala tetap **$10^4$ (`10_000`)** dan wajib `> 0` (`1` unit = `10_000`, `0,5` unit = `5_000`, presisi 4 angka di belakang koma sesuai `NUMERIC(18,4)`).
2. Arah tanda ditentukan oleh jenis event dengan deduplikasi per `(tenant_id, event_id)`:
   - Event `"sale"` menambah komponen negatif PN-Counter ($N \leftarrow N + \text{qty\_scaled}$).
   - Event `"sale_reversal"` yang sah menambah komponen positif PN-Counter ($P \leftarrow P + \text{qty\_scaled}$ dari item induk).
3. Stok akhir adalah $\text{stock\_qty} = (P - N) / 10^4 \in \text{NUMERIC}(18,4)$, dan `oversell_flag = (P < N)` (`stock_qty < 0`). Jika transaksi yang menyebabkan stok minus dibatalkan lewat reversal sehingga $P \ge N$, transaksi tetap diterapkan secara komutatif dan `oversell_flag` kembali `false` (SAD Bagian 3.1).

### 3. Penegakan Aturan Reversal Dua Lapis
1. **Lapisan pembangun klien (`atago-core` & `atago-vault-sql`):** Pembuat payload `"sale_reversal"` membaca event induk `"sale"` yang sah, menolak secara lokal bila ada kuantitas/item independen, dan membentuk `entries` pembalik induk secara otomatis.
2. **Lapisan proyektor server (`atago-projector`):** Sebelum mengubah status induk `ACTIVE -> REVERSED` dan memulihkan stok ($+\Delta P$), proyektor memverifikasi terhadap `append_only_ledger` dan `ledger_entries` induk bahwa induk bertipe `"sale"` dengan status `ACTIVE`, *body* reversal bebas kunci kuantitas/item independen, dan multiset `(account_code, kebalikan side, amount_minor)` pada `ledger_entries` reversal identik dengan induk. Jika menyimpang, proyeksi event reversal ditolak (*fail-closed*) tanpa mengubah stok maupun status induk.

### 4. Skema Proyeksi & Filter Katalog Lengkap (Migrasi `0020`)
1. Tabel `atago.projected_events` (`tenant_id`, `event_id`, `event_type`, `status` `ACTIVE|REVERSED`, `reversed_by_event_id`, `projected_at`) di bawah `FORCE ROW LEVEL SECURITY` dan hak `SELECT, INSERT, UPDATE` untuk `atago_projector` mencegah penerapan ganda dan mengunci transisi `ACTIVE -> REVERSED`.
2. *View* `atago.v_active_cashier_catalog` (`WITH (security_invoker = true)`) menyaring `WHERE sku IS NOT NULL AND item_name IS NOT NULL AND selling_price_minor IS NOT NULL AND is_active = true`, dengan `GRANT SELECT` untuk `atago_cashier_reader` dan `atago_owner_reader`.

### 5. Runtime Proyektor (`crates/atago-projector`)
- *Crate* workspace baru `crates/atago-projector` memuat:
  1. Reduktor murni *Pure CmRDT* (tanpa I/O dan tanpa *float*) yang dapat dipakai bersama oleh server proyektor, `atago-vault-sql`, dan `atago-sim`.
  2. Pekerja proyeksi CLI yang membuka koneksi basis data sebagai *role* `atago_projector`, membaca `append_only_ledger` dan `ledger_entries` secara inkremental berdasarkan `projection_offsets`, serta memutakhirkan `cashier_catalog_projections` dan `projected_events` per tenant dalam transaksi RLS.

### 6. Jam Server Jalur A & `rebuild_projection_cache` (`atago-server` & `atago-vault-sql`)
1. `atago-server` menambahkan field `server_now_micros: i64` (di-encode sebagai `CborValue::Uint(u64)`) pada respons CBOR `POST /v1/sync/ingest` dan `POST /v1/sync/status`.
2. `atago-vault-sql` memajukan `local_meta.last_local_occurred_at = max(last_local_occurred_at, server_now_micros)` secara atomik saat merekonsiliasi balasan Jalur A, menyimpan tabel cache katalog dan stok lokal di SQLCipher, serta mengimplementasikan `GuardedDb::rebuild_projection_cache` (*deterministic full-fold* dari *snapshot* server + *event* lokal berstatus `{ACKED, PENDING, SENT}`, mengecualikan `REJECTED`, `SUPERSEDED`, `NEEDS_RECOVERY`, dan event karantina sebelum rilis *owner*).

## Alternatif yang ditolak

- **Menyimpan kuantitas pecahan sebagai *float* CBOR:** Ditolak karena SAD Bagian 4.1 melarang *float* dalam CBOR deterministik akibat risiko perbedaan pembulatan lintas platform.
- **Menambahkan pemeriksaan khusus `"sale"` / `"sale_reversal"` ke dalam `atago_core::admit()`:** Ditolak karena `admit()` dan urutan `#1`–`#15` merupakan kontrak inti lintas-modul yang beku; validasi bentuk khusus modul dilakukan di pembangun modul dan proyektor.
- **Menambah modul proyektor di dalam `crates/atago-admit`:** Ditolak demi menjaga pemisahan batas hak istimewa antara *role* `atago_admit` dan `atago_projector`.

## Konsekuensi

- Modul POS pertama (`M-1`) dapat berjalan ujung-ke-ujung (klien lokal SQLCipher -> Jalur A `atago-server` -> `atago-admit` -> `atago-projector` -> `v_active_cashier_catalog`) tanpa mengubah satu byte pun pada kontrak kriptografi dan protokol inti.
- Workspace bertambah satu *crate* (`crates/atago-projector`) dan satu berkas migrasi (`db/migrations/0020_pos_m1_projections.sql`).
- Modul lanjutan di luar cakupan `M-1` (`item_cost_projections`/HPP, diskon, pajak, *shift*, manajemen katalog/harga `StrictLww`) akan memiliki fondasi tipe, proyektor, dan cache lokal yang siap diperluas.

## Bukti

- **Rangkaian gerbang workspace (`scripts/gates.sh`):** Lulus penuh (**13/13** gerbang lulus, `56 lolos, 0 gagal`, `advisories ok, bans ok, licenses ok, sources ok`, `OK gates`) setelah implementasi Tahap 1 `ADR-0121` dan perbaikan pemulihan/HLC di `atago-vault-sql`.
- **Uji integrasi E2E PostgreSQL & `atago-projector`:** Terverifikasi pada klaster PostgreSQL 18 sementara yang menerapkan migrasi hingga `0020_pos_m1_projections.sql` melalui `crates/atago-projector/tests/db_projector.rs` dan `scripts/test_db_projector.sh` (commit `6f5c8d9`), serta verifikasi awal pada `d53dcc7`:
  - Penolakan sesi lintas-tenant (`SessionTenantMismatch`), proyeksi `"sale"` (termasuk transisi stok & `oversell_flag`), idempoten antar-batch, serta proyeksi `"sale_reversal"` (pemulihan stok, `oversell_flag` kembali `false`, status induk `REVERSED`, dan kemajuan `last_ledger_seq`).
  - Isolasi `FORCE RLS` dan hak peran (`atago_cashier_reader` dapat membaca `v_active_cashier_catalog` namun ditolak membaca `item_cost_projections`; `atago_projector` ditolak melakukan `DELETE` pada `cashier_catalog_projections` maupun `projected_events`).
  - Kasus negatif pada `run_projection_batch`: pembatalan ganda ditolak dengan `DuplicateReversal` (tanpa memajukan `last_ledger_seq`) dan ketidaksesuaian baris jurnal antara payload dan `ledger_entries` ditolak dengan `JournalEntriesMismatch`.
  - Entrypoint CLI `run_projector_main` terverifikasi mengembalikan `EXIT_OK` pada tenant valid dan `EXIT_RUNTIME_ERROR` pada ketidaksesuaian sesi/tenant.
- **Commit implementasi:** `d53dcc7` (`feat(pos-m1): implement sale and sale_reversal projection stage 1 (ADR-0121)`).

## Batas bukti (jujur)

- Modul `M-1` hanya mencakup penjualan tunai minimal (`CASH` / `SALES`), pembatalan penuh (`sale_reversal` dengan `StepUpPolicy::Required`), dan proyeksi stok `cashier_catalog_projections`. Penulisan `item_cost_projections` (HPP/margin/payout), event manajemen katalog/harga (`StrictLww`), pembatalan parsial, serta integrasi UI Flutter berada di luar cakupan ADR ini.
- Pengujian E2E PostgreSQL (`db_projector.rs` & `scripts/test_db_projector.sh`) kini mencakup alur utama `"sale"`/`"sale_reversal"`, `oversell_flag`, pembatasan RBAC/RLS, `DuplicateReversal`, `JournalEntriesMismatch`, dan CLI `run_projector_main`; skenario tambahan seperti *reversal* atas target tidak aktif/belum terproyeksi atau pengujian langsung *runner* `test_db_projector.sh` di dalam `gates.sh` masih dapat diperluas bila diperlukan.
