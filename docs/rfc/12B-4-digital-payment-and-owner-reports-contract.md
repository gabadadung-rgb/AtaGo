# RFC: Kontrak Pembayaran Digital Multi-Kanal (QRIS Statis/Dinamis, Virtual Account, EDC), Multi-Payment Saga, PPOB Non-Custodial, & Laporan Owner Multi-Cabang (`12B-4`)

- **Status:** Kontrak Normatif Final (`12B-4 v2` — Multi-Vendor Non-Custodial, *PCI-DSS Zero-Scope*, siap diratifikasi ke `ADR-0170`)
- **Tanggal:** 2026-12-14
- **Acuan:** `docs/SAD-v0.5.0.md` (§4, §6.2, §7.5, §8.2), `docs/rfc/multi-industry-kernel-and-sembako-contract.md` (`12B-0 v5`), `docs/rfc/12B-0-v5-errata.md` (`E-001`–`E-227`), `docs/adr/0168-fase12b3-checkpoint-v6-and-mmr.md`, `docs/adr/0169-fase12b3i-thin-ui-and-deterministic-sim.md`, `ROADMAP.md` §3
- **Komponen Terkait:** `atago-core`, `db/migrations` (`0048`–`0049`), `atago-admit`, `atago-projector`, `atago-server`, `atago-client-engine`, `atago-ffi`, `atago-sim`

---

## 1. Prinsip Mutlak, Model Non-Custodial Multi-Vendor, & Zona Beku

### 1.1 Zona Beku (`Zero Regression`)
1. Kontrak byte `SAD §4`, fungsi murni `atago_core::admit()`, enum `Decision` / `RejectCode`, pemeriksaan `#1`–`#15`, Vektor Emas `001`–`004`, preimage `"ATAGO_APPROVE_V1:" || preimage`, migrasi PostgreSQL `0001..0047`, `deny.toml`, dan `CHANGELOG.md` **tetap beku 100%**.
2. **Zero Backdoor ke Buku Besar:** Tidak ada *webhook*, respons API eksternal, maupun panggilan klien yang boleh menulis langsung ke `append_only_ledger`. Setiap perubahan saldo pembukuan wajib berupa event CBOR deterministik bertanda tangan kriptografi yang masuk lewat `sync_inbox` dan lulus `atago_core::admit()` profil `Production`.
3. **Aritmetika Integer Murni:** Seluruh nominal uang dan kuantitas menggunakan integer murni (`i64`/`u64`, akumulator `i128`/`u128` dengan `checked_*`, `QTY_SCALE = 10_000`) tanpa *floating point*.

### 1.2 Model Non-Custodial & Bebas *Vendor Lock-In*
AtaGo beroperasi mutlak sebagai penyedia perangkat lunak (*non-custodial*) dan **tidak pernah menampung, meneruskan, atau mencairkan dana milik warung/pelanggan**:
1. **`ProviderRoutingMode::PlatformSubAccount` (Mode Utama — *Zero-Friction Onboarding*):**
   - Pemilik warung cukup mengisi KYC singkat dan **nomor rekening pencairan** di aplikasi Owner AtaGo.
   - Server Jalur B mendaftarkan warung ke mitra *Payment Gateway* berizin Bank Indonesia atau mitra Biller/Agregator PPOB guna memperoleh **`provider_sub_account_id`** / **`provider_sub_agent_id`**.
   - Pencairan QRIS Dinamis & VA dikirim langsung oleh *Payment Gateway* ke rekening bank warung setelah potongan MDR otomatis. Deposit PPOB diisi langsung oleh pemilik warung ke **Virtual Account Top-Up** milik sub-agennya di sisi Biller.
2. **`ProviderRoutingMode::TenantOwnedCredentials` (Mode Cadangan Opsional):**
   - Mendukung toko besar/jaringan yang membawa kunci API *gateway*/biller sendiri (disimpan terenkripsi KMS/OpenBao per profil tenant).
3. **Isolasi Multi-Vendor (Port Heksagonal):**
   - `atago-core`, `atago-admit`, `append_only_ledger`, dan `atago-projector` **tidak pernah mengenal nama vendor**. Seluruh dialek API, format *webhook*, dan skema tanda tangan dikurung di belakang *trait* `PaymentGatewayPort`, `PpobBillerPort`, dan `EdcTerminalPort` di `atago-server` / lapisan adaptor.

### 1.3 *PCI-DSS Zero-Scope*, *Zero-HPP Isolation* (`SAD §8.2`), & Anti-PII (`UU PDP`)
1. ***PCI-DSS Zero-Scope*:** Data sensitif kartu (**PAN mentah, CVV/CVC, Track 1/2, tanggal kedaluwarsa, nama pemegang kartu**) **dilarang keras** menyentuh memori Rust, SQLCipher, log, maupun `append_only_ledger`. Sistem hanya mencatat metadata non-sensitif (`RRN`, `Approval Code`, nomor batch/trace, merek jaringan, jenis debit/kredit).
2. **Anti-PII di Buku Besar (`UU PDP`):** Data KYC mentah (NIK/KTP/NPWP), nomor rekening mentah, nomor HP/ID Meter PLN/BPJS mentah, serta nomor token PLN mentah **haram** masuk ke `append_only_ledger` maupun `sync_inbox`. Buku besar hanya menyimpan digest `BLAKE3` berdomain; teks tampilan tersamar (*masked*, mis. `BCA ••••1234`) dan token cetak hidup di tabel operasional ber-RLS.
3. **Isolasi *Zero-HPP* (`SAD §8.2`):** Harga modal Biller (`biller_cost_minor`), saldo `PPOB_DEPOSIT_BALANCE`, HPP MAC (`sale_stock_allocations`), dan seluruh laporan keuangan Owner **tidak pernah** dikirim ke klien kasir, `AppViewState`, `ReceiptViewState`, maupun `atago-ffi`. Seluruh tabel proyeksi baru wajib `FORCE ROW LEVEL SECURITY`, `REVOKE ALL` bagi `atago_cashier_reader`, `atago_api_user`, dan `PUBLIC`, serta hak `SELECT` terbatas bagi `atago_owner_reader` dan `atago_auditor`.

---

## 2. Delta Daftar Akun (COA), Kanal Pembayaran, EDC, & Multi-Payment Saga

### 2.1 Delta Daftar Akun (`ACCOUNT_CODE_MAX_LEN = 32` byte)
Seluruh akun baru mematuhi pemeriksaan `#10` (`<= 32` byte ASCII huruf besar + garis bawah):

| `account_code` | Panjang | Kategori | Saldo Normal | Akses Baca | Fungsi Eksak |
|---|---:|---|---|---|---|
| `CLEARING_DIGITAL_PAYMENT` | 24 byte | Aset (Kliring) | `DEBIT` | Owner & Auditor | Penampung sementara QRIS Dinamis & VA sebelum *settlement* |
| `CLEARING_EDC_DEBIT` | 18 byte | Aset (Kliring) | `DEBIT` | Owner & Auditor | Penampung sementara transaksi Kartu Debit EDC sebelum *batch settlement* |
| `CLEARING_EDC_CREDIT` | 19 byte | Aset (Kliring) | `DEBIT` | Owner & Auditor | Penampung sementara transaksi Kartu Kredit EDC sebelum *batch settlement* |
| `PAYMENT_GATEWAY_FEE` | 19 byte | Beban | `DEBIT` | Owner & Auditor | Beban potongan MDR seluruh kanal digital & EDC (*Zero Surcharge* sesuai PBI BI) |
| `CUSTOMER_OVERPAYMENT_LIABILITY` | 30 byte | Liabilitas | `CREDIT` | Owner & Auditor | Penampung dana *late/orphan webhook* yang wajib dikembalikan ke pembeli |
| `PPOB_DEPOSIT_BALANCE` | 20 byte | Aset | `DEBIT` | Owner & Auditor | Saldo deposit sub-agen warung di sisi Biller PPOB |
| `PPOB_SALES` | 10 byte | Pendapatan | `CREDIT` | Owner & Auditor | Pendapatan bruto penjualan produk PPOB ke pelanggan |
| `PPOB_BILLER_COST` | 16 byte | Beban Pokok | `DEBIT` | Owner & Auditor | Harga modal Biller PPOB (`biller_cost_minor`, terisolasi *Zero-HPP*) |

### 2.2 Aljabar Akuntansi Multi-Kanal (Anti-Hitung Ganda)

| Kanal (`method_code`) | Sifat Jaringan | Akun Debit saat `sale` (`body.entries`) | Perilaku di Meja Kasir | Jurnal Penutup `digital_payment_settled` |
|---|---|---|---|---|
| `CASH` | *Offline* | `CASH_DRAWER` | Langsung cetak struk | *(Tidak perlu settlement)* |
| `BANK_QRIS` *(QRIS Statis)* | *Offline-first* | `BANK_QRIS` *(bruto, kontrak `12B-3` utuh)* | Verifikasi visual lalu cetak struk | `STATIC_MDR_DEDUCTION`: `DEBIT PAYMENT_GATEWAY_FEE` (`mdr`) / `CREDIT BANK_QRIS` (`mdr`) |
| `DIGITAL_CLEARING` *(QRIS Dinamis)* | *Online-first* (Jalur B) | `CLEARING_DIGITAL_PAYMENT` *(bruto)* | Nominal terkunci; menunggu *webhook* `PAID` (tersedia tombol cek status atau alih ke Tunai/QRIS Statis) | `CLEARING_SETTLEMENT`: `DEBIT BANK_QRIS`/`BANK_TRANSFER` (`net`) + opsional `DEBIT PAYMENT_GATEWAY_FEE` (`mdr`) / `CREDIT CLEARING_DIGITAL_PAYMENT` (`gross`) |
| `DIGITAL_CLEARING` *(Virtual Account)* | *Online-first* (Jalur B) | `CLEARING_DIGITAL_PAYMENT` *(bruto)* | Dapat menerbitkan nota berstatus *Menunggu Pembayaran VA*; bila kedaluwarsa dibatalkan via `sale_reversal` (*step-up*) | `CLEARING_SETTLEMENT`: `DEBIT BANK_TRANSFER` (`net`) + opsional `DEBIT PAYMENT_GATEWAY_FEE` (`mdr`) / `CREDIT CLEARING_DIGITAL_PAYMENT` (`gross`) |
| `EDC_DEBIT` *(Kartu Debit)* | *Offline / ECR* | `CLEARING_EDC_DEBIT` *(bruto)* | *Standalone EDC* (input RRN/Approval Code) atau *ECR* | `CLEARING_SETTLEMENT`: `DEBIT BANK_TRANSFER` (`net`) + opsional `DEBIT PAYMENT_GATEWAY_FEE` (`mdr`) / `CREDIT CLEARING_EDC_DEBIT` (`gross`) |
| `EDC_CREDIT` *(Kartu Kredit)* | *Offline / ECR* | `CLEARING_EDC_CREDIT` *(bruto)* | *Standalone EDC* (input RRN/Approval Code) atau *ECR* | `CLEARING_SETTLEMENT`: `DEBIT BANK_TRANSFER` (`net`) + opsional `DEBIT PAYMENT_GATEWAY_FEE` (`mdr`) / `CREDIT CLEARING_EDC_CREDIT` (`gross`) |
| `AR_CREDIT` / `CUSTOMER_ADVANCE` | *Offline* | `AR_RECEIVABLE` / `CUSTOMER_ADVANCE_LIABILITY` | Mengikuti kontrak `12B-3F` | *(Diselesaikan lewat `debt_settlement`)* |

### 2.3 Perluasan Aditif `PaymentLegKind` & `EdcTerminalPort`
1. **Perluasan `PaymentLegKind` (`sale` / `sale_authorized` schema 2):** Lima metode eksisting (`CASH`, `BANK_QRIS`, `BANK_TRANSFER`, `AR_CREDIT`, `CUSTOMER_ADVANCE`) tidak berubah. Ditambahkan 3 varian aditif:
   - `"DIGITAL_CLEARING"` $\rightarrow$ `CLEARING_DIGITAL_PAYMENT` (wajib `external_ref` `1..=64` byte memuat referensi intent).
   - `"EDC_DEBIT"` $\rightarrow$ `CLEARING_EDC_DEBIT` (wajib `external_ref` `1..=64` byte memuat `acquirer:approval_code` atau `RRN`).
   - `"EDC_CREDIT"` $\rightarrow$ `CLEARING_EDC_CREDIT` (wajib `external_ref` `1..=64` byte memuat `acquirer:approval_code` atau `RRN`).
2. **Penggabungan Jurnal Multi-Kartu:** Sesuai `SPEC-12B3-020`, beberapa kaki sejenis (mis. 2 kartu kredit dengan RRN berbeda) tetap tersimpan rinci di `body.ext.sembako_pack.payment_legs`, sementara `body.entries` menggabungkannya menjadi satu baris `DEBIT` per `account_code`.
3. **Port `EdcTerminalPort`:**
   - **Mode 1 — *Standalone EDC* (Dikirim penuh di `12B-4`, 100% *offline-capable*):** Kasir memasukkan nominal + `RRN`/`Approval Code` dari slip EDC.
   - **Mode 2 — *Integrated ECR* (Kontrak *trait* + *Mock ECR* di `atago-sim`; *driver* USB/Serial/TCP per vendor diparkir di luar `12B-4`):** Mesin EDC menerima `{ amount_minor, invoice_ref, ecr_idempotency_key }` dan membalas `{ status, rrn, approval_code, batch_no, trace_no, card_network, card_kind }`. Bila koneksi putus di tengah transaksi, *retry* `ECR_SALE` buta **dilarang**; wajib menjalankan **`ECR_LAST_TX_INQUIRY`** lebih dahulu untuk mencegah *double-charge*.

### 2.4 Rekayasa Multi-Payment (*Split-Tender Saga* & Invarian Matematika)
1. **Invarian Matematika Multi-Payment (`atago-core`):**
   - **Kekekalan Nilai:** $\sum_{i=1}^{k} L_i.\text{amount\_minor} = \text{net\_payable\_minor}$, dengan $1 \le k \le 8$ (`MAX_PAYMENT_LEGS = 8`) dan setiap $L_i.\text{amount\_minor} \ge 1$.
   - **Pembulatan Tunai pada *Split Payment* (Penguatan `SPEC-12B3-011`):** `rounding_minor > 0` hanya sah jika terdapat minimal 1 kaki `CASH` dan nol kaki `AR_CREDIT`:
     - Untuk **`RoundingDirection::Up` (`ROUNDING_GAIN`):** wajib `rounding_minor <= sum(CASH_legs)`.
     - Untuk **`RoundingDirection::Down` (`ROUNDING_LOSS`):** cukup `sum(CASH_legs) >= 1` (tanpa membatasi `rounding_minor <= sum(CASH_legs)`).
   - **Maksimal 1 Kaki `AR_CREDIT`** dan wajib menyertakan `customer_id`.
2. **Mesin Status Persisten `TenderSaga` di SQLCipher (`atago-client-engine`):**
   - Siklus status: `DRAFT_CART` $\rightarrow$ `COLLECTING_TENDERS` $\rightarrow$ `READY_TO_SEAL` $\rightarrow$ `SEALED`, atau bila dibatalkan saat ada kaki eksternal tertangkap: `COMPENSATING_REQUIRED` $\rightarrow$ `ABORTED_COMPENSATED`.
   - ***Price Freeze*:** Begitu kaki pembayaran pertama berstatus `CAPTURED`, `bill_snapshot_digest` dikunci *read-only* sampai transaksi disegel atau dikompensasi.
   - ***External-First, Residual-Last*:** Alur UI mendorong penangkapan kaki eksternal (EDC / QRIS Dinamis) sebelum menutup sisa dengan Tunai / Kasbon.
   - ***No Silent Drop* & Tahan *Idle Lock*:** Setiap kaki `CAPTURED` langsung di-`fsync` ke SQLCipher. Selama `captured_external_legs > 0`, penghapusan keranjang diam-diam diblokir *fail-closed*.
   - **Kepemilikan Lintas `ShiftChange` & Pemulihan `PinWipe`:**
     - Saat `ShiftChange` dengan `captured_external_legs > 0`, Supervisor dapat mengambil alih `TenderSaga` melalui otorisasi *Step-Up* **`TENDER_SAGA_TAKEOVER`** untuk menyelesaikan atau mengompensasi (void EDC / konversi ke `customer_deposit_in` / refund).
     - Saat `PinWipe` ekstrem, kaki *online* (QRIS Dinamis/VA) otomatis tertangkap di server melalui jalur `ORPHAN_OVERPAYMENT`, sedangkan kaki *offline* (EDC) dipulihkan secara otoritatif melalui slip fisik EDC / rekap *settlement* bank oleh Owner.

---

## 3. Tabel Operasional Multi-Vendor, Gerbang *Webhook*, & *Active Pull Reconciliation*

### 3.1 Profil Multi-Vendor & Multi-Cabang (`DRAINING_ONLY`, Migrasi `0048`)
- **`atago.tenant_payment_profiles`:** `PRIMARY KEY (tenant_id, profile_id)` dengan kolom:
  - `location_id` (`UUID NULL`: `NULL` = berlaku seluruh cabang tenant; `Some(loc)` = NMID / sub-merchant khusus cabang tertentu),
  - `routing_mode` (`PLATFORM_SUB_ACCOUNT` | `TENANT_OWNED_CREDENTIALS`),
  - `provider_code`, `provider_sub_account_id`, `masked_payout_account`,
  - `lifecycle_status` (`PENDING_KYC` | `ACTIVE` | `DRAINING_ONLY` | `SUSPENDED`),
  - `encrypted_credentials_blob` (`BYTEA NULL`, terenkripsi KMS, `NULL` pada mode sub-account).
  - **Aturan Transisi Vendor (`DRAINING_ONLY`):** Saat berpindah vendor, profil lama diubah ke `DRAINING_ONLY` — ditolak untuk membuat `digital_payment_intents` baru, tetapi **tetap sah** memverifikasi dan menutup *webhook*/*polling* *settlement* H+1 dari transaksi sebelumnya.
- **`atago.digital_payment_intents`:** `PRIMARY KEY (tenant_id, intent_id)`, `UNIQUE (tenant_id, provider_code, external_ref)`, terikat pada `profile_id`, `location_id`, `channel_kind` (`DYNAMIC_QRIS` | `VIRTUAL_ACCOUNT`), `method_code` (`BANK_QRIS` | `BANK_TRANSFER`), `gross_minor`, `provider_sub_account_id`, `payment_instruction` (`qr_string` / nomor VA), `status` (`PENDING` | `PAID` | `SETTLED` | `EXPIRED` | `CANCELLED` | `ORPHAN_OVERPAID`), `expires_at_us`, `paid_at_us`, dan `settled_event_id`.
- **`atago.payment_webhook_deliveries`:** `PRIMARY KEY (tenant_id, provider_code, delivery_key)` sebagai pagar idempotensi mutlak bagi *webhook* maupun *active pull* (`payload_sha256`, `source_kind` `WEBHOOK` | `ACTIVE_PULL`, `external_ref`, `received_at_us`, `processing_status`).

### 3.2 Gerbang *Webhook* & `PaymentGatewayPort`
1. **Transport & Verifikasi Kriptografi:** Rute terisolasi `POST /v1/webhooks/payment/{provider}` dan `POST /v1/webhooks/ppob/{provider}` (TLS 1.3 wajib di produksi, batas *body* maksimal **64 KiB**). Tanda tangan diverifikasi secara **waktu-konstan** (*constant-time*) **sebelum** membuka transaksi database:
   - **Adaptor `bi_snap`:** Verifikasi `X-SIGNATURE` (RSA-SHA256 / HMAC-SHA512) atas *string-to-sign* kanonik + jendela anti-*replay* `X-TIMESTAMP` ($\pm 300$ detik).
   - **Adaptor `aggregator_hmac` (gaya Midtrans/Xendit/DOKU):** Verifikasi `SHA-512` / `HMAC-SHA256` / `x-callback-token` waktu-konstan atas field terikat.
   - **Adaptor `mock_sim`:** Khusus uji integrasi & `atago-sim` (tertolak *fail-closed* di profil produksi).
2. **Isolasi Lintas Tenant:** Pada mode `PlatformSubAccount`, server mencocokkan `(provider_code, provider_sub_account_id, external_ref)` terhadap profil berstatus `ACTIVE` atau `DRAINING_ONLY` untuk menentukan tepat satu `tenant_id`. Ketidakcocokan ditolak *fail-closed*.
3. **Rekonsiliasi Aktif (*Active Pull / Polling*):** *Trait* `PaymentGatewayPort` dan `PpobBillerPort` **wajib** menyediakan metode `query_status(external_ref)` yang dipanggil oleh *sweeper* berkala atau tombol cek status manual untuk menutup transaksi `PENDING` saat *webhook* hilang di jaringan. Hasil *active pull* **wajib masuk melalui pagar idempotensi `payment_webhook_deliveries` yang sama persis dengan *webhook***, sehingga kedatangan serentak antara *polling* dan *webhook* mustahil menggandakan *settlement*.
4. **Aktor Layanan Server (`GATEWAY_SETTLER`):** Perangkat virtual + aktor layanan ber-KMS per tenant yang sertifikat kapabilitasnya dikunci **hanya** untuk `["digital_payment_settled", "ppob_settled"]`. Setiap *settlement* ditandatangani (Ed25519 + ML-DSA-65) dan dimasukkan ke `sync_inbox` untuk diverifikasi penuh oleh `atago-admit`.
5. **Penanganan *Late / Orphan Webhook*:** Bila *webhook*/*polling* `PAID`/`SETTLED` masuk setelah `digital_payment_intents` berstatus `CANCELLED` atau `EXPIRED` (kasir telah beralih ke Tunai/EDC), `GATEWAY_SETTLER` menerbitkan `digital_payment_settled` bermode **`ORPHAN_OVERPAYMENT`** ke `CUSTOMER_OVERPAYMENT_LIABILITY`, menandai `needs_review = true`, dan memunculkan `OperationalAlert` berbahasa Indonesia netral (*no-blame*) agar Owner melakukan pengembalian dana.

---

## 4. Spesifikasi Wire CBOR Tertutup `digital_payment_settled` (3 Mode)

### 4.1 Identitas & Kunci Tertutup `body.ext.digital_payment`
- **Registri:** `event_type = "digital_payment_settled"`, `schema = 1`, `JournalPolicy::Required`, `TimePolicy::StrictLww`, `StepUpPolicy::NotRequired`.
- **Namespace:** `body.ext` hanya boleh memuat `"digital_payment"` (melarang `"step_up"`).

| Kunci | Tipe CBOR | Wajib | Aturan Validasi Eksak |
|---|---|---|---|
| `location_id` | `bstr(16)` | Ya | Bukan UUID nol (`!= [0; 16]`), sumber cabang `daily_account_rollups` |
| `clearing_channel` | `tstr` | Ya | `"QRIS_STATIC"` \| `"QRIS_DYNAMIC"` \| `"VIRTUAL_ACCOUNT"` \| `"EDC_DEBIT"` \| `"EDC_CREDIT"` |
| `settlement_bank_account` | `tstr` | Ya | `"BANK_QRIS"` \| `"BANK_TRANSFER"` |
| `settlement_mode` | `tstr` | Ya | `"CLEARING_SETTLEMENT"` \| `"STATIC_MDR_DEDUCTION"` \| `"ORPHAN_OVERPAYMENT"` |
| `external_ref` | `tstr` | Ya | `1..=64` byte UTF-8, tidak kosong/spasi saja, tanpa karakter kontrol (ID transaksi tunggal atau ID batch harian bank/EDC) |
| `gross_minor` | `u64` | Ya | `1..=MAX_AMOUNT_MINOR` |
| `mdr_fee_minor` | `u64` | Ya | `0..=MAX_AMOUNT_MINOR` (`>= 1` wajib pada `STATIC_MDR_DEDUCTION`) |
| `net_settled_minor` | `u64` | Ya | `1..=MAX_AMOUNT_MINOR` |
| `intent_id` | `bstr(16)` | Kondisional | Bukan UUID nol bila hadir; **wajib** pada `ORPHAN_OVERPAYMENT`, opsional pada `CLEARING_SETTLEMENT`, **dilarang** pada `STATIC_MDR_DEDUCTION` |
| `note` | `tstr` | Opsional | `0..=256` byte UTF-8, tanpa karakter kontrol |

- **Invarian Aritmetika (ketiga mode):** `gross_minor == net_settled_minor.checked_add(mdr_fee_minor)` dan `net_settled_minor >= 1`.

### 4.2 Matriks Pemasangan Kanal, Bank Tujuan, & Pencocokan Jurnal 1:1 (`body.entries`)

| `settlement_mode` | `clearing_channel` Sah | `settlement_bank_account` Sah | Baris `DEBIT` Wajib | Baris `CREDIT` Wajib |
|---|---|---|---|---|
| `CLEARING_SETTLEMENT` | `QRIS_DYNAMIC` | `BANK_QRIS` atau `BANK_TRANSFER` | `<bank>` (`net`) + opsional `PAYMENT_GATEWAY_FEE` (`mdr` jika `> 0`) | `CLEARING_DIGITAL_PAYMENT` (`gross`) |
| `CLEARING_SETTLEMENT` | `VIRTUAL_ACCOUNT` | `BANK_TRANSFER` | `BANK_TRANSFER` (`net`) + opsional `PAYMENT_GATEWAY_FEE` (`mdr` jika `> 0`) | `CLEARING_DIGITAL_PAYMENT` (`gross`) |
| `CLEARING_SETTLEMENT` | `EDC_DEBIT` | `BANK_TRANSFER` | `BANK_TRANSFER` (`net`) + opsional `PAYMENT_GATEWAY_FEE` (`mdr` jika `> 0`) | `CLEARING_EDC_DEBIT` (`gross`) |
| `CLEARING_SETTLEMENT` | `EDC_CREDIT` | `BANK_TRANSFER` | `BANK_TRANSFER` (`net`) + opsional `PAYMENT_GATEWAY_FEE` (`mdr` jika `> 0`) | `CLEARING_EDC_CREDIT` (`gross`) |
| `STATIC_MDR_DEDUCTION` | `QRIS_STATIC` | `BANK_QRIS` | `PAYMENT_GATEWAY_FEE` (`mdr`, wajib `>= 1`) | `BANK_QRIS` (`mdr`) |
| `ORPHAN_OVERPAYMENT` | `QRIS_DYNAMIC` \| `VIRTUAL_ACCOUNT` | `BANK_QRIS` (khusus QRIS) atau `BANK_TRANSFER` | `<bank>` (`net`) + opsional `PAYMENT_GATEWAY_FEE` (`mdr` jika `> 0`) | `CUSTOMER_OVERPAYMENT_LIABILITY` (`gross`) |

- Bila `mdr_fee_minor == 0` pada `CLEARING_SETTLEMENT` atau `ORPHAN_OVERPAYMENT`, baris `PAYMENT_GATEWAY_FEE` **dilarang** hadir (jurnal tepat 2 baris). `QRIS_STATIC` ditolak pada `CLEARING_SETTLEMENT` dan `ORPHAN_OVERPAYMENT`.
- **Proyeksi (`atago.digital_payment_settlements`):** Disimpan atomik bersama `daily_account_rollups`. Jika `(tenant_id, clearing_channel, external_ref)` sudah pernah tercatat pada `event_id` berbeda, proyektor tetap menyimpan baris sambil menyalakan **`needs_review = true`** (Opsi A).

---

## 5. Modul PPOB Non-Custodial (`12B-4δ` — Multi-Vendor, Zero-HPP, & *Deterministic Replay*)

### 5.1 Aturan Operasional Kasir, Katalog Kanonik, & *Below-Cost Guard*
1. **Berdiri Sendiri (1 Transaksi = 1 Produk PPOB):** Diproses lewat menu PPOB tersendiri agar status asinkron (`PENDING` $\rightarrow$ `SUCCESS` / `FAILED`) dan cetak ulang Token/SN terikat 1:1.
2. **Wajib Bayar Lunas (Tanpa Kasbon):** Sah hanya untuk `CASH`, `BANK_QRIS`, `BANK_TRANSFER`, `DIGITAL_CLEARING`, `EDC_DEBIT`, dan `EDC_CREDIT`. Pembayaran `AR_CREDIT` maupun `CUSTOMER_ADVANCE` ditolak *fail-closed*.
3. **Dua Skema Produk:** **Prabayar** (pulsa, paket data, token PLN, *e-wallet* — harga tetap katalog) dan **Pascabayar (*Inquiry-Pay*)** (PLN bulanan, PDAM, BPJS — server menjalankan *inquiry* ke Biller terlebih dahulu dan mengunci `bill_amount_minor + customer_admin_minor` pada `ppob_intents` dengan batas kedaluwarsa).
4. **Katalog Kanonik Multi-Vendor:** `ppob_sale` dan `ppob_settled` wajib memakai **`product_code` kanonik milik AtaGo** (`1..=32` byte ASCII `[A-Z0-9_-]`, mis. `PLN_TOKEN_50K`). Pemetaan ke SKU spesifik vendor disimpan pada tabel adaptor **`atago.ppob_provider_sku_map`** sehingga perpindahan vendor Biller tidak pernah memutus kontinuitas laporan produk.
5. **Pagar Anti-Jual-Rugi (*Below-Cost Guard*, Zero-HPP):** Sebelum menembak API Biller di Jalur B, server memverifikasi `biller_cost_minor <= sell_price_minor`. Bila harga modal Biller melampaui harga jual warung, transaksi ditolak *fail-closed* sebelum memotong deposit warung; kasir **tidak pernah** melihat angka modal dan hanya menerima pesan netral: *"Produk sedang tidak tersedia, perlu pembaruan harga oleh pemilik"*.

### 5.2 Anti-PII Digest untuk Buku Besar
- `target_hash = BLAKE3("ATAGO_PPOB_TARGET_V1:" || tenant_id || product_code || raw_target)` (`bstr(32)`, bukan `[0; 32]`).
- `sn_hash = BLAKE3("ATAGO_PPOB_SN_V1:" || tenant_id || intent_id || raw_sn_or_token)` (`bstr(32)`, bukan `[0; 32]`).

### 5.3 Skema Wire CBOR Tertutup 4 Event PPOB (`body.ext.ppob`)

1. **`ppob_deposit_topup`** (`schema = 1`, `StrictLww`, `Required`, `StepUp = Required` alasan `PPOB_DEPOSIT_TOPUP`):
   - Kunci tertutup `body.ext.ppob`: `location_id` (`bstr(16)` non-nil), `topup_id` (`bstr(16)` non-nil), `source_account` (`"CASH_VAULT"` | `"BANK_TRANSFER"`), `amount_minor` (`u64`, `1..=MAX_AMOUNT_MINOR`), `external_ref` (`tstr`, `1..=64` byte), `note` (opsional `0..=256` byte).
   - Jurnal (2 baris, `amount_minor`): `DEBIT PPOB_DEPOSIT_BALANCE` / `CREDIT <source_account>`.

2. **`ppob_sale`** (`schema = 1`, `StrictLww`, `Required`, `StepUp = NotRequired`; **0% `biller_cost_minor`**):
   - Kunci tertutup `body.ext.ppob`: `location_id` (`bstr(16)` non-nil), `intent_id` (`bstr(16)` non-nil), `product_code` (`tstr`, `1..=32` byte `[A-Z0-9_-]`), `product_kind` (`"PREPAID"` | `"POSTPAID"`), `target_hash` (`bstr(32)` non-nil), `payment_method` (`"CASH"` | `"BANK_QRIS"` | `"BANK_TRANSFER"` | `"DIGITAL_CLEARING"` | `"EDC_DEBIT"` | `"EDC_CREDIT"`), `payment_external_ref` (`tstr`, `0..=64` byte; **wajib `1..=64` byte** untuk `DIGITAL_CLEARING`, `EDC_DEBIT`, `EDC_CREDIT`), `sell_price_minor` (`u64`, `1..=MAX_AMOUNT_MINOR`), `customer_admin_minor` (`u64`, `< sell_price_minor`).
   - Jurnal (2 baris, `sell_price_minor`): `DEBIT <akun payment_method>` / `CREDIT PPOB_SALES`.

3. **`ppob_settled`** (`schema = 1`, `StrictLww`, `Required`, `StepUp = NotRequired`; ditandatangani **`GATEWAY_SETTLER`** saat Biller `SUCCESS`, **tidak pernah dikirim ke SQLCipher klien kasir**):
   - Menjamin *deterministic replay* penuh buku besar & `daily_account_rollups` sekaligus menjaga *Zero-HPP* 100%.
   - Kunci tertutup `body.ext.ppob`: `location_id` (`bstr(16)` non-nil), `sale_event_id` (`bstr(16)` non-nil), `intent_id` (`bstr(16)` non-nil), `product_code` (`tstr`, `1..=32` byte), `biller_ref` (`tstr`, `1..=64` byte), `biller_cost_minor` (`u64`, `1..=MAX_AMOUNT_MINOR`), `sn_hash` (`bstr(32)` non-nil).
   - Jurnal (2 baris, `biller_cost_minor`): `DEBIT PPOB_BILLER_COST` / `CREDIT PPOB_DEPOSIT_BALANCE`.

4. **`ppob_refund`** (`schema = 1`, `StrictLww`, `Required`, `StepUp = Required` alasan `PPOB_REFUND_FAILED_BILLER`):
   - Kunci tertutup `body.ext.ppob`: `location_id` (`bstr(16)` non-nil), `sale_event_id` (`bstr(16)` non-nil), `intent_id` (`bstr(16)` non-nil), `refund_method` (`"CASH"` | `"BANK_TRANSFER"`), `refund_minor` (`u64`, `1..=MAX_AMOUNT_MINOR`), `note` (`tstr`, **wajib** `1..=256` byte tanpa karakter kontrol).
   - Jurnal (2 baris, `refund_minor`): `DEBIT PPOB_SALES` / `CREDIT <CASH_DRAWER | BANK_TRANSFER>`.

### 5.4 Tabel PPOB (Migrasi `0049`) & Struk Kasir Bebas HPP
- **`atago.tenant_ppob_profiles`:** `PRIMARY KEY (tenant_id, profile_id)` dengan `location_id` opsional, `routing_mode`, `biller_provider_code`, `provider_sub_agent_id`, `topup_va_display` (*masked*), `lifecycle_status` (`PENDING_KYC` | `ACTIVE` | `DRAINING_ONLY` | `SUSPENDED`), dan `encrypted_credentials_blob` opsional.
- **`atago.ppob_provider_sku_map`:** Pemetaan `product_code` kanonik $\leftrightarrow$ `(biller_provider_code, vendor_sku_code, latest_biller_cost_minor, is_active)` (`REVOKE ALL` kasir).
- **`atago.ppob_intents`:** Menyimpan `intent_id`, `profile_id`, `product_code`, `product_kind`, `customer_target_masked`, `sell_price_minor`, `inquiry_ref`, `biller_status` (`PENDING` | `SUCCESS` | `FAILED` | `NEEDS_REFUND`), `serial_or_token`, dan `expires_at_us`.
- **`atago.ppob_transactions` (`REVOKE ALL` kasir & API):** Proyeksi Owner & Auditor berisi `event_id`, `location_id`, `product_code`, `product_kind`, `sell_price_minor`, `biller_cost_minor`, `biller_status`, `settled_event_id`, `refunded_by_event_id`, dan `needs_review`.
- **`ReceiptKind::PpobReceipt`:** Hanya menampilkan nama produk, nomor tujuan tersamar, nominal bayar pelanggan, status Biller, dan **Token PLN / Serial Number (SN)** — mutlak bebas `biller_cost_minor`.

---

## 6. Perluasan Kode Alasan `ext_step_up` & Matriks Pembatalan

### 6.1 Kode Alasan *Step-Up* Aditif (#25–#27)
24 kode alasan eksisting pada `atago-core::ext_step_up` tetap utuh 100%. Ditambahkan 3 kode aditif:

| No | `reason_code` | Penggunaan | `threshold_value` | `observed_value` |
|---:|---|---|---:|---|
| 25 | `PPOB_DEPOSIT_TOPUP` | Event `ppob_deposit_topup` | `0` | `amount_minor` |
| 26 | `PPOB_REFUND_FAILED_BILLER` | Event `ppob_refund` | `0` | `refund_minor` |
| 27 | `TENDER_SAGA_TAKEOVER` | Otorisasi Supervisor atas `TenderSaga` lintas `ShiftChange` saat `captured_external_legs > 0` | `0` | `captured_total_minor` |

### 6.2 Larangan `general_reversal` & Pembatalan Pra-/Pasca-*Settlement*
- **Dilarang dibalik melalui `general_reversal` (ditolak proyektor):** `digital_payment_settled`, `ppob_deposit_topup`, `ppob_sale`, `ppob_settled`, dan `ppob_refund`.
- **Pembatalan `sale` berkaki EDC/QRIS/VA:**
  - **Pra-*Settlement*:** `sale_reversal` (*step-up*) + *void* di mesin EDC / batal intent *gateway* (saldo akun `CLEARING_*` kembali 0 bersih).
  - **Pasca-*Settlement*:** Jalur resmi adalah `sales_return` (*step-up*, beban MDR tetap dicatat sebagai biaya riil). Jika `sale_reversal` tetap masuk setelah `external_ref` berstatus `SETTLED`, proyektor menandai **`needs_review = true`** (`REVERSAL_AFTER_SETTLEMENT`).

---

## 7. Definisi Matematis 5 Laporan Owner Multi-Cabang, Batas Anti-DoS, & Batas Audit `Checkpoint V6`

### 7.1 Parameter Kanonik, Semantik UTC, & Batas Anti-DoS
- **Koneksi & Isolasi:** Wajib koneksi peran PostgreSQL **`atago_owner_reader`** dengan `SET LOCAL app.current_tenant` (`FORCE RLS`). Sesi kasir atau peran non-owner ditolak *fail-closed*.
- **Cakupan Cabang:** `location_id: Option<Uuid>` (`Some(loc)` = 1 cabang; `None` = konsolidasi lintas seluruh cabang tenant).
- **Semantik Waktu (`UTC` Kanonik):** Parameter `from_date_utc`, `to_date_utc`, dan `as_of_date_utc` berformat ISO-8601 `YYYY-MM-DD` (UTC), selaras 1:1 dengan `daily_account_rollups.business_date_utc` (`ADR-0168`). UI menampilkan label eksplisit `(Hari Buku UTC)`.
- **Batas Anti-DoS & Aritmetika:**
  - `from_date_utc <= to_date_utc`, rentang maksimal **`MAX_REPORT_RANGE_DAYS = 366`** hari inklusif.
  - Paginasi kursor deterministik berbasis *primary key* (tanpa `OFFSET` tak terbatas) dengan `limit` `1..=1000` (bawaan `100`, `MAX_REPORT_PAGE_LIMIT = 1000`).
  - Maksimal **`MAX_TRIAL_BALANCE_ACCOUNTS = 256`** kode akun unik per tenant; akumulator **`i128` $\rightarrow$ `i64`** (*fail-closed* pada *overflow*).

### 7.2 Lima Laporan Owner Multi-Cabang
1. **Laba Rugi (*Income Statement*):**
   - `gross_sales_minor = net_credit(SALES) + net_credit(CONTAINER_SALES)`
   - `sales_deductions_minor = net_debit(SALES_DISCOUNT) + net_debit(SALES_RETURN)`
   - `net_merchandise_revenue_minor = gross_sales_minor - sales_deductions_minor`
   - `net_ppob_revenue_minor = net_credit(PPOB_SALES)` *(neto setelah `ppob_refund`)*
   - `other_operating_income_minor = net_credit(OTHER_INCOME) + net_credit(ROUNDING_GAIN) - net_debit(ROUNDING_LOSS)`
   - `total_net_revenue_minor = net_merchandise_revenue_minor + net_ppob_revenue_minor + other_operating_income_minor`
   - `merchandise_cogs_minor = SUM(sale_stock_allocations.cost_minor) - SUM(restocked sales_return_lines.cost_minor)` *(hanya transaksi aktif dalam rentang tanggal, sesuai `E-143`)*
   - `ppob_biller_cost_minor = net_debit(PPOB_BILLER_COST)` *(dari `daily_account_rollups`, identik dengan `ppob_settled`)*
   - `gross_profit_minor = total_net_revenue_minor - merchandise_cogs_minor - ppob_biller_cost_minor`
   - `mdr_gateway_fee_minor = net_debit(PAYMENT_GATEWAY_FEE)` *(disertai rincian opsional per `clearing_channel` dari `digital_payment_settlements`)*
   - `operating_expenses_minor = net_debit(OPERATING_EXPENSE) + mdr_gateway_fee_minor + net_debit(BAD_DEBT_EXPENSE) + net_debit(CASH_OVER_SHORT) + net_debit(INVENTORY_ADJUSTMENT)`
   - `net_profit_minor = gross_profit_minor - operating_expenses_minor`, dilengkapi `needs_review_count`.
2. **Neraca Saldo (*Trial Balance*):**
   - Akumulasi `daily_account_rollups` s.d. `as_of_date_utc` (urut ASCII `account_code`) dengan verifikasi keras `SUM(total_debit_minor) == SUM(total_credit_minor)`.
   - Menyertakan metadata wajib `inventory_basis: "PRE_MAC_COGS_ADJUSTMENT"`, angka informasi `projected_merchandise_cogs_minor`, serta daftar **`aged_clearing_alerts`** untuk saldo `CLEARING_EDC_DEBIT`, `CLEARING_EDC_CREDIT`, atau `CLEARING_DIGITAL_PAYMENT` yang mengendap **$> 48$ jam ($H+2$)** tanpa *settlement*.
3. **Umur Piutang & Utang (*AR/AP Aging*):**
   - Sumber: `ar_open_invoices`, `customer_advance_balances`, `supplier_ap_settlements`, dan `daily_account_rollups` (`AP_SUPPLIER`, `AP_CONSIGNMENT`).
   - 5 bucket umur (`days_past_due = as_of_date_utc - due_or_issue_date_utc`): `<= 0`, `1–30`, `31–60`, `61–90`, `> 90` hari, plus `customer_advance_minor` dan `needs_review_count`.
4. **Valuasi Persediaan FEFO/MAC & Peringatan Kedaluwarsa:**
   - Sumber: `stock_balances`, `item_cost_projections`, `catalog_uoms`.
   - Total SKU terlacak, total kuantitas fisik (`qty_scaled`), total valuasi modal MAC (`SUM(total_cost_minor)`), daftar item *oversell* (`qty_scaled < 0` / `needs_review = true`), serta 3 bucket FEFO (`expired < as_of`, `<= 7 hari`, `8–30 hari`).
5. **Audit Shift Kasir & Pencocokan EDC:**
   - Sumber: `cashier_shifts`, `treasury_movements`, `daily_closes`, dan rincian kaki bayar non-tunai per shift.
   - Menyajikan selisih kas fisik (`variance_minor`), **Rekap Non-Tunai per Kanal** (`EDC_DEBIT`, `EDC_CREDIT`, `QRIS_STATIC`, `QRIS_DYNAMIC`, `VIRTUAL_ACCOUNT`) untuk dicocokkan langsung dengan *Settlement Slip* mesin EDC, peringatan `aged_clearing_alerts`, serta pengungkapan batas yang diketahui (`SPEC-12B2-002..004`).

### 7.3 Kejujuran Batas Segel `Checkpoint V6 + MMR` (`ADR-0168`)
- Seluruh mutasi keuangan `12B-4` (`PAYMENT_GATEWAY_FEE`, `CLEARING_*`, `CUSTOMER_OVERPAYMENT_LIABILITY`, `PPOB_SALES`, `PPOB_BILLER_COST`, `PPOB_DEPOSIT_BALANCE`) **tersegel penuh** oleh **MMR `append_only_ledger` + `daily_account_rollups`** pada Checkpoint V6 (migrasi `0047`).
- Tabel operasional (`tenant_payment_profiles`, `digital_payment_intents`, `payment_webhook_deliveries`, `tenant_ppob_profiles`, `ppob_provider_sku_map`, `ppob_intents`) dan proyeksi detail *rebuildable* (`digital_payment_settlements`, `ppob_transactions`) dinyatakan eksplisit berada **di luar 14 tabel beku V6** (penyegelan langsung dijadwalkan jika kelak `Checkpoint V7` dibuka).

---

## 8. Kontrak API HTTP Jalur B, *Scope Freeze*, & Peta Eksekusi (`ADR-0170`)

### 8.1 Rute HTTP Baru di `atago-server` (CBOR Deterministik + Zstd, Wajib TLS 1.3)
- **Pembayaran Digital & Profil Multi-Vendor (Jalur B):**
  - `POST /v1/lane-b/digital-payments/profiles/upsert` *(Owner only — aktivasi sub-merchant / update rekening / transisi `DRAINING_ONLY`)*
  - `POST /v1/lane-b/digital-payments/intents/create` *(Buat QRIS Dinamis / VA)*
  - `POST /v1/lane-b/digital-payments/intents/status` *(Cek status + pemicu *active pull*)*
- **Webhook Masuk (Terisolasi, Verifikasi Waktu-Konstan):**
  - `POST /v1/webhooks/payment/{provider}`
  - `POST /v1/webhooks/ppob/{provider}`
- **PPOB Non-Custodial (Jalur B, `12B-4δ`):**
  - `POST /v1/lane-b/ppob/profiles/upsert` *(Owner only — aktivasi sub-agent / lihat VA top-up / `DRAINING_ONLY`)*
  - `POST /v1/lane-b/ppob/inquiry` *(Cek tagihan pascabayar)*
  - `POST /v1/lane-b/ppob/execute` *(Eksekusi PPOB + *below-cost guard* + polling status/SN)*
- **Laporan Owner Multi-Cabang (Sesi Owner + `atago_owner_reader`, `REVOKE` Kasir):**
  - `POST /v1/owner/reports/income-statement`
  - `POST /v1/owner/reports/trial-balance`
  - `POST /v1/owner/reports/aging`
  - `POST /v1/owner/reports/inventory-valuation`
  - `POST /v1/owner/reports/shift-audit`

### 8.2 *Scope Freeze* (*Blast Radius Control*)
Eksplisit berada **di luar ruang lingkup `12B-4`**: (a) *driver* fisik USB/Serial/TCP khusus merek mesin EDC (*Ingenico/PAX/Verifone*), (b) *auto-matching* mutasi rekening koran (*Open Banking*), dan (c) skema *co-funding* diskon/cashback bank. Irisan **`12B-4α`–`12B-4γ`** wajib 100% *shippable* dan lulus `13/13` gerbang mesin secara mandiri sebelum masuk ke **`12B-4δ` (PPOB)**.

### 8.3 Peta Irisan Implementasi (`ADR-0170`)
Setiap irisan mengikuti siklus **TDD Red $\rightarrow$ TDD Green $\rightarrow$ `./scripts/gates.sh` 13/13** dengan pemisahan commit kode dan dokumentasi:
1. **`12B-4α` (`atago-core`):** Parser, validator, & pencocok jurnal `digital_payment_settled` (3 mode, 5 kanal), perluasan aditif `PaymentLegKind` (`DIGITAL_CLEARING`, `EDC_DEBIT`, `EDC_CREDIT`) & aturan pembulatan split-payment, perluasan `ext_step_up` (#25–#27), serta mesin hitung murni 5 Laporan Owner Multi-Cabang (`i128` $\rightarrow$ `i64`).
2. **`12B-4β` (`db/migrations/0048` + `atago-projector` + `atago-admit`):** Migrasi `0048_fase12b4_digital_payments.sql` (termasuk `DRAINING_ONLY`, `location_id`, `FORCE RLS`, izin ketat `atago_owner_reader`), `digital_payment_writer.rs` + `daily_account_rollups`, registrasi `atago-admit`, serta verifikasi `test_db_roles.sh` & `test_db_projector.sh`.
3. **`12B-4γ` (`atago-server` + `atago-client-engine` + `atago-ffi` + `atago-sim` Skenario 30):** `PaymentGatewayPort` (`bi_snap`, `aggregator_hmac`, `mock_sim` + `query_status`), *bridge* `GATEWAY_SETTLER`, 5 endpoint laporan owner, `TenderSaga` SQLCipher (*Standalone EDC* + *Split-Tender* + `TENDER_SAGA_TAKEOVER`), dan Skenario 30 deterministik di `atago-sim` (bit-identik per *seed*).
4. **`12B-4δ` (PPOB Non-Custodial):** 4 event CBOR PPOB di `atago-core`, migrasi `0049_fase12b4d_ppob_non_custodial.sql` (`tenant_ppob_profiles`, `ppob_provider_sku_map`, `ppob_intents`, `ppob_transactions`), proyektor, `PpobBillerPort` + *below-cost guard* + *active pull*, `ReceiptKind::PpobReceipt` bebas HPP, integrasi Laba Rugi Owner, Skenario 31 deterministik, serta penutupan penuh `ADR-0170` & `ROADMAP.md` `12B-4`.
