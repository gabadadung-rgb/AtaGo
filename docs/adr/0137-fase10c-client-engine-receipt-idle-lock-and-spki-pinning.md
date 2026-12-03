# ADR-0137: Crate `atago-client-engine` — Mesin State Klien Tunggal, `ReceiptViewState`, `SessionLocked`, dan *SPKI Pinning* (`Fase 10C`)

- **Status:** Diterima untuk Spesifikasi Fase 10C
- **Tanggal:** 2026-12-03
- **Komponen:** `atago-client-engine`, `atago-vault-sql`, `scripts/check_deny.sh`, `Cargo.toml`, `Cargo.lock`
- **ADR Terkait:** `ADR-0111`, `ADR-0112`, `ADR-0116`, `ADR-0121`, `ADR-0122`, `ADR-0135`, `ADR-0136`

## 1. Konteks
`ADR-0122` dan `docs/SAD-v0.4.7.md` Bagian 2.1, 6.2, 12, dan 13 mewajibkan arsitektur *Shared Rust Core + Thin UI* untuk seluruh klien kasir Kelas A sebelum masuk ke adaptor OS masing-masing (**Fase 11A–11C**):
1. Seluruh logika uang (`i64` satuan minor), stok presisi tetap (`QTY_SCALE = 10_000`), perakitan `body.entries`, pembulatan/kembalian, serta pembentukan struk siap cetak **`ReceiptViewState`** wajib hidup di satu mesin state Rust (`atago-client-engine`) yang menerima *Intent* dan memancarkan snapshot **`AppViewState`**, sehingga UI Kotlin/Swift/Desktop/Web bebas logika uang.
2. Operasi berat (*Argon2id*, transaksi SQLCipher, sinkronisasi Jalur A CBOR+`zstd`) wajib berjalan asinkron di luar *UI Main Thread* (*off-main-thread*), disertai pemantauan **`IdleLock`** 5 menit dan ganti *shift* yang menolkan (*zeroize*) DEK serta kunci aktor lalu memancarkan sinyal **`EngineEvent::SessionLocked`**.
3. Komunikasi Jalur A menuju `atago-server` wajib menegakkan **TLS 1.3** (*cipher suite* ketat, menolak TLS `<= 1.2`) dan ***SPKI Pinning*** (minimal 2 pin unik non-nol per host), serta rekonsiliasi status `REJECTED`/`NEEDS_RECOVERY` secara bersih di SQLCipher lokal.

## 2. Keputusan Arsitektur

### 2.1 Struktur Crate & Pagar Kompiler (`atago-client-engine`)
1. **Isolasi Pagar Kompiler (`lib.rs`, `constants.rs`, `error.rs`, `types.rs`):**
   - Menambahkan anggota workspace `crates/atago-client-engine` di `Cargo.toml` dengan `#![forbid(unsafe_code)]` serta 8 lint ketat (`unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `indexing_slicing`, `float_arithmetic`, `fallible_impl_from`) dan nol `#[allow(...)]`.
   - Seluruh batas dan kuota didefinisikan sebagai konstanta eksplisit di `constants.rs` (`MIN_SPKI_PIN_COUNT`, `MAX_SPKI_PIN_COUNT`, `MAX_SYNC_BATCH_EVENTS`, `MAX_ZSTD_COMPRESSED_BYTES`, `MAX_HTTP_RESPONSE_BYTES`, `DEFAULT_ZSTD_LEVEL`, `RECEIPT_WIDTH_CHARS`, `STRICT_TLS13_CIPHERSUITES`).
   - `ClientEngineError` memakai pesan bahasa Indonesia netral (*no-blame*) dan mencegah kebocoran PIN, DEK, kunci privat, maupun payload mentah pada implementasi `Debug` dan pesan galat.

### 2.2 Mesin State Unidirectional, Akuntansi Integer, & `ReceiptViewState` (`engine_core.rs`, `receipt.rs`)
1. **Satu Sumber State Klien (`ClientEngineCore`):**
   - Menyediakan `open`, `view_state`, `poll_lock_state`, `lock_shift_change`, dan `dispatch_local` di atas arsitektur `Intent -> AppViewState & EngineEvent`.
   - Mengelola siklus kasir lengkap: provisi/buka *vault* (`ProvisionVaultRequest`, `UnlockVaultRequest`), pemuatan katalog kasir bebas HPP (`CatalogItemView`), manipulasi keranjang (`CartViewState`), penjualan `"sale"`, pembatalan berotorisasi *step-up* `"sale_reversal"` (`StepUpApproverCredentials`), ringkasan *outbox* (`OutboxSummaryView`), dan pemulihan rantai lokal (`RecoverableEventView`).
2. **Struk Deterministik Bebas *Float* (`receipt.rs`):**
   - `build_receipt_view`, `format_idr_minor`, dan `format_qty_scaled` membentuk `ReceiptViewState` (`ReceiptKind::Sale` / `ReceiptKind::SaleReversal`, `ReceiptLineView`) memakai aritmetika integer aman (`i64`/`u64`) dan lebar cetak standar `RECEIPT_WIDTH_CHARS`.

### 2.3 Eksekusi *Off-Main-Thread* & Sinyal `SessionLocked` (`worker.rs`)
- `ClientEngineHandle::spawn` menjalankan `ClientEngineCore` di atas *thread* pekerja terpisah dengan Tokio `LocalSet`, sehingga *UI Main Thread* tidak pernah tersendat oleh `Argon2id`, SQLCipher, maupun I/O jaringan Jalur A.
- Setiap kedaluwarsa *idle lock* (`poll_lock_state`) atau penutupan *shift* (`lock_shift_change`) menolkan rahasia sesi di `GuardedDb` dan memancarkan `EngineEvent::SessionLocked(SessionLockReason)` melalui kanal `broadcast` ke UI pemanggil.

### 2.4 Transpor Jalur A TLS 1.3 + *SPKI Pinning* & HTTP/1.1 Terbatas (`spki_tls.rs`, `wire_client.rs`)
1. **Penegakan TLS 1.3 & Pinning (`spki_tls.rs`):**
   - `SpkiPinSet::new` mewajibkan `>= MIN_SPKI_PIN_COUNT` (2) pin SHA-256 SPKI unik dan tidak bernilai nol (dengan batas atas `MAX_SPKI_PIN_COUNT`).
   - `validate_https_endpoint` memastikan skema HTTPS valid dan `build_strict_tls13_connector` menegakkan TLS 1.3 dengan `STRICT_TLS13_CIPHERSUITES` serta verifikasi pin SPKI sertifikat daun melalui `compute_leaf_spki_sha256_from_cert_pem`.
2. **Pembingkaian HTTP/1.1 Terbatas (`wire_client.rs`):**
   - Mengimplementasikan klien HTTP/1.1 langsung di atas `tokio_openssl::SslStream` (`tokio::io`) yang mendukung `Content-Length`, `Transfer-Encoding: chunked`, dan EOF `Connection: close`, dengan pemeriksaan injeksi header CRLF, penyangga permintaan `Zeroizing`, batas respons `MAX_HTTP_RESPONSE_BYTES`, serta pengodean CBOR + `zstd` (`encode_ingest_request_from_stored`, batas `MAX_ZSTD_COMPRESSED_BYTES`).

### 2.5 Pembantu Terjaga `GuardedDb` (`atago-vault-sql`) & Audit Gerbang (`scripts/check_deny.sh`)
- Menambah pembantu sesi terjaga pada `crates/atago-vault-sql` (`guarded.rs`, `record.rs`, `recovery.rs`, dan uji `tests/client_outbox_helpers.rs`): `device_id`, `read_local_event_cbor`, `list_outbox_entries`, `list_pending_envelopes`, `read_outbox_envelopes`, dan `mark_outbox_sent_and_advance_hwm` (mewajibkan sesi tidak terkunci dan tidak ada permintaan wipe tertunda).
- Mendaftarkan `"atago-client-engine"` pada daftar `LOCAL_UNLICENSED` di `scripts/check_deny.sh` agar audit lisensi workspace (`cargo-deny`) tetap ketat terhadap seluruh pustaka pihak ketiga tanpa melemahkan `deny.toml` maupun uji mutasi `check_deny`.

## 3. Alternatif yang Ditolak
- **Menarik `hyper` fitur `"client"`, `hyper-util`, dan `http-body-util` di `[dependencies]`:** Ditolak karena `atago-server` hanya mengunci fitur server `hyper` di `Cargo.lock` sehingga klien `hyper` menarik dependensi tambahan (`try-lock`, `want`) yang gagal di lingkungan *build* offline serta menambah jejak biner klien yang tidak diperlukan. Implementasi pembingkaian HTTP/1.1 terbatas langsung di atas `SslStream` menjaga graf dependensi ramping (`CLAUDE.md §8`).
- **Menghitung subtotal/kembalian atau penjadwalan `IdleLock` di UI OS masing-masing:** Ditolak sesuai `ADR-0122` karena memicu divergensi pembulatan antar platform dan berisiko menyisakan kunci sesi terbuka saat transisi UI.
- **Mengizinkan 1 SPKI pin atau *fallback* TLS 1.2:** Ditolak sesuai `SAD §2.1` yang mewajibkan rotasi kunci aman minimal 2 pin dan penolakan TLS `<= 1.2`.

## 4. Konsekuensi
- Mesin state klien tunggal `atago-client-engine` siap dibungkus oleh FFI tipis Android (`Fase 11A`), Desktop/`atago-agent` (`Fase 11B`), dan iOS (`Fase 11C`) tanpa menggandakan logika bisnis POS maupun kriptografi sesi.
- Tidak ada perubahan pada `atago_core::admit()`, kontrak biner Bagian 4, Vektor Emas `001`–`004`, maupun migrasi PostgreSQL `0001..0028`.
- **Fase 10C** pada `ROADMAP.md` resmi ditutup (**Selesai (`ADR-0137`)**) dan fokus berpindah ke **Fase 11A (`ADR-0138`)**.

## 5. Bukti
- `cargo fmt` & `cargo clippy --offline -p atago-vault-sql -p atago-client-engine --all-targets -- -D warnings`: lulus dengan 0 peringatan dan 0 `#[allow(...)]`.
- `cargo test --offline -p atago-vault-sql -p atago-client-engine --locked`: seluruh uji integrasi `client_outbox_helpers` dan `cashier_flow_and_security.rs` (`full_cashier_flow_sync_recovery_and_idle_lock` dan `negative_security_tests_spki_tls_locks_and_redaction`) lulus penuh.
- `bash scripts/check_exec_modes.sh`: lulus.
- `bash scripts/gates.sh`: **13/13 LULUS** (`fmt`, `secrets`, `produksi`, `clippy`, `test`, `test workspace`, `core no getrandom`, `uji core no getrandom`, `uji check_secrets`, `uji gates`, `uji gates strict`, `uji check_deny` 68/68, `deny`).
- `cargo run --offline -p atago-sim --locked -- --seed 42`: `OK atago-sim seed=42 scenarios=24 ledger_events=20 retries=7 digest=82c41a4857fbc74c...be8d20b41`.

## 6. Batas Bukti
- Pengujian Jalur A TLS 1.3 + *SPKI Pinning* pada `cashier_flow_and_security.rs` memakai *endpoint* TLS lokal in-process dan `MockLedger`, serta memakai `StaticSecurityAdapter`; verifikasi terhadap *server* `atago-server` penuh dan adaptor *hardware* OS nyata (`Android Keystore`/`BiometricPrompt`/printer ESC/POS, Desktop CNG/TPM, iOS `Secure Enclave`) dicatat pada **Fase 11A–11C**.
- Pembersihan halaman memori OS/allocator di luar jangkauan `#![forbid(unsafe_code)]` tetap tercatat sebagai batas `[B]` sebagaimana `ADR-0064`, `ADR-0116`, dan `ADR-0136`.
