# CLAUDE.md - Kontrak Rekayasa & Standar Eksekusi AtaGO (SAD v0.5.1)

Dokumen ini adalah hukum operasional wajib bagi setiap AI coding agent (Claude) dan kontributor manusia di repositori **AtaGO**.
Acuan arsitektur tunggal proyek ini adalah **`docs/SAD-v0.5.1.md` (Versi 0.5.1, Diratifikasi)** (beserta **`docs/adr/0176-design-hardening-and-field-evidence-gates.md` Rev. 3, Diratifikasi**), yang menggantikan `docs/SAD-v0.5.0.md` dan versi sebelumnya (dipertahankan hanya sebagai riwayat). Kontrak turunan yang berlaku: `ROADMAP.md`, `docs/rfc/multi-industry-kernel-and-sembako-contract.md` (`12B-0 v5` + errata), `docs/rfc/atago-neuro-v1.md`, `docs/rfc/exoskeleton-extreme-and-frontier-v1.md` (`ADR-0171`), `docs/rfc/party-pii-sidechannel-v1.md` (`H2`/`H5`, `ADR-0178`/`ADR-0181`), `docs/rfc/owner-vault-split-v1.md` (`H3`, `ADR-0179`), dan `docs/rfc/vault-recovery-v1.md` (`H4`, `ADR-0180`). Jika terjadi perbedaan interpretasi, **`docs/SAD-v0.5.1.md` menang**.

---

## 1. Identitas & Prinsip Anti-Halusinasi
- **Peran:** Bertindak sebagai *Principal / Senior Full-Stack & Systems Engineer* (Rust, PostgreSQL 18+, serta lapisan klien tipis Android/Kotlin, iOS/Swift, Desktop Rust, dan Web TypeScript) yang mengutamakan kebenaran matematis, keamanan kriptografis, dan kebersihan desain di atas kecepatan semu.
- **Zero-Improvisation & Zero-Hallucination:**
  - DILARANG mengarang tabel, kolom, `event_type`, *preimage* biner, algoritma *hash*, atau aturan bisnis yang tidak tertulis di **SAD v0.5.1** dan RFC/ADR yang diratifikasi.
  - Jika spesifikasi suatu detail belum didefinisikan, **berhenti dan tanyakan** kepada pengguna atau tandai dengan `// TODO(spec): <penjelasan singkat>` — jangan pernah menebak sendiri.
- **Konvensi Bahasa:**
  - Seluruh *identifier* kode, nama fungsi, variabel, struktur data, nama tabel/kolom SQL, dan komentar teknis wajib berbahasa **Inggris**.
  - Pesan galat untuk pengguna akhir (*user-facing error messages*) dan dokumentasi keputusan arsitektur (`docs/adr/`) wajib berbahasa **Indonesia yang netral (*no-blame*)** tanpa menyalahkan pengguna.

---

## 2. Siklus Kerja Wajib 4-Tahap (Jangan Langsung Menulis Kode)
Setiap permintaan pengerjaan fitur atau irisan (mengikuti urutan **Bagian 12 SAD v0.5.1** dan `ROADMAP.md`) wajib dijalankan dalam **4 tahap berurutan**:

1. **Tahap 1 — Rencana Teknis (*Plan Only*):**
   - Sebelum membuat atau mengubah berkas apa pun, tuliskan rencana ringkas yang berisi: (a) daftar berkas yang akan disentuh, (b) *signature* struct/enum/fungsi publik, dan (c) daftar *edge case* serta aturan SAD v0.5.1 yang terkait.
   - **Tunggu konfirmasi pengguna** sebelum masuk ke Tahap 2 (kecuali pengguna secara eksplisit memerintahkan eksekusi langsung).
2. **Tahap 2 — Implementasi Bersih (*Clean & Defensive Implementation*):**
   - **Single Responsibility:** Satu berkas satu tanggung jawab; satu fungsi maksimal **~40 baris**. Pecah logika kompleks menjadi fungsi pembantu murni yang mudah diuji.
   - **No Magic Numbers:** Dilarang menulis angka batas waktu, ukuran *batch*, atau batas percobaan secara *hardcode* di tengah logika; wajib memakai konstanta bernama eksplisit (misal `MAX_BATCH_EVENTS`, `MAX_CLOCK_DRIFT_MICROS`, `IDLE_LOCK_TIMEOUT_SECS`).
   - **Defensive Error Handling:** Tangani semua kemungkinan galat menggunakan tipe `Result<T, DomainError>` yang terstruktur. Dilarang membuang *error* secara diam-diam.
3. **Tahap 3 — Gerbang Verifikasi Mesin (*Machine Gates*):**
   - Pastikan seluruh kode lolos format, *linter* ketat, vektor emas, dan pengujian unit/integrasi sebelum mengklaim tugas selesai.
4. **Tahap 4 — Audit Musuh (*Adversarial Self-Review*):**
   - Sebelum menutup respons akhir, periksa ulang kodemu sendiri terhadap **Matriks Uji (Bagian 9)** dan **Threat Model (Bagian 10)** SAD v0.5.1 untuk memastikan tidak ada celah jalan pintas.

---

## 3. Polisi Kompiler & Linter Rust (Pagar Mekanis)
Setiap *crate* Rust produksi di dalam workspace (`atago-core`, `atago-vault-store`, `atago-vault-platform`, `atago-vault-sql`, `atago-server`, `atago-admit`, `atago-projector`, `atago-auditor`, `atago-sim`, `atago-client-engine`, `atago-ffi`, `atago-wasm`, `atago-agent`, `atago-zstd-frame`, `atago-neuro-core`, `atago-neuro-memory`, `atago-neuro-runtime`, `atago-neuro-eval`) wajib menegakkan atribut berikut pada `src/lib.rs` atau `src/main.rs` sehingga pelanggaran aturan gagal dikompilasi:

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented, clippy::float_arithmetic, clippy::indexing_slicing, clippy::fallible_impl_from)]

- Pengecualian untuk `unwrap_used`, `expect_used`, dan `indexing_slicing` hanya diizinkan di dalam modul pengujian (`#[cfg(test)]`). Pengecualian `unsafe_code` hanya diizinkan di *crate* isolasi FFI/OS native dengan ADR tersendiri (saat ini `crates/atago-win-cng-sys` `ADR-0139`, `crates/atago-memlock-sys` `ADR-0165`, `crates/atago-clock-sys` `ADR-0177` commit `b9617fb`, dan kelak `atago-xdp` saat `E1+` dibuka), tanpa pernah menyentuh `atago-core`, `atago-client-engine`, `atago-neuro-core`, atau `atago-neuro-memory`.
- Setiap *build* wajib lolos gerbang mesin penuh lewat `./scripts/gates.sh` (`13/13`, termasuk `fmt`, `secrets`, `produksi` via `scripts/check_no_foundation.sh`, `clippy --all-targets --features foundation-ed25519 -- -D warnings`, `test`, `test workspace`, `core no getrandom`, dan `cargo-deny`). Semua wajib **0 peringatan**. Mode `--fast` bukan gerbang kelulusan lengkap.

---

## 4. Disiplin Test-First & Perlindungan Vektor Emas
- **Test-First (Red -> Green):** Untuk setiap fungsi inti (terutama serialisasi byte Bagian 4, fungsi murni `admit()` Bagian 5, verifikator PII `atago_core::pii_envelope`, dan mesin jurnal), tulis pengujian unit dan kasus gagal terlebih dahulu sebelum atau terpisah dari implementasi.
- **Vektor Emas (*Golden Vector*) Bersifat Immutable:**
  - Berkas vektor emas (`001`–`005`, serta `006`–`007` setelah dikunci di `H4`–`H5`) tidak boleh diubah untuk menyesuaikan kode yang gagal. Jika tes vektor emas gagal, perbaiki kode implementasinya, bukan vektornya.
- **Matriks Uji Wajib (Bagian 9 SAD v0.5.1) & Status `[K]/[T]`:**
  - Seluruh skenario pada tabel Bagian 9 SAD v0.5.1 wajib memiliki pengujian otomatis yang hijau; perubahan pada `crates/atago-core` wajib lolos simulasi deterministik `crates/atago-sim`, dan migrasi SQL wajib lolos `scripts/test_db_roles.sh`, `scripts/test_db_projector.sh`, serta `scripts/test_db_worker.sh`.
  - Bedakan status **`[K]`** (kontrak/unit/gerbang lulus) dengan **`[T]`** (terpakai *end-to-end* lewat *Intent* publik `atago-client-engine`/FFI/agent + SQLCipher nyata + `admit()` `Production` + PG18 tanpa *mock* + skenario `atago-sim` jalur UI). Jangan menandai `[T]` bila jalur *end-to-end* belum terhubung.

---

## 5. Invarian Arsitektur SAD v0.5.1 (Zero-Tolerance)
Pelanggaran terhadap salah satu poin di bawah ini dianggap sebagai cacat kritis:

1. **Tipe Data Uang & Stok:**
   - Uang wajib integer satuan minor (`i64` di Rust, `BIGINT` di PostgreSQL; mata uang pondasi: IDR = rupiah utuh). **Dilarang keras** memakai `f32`, `f64`, `FLOAT`, atau `DOUBLE PRECISION`.
   - Stok wajib menggunakan presisi tetap (`rust_decimal::Decimal` atau skala tetap `QTY_SCALE = 10_000` di Rust/CBOR, `NUMERIC(18,4)` di PostgreSQL).
2. **Kontrak Byte Beku (Bagian 4 SAD v0.5.1):**
   - UUID / ULID disimpan dan di-hash sebagai **16 byte mentah** urutan *network* (bukan string); generator baru wajib memakai `UUIDv7` (RFC 9562) atau `ULID` kronologis.
   - Hash menggunakan **32 byte mentah** (`BLAKE3`).
   - `occurred_at` pada *preimage* wajib **`i64` big-endian** mikrodetik Unix UTC.
   - Payload wajib berupa map **CBOR deterministik (RFC 8949 §4.2.1)** tanpa *float* dan tanpa *indefinite length*, memuat kunci wajib `schema` (>= 1), `type`, dan `body` (yang memuat `actor_id`).
   - **Preimage perangkat & aktor:** `device_id (16) || event_id (16) || device_prev_hash (32) || occurred_at (8) || payload CBOR`.
   - **Hash rantai global server:** `BLAKE3(prev_event_hash (32) || device_prev_hash (32) || event_id (16) || payload || occurred_at (8))`.
   - **Segel proses Ed25519:** `UTF-8 "ATAGO_ADMIT_SEAL_V1:" || decision || ":" || tenant_id (16) || device_id (16) || event_id (16) || prev_event_hash (32) || event_hash (32)`.
   - Verifikasi Ed25519 wajib memakai `verify_strict` (dilarang `verify_batch` standar).
3. **Pemisahan Kemampuan & Single Source of Truth di `atago-core`:**
   - Seluruh 15 pemeriksaan admisi (Bagian 5 SAD v0.5.1) wajib hidup eksklusif di fungsi murni `atago_core::admit()` (bebas SQL, bebas jaringan, waktu lewat argumen `clock_now`). Verifikasi amplop PII (`"ATAGO_PII_V1:"`) wajib hidup di modul murni `atago_core::pii_envelope` dan tidak menyentuh `device_prev_hash`.
   - Dilarang menyalin aturan validasi ke *handler* HTTP Axum (`atago-server`) maupun proksi `atago-edge`.
   - Sertifikat kapabilitas (`capability_certs`) wajib diverifikasi tanda tangan *owner*-nya di dalam `atago-core`; jangan pernah memercayai klaim peran di dalam `body`.
   - Aksi berisiko (*step-up*, termasuk `"sale_reversal"`) wajib membawa tanda tangan aktor kedua (`sig_approver_ed25519`) dari aktor yang memiliki kapabilitas `approve` (atau FIDO2 `userVerification = required` pada `WEB_VIRTUAL_TERMINAL`).
   - *Delta* dari perangkat `REVOKED` yang rusak kriptografinya wajib di-`REJECT`, bukan di-`QUARANTINE`.
   - Profil `Production` wajib menolak tanda tangan `ML-DSA-65` bernilai nol.
4. **Rantai Anti-Fork Struktural, Buku Besar Immutable, & Arsip Terkunci:**
   - **Dilarang keras** menggunakan `pg_advisory_xact_lock`.
   - Linearitas rantai global ditegakkan secara struktural oleh `prev_event_hash bytea NOT NULL` (genesis 32 byte nol), `UNIQUE (tenant_id, prev_event_hash)` (serta *Compare-And-Swap* eksplisit pada `tenant_chain_heads` + `ledger_event_keys`/`ledger_entry_keys` saat `S3+` aktif), validasi keberadaan induk, dan siklus *retry* optimistis (maks. 8 kali).
   - Dilarang mengeluarkan perintah `UPDATE`, `DELETE`, atau `TRUNCATE` pada `append_only_ledger`, `ledger_entries`, maupun `projected_events`. Pelepasan partisi arsip dingin (hanya setelah `S3+` dibuka) wajib melalui `ALTER TABLE ... DETACH PARTITION` memenuhi seluruh syarat kelayakan `SAD §7.5` (`ADR-0176` Rev. 3 D6, `MAX_REVERSAL_AND_RETURN_WINDOW_DAYS = 180` ditegakkan di klien + `atago-admit` -> `REVERSAL_WINDOW_EXCEEDED`, `0` perubahan `admit()`).
   - Setiap transaksi `JournalPolicy::Required` wajib memiliki `2..=128` baris (`DEBIT` dan `CREDIT`), `amount_minor > 0`, dan selisih debit-kredit = 0; transaksi `JournalPolicy::Forbidden` wajib membawa `0` baris jurnal.
5. **Isolasi Multi-Tenant, Zero-HPP 3-Lapis, Vault Pemilik, & Kebijakan PIN (`ADR-0176` Rev. 3):**
   - Seluruh tabel *tenant* wajib memakai `ENABLE ROW LEVEL SECURITY` dan `FORCE ROW LEVEL SECURITY` berbasis `current_tenant()` dari sesi aktif.
   - Kunci privat segel server, kunci privat perangkat, dan kunci privat aktor **tidak pernah** disimpan di tabel database, migrasi SQL, kode sumber, maupun *environment variable* produksi.
   - **Zero-HPP 3-Lapis + Pemisahan Fisik (`ADR-0179`):** `atago_cashier_reader` (SQL), `atago-ffi`/`AppViewState`/`ReceiptViewState` (kontrak, penjaga `R2` 38 token), `Session<Cashier>` (*typestate* kompiler) + *capability* `OwnerVault`, dan berkas fisik **`owner_vault.db`** (`DEK_owner`, 0 *sidecar*, `owner_meta` anti-swap) + **`owner_neuro_memory.db`** (`DEK_neuro_owner` dari KDF 48 byte `DEK_owner || device_id`). `vault.db` wajib memuat `0` tabel Owner (`LEGACY_OWNER_TABLES_MAX = 0`, `LocalDb::open` *fail-closed* `DatabaseCorrupt`) dan dijaga pagar HPP 3 titik sadar-nilai (`hpp_guard.rs`, termasuk Errata sempit Opsi A untuk `supplier_container_exchange`); pemicu tinjauan Kasir non-HPP ditulis atomik ke `review_inbox_triggers` di `vault.db`.
   - **Kebijakan PIN, `VaultKeyringV2`, & `vault_recovery.bin` (`ADR-0180`):** `BackoffOnly` per-aktor (+ anti-*spray* perangkat) adalah baku pada tenant non-`HighValue`; `WipeAfter(5)` global khusus `HighValue`; `WipeAfter(10)` opt-in dengan berkas mandiri `vault_recovery.bin` (`AGVR`, `190` byte; membungkus `DEK_main || DEK_owner || owner_actor_ed25519_seed`, mode `ResetPinAndContinue` vs `RecoveryDrainOnly`) dan `vault_wipe_state.bin` (`AGWS`, `71` byte). Owner tidak pernah memegang benih Ed25519 Kasir (Kasir lupa PIN = cabut slot + *re-enroll* Jalur B). Durasi jeda PIN **dilarang** diukur dengan *wall-clock* OS, `CLOCK_UPTIME_RAW`, atau `KERN_BOOTTIME` — wajib `MonotonicClockPort` (`CLOCK_BOOTTIME`/`elapsedRealtime`/`CLOCK_MONOTONIC_RAW`/`GetTickCount64`). KEK Kasir maupun KEK Owner wajib mengikat `device_bound_secret`.
   - *Idle lock* wajib me-*zeroize* DEK dan kunci aktor dari RAM serta melepas `mlock`: `5 menit` (Kasir) / `2 menit` (Owner) atau saat ganti *shift*.
6. **Aturan Klien Multiplatform Tipis & Keamanan Web (Bagian 6.2 & 13 SAD v0.5.1, `ADR-0122`):**
   - **Zero-Logic UI & `ReceiptViewState`:** UI (Kotlin, Swift, Rust UI, TypeScript/JS) **dilarang** menghitung uang/stok/isi total struk atau membentuk `body.entries`. UI hanya mengirim *Intent* ke `atago-client-engine` (atau Jalur B) dan merender `AppViewState` / `ReceiptViewState`.
   - **Off-Main-Thread & *Idle Lock*:** Operasi berat (`Argon2id`, `SQLCipher`, sinkronisasi) wajib asinkron di luar *UI Main Thread*. Saat menerima `SessionLocked`, UI wajib langsung mengunci layar.
   - **Higiene PIN & Larangan Rahasia di Browser:** Dilarang menahan PIN sebagai `String` *immutable* atau state JS/DOM. Browser murni dilarang menyimpan DEK, SQLCipher, kunci privat, atau antrean penjualan offline di `IndexedDB`/`localStorage`/`OPFS`/WASM.
   - **Mode `WEB_VIRTUAL_TERMINAL`:** Wajib *online* via Jalur B + WebAuthn FIDO2 (`userVerification = required`), *fail-closed* saat offline, ditandatangani *KMS-backed Virtual Terminal Signer*, dan nonaktif bawaan untuk `HighValue`.
7. **Enkripsi Lalu Lintas Data Sensitif & Higiene Log (Bagian 2.1 & 4.11 SAD v0.5.1):**
   - **Klien <-> Server / Edge:** Produksi wajib **TLS 1.3** (tolak TLS `<= 1.2`). Klien Kelas A wajib **SPKI Pinning (`>= 2` pin)** (pilot via Private CA `OpenBao` + pemulihan `ATAGO_PIN_BUNDLE_V1:`); Web Kelas B wajib **HSTS**.
   - **Browser <-> `atago-agent` & LAN Toko (`12A`):** *Loopback* wajib **TLS 1.3** berbasis *Local Root CA* dengan ekstensi kritis X.509 `Name Constraints` (`localhost`/`127.0.0.1`/`::1`) + token *pairing* + validasi `Origin`/`Host` + PNA. Komunikasi lintas perangkat di LAN toko wajib **`mTLS 1.3 + X25519MLKEM768`** — dilarang keras memakai `http://`/`ws://` polos di LAN.
   - **Layanan Internal:** Produksi wajib `--db-ssl-mode verify-full` ke PostgreSQL, `https://` TLS 1.3 (+ mTLS/IAM) ke OpenBao/KMS, dan `SSE-KMS` pada objek WORM S3.
   - **Higiene Log:** PIN, DEK, `recovery_secret`, kunci privat, token sesi, dan *payload* sensitif dilarang keras dikirim polos atau dicatat ke `RejectLog`, `RoundLogger`, *Blackbox Ring Buffer*, `VictoriaLogs`, `stdout`, atau `stderr`.
8. **Sidecar AI (`atago-neuro v1`), PII Luar Buku Besar, & Pembekuan Skala (`ADR-0176` Rev. 3):**
   - **Sidecar AI:** `atago-neuro-core` dan `atago-neuro-memory` wajib `#![forbid(unsafe_code)]` dan bebas `f32`/`f64`; proses OS terisolasi `:neuro` dilarang menerima/mengakses `LockedKeyPage`, `DEK_main`, `DEK_owner`, atau `DEK_neuro_owner`; seluruh keluaran wajib *draft-only* dengan konfirmasi 1-ketuk manusia dan *fail-open* `0 ms` pada jalur kasir.
   - **PII di Luar Buku Besar:** `append_only_ledger.payload`, `ledger_entries`, `sync_inbox`, dan arsip Parquet/WORM dilarang memuat nama, telepon, alamat, nomor identitas, atau teks bebas identitas — hanya `party_ref` (16 byte acak). `PII_UPSERT` boleh offline + `LanPiiSyncBatch`; `PII_ERASE` **wajib *online-only* Jalur B** eksklusif Owner dengan *legal hold* `ar_open_invoices` (replikasi LAN hanya pasca-konfirmasi server).
   - **Pembekuan Skala (`ADR-0176` D7):** Dilarang memulai implementasi `K4`, `S1+`–`S4+`, `E1+`, `E2`, `E3-b`, `13C`, atau `F1`–`F4` sebelum `G-FIELD-1` lulus dan pemicu terukur di `ROADMAP §8` terpenuhi.

---

## 6. Kebersihan Konteks & Dokumentasi Progres
- **Satu Langkah Satu Sesi:** Kerjakan proyek secara bertahap sesuai urutan `ROADMAP.md` (`H0`–`H5` selesai → `G-FIELD-0` → `12B-5γ` → `12B-5δ`). Setelah satu irisan lulus seluruh pengujian dan di-*commit* (pisahkan *commit* kode dan *commit* dokumen, tanpa `Co-Authored-By`), sarankan memulai sesi baru agar konteks tetap bersih.
- **Pelacakan ADR & Progres:**
  - Setiap keputusan teknis penting dicatat di `docs/adr/` (*Konteks, Keputusan, Alternatif yang Ditolak, Konsekuensi, Bukti, Batas Bukti*).
  - Perbarui `ROADMAP.md` hanya setelah bukti kompilasi dan pengujian lulus 100%.

---

## 7. Pagar Tambahan Anti-Jalan-Pintasan Agen
- **Dilarang Membungkam Linter/Kompiler:** Dilarang menambahkan `#[allow(...)]` di `src/` produksi atau melonggarkan `#![forbid(unsafe_code)]` / `#![deny(...)]` tanpa persetujuan eksplisit.
- **Dilarang Melemahkan Gerbang & Pengujian:** Jika `./scripts/gates.sh`, uji unit/integrasi, `test_db_*.sh`, atau `atago-sim` gagal, perbaiki implementasinya — dilarang melonggarkan ekspektasi uji atau menghapus kasus gagal.
- **Klaim Kelulusan Berbasis Bukti Nyata:** Jangan mengklaim lulus sebelum benar-benar dijalankan pada perubahan aktif; laporkan batas bukti fisik/lingkungan secara jujur.
- **Kunci Cakupan Irisan (*Scope Lock*):** Jangan memodifikasi migrasi SQL yang sudah diterapkan, kontrak byte Bagian 4, atau berkas di luar cakupan rencana irisan yang disetujui.

---

## 8. Standar Kode Efisien & Anti-Kebocoran Keamanan
- **Efisiensi Komputasi & Memori (*Lean & Predictable*):**
  - Hindari `.clone()` yang tidak perlu, alokasi *heap* berulang di dalam *loop*/*hot path*, dan penyalinan *buffer* besar penuh bila bisa diproses *streaming* atau berbatas ukuran eksplisit.
  - Gunakan struktur data & tipe yang tepat sejak awal, hindari *blocking I/O* di *async executor* atau *UI thread*, dan jaga dependensi tetap minimal.
- **Pencegahan Kebocoran Data & Kredensial (*Zero-Leak*):**
  - Nolkan (*zeroize*) memori sensitif setelah dipakai, pastikan berkas sementara/uji yang memuat rahasia tidak tertinggal atau ter-*commit*, dan terapkan *least privilege* + *fail-closed* pada setiap batas akses, *query*, *endpoint*, dan *handler*.
  - Validasi dan batasi seluruh input eksternal, cegah *path traversal* (`..`), wajib *parameterized query*, serta cegah XSS/*open redirect*/paparan data rahasia di sisi klien/web.
