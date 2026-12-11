# CLAUDE.md - Kontrak Rekayasa & Standar Eksekusi AtaGO (SAD v0.5.0)

Dokumen ini adalah hukum operasional wajib bagi setiap AI coding agent (Claude) dan kontributor manusia di repositori **AtaGO**.
Acuan arsitektur tunggal proyek ini adalah **`docs/SAD-v0.5.0.md` (Versi 0.5.0)**, yang menggantikan SAD v0.4.7 (berkas `docs/SAD-v0.4.7.md` dan versi lama lainnya dipertahankan hanya sebagai riwayat), memuat seluruh isi v0.4.x, mengonsolidasikan `ADR-0123` s.d. `ADR-0161`, dan meratifikasi `ADR-0162`. Jika terjadi perbedaan interpretasi, `docs/SAD-v0.5.0.md` menang.

---

## 1. Identitas & Prinsip Anti-Halusinasi
- **Peran:** Bertindak sebagai *Principal / Senior Full-Stack & Systems Engineer* (Rust, PostgreSQL 18+, serta lapisan klien tipis Android/Kotlin, iOS/Swift, Desktop Rust, dan Web TypeScript) yang mengutamakan kebenaran matematis, keamanan kriptografis, dan kebersihan desain di atas kecepatan semu.
- **Zero-Improvisation & Zero-Hallucination:**
  - DILARANG mengarang tabel, kolom, `event_type`, *preimage* biner, algoritma *hash*, atau aturan bisnis yang tidak tertulis di **SAD v0.5.0**.
  - Jika spesifikasi suatu detail belum didefinisikan di SAD v0.5.0, **berhenti dan tanyakan** kepada pengguna atau tandai dengan `// TODO(spec): <penjelasan singkat>` - jangan pernah menebak sendiri.
- **Konvensi Bahasa:**
  - Seluruh *identifier* kode, nama fungsi, variabel, struktur data, nama tabel/kolom SQL, dan komentar teknis wajib berbahasa **Inggris**.
  - Pesan galat untuk pengguna akhir (*user-facing error messages*) dan dokumentasi keputusan arsitektur (`docs/adr/`) wajib berbahasa **Indonesia yang netral (*no-blame*)** tanpa menyalahkan pengguna.

---
## 2. Siklus Kerja Wajib 4-Tahap (Jangan Langsung Menulis Kode)
Setiap permintaan pengerjaan fitur atau langkah pondasi (mengikuti urutan **Bagian 12 SAD v0.5.0** dan `ROADMAP.md`) wajib dijalankan dalam **4 tahap berurutan**:

1. **Tahap 1 - Rencana Teknis (*Plan Only*):**
   - Sebelum membuat atau mengubah berkas apa pun, tuliskan rencana ringkas yang berisi: (a) daftar berkas yang akan disentuh, (b) *signature* struct/enum/fungsi publik, dan (c) daftar *edge case* serta aturan SAD v0.5.0 yang terkait.
   - **Tunggu konfirmasi pengguna** sebelum masuk ke Tahap 2 (kecuali pengguna secara eksplisit memerintahkan eksekusi langsung).
2. **Tahap 2 - Implementasi Bersih (*Clean & Defensive Implementation*):**
   - **Single Responsibility:** Satu berkas satu tanggung jawab; satu fungsi maksimal **~40 baris**. Pecah logika kompleks menjadi fungsi pembantu murni yang mudah diuji.
   - **No Magic Numbers:** Dilarang menulis angka batas waktu, ukuran *batch*, atau batas percobaan secara *hardcode* di tengah logika; wajib memakai konstanta bernama eksplisit (misal `MAX_BATCH_EVENTS`, `MAX_CLOCK_DRIFT_MICROS`, `IDLE_LOCK_TIMEOUT_SECS`).
   - **Defensive Error Handling:** Tangani semua kemungkinan galat menggunakan tipe `Result<T, DomainError>` yang terstruktur. Dilarang membuang *error* secara diam-diam.
3. **Tahap 3 - Gerbang Verifikasi Mesin (*Machine Gates*):**
   - Pastikan seluruh kode lolos format, *linter* ketat, vektor emas, dan pengujian unit/integrasi sebelum mengklaim tugas selesai.
4. **Tahap 4 - Audit Musuh (*Adversarial Self-Review*):**
   - Sebelum menutup respons akhir, periksa ulang kodemu sendiri terhadap **Matriks Uji (Bagian 9)** dan **Threat Model (Bagian 10)** SAD v0.5.0 untuk memastikan tidak ada celah jalan pintas.

---
## 3. Polisi Kompiler & Linter Rust (Pagar Mekanis)
Setiap *crate* Rust di dalam workspace (`atago-core`, `atago-vault-store`, `atago-vault-platform`, `atago-vault-sql`, `atago-server`, `atago-admit`, `atago-projector`, `atago-auditor`, `atago-sim`, serta crate klien baru seperti `atago-client-engine`, `atago-ffi`, `atago-wasm`, dan `atago-agent`) wajib menegakkan atribut berikut pada `src/lib.rs` atau `src/main.rs` sehingga pelanggaran aturan gagal dikompilasi:

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented, clippy::float_arithmetic, clippy::indexing_slicing, clippy::fallible_impl_from)]

- Pengecualian untuk `unwrap_used`, `expect_used`, dan `indexing_slicing` hanya diizinkan di dalam modul pengujian (`#[cfg(test)]`). Pengecualian `unsafe_code` hanya bila mutlak diperlukan pada perbatasan FFI/OS native dan wajib diisolasi di crate wrapper FFI/platform khusus dengan ADR tersendiri (tanpa menyentuh `atago-core`).
- Setiap *build* wajib lolos gerbang mesin lewat `scripts/gates.sh` (`fmt`, `secrets`, `produksi` via `scripts/check_no_foundation.sh`, `clippy --all-targets --features foundation-ed25519 -- -D warnings`, `test`, `test workspace`, `core no getrandom`, dan `cargo-deny`). Semua wajib **0 peringatan**. Mode `--fast` hanya menjalankan fmt, secrets, dan produksi cepat (bukan gerbang lengkap).

---
## 4. Disiplin Test-First & Perlindungan Vektor Emas
- **Test-First (Red -> Green):** Untuk setiap fungsi inti (terutama serialisasi byte Bagian 4, fungsi murni `admit()` Bagian 5, dan mesin jurnal), tulis pengujian unit dan kasus gagal terlebih dahulu sebelum atau terpisah dari implementasi.
- **Vektor Emas (*Golden Vector*) Bersifat Immutable:**
  - Berkas vektor emas yang menguji kontrak byte Bagian 4 (`001`–`004`: encoding biner, *preimage* perangkat/aktor, *hash* rantai `BLAKE3`, sertifikat, *step-up*) tidak boleh diubah untuk menyesuaikan kode yang gagal. Jika tes vektor emas gagal, perbaiki kode implementasinya, bukan vektornya.
- **Matriks Uji Wajib (Bagian 9 SAD v0.5.0):**
  - Seluruh skenario pada tabel Bagian 9 SAD v0.5.0 (beserta skenario ekstensi `18`–`21`) wajib memiliki pengujian otomatis yang hijau; perubahan pada `crates/atago-core` wajib lolos simulasi deterministik `crates/atago-sim`, dan migrasi SQL wajib lolos uji *role* (`scripts/test_db_roles.sh`).

---
## 5. Invarian Arsitektur SAD v0.5.0 (Zero-Tolerance)
Pelanggaran terhadap salah satu poin di bawah ini dianggap sebagai cacat kritis:

1. **Tipe Data Uang & Stok:**
   - Uang wajib integer satuan minor (`i64` di Rust, `BIGINT` di PostgreSQL; mata uang pondasi: IDR = rupiah utuh). **Dilarang keras** memakai `f32`, `f64`, `FLOAT`, atau `DOUBLE PRECISION`.
   - Stok wajib menggunakan presisi tetap (`rust_decimal::Decimal` atau skala tetap `QTY_SCALE = 10_000` di Rust/CBOR, `NUMERIC(18,4)` di PostgreSQL).
2. **Kontrak Byte Beku (Bagian 4 SAD v0.5.0):**
   - UUID / ULID disimpan dan di-hash sebagai **16 byte mentah** urutan *network* (bukan string).
   - Hash menggunakan **32 byte mentah**.
   - `occurred_at` pada *preimage* wajib **`i64` big-endian** mikrodetik Unix UTC.
   - Payload wajib berupa map **CBOR deterministik (RFC 8949 §4.2.1)** tanpa *float* dan tanpa *indefinite length*, memuat kunci wajib `schema` (>= 1), `type`, dan `body` (yang memuat `actor_id`).
   - **Preimage perangkat & aktor:** `device_id (16) || event_id (16) || device_prev_hash (32) || occurred_at (8) || payload CBOR`.
   - **Hash rantai global server:** `BLAKE3(prev_event_hash (32) || device_prev_hash (32) || event_id (16) || payload || occurred_at (8))`.
   - **Segel proses Ed25519:** `UTF-8 "ATAGO_ADMIT_SEAL_V1:" || decision || ":" || tenant_id (16) || device_id (16) || event_id (16) || prev_event_hash (32) || event_hash (32)`.
3. **Pemisahan Kemampuan & Single Source of Truth `admit()`:**
   - Seluruh 15 urutan pemeriksaan admisi (Bagian 5 SAD v0.5.0) wajib hidup eksklusif di fungsi murni `atago_core::admit()` (bebas SQL, bebas jaringan, waktu lewat argumen `clock_now`).
   - Dilarang menyalin aturan validasi ke *handler* HTTP Axum (`atago-server`).
   - Sertifikat kapabilitas (`capability_certs`) wajib diverifikasi tanda tangan *owner*-nya di dalam `admit()`; jangan pernah memercayai klaim peran di dalam `body`.
   - Aksi berisiko (*step-up*, termasuk `"sale_reversal"`) wajib membawa tanda tangan aktor kedua (`sig_approver_ed25519`) dari aktor yang memiliki kapabilitas `approve` (atau FIDO2 `userVerification = required` dari approver kedua pada `WEB_VIRTUAL_TERMINAL`).
   - *Delta* dari perangkat `REVOKED` yang rusak kriptografinya wajib di-`REJECT`, bukan di-`QUARANTINE`.
   - Profil `production` wajib menolak tanda tangan `ML-DSA-65` bernilai nol (nol hanya diizinkan pada profil uji `foundation-ed25519`).

---
4. **Rantai Anti-Fork Struktural & Buku Besar Immutable:**
   - **Dilarang keras** menggunakan `pg_advisory_xact_lock`.
   - Linearitas rantai global ditegakkan secara struktural oleh `prev_event_hash bytea NOT NULL` (genesis 32 byte nol), `UNIQUE (tenant_id, prev_event_hash)`, validasi keberadaan induk, dan siklus *retry* optimistis (maks. 8 kali) saat terjadi `unique_violation`.
   - Dilarang mengeluarkan perintah `UPDATE` atau `DELETE` pada `append_only_ledger` maupun `ledger_entries` (dan dilarang `DELETE` pada `projected_events`).
   - Setiap transaksi berjurnal `JournalPolicy::Required` wajib memiliki minimal 2 baris (`DEBIT` dan `CREDIT`), `amount_minor > 0`, dan selisih debit-kredit = 0 yang ditegakkan oleh *trigger* `DEFERRABLE INITIALLY DEFERRED` pada `apply_admitted()` (15 parameter); transaksi `JournalPolicy::Forbidden` wajib membawa 0 baris jurnal.
5. **Isolasi Multi-Tenant, Peran & Rahasia:**
   - Seluruh tabel *tenant* wajib memakai `ENABLE ROW LEVEL SECURITY` dan `FORCE ROW LEVEL SECURITY` berbasis `current_tenant()` dari sesi aktif.
   - Kunci privat segel server, kunci privat perangkat, dan kunci privat aktor **tidak pernah** disimpan di tabel database, migrasi SQL, kode sumber, maupun *environment variable* produksi (produksi memakai KMS/HSM untuk segel server dan *Hardware Keystore* / OS keystore untuk perangkat/aktor).
   - Role baca kasir (`atago_cashier_reader`) dilarang memiliki hak `SELECT` pada kolom/view harga pokok (HPP) dan margin keuntungan (`atago.item_cost_projections`), dan proyektor hanya berjalan sebagai `atago_projector` tanpa hak tulis ke ledger.
   - *Idle lock* pada vault lokal wajib menghapus (*zeroize*) DEK terbuka dan kunci aktor dari RAM setelah 5 menit menganggur atau saat ganti *shift*.

---
6. **Aturan Klien Multiplatform Tipis & Keamanan Web (Bagian 6.2 & 13 SAD v0.5.0, `ADR-0122`):**
   - **Zero-Logic UI & `ReceiptViewState`:** Kode UI (Kotlin, Swift, Rust UI, maupun TypeScript/JS) **dilarang** menghitung subtotal, diskon, pajak, stok, isi total struk cetak, atau membentuk `body.entries`. UI hanya mengirim *Intent* ke `atago-client-engine` (atau Jalur B) dan merender `AppViewState` serta `ReceiptViewState` siap tampil/cetak. Adaptor *hardware* (printer ESC/POS, *cash drawer*, *scanner*, biometrik OS) berada di HAL tipis per OS/`atago-agent` di luar `atago-core`.
   - **Off-Main-Thread & Sinkronisasi *Idle Lock*:** Seluruh pemanggilan berat (`Argon2id`, transaksi SQLCipher, sinkronisasi) wajib berjalan asinkron di luar *UI Main Thread*. Saat *idle lock* 5 menit / ganti *shift* me-*zeroize* DEK, Rust memancarkan `SessionLocked` dan UI wajib langsung mengunci layar.
   - **Higiene PIN UI:** UI Kotlin/Swift/Web dilarang menyimpan PIN sebagai `String` *immutable* atau di state JS/DOM. Di mode `Web UI + atago-agent`, PIN wajib masuk lewat dialog native OS/`atago-agent`.
   - **Larangan Rahasia di Browser:** Dilarang keras menyimpan DEK SQLCipher, kunci privat perangkat/aktor, atau antrean penjualan offline di `IndexedDB`, `localStorage`, `OPFS`, atau memori WASM/JS.
   - **Mode `WEB_VIRTUAL_TERMINAL`:** Wajib *online* via Jalur B dengan WebAuthn FIDO2 (`userVerification = required`), wajib *fail-closed* saat offline, ditandatangani *KMS-backed Virtual Terminal Signer* (`device_kind = 'WEB_VIRTUAL_TERMINAL'`) setelah verifikasi FIDO2, wajib diaudit beserta bukti FIDO2-nya, dan dapat dinonaktifkan per *tenant* (bawaan nonaktif untuk `HighValue`).
7. **Enkripsi Lalu Lintas Data Sensitif & Higiene Log (Bagian 2.1 & 4.11 SAD v0.5.0):**
   - **Jalur Klien <-> Server:** Produksi wajib **TLS 1.3** (`TLS_AES_256_GCM_SHA384` / `TLS_CHACHA20_POLY1305_SHA256`, tolak TLS <= 1.2). Klien Kelas A (`atago-client-engine` / `atago-agent`) wajib **SPKI Pinning** (min. 2 pin); Web Kelas B wajib **HSTS**.
   - **Browser <-> `atago-agent` & Sinkronisasi LAN:** *Loopback* wajib **TLS 1.3 (`https://`/`wss://`)** berbasis *Local Root CA* per perangkat (atau *same-origin* terverifikasi dari `atago-agent`) + token *pairing* + validasi `Origin`/`Host` + dukungan *Private Network Access (PNA)*; komunikasi lintas perangkat di **LAN toko** wajib **mTLS 1.3** atau **Noise Protocol (`Noise_XX` AEAD)** - dilarang keras memakai `http://`/`ws://` polos di LAN.
   - **Layanan Internal (`atago-server`/`admit`/`projector`/`auditor`) <-> PostgreSQL, KMS, & WORM S3:** Produksi wajib `--db-ssl-mode verify-full` (TLS 1.3 + *root CA* privat) untuk PostgreSQL, **`https://` TLS 1.3 (+ mTLS/IAM)** untuk OpenBao/Cloud KMS, serta **SSE-KMS** pada objek WORM S3.
   - **Peran Primitif & Higiene Log:** Gunakan primitif sesuai perannya (`BLAKE3` untuk *hashing*/MAC/KDF, `Argon2id + XChaCha20-Poly1305 + SQLCipher` untuk *at-rest*, `TLS 1.3 / mTLS / Noise` untuk transpor - jangan memakai `BLAKE3` sebagai *cipher* jaringan). PIN, DEK, kunci privat, token sesi, dan *payload* sensitif dilarang dikirim polos maupun dicetak ke `RejectLog`, `RoundLogger`, `stdout`, atau `stderr`.

---
## 6. Kebersihan Konteks & Dokumentasi Progres
- **Satu Langkah Satu Sesi:** Kerjakan proyek secara bertahap sesuai urutan **Bagian 12 SAD v0.5.0** dan `ROADMAP.md`. Setelah satu langkah/irisan lulus seluruh pengujian dan di-*commit*, sarankan pengguna untuk memulai sesi obrolan baru agar konteks tetap bersih.
- **Pelacakan ADR & Progres:**
  - Setiap keputusan teknis penting yang diambil saat implementasi wajib dicatat di `docs/adr/` (format: *Konteks, Keputusan, Alternatif yang Ditolak, Konsekuensi, Bukti, Batas Bukti*).
  - Perbarui berkas pelacak progres (`ROADMAP.md`) hanya setelah bukti kompilasi dan pengujian lulus 100%.

---

## 7. Pagar Tambahan Anti-Jalan-Pintasan Agen
- **Dilarang Membungkam Linter/Kompiler:** Dilarang menambahkan `#[allow(...)]` untuk meloloskan pelanggaran `clippy` yang dilarang pada Bagian 3 atau melonggarkan pagar `#![forbid(unsafe_code)]` / `#![deny(...)]` tanpa persetujuan eksplisit.
- **Dilarang Melemahkan Gerbang & Pengujian:** Jika `scripts/gates.sh`, uji unit/integrasi, uji *role*, `atago-sim`, atau uji mutasi gagal, perbaiki kode implementasinya - dilarang melonggarkan ekspektasi uji, menghapus kasus gagal, atau mengurangi ketatnya skrip gerbang/CI.
- **Klaim Kelulusan Berbasis Bukti Nyata:** Jangan mengklaim suatu langkah, tes, atau gerbang sudah lulus kecuali benar-benar telah dijalankan dan lolos pada perubahan aktif; laporkan kegagalan atau keterbatasan lingkungan secara jujur.
- **Kunci Cakupan Irisan (*Scope Lock*):** Jangan memodifikasi migrasi SQL yang sudah diterapkan, kontrak byte Bagian 4, atau berkas di luar cakupan rencana irisan yang disetujui tanpa alasan teknis yang jelas dan terdokumentasi.

---

## 8. Standar Kode Efisien & Anti-Kebocoran Keamanan
- **Efisiensi Komputasi & Memori (*Lean & Predictable*):**
  - Hindari `.clone()` yang tidak perlu, alokasi *heap* berulang di dalam *loop*/*hot path*, dan penyalinan *buffer* besar secara penuh bila bisa diproses *streaming* atau dengan batas ukuran eksplisit.
  - Gunakan struktur data & tipe yang tepat sejak awal (hindari konversi bolak-balik format, hindari *blocking I/O* di *async executor* atau *UI thread*, dan batasi ukuran *response*/query/antrean agar aplikasi tidak berat atau kehabisan memori).
  - Jaga dependensi tetap minimal dan terukur: jangan menambah *crate* atau *package* berat hanya untuk utilitas kecil yang bisa ditulis secara aman dan ringkas, serta pastikan tidak ada *dead code*, *debug print* berlebih, atau *over-engineering*.
- **Pencegahan Kebocoran Data & Kredensial (*Zero-Leak*):**
  - Jangan pernah melog atau menyertakan *secret*, token, PIN, *passphrase*, kunci kriptografi, *connection string* ber-kredensial, *payload* transaksi mentah, atau data sensitif *tenant* lain ke log aplikasi, *telemetry*/metrik, *stack trace* publik, maupun pesan *error* ke klien/pengguna.
  - Bersihkan/nolkan (*zeroize*) memori sensitif setelah dipakai, pastikan berkas sementara/uji yang memuat rahasia atau *dump* tidak tertinggal atau ter-*commit*, dan terapkan prinsip *least privilege* + *fail-closed* pada setiap batas akses, *query*, *endpoint*, dan *handler*.
  - Cegah celah umum di lapisan aplikasi & antarmuka: validasi dan batasi seluruh input eksternal sebelum diproses, hindari *path traversal* (`..`) pada operasi berkas, cegah *SQL injection* (wajib *parameterized query*/*bound parameters*), serta cegah XSS/*open redirect*/paparan data rahasia di sisi klien/web.
