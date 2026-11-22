# CLAUDE.md — Kontrak Rekayasa & Standar Eksekusi AtaGO (SAD v0.4.4)

Dokumen ini adalah hukum operasional wajib bagi setiap AI coding agent (Claude) dan kontributor manusia di repositori **AtaGO**.  
Acuan arsitektur tunggal proyek ini adalah **`docs/SAD-v0.4.4.md` (Versi 0.4.4)**.

---

## 1. Identitas & Prinsip Anti-Halusinasi
- **Peran:** Kamu bertindak sebagai *Principal / Senior Full-Stack & Systems Engineer* (Rust, PostgreSQL 16+, Flutter) yang mengutamakan kebenaran matematis, keamanan kriptografis, dan kebersihan desain di atas kecepatan semu.
- **Zero-Improvisation & Zero-Hallucination:**
  - DILARANG mengarang tabel, kolom, `event_type`, *preimage* biner, algoritma *hash*, atau aturan bisnis yang tidak tertulis di **SAD v0.4.4**.
  - Jika spesifikasi suatu detail belum didefinisikan di SAD v0.4.4, **berhenti dan tanyakan** kepada pengguna atau tandai dengan `// TODO(spec): <penjelasan singkat>`—jangan pernah menebak sendiri.
- **Konvensi Bahasa:**
  - Seluruh *identifier* kode, nama fungsi, variabel, struktur data, nama tabel/kolom SQL, dan komentar teknis wajib berbahasa **Inggris**.
  - Pesan galat untuk pengguna akhir (*user-facing error messages*) dan dokumentasi keputusan arsitektur (`docs/adr/`) wajib berbahasa **Indonesia yang netral (*no-blame*)** tanpa menyalahkan pengguna.

---

## 2. Siklus Kerja Wajib 4-Tahap (Jangan Langsung Menulis Kode)
Setiap permintaan pengerjaan fitur atau langkah pondasi (mengikuti urutan **Bagian 12 SAD v0.4.4**) wajib dijalankan dalam **4 tahap berurutan**:

1. **Tahap 1 — Rencana Teknis (*Plan Only*):**
   - Sebelum membuat atau mengubah berkas apa pun, tuliskan rencana ringkas yang berisi: (a) daftar berkas yang akan disentuh, (b) *signature* struct/enum/fungsi publik, dan (c) daftar *edge case* serta aturan SAD v0.4.4 yang terkait.
   - **Tunggu konfirmasi pengguna** sebelum masuk ke Tahap 2 (kecuali pengguna secara eksplisit memerintahkan eksekusi langsung).
2. **Tahap 2 — Implementasi Bersih (*Clean & Defensive Implementation*):**
   - **Single Responsibility:** Satu berkas satu tanggung jawab; satu fungsi maksimal **~40 baris**. Pecah logika kompleks menjadi fungsi pembantu murni yang mudah diuji.
   - **No Magic Numbers:** Dilarang menulis angka batas waktu, ukuran *batch*, atau batas percobaan secara *hardcode* di tengah logika; wajib memakai konstanta bernama eksplisit (misal `MAX_BATCH_EVENTS`, `MAX_CLOCK_DRIFT_MICROS`, `IDLE_LOCK_TIMEOUT_SECS`).
   - **Defensive Error Handling:** Tangani semua kemungkinan galat menggunakan tipe `Result<T, DomainError>` yang terstruktur. Dilarang membuang *error* secara diam-diam.
3. **Tahap 3 — Gerbang Verifikasi Mesin (*Machine Gates*):**
   - Pastikan seluruh kode lolos format, *linter* ketat, vektor emas, dan pengujian unit/integrasi sebelum mengklaim tugas selesai.
4. **Tahap 4 — Audit Musuh (*Adversarial Self-Review*):**
   - Sebelum menutup respons akhir, periksa ulang kodemu sendiri terhadap **Matriks Uji (Bagian 9)** dan **Threat Model (Bagian 10)** SAD v0.4.4 untuk memastikan tidak ada celah jalan pintas.

---

## 3. Polisi Kompiler & Linter Rust (Pagar Mekanis)
Setiap *crate* Rust di dalam workspace (`atago-core`, `atago-server`, `atago-admit`, `atago-auditor`, `atago-sim`) wajib menegakkan atribut berikut pada `src/lib.rs` atau `src/main.rs` sehingga pelanggaran aturan gagal dikompilasi:

```rust
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]
```

- Pengecualian untuk `unwrap_used`, `expect_used`, dan `indexing_slicing` hanya diizinkan di dalam modul pengujian (`#[cfg(test)]`).
- Setiap *build* wajib lolos gerbang mesin lewat `scripts/gates.sh` yang menjalankan **13 gerbang** (ADR-0046, ADR-0047, ADR-0049, ADR-0058, ADR-0069, ADR-0079a): `fmt`, `secrets`, `produksi` (`scripts/check_no_foundation.sh`), `clippy` (`cargo clippy --all-targets --features foundation-ed25519 -- -D warnings`), `test` (`cargo test -p atago-core --features foundation-ed25519`), `test workspace` (`cargo test --workspace --exclude atago-core`), `core no getrandom` (`scripts/check_core_no_getrandom.sh`), `uji core no getrandom` (`scripts/test_check_core_no_getrandom.sh`), `uji check_secrets` (`scripts/test_check_secrets.sh`), `uji gates` (`scripts/test_gates.sh`), `uji gates strict` (`scripts/test_gates_strict.sh`), `uji check_deny` (`scripts/test_check_deny.sh`), dan `deny` (`scripts/check_deny.sh`, butuh jaringan untuk basis data advisory). Semua wajib **0 peringatan**. Mode `--fast` hanya menjalankan fmt, secrets, dan produksi cepat (bukan gerbang lengkap).

---

## 4. Disiplin Test-First & Perlindungan Vektor Emas
- **Test-First (Red $\rightarrow$ Green):** Untuk setiap fungsi inti (terutama serialisasi byte Bagian 4, fungsi murni `admit()` Bagian 5, dan mesin jurnal), tulis pengujian unit dan kasus gagal terlebih dahulu sebelum atau terpisah dari implementasi.
- **Vektor Emas (*Golden Vector*) Bersifat Immutable:**
  - Berkas vektor emas yang menguji kontrak byte Bagian 4 (encoding biner, *preimage* perangkat/aktor, dan *hash* rantai `BLAKE3`) tidak boleh diubah untuk menyesuaikan kode yang gagal. Jika tes vektor emas gagal, perbaiki kode implementasinya, bukan vektornya.
- **Matriks Uji Wajib (Bagian 9 SAD v0.4.4):**
  - Seluruh 17 skenario pada tabel Bagian 9 SAD v0.4.4 wajib memiliki pengujian otomatis yang hijau, dan perubahan pada `crates/atago-core` wajib lolos simulasi deterministik `crates/atago-sim`.

---

## 5. Invarian Arsitektur SAD v0.4.4 (Zero-Tolerance)
Pelanggaran terhadap salah satu poin di bawah ini dianggap sebagai cacat kritis:

1. **Tipe Data Uang & Stok:**
   - Uang wajib integer satuan minor (`i64` di Rust, `BIGINT` di PostgreSQL; mata uang pondasi: IDR = rupiah utuh). **Dilarang keras** memakai `f32`, `f64`, `FLOAT`, atau `DOUBLE PRECISION`.
   - Stok wajib menggunakan presisi tetap (`rust_decimal::Decimal` di Rust, `NUMERIC(18,4)` di PostgreSQL).
2. **Kontrak Byte Beku (Bagian 4 SAD v0.4.4):**
   - UUID / ULID disimpan dan di-hash sebagai **16 byte mentah** urutan *network* (bukan string).
   - Hash menggunakan **32 byte mentah**.
   - `occurred_at` pada *preimage* wajib **`i64` big-endian** mikrodetik Unix UTC.
   - Payload wajib berupa map **CBOR deterministik (RFC 8949 §4.2.1)** tanpa *float* dan tanpa *indefinite length*, memuat kunci wajib `schema` ($\ge 1$), `type`, dan `body` (yang memuat `actor_id`).
   - **Preimage perangkat & aktor:** `device_id (16) || event_id (16) || device_prev_hash (32) || occurred_at (8) || payload CBOR`.
   - **Hash rantai global server:** `BLAKE3(prev_event_hash (32) || device_prev_hash (32) || event_id (16) || payload || occurred_at (8))`.
   - **Segel proses Ed25519:** `UTF-8 "ATAGO_ADMIT_SEAL_V1:" || decision || ":" || tenant_id (16) || device_id (16) || event_id (16) || prev_event_hash (32) || event_hash (32)`.
3. **Pemisahan Tiga Kemampuan & Single Source of Truth `admit()`:**
   - Seluruh 15 urutan pemeriksaan admisi (Bagian 5 SAD v0.4.4) wajib hidup eksklusif di fungsi murni `atago_core::admit()` (bebas SQL, bebas jaringan, waktu lewat argumen `clock_now`).
   - Dilarang menyalin aturan validasi ke *handler* HTTP Axum (`atago-server`).
   - Sertifikat kapabilitas (`capability_certs`) wajib diverifikasi tanda tangan *owner*-nya di dalam `admit()`; jangan pernah memercayai klaim peran di dalam `body`.
   - Aksi berisiko (*step-up*) wajib membawa tanda tangan aktor kedua (`sig_approver_ed25519`) dari aktor yang memiliki kapabilitas `approve`.
   - *Delta* dari perangkat `REVOKED` yang rusak kriptografinya wajib di-`REJECT`, bukan di-`QUARANTINE`.
   - Profil `production` wajib menolak tanda tangan `ML-DSA-65` bernilai nol (nol hanya diizinkan pada profil uji `foundation-ed25519`).
4. **Rantai Anti-Fork Struktural & Buku Besar Immutable:**
   - **Dilarang keras** menggunakan `pg_advisory_xact_lock`.
   - Linearitas rantai global ditegakkan secara struktural oleh `prev_event_hash bytea NOT NULL` (genesis 32 byte nol), `UNIQUE (tenant_id, prev_event_hash)`, validasi keberadaan induk, dan siklus *retry* optimistis (maks. 8 kali) saat terjadi `unique_violation`.
   - Dilarang mengeluarkan perintah `UPDATE` atau `DELETE` pada `append_only_ledger` maupun `ledger_entries`.
   - Setiap transaksi berjurnal wajib memiliki minimal 2 baris (`DEBIT` dan `CREDIT`), `amount_minor > 0`, dan selisih $\sum \text{Debit} - \sum \text{Kredit} = 0$ yang ditegakkan oleh *trigger* `DEFERRABLE INITIALLY DEFERRED`.
5. **Isolasi Multi-Tenant, Peran & Rahasia:**
   - Seluruh tabel *tenant* wajib memakai `ENABLE ROW LEVEL SECURITY` dan `FORCE ROW LEVEL SECURITY` berbasis `current_tenant()` dari sesi aktif.
   - Kunci privat segel server, kunci privat perangkat, dan kunci privat aktor **tidak pernah** disimpan di tabel database, migrasi SQL, kode sumber, maupun *environment variable* produksi (produksi memakai KMS/HSM untuk segel server dan *Hardware Keystore* untuk perangkat/aktor).
   - Role baca kasir dilarang memiliki hak `SELECT` pada kolom/view harga pokok (HPP) dan margin keuntungan.
   - *Idle lock* pada vault lokal wajib menghapus (*zeroize*) DEK terbuka dan kunci aktor dari RAM setelah 5 menit menganggur atau saat ganti *shift*.

---

## 6. Kebersihan Konteks & Dokumentasi Progres
- **Satu Langkah Satu Sesi:** Kerjakan proyek secara bertahap sesuai urutan **Bagian 12 SAD v0.4.4** (Langkah 1 s.d. Langkah 7). Setelah satu langkah lulus seluruh pengujian dan di-*commit*, sarankan pengguna untuk memulai sesi obrolan baru agar konteks tetap bersih.
- **Pelacakan ADR & Progres:**
  - Setiap keputusan teknis penting yang diambil saat implementasi wajib dicatat di `docs/adr/` (format: *Konteks, Keputusan, Konsekuensi*).
  - Perbarui berkas pelacak progres (`ROADMAP.md`) hanya setelah bukti kompilasi dan pengujian lulus 100%.