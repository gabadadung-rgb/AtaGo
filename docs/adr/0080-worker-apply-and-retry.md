# ADR-0080: Worker menerapkan event dan mengulang tabrakan rantai (Irisan 6C-1)

Status: Diterima (2026-11-23). `scripts/gates.sh` 13/13 hijau dan `scripts/test_db_worker.sh` 17/17 di mesin pengembangan sebelum commit.

## Konteks

SAD 7.3 meminta worker menjalankan `admit()` di luar transaksi, membaca kepala rantai, menghitung `event_hash`, meminta segel, lalu memanggil `apply_admitted()` dalam satu transaksi. Saat terjadi `unique_violation` pada `(tenant_id, prev_event_hash)`, transaksi di-rollback dan diulang dengan kepala baru. ADR-0040 butir 3 melarang retry rantai untuk tabrakan `entry_id` antar-event. Irisan 6B-2 sudah menyediakan sesi dan klaim; irisan ini menambahkan alur terapkan dan retry. Pembacaan data untuk `admit()` (6D) serta pending dan karantina (6E) bukan bagian irisan ini.

## Keputusan

1. Modul baru di `atago-admit`: `entries_json` (baris jurnal menjadi teks JSON `p_entries`, kunci `direction` CBOR diganti `side`), `chain_head` (baca kepala, genesis 32 byte nol), `apply` (satu percobaan), `retry` (loop murni), `process` (transaksi baru per percobaan), `outcome` (tipe hasil dan kegagalan).
2. Hash rantai, byte segel, dan baris jurnal hanya dipanggil dari `atago-core` (`compute_event_hash`, `chain_preimage`, `seal_preimage`, `extract_journal_rows`). Tidak ada aturan yang disalin ke worker (CLAUDE.md 5.3).
3. `atago-core` menjadi dependensi `atago-admit` (ADR-0076 butir 3), tanpa fitur `foundation-ed25519`.
4. "Maks. 8 kali" dibaca sebagai 8 percobaan ulang setelah percobaan pertama (total 9 percobaan). Ini asumsi, tetap `TODO(spec)` (SAD 7.3 butir 4).
5. Hanya `ChainFork` yang diulang. `EntryIdCollision`, `DuplicateReversal`, `EventAlreadyStored`, dan nama tak dikenal berhenti segera sebagai `ApplyFailure::Unique(jenis)`. Setelah 8 retry yang semuanya `ChainFork`, hasilnya `ApplyFailure::RetriesExhausted`. Hasil akhir bagi event yang bentrok `entry_id` tetap `TODO(spec)`; worker tidak menulis apa pun ke ledger untuk event itu.
6. `p_entries` dibuat sebagai teks JSON buatan sendiri dan dikirim sebagai `$n::text::jsonb`, sehingga tidak ada dependensi baru (`serde_json` tetap hanya dev-dependency di `atago-core`).
7. `PENDING_CAUSAL` dan `QUARANTINE` disegel dengan dua hash nol (komentar `seal_preimage`). Alasan karantina dibawa sebagai `QuarantineReason` dan wajib ada tepat saat keputusan `Quarantine`.
8. Menandai baris inbox `processed` tidak dilakukan di sini. Itu tugas loop event (6D), termasuk apakah penandaan satu transaksi dengan penerapan.

## Konsekuensi

- Event `ADMIT_LEDGER` tanpa `body.entries` akan ditolak database (`23514`, minimal 2 baris) dan muncul sebagai galat `DatabaseOther`. Apakah event seperti itu sah adalah `TODO(spec)` untuk 6D.
- Bukti irisan ini hanya tingkat logika murni dan kompilasi. Uji database untuk skenario 10 dan 11 (tabrakan rantai nyata, `ALREADY_APPLIED` dengan kepala tidak bergeser, `read_chain_head` pada genesis) butuh penanda tangan uji Ed25519 di sisi uji dan kunci segel di `server_seal_keys`. Itu butuh keputusan dependensi dev tersendiri dan dikerjakan di irisan berikutnya. Karena itu skenario 10 dan 11 **belum hijau** dan Langkah 6 tetap Berjalan.
- Mutan manual: 22 dari 23 terbunuh. Yang selamat, `read_chain_head` pada genesis, hanya bisa dibuktikan lewat uji database.

## Bukti

- `cargo test -p atago-admit`: 50 lulus, 17 diabaikan (uji database). `cargo clippy --all-targets -D warnings` bersih. `cargo fmt --check` bersih. Dijalankan pada workspace terpangkas (`atago-core` dan `atago-admit`) dengan Rust 1.100.
- `scripts/gates.sh` 13/13 hijau dan `scripts/test_db_worker.sh` 17/17 pada mesin pengembangan (2026-11-23). Perbaikan: dependensi `atago-core` wajib memakai `version = "0.1.0"` di samping `path`, karena `cargo-deny` menolak dependensi tanpa versi (wildcard).
