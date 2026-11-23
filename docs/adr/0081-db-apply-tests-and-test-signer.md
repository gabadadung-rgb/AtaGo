# ADR-0081: Uji database untuk terapkan event, penanda tangan uji, dan teknik suntik balapan (Irisan 6C-2)

Status: Diterima (2026-11-23). `scripts/gates.sh` 13/13 hijau, `scripts/test_db_worker.sh` hijau (17 uji lama dan 8 uji baru), dan tiga mutan manual terbunuh.

## Konteks

ADR-0080 (6C-1) menyediakan alur terapkan dan retry rantai, tetapi buktinya baru tingkat logika murni. Belum terbukti terhadap SQL sungguhan: pemetaan argumen `apply_admitted()`, `read_chain_head` pada genesis (mutan yang selamat), tabrakan rantai nyata (Bagian 9 nomor 10), dan `ALREADY_APPLIED` dengan kepala tidak bergeser (nomor 11). Semuanya butuh seal Ed25519 yang sah di sisi uji, karena `apply_admitted()` memverifikasinya (SAD 4.4).

## Keputusan

1. `ed25519-dalek = "3.0.0"` ditambahkan sebagai `[dev-dependencies]` `atago-admit`, versi sama dengan `atago-core`. Fitur bawaan sudah menyertakan penandatanganan, sehingga tidak ada fitur tambahan. Pustakanya sudah ada di `Cargo.lock`. Tidak masuk graf produksi.
2. Kunci seal uji dibuat dari seed tetap di kode uji (`[7u8; 32]`, id kunci `test-seal-6c2`). Ini kunci uji, bukan rahasia, dilarang dipakai di luar uji, dan bukan literal heks 64 karakter. Kunci publiknya dimasukkan ke `atago.server_seal_keys` lewat koneksi superuser uji. Kunci privat tidak pernah masuk database (CLAUDE.md 5.5).
3. Balapan disuntik oleh `RacingSigner`: sebelum menandatangani seal, ia menerapkan dan meng-commit satu event pesaing lewat koneksi kedua. Karena seal dibuat setelah `read_chain_head` dan sebelum `apply_admitted()`, tabrakan terjadi tepat di titik SAD 7.3 butir 4, tanpa `sleep` dan tanpa thread.
4. Kasus yang dibuktikan di `tests/db_apply.rs` (semua `#[ignore]`, dijalankan `scripts/test_db_worker.sh`): genesis (kepala nol, dua baris `ledger_entries`, kepala rantai dan kepala perangkat bergeser); event kedua tersambung ke yang pertama; replay menghasilkan `AlreadyApplied` tanpa menggeser kepala; satu tabrakan rantai diulang sekali dan rantai tetap linear; tabrakan di setiap percobaan menghabiskan anggaran (`MAX_CHAIN_RETRIES + 1` kali tanda tangan, `RetriesExhausted`); tabrakan `entry_id` antar-event tidak diulang; pending dan karantina disegel dengan dua hash nol dan tidak menggeser kepala; seal rusak ditolak database (`P0001`) tanpa retry.
5. Tidak ada kode produksi yang diubah. Bila uji menemukan cacat di 6C-1, cacat itu dilaporkan lebih dulu, bukan diperbaiki diam-diam.
6. `mark_processed` tidak disentuh. Penandaan inbox milik loop event (6D).

## Konsekuensi

- Skenario Bagian 9 nomor 10 dan 11 hanya boleh ditandai hijau setelah `scripts/test_db_worker.sh` hijau. Sebelum itu Langkah 6 tetap Berjalan dan ROADMAP tidak diubah.
- Alur pending dan karantina utuh (pelepasan, `DUPLICATE_REVERSAL`) tetap milik 6E. Uji di sini hanya mengunci kontrak segel dan pemetaan argumen.
- `TODO(spec)` tetap terbuka: apakah "maks. 8 kali" menghitung percobaan pertama (uji ini mengunci pembacaan 8 retry setelah percobaan pertama, sama dengan ADR-0080 butir 4); hasil akhir event yang bentrok `entry_id`; event `ADMIT_LEDGER` tanpa `body.entries`.
- `Cargo.lock` berubah: `atago-admit` mendapat satu dependensi dev.

## Bukti

- `scripts/gates.sh` 13/13 hijau dan `scripts/test_db_worker.sh` hijau pada PostgreSQL 18.6 di mesin pengembangan (2026-11-23): `db_worker` 17/17 dan `db_apply` 8/8.
- Perbaikan saat penerimaan: clippy `type_complexity` pada `ledger_hashes` diselesaikan dengan alias `HashPair`.
- Mutasi manual pada kode 6C-1, masing-masing membuat uji database merah dan dipulihkan dengan `git checkout`: genesis `read_chain_head` diganti (merah: genesis, tabrakan, anggaran habis, `entry_id`), `prev` dan `hash` tertukar di `call_apply_admitted` (merah: genesis, tabrakan, `entry_id`), dan kunci JSON `side` diganti `direction` (merah: genesis, tabrakan, `entry_id`).
- Tidak ditemukan cacat di kode 6C-1.
