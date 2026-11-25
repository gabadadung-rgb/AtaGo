# ADR-0101: Biner worker, fitur segel uji `insecure-test-seal-key`, dan perluasan gerbang produksi

**Status:** Diterima (2026-11-25). Bagian dari Irisan 6G-4.
**Konteks:** SAD v0.4.4 Bagian 2, 4.4, 5.4, 7.2 sampai 7.5, 13, dan Bagian 14; CLAUDE.md Bagian 1 sampai 5.
**Terkait:** ADR-0036, ADR-0045, ADR-0073, ADR-0075, ADR-0088, ADR-0097, ADR-0098, ADR-0099, ADR-0100.

## Konteks
ADR-0100 butir 6 menetapkan bahwa biner worker `atago-admit` hanya boleh memakai kunci segel uji melalui fitur Cargo `insecure-test-seal-key` dengan berkas benih dari operator di luar repositori, dan tanpa fitur tersebut biner wajib gagal-tertutup (*refuse to start*) karena penanda tangan segel produksi berbasis KMS/HSM (ADR-0098) belum tersedia.

Saat ini `ed25519-dalek` dan `zeroize` hanya berada di `[dev-dependencies]` pada `crates/atago-admit/Cargo.toml`, sehingga kode produksi dan biner tidak dapat mengompilasi penanda tangan segel uji tanpa menjadikannya dependensi opsional yang digerbang oleh fitur Cargo eksplisit. Selain itu, `scripts/check_no_foundation.sh` baru memeriksa fitur `foundation-ed25519` pada `atago-core`, belum menolak fitur `insecure-test-seal-key` pada `atago-admit`.

## Keputusan
1. **Fitur Cargo `insecure-test-seal-key` dan dependensi opsional.**
   - Pada `crates/atago-admit/Cargo.toml`, `default = []` dan didefinisikan fitur `insecure-test-seal-key = ["dep:ed25519-dalek", "dep:zeroize"]` dengan sintaks `dep:` agar Cargo tidak menghasilkan fitur implisit bernama `ed25519-dalek` atau `zeroize`.
   - `ed25519-dalek = "3.0.0"` dan `zeroize = { version = "1.9.1", default-features = false, features = ["alloc"] }` dipindahkan ke `[dependencies]` dengan `optional = true` (versi dan fitur identik dengan `atago-core`, sehingga tidak menambah paket baru di `Cargo.lock` dan tidak menarik `getrandom`).
2. **Format berkas benih segel uji dan perilaku gagal-tertutup.**
   - Berkas benih uji berada di luar repositori, berformat teks UTF-8 satu baris berisi tepat 64 karakter heksadesimal (32 byte benih Ed25519). Baris kosong dan baris diawali `#` diabaikan.
   - Berkas kosong, multi-baris, panjang heks bukan 64, karakter bukan heks, atau benih 32 byte bernilai nol seluruhnya ditolak saat proses mulai. Benih dibungkus `Zeroizing<[u8; 32]>` dan tidak pernah dicetak di `Debug` maupun `Display`.
   - Tanpa fitur `insecure-test-seal-key`, biner menolak menyala dengan pesan bahasa Indonesia yang netral bahwa penanda tangan segel produksi belum tersedia (ADR-0098), dan menolak argumen `--test-seal-key-file` bila diberikan.
3. **Argumen CLI biner `atago-admit` dan sambungan database.**
   - Argumen diuraikan murni dengan `std::env::args()` tanpa dependensi CLI baru:
     - `--config <PATH>` (wajib): berkas konfigurasi worker (ADR-0100 butir 2).
     - `--owner-keys <PATH>` (wajib): berkas *read-only* kunci publik owner (ADR-0099).
     - `--test-seal-key-file <PATH>` (wajib saat fitur `insecure-test-seal-key` aktif; dilarang saat fitur tidak aktif).
     - `--db-host <HOST>` (wajib), `--db-port <PORT>` (opsional, bawaan `5432`), `--db-name <DBNAME>` (wajib), `--db-user <USER>` (wajib, peran runtime non-superuser seperti `atago_admit`, SAD §7.5).
     - `--db-password-file <PATH>` (opsional): berkas teks satu baris berisi kata sandi database. Kata sandi dilarang diletakkan di `worker.conf` maupun *environment variable* produksi (SAD §13, CLAUDE.md §5.5).
     - `--once` (opsional): menjalankan satu putaran `TenantLoopRunner::run_once` lalu keluar (`0` bersih, `1` bila ada tenant dikeluarkan atau galat runtime, `2` bila galat argumen/konfigurasi). Tanpa `--once`, menjalankan `run_polling_loop` dengan jeda `POLL_INTERVAL_MS`.
     - `--help` / `-h`: mencetak panduan pemakaian berbahasa Indonesia yang netral dan keluar dengan kode `0`.
   - Sambungan PostgreSQL menggunakan konektor `postgres::NoTls` dari `postgres = "=0.19.14"` (aman untuk soket Unix lokal atau `127.0.0.1`). Dukungan TLS jaringan penuh (`verify-full`) dicatat sebagai `TODO(spec)` sebelum penyebaran lintas jaringan.
   - Log kode tolak ditulis ke aliran keluar standar lewat `WriterRejectLog` (ADR-0088, ADR-0100). Tidak ada penanganan sinyal OS berbasis `unsafe` maupun pustaka sinyal eksternal; proses dihentikan dengan `kill`.
4. **Perluasan gerbang produksi `scripts/check_no_foundation.sh`.**
   - `scripts/check_no_foundation.sh` memeriksa graf fitur normal dan build seluruh workspace untuk dua pasangan terlarang sekaligus: `(atago-core, foundation-ed25519)` dan `(atago-admit, insecure-test-seal-key)`.
   - Uji diri graf (`self_test_graph`) memverifikasi deteksi otomatis untuk kedua fitur tersebut.

## Alternatif yang ditolak
- Menyimpan benih segel uji di dalam berkas `worker.conf` atau `env`: melanggar pemisahan rahasia (SAD §13, CLAUDE.md §5.5).
- Menambahkan pustaka pengurai CLI (`clap`) atau sinyal (`ctrlc`): menambah dependensi dan audit lisensi baru yang tidak dibutuhkan.
- Mengizinkan biner berjalan tanpa penanda tangan segel nyata saat fitur uji mati: melanggar syarat segel Ed25519 pada `apply_admitted()` (SAD §4.4, §7.5).

## Konsekuensi
- Graf build produksi default (`cargo build --workspace --locked`) tidak memuat `ed25519-dalek` maupun `zeroize` pada `atago-admit` dan menolak mulai secara gagal-tertutup sampai KMS/HSM (ADR-0098) diimplementasikan.
- Pengujian integrasi biner dengan database nyata dijalankan lewat `scripts/test_db_worker.sh` dengan mengaktifkan `--features insecure-test-seal-key` hanya pada paket `atago-admit`.

## TODO(spec) yang tetap terbuka
- Penanda tangan segel produksi berbasis KMS/HSM dan retensi log kode tolak tahan lama (ADR-0098).
- Dukungan TLS jaringan (`verify-full`) untuk klien PostgreSQL pada biner worker sebelum penyebaran lintas host.
- Asal baris `server_seal_keys` untuk lingkungan produksi.
