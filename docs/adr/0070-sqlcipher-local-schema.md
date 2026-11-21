# ADR-0070: SQLCipher & Skema Lokal

## Status
Diusulkan — 2026-11-21

## Konteks
Setelah Irisan 4C, VaultSession dapat menghasilkan DEK (Data Encryption Key) 32-byte. DEK ini harus digunakan untuk mengenkripsi penyimpanan lokal (sesuai SAD Bagian 6) agar data tetap aman meskipun perangkat hilang atau disita.

## Keputusan
1. **Pustaka**: Menggunakan `rusqlite` dengan fitur `bundled-sqlcipher`.
2. **Raw Key**: DEK 32-byte dikonversi menjadi hex dan digunakan sebagai *raw key* (`PRAGMA key = "x'<hex>'"`), bukan *passphrase*.
3. **Skema**: Empat tabel utama: `local_meta`, `local_events`, `sync_outbox`, `projection_cache`.
4. **Append-Only**: Trigger SQLite `BEFORE UPDATE` dan `BEFORE DELETE` pada `local_events` akan memicu `RAISE(ABORT, ...)`.
5. **Drop**: `LocalDb` mengimplementasikan `Drop` untuk menutup koneksi. SQLCipher secara otomatis menghapus kunci dari memori saat koneksi ditutup.

## Konsekuensi
- Membutuhkan *toolchain* C (`gcc`/`clang`) untuk mengompilasi SQLCipher.
- Waktu kompilasi `cargo build` akan lebih lama pada build pertama.
- DEK yang salah akan menghasilkan galat `DatabaseUnavailable` (fail-closed).

## Batas Jujur
- Perlindungan terhadap *cold boot attack* atau RAM dumping di luar jangkauan ADR ini.
- *Wear-levelling* pada SSD/flash berarti SQLCipher tidak bisa menjamin penghapusan fisik data lama setelah file dihapus.

## Rujukan
SAD Bagian 6, ADR-0063, ADR-0068.
