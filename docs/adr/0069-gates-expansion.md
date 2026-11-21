# ADR-0069: Perluasan gerbang — tes workspace, deny, dan kemurnian inti

## Status
Diusulkan — 2026-11-21

## Konteks
ADR-0047 menetapkan `scripts/gates.sh` sebagai titik masuk tunggal. ADR-0049 mencatat bahwa skrip itu tidak menegakkan apa pun sendiri; hanya CI (Langkah 7) yang menegakkan. Dua celah terbukti di repo sebelum 4C:

1. Tes `atago-vault-store` tidak dijalankan oleh gerbang; klaim "gerbang hijau" tidak mencakup crate itu (ADR-0066).
2. `scripts/check_deny.sh` tidak dipanggil `gates.sh`. Dua cacat sudah ada di repo tanpa terlihat: `atago-vault-store` tidak terdaftar di `LOCAL_UNLICENSED`, dan path dep `atago-core = { path = "..." }` melanggar `wildcards = "deny"` di `deny.toml`. Keduanya diperbaiki saat 4C-0.

## Keputusan
`scripts/gates.sh` mode penuh (bukan `--fast`) menjalankan gerbang tambahan:

- `deny` — `scripts/check_deny.sh`.
- `test workspace` — `cargo test --workspace --exclude atago-core`. Mengapa `atago-core` dikeluarkan: `crates/atago-core/tests/foundation_profile_guard.rs` sengaja `compile_error!` tanpa `--features foundation-ed25519` (ADR-0031, ADR-0036). Core tetap dijalankan lewat `CMD_TEST` yang lama.
- `core no getrandom` — `scripts/check_core_no_getrandom.sh`.
- `uji check_core_no_getrandom` — `scripts/test_check_core_no_getrandom.sh`.

`CMD_TEST` yang lama (`cargo test -p atago-core --features foundation-ed25519`) dipertahankan tanpa perubahan.

Path dep di seluruh workspace memakai `version = "..."` di samping `path = "..."`. Alasan: `deny.toml` memiliki `wildcards = "deny"` dan `cargo deny` menganggap `{ path = "..." }` sebagai wildcard.

## Konsekuensi
- Angka gerbang berubah: dari 8 menjadi 12 di mode penuh.
- `test_gates.sh`, `test_gates_strict.sh`, `check_exec_modes.sh`, dan `test_check_exec_modes.sh` diperbarui.
- `--fast` melewati `deny`, `test workspace`, `core no getrandom`, dan `uji check_core_no_getrandom`. Alasan: deny butuh jaringan, tiga lainnya butuh kompilasi.
- `check_deny.sh` butuh jaringan. Hook `pre-push` yang memanggil `gates.sh` mode penuh akan terblokir tanpa internet. Keputusan: `pre-push` memakai `--fast`; CI (Langkah 7) yang menegakkan mode penuh.

## Alternatif yang ditolak
- `cargo test --workspace --features foundation-ed25519`: mencampur profil uji core dengan crate produksi. Ditolak.
- Mencabut `wildcards = "deny"`: melonggarkan kebijakan supply-chain untuk satu crate. Ditolak.
- Menunda `check_core_no_getrandom.sh`: tanpa gerbang ini, klaim "graf inti bebas getrandom" di ADR-0068 tidak bisa ditegakkan. Ditolak.

## Batas jujur
`check_core_no_getrandom.sh` memeriksa graf dependensi, bukan source. `getrandom` via `/dev/urandom` hardcoded tidak terdeteksi; itu tugas audit source, bukan gerbang.

`check_deny.sh` hanya bisa ditegakkan di CI yang punya jaringan. Hook lokal yang memakai `--fast` tidak menegakkannya.

## Rujukan
ADR-0031, ADR-0036, ADR-0046, ADR-0047, ADR-0049, ADR-0066, ADR-0068.
