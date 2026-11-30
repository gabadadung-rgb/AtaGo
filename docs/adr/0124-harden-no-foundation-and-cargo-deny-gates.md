# ADR-0124: Perluasan Gerbang `check_no_foundation.sh` (`--all-features` & `RUSTFLAGS`) serta Pengetatan `cargo-deny` (Fase 8C)

- **Status:** Diratifikasi (2026-11-30)
- **Menggantikan / Memperluas:** `ADR-0045`, `ADR-0046`, `ADR-0101`
- **Bagian SAD Terkait:** `docs/SAD-v0.4.7.md` §5.4, §11.1, §12, §14

## Konteks

Pada `docs/SAD-v0.4.7.md` §5.4 dan `ROADMAP.md` (butir `2-P` / Fase 8C), terdapat dua utang pengaman produksi yang masih terbuka:
1. Fitur Cargo bersifat aditif (`ADR-0045`): `scripts/check_no_foundation.sh` sebelumnya hanya memeriksa graf fitur baku (`cargo tree --workspace`) sehingga belum menutup kebocoran `--all-features` lintas anggota *workspace* maupun injeksi `--cfg` melalui `RUSTFLAGS` / `CARGO_*_RUSTFLAGS` / `.cargo/config*`.
2. Kebijakan rantai pasok `cargo-deny` (`ADR-0046`): `deny.toml` sudah memasang `multiple-versions = "deny"`, `wildcards = "deny"`, dan `unknown-git = "deny"`, tetapi perilaku ketiganya belum memiliki kasus uji otomatis di `scripts/test_check_deny.sh`, entri `syn` pada `bans.skip` belum memiliki `reason`, dan `scripts/check_deny.sh` belum mengunci kunci kebijakan wajib sebelum memanggil `cargo deny`. Selain itu, `SKIP_GATE_CASES=1` dari lingkungan berpotensi melewati kasus utuh `test_check_deny.sh` saat `scripts/gates.sh` dijalankan, dan `test_gates.sh` melewatkan `GATE_CMD_TEST_CHECK_DENY=true` pada uji direktori kerja.

Saat menjalankan verifikasi `cargo-deny`, basis data RustSec terbaru juga melaporkan kerentanan `RUSTSEC-2026-0620` pada `curve25519-dalek 5.0.0` (bug aritmetika AVX-512), dengan versi perbaikan `5.1.0` yang kompatibel langsung di bawah `ed25519-dalek 3.0.0`.

## Keputusan

1. **Sekering Kompilasi `forbid-test-features` (`atago-core` & `atago-admit`):**
   - Menambahkan fitur non-bawaan (*non-default*) `forbid-test-features = []` pada `crates/atago-core/Cargo.toml` dan `crates/atago-admit/Cargo.toml`.
   - Memasang penjaga `#[cfg(all(feature = "forbid-test-features", feature = "..."))] compile_error!(...)` pada `crates/atago-core/src/lib.rs` (`foundation-ed25519`) dan `crates/atago-admit/src/lib.rs` (`insecure-test-seal-key`). Dengan demikian, kompilasi `--all-features` pada kedua crate atau `--workspace --all-features` gagal dikompilasi (*fail-closed*), sedangkan build produksi standar dan uji `gates.sh` (`--features foundation-ed25519`) tetap berjalan normal.
2. **Perluasan `scripts/check_no_foundation.sh`:**
   - Menambahkan `check_rustflags_clean()` yang menolak (*fail-closed*) apabila variabel `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, atau `CARGO_TARGET_*_RUSTFLAGS` terisi non-kosong, maupun apabila `.cargo/config.toml` atau `.cargo/config` di repo memuat `rustflags`, `--cfg`, atau nama fitur uji; sekaligus membersihkan variabel flag tersebut saat `run_build_and_lint()`.
   - Menambahkan `check_workspace_feature_manifests()` untuk memastikan hanya `atago-core`/`atago-admit` yang mendefinisikan fitur uji masing-masing, `forbid-test-features` terpasang non-default, dan tidak ada anggota *workspace* yang meneruskan fitur uji lewat `[features]`, `[dependencies]`, maupun `[build-dependencies]` (`[dev-dependencies]` tetap diizinkan sesuai kontrak uji `ADR-0045`/`ADR-0101`).
   - Menambahkan `check_all_features_propagation()` yang menjalankan `cargo tree -p <pkg> --all-features --edges normal,build --locked` untuk setiap anggota *workspace* guna memverifikasi fitur uji tidak bocor ke crate lain.
3. **Pengetatan & Pengujian `cargo-deny` (`deny.toml`, `scripts/check_deny.sh`, `scripts/test_check_deny.sh`, `scripts/mutation_check_deny.sh`):**
   - Menambahkan `reason` tertulis pada `syn@2.0.119` dan `syn@3.0.10` di `deny.toml` sehingga seluruh entri `bans.skip` ber-`reason`.
   - Menambahkan `check_policy_config()` di `scripts/check_deny.sh` yang mengunci `advisories.ignore == []`, `bans.multiple-versions == "deny"`, `bans.wildcards == "deny"`, `reason` wajib pada setiap `bans.skip`, `sources.unknown-registry == "deny"`, `sources.unknown-git == "deny"`, dan `sources.allow-git == []`.
   - Menambahkan kasus uji ujung-ke-ujung *offline* di `scripts/test_check_deny.sh` untuk `multiple-versions`, `wildcards`, `unknown-git` (memakai repo git lokal `file://`), dan 6 kasus penolakan pelonggaran `deny.toml`, serta mutan `M23`–`M28` pada `scripts/mutation_check_deny.sh`.
   - Memperbarui `Cargo.lock` untuk `curve25519-dalek` (`5.0.0 -> 5.1.0`) guna menutup `RUSTSEC-2026-0620` tanpa melonggarkan `advisories.ignore`.
4. **Penguatan Skrip Gerbang (`scripts/gates.sh`, `scripts/hooks/pre-push`, `scripts/test_gates.sh`, `scripts/test_gates_strict.sh`):**
   - `scripts/gates.sh` dan `scripts/hooks/pre-push` men-`unset SKIP_GATE_CASES` agar kasus utuh `test_check_deny.sh` tidak dapat dilewati lewat lingkungan; perbaikan bug `GATE_CMD_TEST_CHECK_DENY=true` dan uji kebocoran di `scripts/test_gates.sh` serta pembaruan label/uji `SKIP_GATE_CASES` di `scripts/test_gates_strict.sh`.

## Alternatif yang Ditolak

- **Memeriksa `RUSTFLAGS` hanya berdasarkan pola `--cfg`:** Ditolak karena flag `rustc` dapat disembunyikan lewat `@argsfile`, `CARGO_ENCODED_RUSTFLAGS`, atau variabel per-target. Penolakan semua `RUSTFLAGS`/`CARGO_*_RUSTFLAGS` non-kosong lebih sederhana dan tahan bypass.
- **Memasukkan `forbid-test-features` ke `default`:** Ditolak karena `cargo test -p atago-core --features foundation-ed25519` dan `cargo clippy --all-targets --features foundation-ed25519` pada `scripts/gates.sh` tidak memakai `--no-default-features`.
- **Menambahkan `RUSTSEC-2026-0620` ke `advisories.ignore`:** Ditolak karena versi perbaikan `curve25519-dalek 5.1.0` sudah tersedia dan kompatibel langsung dengan `ed25519-dalek 3.0.0`.

## Konsekuensi

- Setiap build `--all-features` pada `atago-core`, `atago-admit`, atau seluruh *workspace* gagal dikompilasi secara eksplisit.
- Gerbang `produksi` tidak mengizinkan variabel `RUSTFLAGS` / `CARGO_*_RUSTFLAGS` atau `.cargo/config*` berisi `rustflags`.
- Setiap perubahan `deny.toml` yang menghilangkan `reason` atau melonggarkan kebijakan langsung ditolak sebelum mengunduh basis data advisory.

## Bukti

- `bash scripts/check_exec_modes.sh` -> lulus (`OK check_exec_modes`).
- `bash scripts/test_check_no_foundation.sh` -> seluruh kasus termasuk `RUSTFLAGS`, `.cargo/config*`, propagasi `--all-features`, dan penolakan kompilasi `cargo check -p atago-core --all-features` lulus.
- `bash scripts/test_gates.sh` & `bash scripts/test_gates_strict.sh` -> seluruh kasus termasuk sanitasi `SKIP_GATE_CASES` lulus.
- `bash scripts/test_check_deny.sh` -> `68 lolos, 0 gagal` (`OK test_check_deny`), mencakup `multiple-versions`, `wildcards`, `unknown-git`, dan 6 kasus penolakan pelonggaran `deny.toml`.
- `cargo run -p atago-sim -- --seed 42` -> lulus pasca pembaruan `atago-core` & `curve25519-dalek 5.1.0`.
- `./scripts/gates.sh` -> `13/13` gerbang lulus (`OK gates`), dengan `check_deny` melaporkan `advisories ok, bans ok, licenses ok, sources ok`.

## Batas Bukti

- Audit `.cargo/config*` pada `check_no_foundation.sh` memeriksa berkas konfigurasi di dalam repositori; berkas konfigurasi global pengguna di luar repositori (mis. `$CARGO_HOME/config.toml`) tidak ikut diurai langsung oleh skrip.
- Penegakan gerbang `gates.sh` pada CI lintas mesin tetap dijadwalkan pada **Fase 9C**.
