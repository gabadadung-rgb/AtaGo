# ADR-0177: Isolasi Batas FFI Jam Monotonik Bebas NTP (`crates/atago-clock-sys`)

- **Status:** Diterima (`H1-β1`, commit kode `b9617fb`)
- **Tanggal:** 2026-12-19
- **Acuan:** `docs/SAD-v0.5.1.md` §6.1, §13; `docs/adr/0176-design-hardening-and-field-evidence-gates.md` (Rev. 3 — D3a, D3b, Q4); `docs/adr/0165-k3-secret-memory-locker-blackbox-and-auto-vacuum.md`; `docs/adr/0139-*.md`; `CLAUDE.md §3`.
- **Basis commit kode:** `b9617fb` (`H1-β1`, setelah `f66c85d` `H1-α`).

---

## 1. Konteks

`ADR-0176` Rev. 3 (D3a/D3b) melarang pengukuran durasi jeda PIN (*backoff* / *anti-spray* / jeda ganti PIN pemilik) memakai *wall-clock* OS (`SystemTime`), `CLOCK_UPTIME_RAW`, atau `KERN_BOOTTIME`. Durasi jeda wajib memakai `MonotonicClockPort` yang tetap berjalan saat perangkat tidur (*suspend/sleep*) dan tidak terpengaruh penyesuaian NTP.

Di sisi lain, `CLAUDE.md §3` mewajibkan `atago-core`, `atago-vault-store`, `atago-vault-platform`, `atago-vault-sql`, dan `atago-client-engine` mempertahankan `#![forbid(unsafe_code)]`. Pemanggilan langsung `clock_gettime(CLOCK_BOOTTIME)` di Linux atau `GetTickCount64()` di Windows membutuhkan deklarasi FFI `extern` dan blok `unsafe`.

Mengikuti preseden `atago-memlock-sys` (`ADR-0165`) dan `atago-win-cng-sys` (`ADR-0139`), batas FFI jam monotonik OS diisolasi ke satu crate khusus nol-dependensi.

---

## 2. Keputusan

1. **Isolasi FFI pada Crate Nol-Dependensi `crates/atago-clock-sys`:**
   - `[dependencies]` kosong: tanpa `libc`, `windows-sys`, atau dependensi eksternal baru di `Cargo.lock` maupun `deny.toml`.
   - Blok `unsafe` dan deklarasi `extern` dikurung eksklusif di `crates/atago-clock-sys/src/linux.rs` dan `crates/atago-clock-sys/src/windows.rs`.
   - API publik aman: `ClockSysError` (`CallFailed(i32)`, `NegativeTimestamp`, `Overflow`, `UnsupportedTarget`) dan `monotonic_boottime_ms() -> Result<u64, ClockSysError>`.
   - Dengan pemisahan ini, `atago-core`, `atago-vault-store`, `atago-vault-platform`, `atago-vault-sql`, dan `atago-client-engine` tetap `#![forbid(unsafe_code)]`.
2. **Semantik Per Target OS:**
   - **Linux 64-bit (`src/linux.rs`):** memanggil `clock_gettime(CLOCK_BOOTTIME, &mut ts)` (`CLOCK_BOOTTIME = 7`) dengan `#[repr(C)] struct Timespec { tv_sec: i64, tv_nsec: i64 }`. Target Linux non-64-bit (layout `time_t` 32-bit vs 64-bit musl/time64 yang ambigu) ditolak saat kompilasi melalui `compile_error!`. Nilai `tv_sec < 0`, `tv_nsec` di luar `0..1_000_000_000`, serta overflow `checked_mul(1_000)` / `checked_add(nsec / 1_000_000)` gagal tertutup (*fail-closed*) ke `ClockSysError`.
   - **Windows (`src/windows.rs`):** mendeklarasikan `#[link(name = "kernel32")] extern "system" { fn GetTickCount64() -> u64; }` dan mengembalikan `Ok(GetTickCount64())`.
   - **Target lain (Android/iOS/macOS/wasm):** mengembalikan `Err(ClockSysError::UnsupportedTarget)`. Sesuai `ADR-0176` Q4, Android (`SystemClock.elapsedRealtime()`) dan iOS (`CLOCK_MONOTONIC_RAW`/`mach_continuous_time()`) wajib menyuntikkan jam melalui `HostMonotonicClock` dari HAL Kotlin/Swift (`crates/atago-vault-platform/src/host_clock.rs`).
3. **Adapter Aman di `atago-vault-platform`:**
   - `OsMonotonicClock` (`src/os_clock.rs`) memanggil `atago_clock_sys::monotonic_boottime_ms()` dan memetakan seluruh `ClockSysError` ke `ClockError::Unavailable` (*fail-closed*).
   - `HostMonotonicClock` (`src/host_clock.rs`) membungkus *callback* host `Arc<dyn Fn() -> Result<u64, ClockError> + Send + Sync>`.
   - `UnsupportedDeviceSecretDestroyer` (`src/device_secret_destroy.rs`) mengembalikan `Ok(DestroyOutcome::Unsupported)` hingga penghancuran fisik keystore OS masuk cakupan fase berikutnya.
4. **Pagar Mesin & Supply-Chain:**
   - `scripts/check_no_foundation.sh` menambahkan `FORBIDDEN_CORE_CLOCK_PATTERN='^(atago-clock-sys) v[0-9]'`, `tree_has_forbidden_clock`, `self_test_clock_matcher`, dan `check_core_no_clock` (`--all-features --target all`) untuk memastikan `atago-clock-sys` tidak pernah masuk pohon dependensi `atago-core`.
   - `scripts/check_deny.sh` mendaftarkan `atago-clock-sys` pada `LOCAL_UNLICENSED` tanpa mengubah `deny.toml` maupun melonggarkan uji negatif `crate lokal baru ditolak`.

---

## 3. Alternatif yang Ditolak

1. **Mencabut `#![forbid(unsafe_code)]` dari `atago-vault-platform`:** Ditolak karena melanggar `CLAUDE.md §3` dan `§7`; preseden crate `-sys` terpisah sudah baku (`atago-win-cng-sys`, `atago-memlock-sys`).
2. **Menarik crate `libc` atau `windows-sys`:** Ditolak demi meminimalkan dependensi pihak ketiga dan menjaga `Cargo.lock` serta `deny.toml` tetap bersih tanpa dependensi eksternal baru.
3. **Memakai `std::time::Instant`:** Ditolak karena semantiknya tidak seragam terhadap *suspend/sleep* lintas platform dan tidak memenuhi kontrak eksplisit `CLOCK_BOOTTIME` / `GetTickCount64` / `elapsedRealtime` (`ADR-0176` Rev. 3 D3b).
4. **Menyediakan *fallback* diam-diam ke `CLOCK_MONOTONIC` / `SystemTime` di Android/iOS/macOS:** Ditolak karena membuka celah *bypass* jeda PIN lewat *sleep* atau manipulasi jam sistem; target tersebut wajib *fail-closed* (`UnsupportedTarget`) sampai `HostMonotonicClock` terpasang.

---

## 4. Konsekuensi

- **Bertambah:** crate baru `crates/atago-clock-sys` (`Cargo.toml`, `src/{lib.rs,linux.rs,windows.rs}`, `tests/clock_monotonic.rs`), entri workspace di `Cargo.toml` root dan `Cargo.lock` (tanpa dependensi eksternal baru), adapter `os_clock.rs`/`host_clock.rs`/`device_secret_destroy.rs` di `atago-vault-platform`, pagar `check_no_foundation.sh` & `check_deny.sh`, serta rekonsiliasi daftar pengecualian `unsafe` di `CLAUDE.md §3`.
- **Tidak berubah:** `atago-core` (`V1`, `VE-005`, dan `vault_v2` `H1-α`), `atago-memlock-sys`, `atago-win-cng-sys`, `deny.toml`, kontrak byte Bagian 4, dan Vektor Emas `001`–`005`.

---

## 5. Bukti (`b9617fb`)

- `CARGO_BUILD_JOBS=2 cargo test --offline -p atago-clock-sys`: **4/4 lulus** (3 uji unit konversi/validasi `timespec_to_ms` + 1 uji integrasi Linux `CLOCK_BOOTTIME` non-menurun).
- `CARGO_BUILD_JOBS=2 cargo test --offline -p atago-vault-platform`: **26/26 lulus** (termasuk `vault_v2_adapters` 3/3: `OsMonotonicClock`, `HostMonotonicClock`, `UnsupportedDeviceSecretDestroyer`).
- `CARGO_BUILD_JOBS=2 cargo test --offline -p atago-vault-store`: **65/65 lulus** (58 V1 + 7 `vault_v2_store` termasuk retry `AlreadyExists` hingga 16 kali dan E2E `PinGate` di atas disk nyata).
- `CARGO_BUILD_JOBS=2 bash scripts/mutation_check_vault_store.sh`: **`TOTAL=17 KILLED=17 SURVIVED=0 COMPILE_ERROR=0`** (`VS01`–`VS17`, tercatat di `docs/adr/0066-mutation-report.txt`).
- `bash scripts/test_check_no_foundation.sh`: **77/77 lulus** (termasuk 7 kasus isolasi `atago-clock-sys` dari `atago-core`).
- `SKIP_GATE_CASES=1 bash scripts/test_check_deny.sh`: **25/25 lulus** (audit lisensi repo asli + uji negatif `crate lokal baru ditolak`).
- `cargo fmt --all -- --check` dan `cargo clippy --offline -p atago-clock-sys -p atago-vault-store -p atago-vault-platform --all-targets -- -D warnings`: lulus, 0 peringatan.

---

## 6. Batas Bukti (Jujur)

- Pengujian `CLOCK_BOOTTIME` nyata baru dijalankan di host Linux/WSL x86_64.
- Semantik tidur (*suspend/resume*), *reboot*, Windows Fast Startup (`GetTickCount64`), Android (`SystemClock.elapsedRealtime()`), dan iOS (`CLOCK_MONOTONIC_RAW`/`mach_continuous_time()`) **belum** terbukti di perangkat fisik; pembuktian penuh wajib dilakukan pada gerbang lapangan **`G-FIELD-0` / `G-FIELD-1`**.
- Penghancuran fisik kunci perangkat pada keystore OS (Keystore/Secure Enclave/TPM/CNG) belum diimplementasikan (`UnsupportedDeviceSecretDestroyer` mengembalikan `Unsupported`).
