# G-FIELD-0 Field Validation Report — Samsung SM-A085F (Android 17 / One UI 9.0)

- **Date:** 2026-12-22
- **Device / Kernel:** Samsung SM-A085F (`R9RL906P2CA`), Android 17 / One UI 9.0, kernel `6.12.69-android16-6-p10f3b50-abogkiA085FXXS2AZI1-4k`, `PAGE_SIZE=4096`, `RLIMIT_MEMLOCK=64 KiB`
- **Build & Tooling Isolation:** Isolated `rustup`/`cargo` (`1.93.1`, `aarch64-linux-android`), Android NDK `29.0.14206865`, static OpenSSL `3.0.15` (`libcrypto.a` for `android-arm64`), `CARGO_BUILD_JOBS=1`, Gradle `UseSerialGC` (`-Xmx1152m`).

## Summary

- **Stage A (APK & Keystore):** PASS — `app-debug.apk` (`18M`) installed and launched; Keystore fallback from StrongBox to `TEE Hardware` verified, `FLAG_SECURE` blocked screenshots on the PIN screen, and test PIN provisioning succeeded.
- **Stage B1 (Native Rust `aarch64-linux-android`):** PASS (`13/13`) — `atago-memlock-sys` (2/2), `memlock_tests` (4/4), `atago-clock-sys` (3/3), `atago-vault-platform` (1/1), and `vault_v2_adapters` (3/3) passed under `RLIMIT_MEMLOCK=64 KiB`.
- **Stage B2 (SQLCipher & Zero-HPP):** PASS (`32/33` runtime) — `atago_vault_sql` (9/9), `h3_delta_owner_vault` (10/10), `h3_eps2_cutover` (3/3), and `h5_delta_pii_store` (9/9) passed with zero leftover `-wal`/`-shm` sidecars.
- **Stage B2 (PII Store `H5`):** PASS (`9/9`) — debug redaction, `PRAGMA secure_delete = ON`, `PRAGMA temp_store = MEMORY`, LWW tombstone absorption, and `vault.db` cross-checks passed.

## Known Harness Finding (Non-Runtime)

- **`h3_vault_db_r2_dump_probe` — `r2_tokens_match_core_alpha_beta_and_h3_guards_without_drift` (FAILED on device):**
  - **Root cause:** Harness/test-path assumption rather than SQLCipher or Zero-HPP runtime failure. On-device execution failed with `No such file or directory (os error 2)` while reading host path `/home/galang/Documents/atago/AtaGo-Warung/crates/atago-core/tests/fase12b5_alpha_r2_guard.rs`, which is absent from the Android device filesystem.
  - **Follow-up:** Keep runtime/device contract checks decoupled from host source paths (or gate host-path assertions to host test runs).

## Artifacts & Cleanup

- Logs saved under `~/Downloads/gfield0_*.log`.
- Temporary build caches (`~/.cache/atago-android-target`, `~/.cache/openssl-android-build`, `~/.opt/openssl-android-arm64`) removed after validation; disk recovered from `91G` to `93G` avail.
