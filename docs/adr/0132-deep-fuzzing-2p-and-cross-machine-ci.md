# ADR-0132: Deep Fuzzing Pipeline Admission (`#4`–`#15`), Smoke Test Deterministik, dan CI Lintas Lingkungan `2-P`

- **Status:** Diterima
- **Tanggal:** 2026-12-01
- **Fase:** 9C-2 (`SAD v0.4.7 §5`, `§7`, `ADR-0050`, `ADR-0069`)

## Konteks

Pada fase awal (`ADR-0050`), harness `fuzz/` baru mencakup pengurai CBOR (`cbor_payload`) dan pemeriksaan bentuk amplop `#1`–`#3` (`shape`). Pemeriksaan tahap lanjut `#4`–`#15` (`check_device_stage`, `check_authorize_stage`, `check_decide_stage`, `admit_with_outcome`, sertifikat kapabilitas, serta perintah rilis karantina) belum memiliki target fuzz terstruktur yang mampu menembus verifikasi kriptografi `#4`–`#6`, dan belum ada jalur verifikasi deterministik pada Rust stabil maupun alur CI lintas lingkungan `2-P`.

## Keputusan

1. **Tiga Target `cargo-fuzz` Baru untuk Cakupan Penuh `#4`–`#15` (`fuzz/fuzz_targets/`)**
   - `admit_authorize_decide`: memakai keypair deterministik yang di-cache (`OnceLock`) untuk menandatangani amplop sah (atau merusaknya secara terkontrol via flag bit) agar fuzzer langsung memutasi dan menembus pemeriksaan `#9` (clock drift & kebijakan waktu), `#10` (jurnal), `#11` (sertifikat kapabilitas), `#12` (step-up approver), `#14` (status perangkat), `#13` (reversal & self-reversal), hingga `#15` (`AdmitLedger`), serta menegaskan determinisme mutlak dua kali pemanggilan.
   - `admit_full_pipeline`: menguji entrypoint publik `admit_with_outcome` & `admit` dalam dua mode — mode raw tanpa tanda tangan valid dan mode amplop tertandatangani yang dimutasi — di bawah `AdmitProfile::Production` (termasuk verifikasi Ed25519 + ML-DSA-65).
   - `capability_cert_and_release`: mem-fuzz `cert_window_from_cbor`, `check_certificate`, `check_capability`, `validate_capability_cert_for_issuance`, serta `quarantine_release_preimage` / `verify_quarantine_release_signature` beserta anti-pemalsuan tanda tangan.
   - Menyediakan seed corpus awal di `fuzz/corpus/` untuk ketiga target baru.

2. **Smoke & Property Test Deterministik di Rust Stabil (`crates/atago-core/tests/fuzz_targets_smoke.rs`)**
   - Menjaga kontrak 13 gerbang pada `scripts/gates.sh` (`scripts/test_gates.sh`) tetap utuh dengan menempatkan `fuzz_targets_smoke.rs` di `crates/atago-core/tests/`, sehingga dijalankan otomatis oleh `CMD_TEST` di `gates.sh` maupun `cargo test --locked -p atago-core` tanpa `foundation-ed25519`.
   - Memastikan pipeline benar-benar menghasilkan keempat keputusan (`AdmitLedger`, `PendingCausal`, `Quarantine`, `Reject`) secara deterministik.

3. **Verifikasi `2-P` (`scripts/ci_verify_2p.sh` & `.github/workflows/ci.yml`)**
   - **P1 (Pure Core & Fuzz):** memeriksa mode eksekusi skrip, rahasia, `check_core_no_getrandom.sh`, `fuzz_targets_smoke` tanpa fitur uji `foundation-ed25519`, `cargo check --manifest-path fuzz/Cargo.toml --bins`, serta `test_check_chrony_ntp.sh`.
   - **P2 (Workspace Gates & PostgreSQL 18+):** menjalankan 13 gerbang `scripts/gates.sh`, matriks runner Ubuntu di GitHub Actions, serta job E2E PostgreSQL 18 (`--with-db`).

## Konsekuensi & Batasan Jujur

- Seluruh 5 target fuzz terkompilasi bersih pada Rust lokal, dan seluruh properti deterministik serta cakupan `#1`–`#15` terverifikasi (`[A]`) melalui `fuzz_targets_smoke.rs` dan `scripts/ci_verify_2p.sh`.
- Eksekusi intensif `cargo +nightly fuzz run` berbasis `libFuzzer` (`[B]`) membutuhkan toolchain `nightly` + `cargo-fuzz` yang didelegasikan ke job `nightly-deep-fuzz` di `.github/workflows/ci.yml`.
