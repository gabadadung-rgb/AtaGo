# ADR-0138: Klien Android (Kotlin + Jetpack Compose), Kontrak `atago-ffi` (`UniFFI`), dan Pagar Batas UI

- **Status:** Diterima (Fase 11A: `11A-1` Rust Boundary & `11A-2` Android Kotlin/Compose + HAL)
- **Tanggal:** 2026-12-03
- **Mengacu ke:** `docs/SAD-v0.4.7.md` (§2.1, §4, §5, §6.1, §6.2, §8.2, §12, §13), `CLAUDE.md`, `docs/rfc/multi-industry-kernel-and-sembako-contract.md`, `docs/rfc/lan-p2p-bounded-hlc-contract.md`

---

## Konteks

Memasuki Fase 11A (`ROADMAP.md`), AtaGO membangun klien Android pertama di atas mesin terpusat `atago-client-engine` (`ADR-0137`). Untuk menjaga *Zero-Logic UI*, isolasi HPP kasir, keamanan PIN & kunci perangkat keras, serta kesiapan ekspansi paket Sembako (`Fase 12B`) dan sinkronisasi LAN (`Fase 12A`) tanpa menyentuh `atago_core::admit()`, kontrak antara `atago-client-engine`, lapisan `atago-ffi` (`UniFFI`), dan aplikasi Android wajib dikunci secara kriptografis dan struktural.

Selain itu, target fuzz pada `fuzz/fuzz_targets/` (`admit_authorize_decide.rs` dan `admit_full_pipeline.rs`) mengalami kegagalan kompilasi pada workflow `"AtaGO Cross-Environment CI (2-P)"` akibat `core::process::abort()` (`std::process::abort()`) dan konflik borrow pada `take_slice`.

## Keputusan

1. **Penyelarasan *Extension Hooks* & *Monotonic Anchor* pada `atago-client-engine` (`11A-1`):**
   - Menambahkan `EnabledCapabilities`, `UomOptionView` (`QtyInputRule`, `PriceTierView`, `ContainerPolicyView`), `CustomerSummaryView` (`CustomerCreditStatus`), `CheckoutIntent` (`client_intent_id`, `payment_legs`, `rounding_minor`, `manual_discount_minor`, `customer_id`, `StepUpMetadata`/`StepUpReason`) ke `atago-client-engine/src/types.rs` di atas modul `M-1` (`"sale"`/`"sale_reversal"`/katalog `StrictLww`). Fitur lanjut Sembako/Multi-UoM/ArCredit/ContainerSwap dibatasi nonaktif (`false`) hingga `Fase 12B`.
   - Menambahkan `SessionServerAnchor` dan konstanta `MAX_LOCAL_FORWARD_JUMP_US = 300_000_000` (5 menit) di sisi `TimeSource` sesuai `lan-p2p-bounded-hlc-contract.md §2.2 & §6`, tanpa mengubah format `occurred_at: i64` maupun `resolve_local_occurred_at`.
   - Menambahkan `session_epoch: u64` monoton pada `AppViewState` dan setiap varian `EngineEvent`.

2. **Pembentukan `crates/atago-ffi` (`UniFFI`) dan Isolasi `unsafe_code`:**
   - Seluruh crate inti (`atago-core`, `atago-vault-store`, `atago-vault-platform`, `atago-vault-sql`, `atago-admit`, `atago-server`, `atago-projector`, `atago-auditor`, `atago-sim`, dan `atago-client-engine`) tetap menegakkan `#![forbid(unsafe_code)]` dan 8 lint `clippy` tanpa `#[allow(...)]`.
   - Khusus `crates/atago-ffi`, makro `uniffi::setup_scaffolding!()` menghasilkan simbol FFI `extern "C"` yang memaksa `unsafe_code` pada batas antarmuka native. Sesuai `CLAUDE.md §3`, izin `unsafe_code` diisolasikan secara ketat pada `crates/atago-ffi` semata dengan tetap menegakkan 8 lint `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented, clippy::float_arithmetic, clippy::indexing_slicing, clippy::fallible_impl_from)]` tanpa `#[allow(...)]` pada seluruh logika konversi/formatting.
   - `atago-ffi` didaftarkan pada `LOCAL_UNLICENSED` di `scripts/check_deny.sh`, serta `deny.toml` dan `scripts/test_check_deny.sh` diperbarui lewat `ADR-0138` ini untuk mengizinkan `MPL-2.0` (`uniffi 0.33.0`, `default-features = false`) dan pengecualian compile-time `winnow@0.7.15` (`uniffi_macros -> toml`) dengan tetap mempertahankan `advisories.ignore = []`, `multiple-versions = "deny"`, dan `wildcards = "deny"`.

3. **Empat Aturan Batas UI <-> UniFFI (Terkunci di `11A-1` & `11A-2`):**
   - **Zero-Float & Zero-Secret Crossing UniFFI + Zero-HPP Isolation:** Nilai uang `i64` minor dan kuantitas `u64` (`QTY_SCALE = 10_000`) diformat oleh Rust dengan aritmetika integer murni (`i128`/`u128`); Kotlin dilarang mengonversi ke `Double`/`Float`. PIN masuk sebagai `ByteArray` (`Vec<u8>`), dibungkus `Zeroizing<Vec<u8>>` di Rust, dan langsung di-zeroize (`fill(0)`) di UI segera setelah panggilan FFI; `FLAG_SECURE` aktif di layar PIN dan modal *step-up*. Tidak ada field HPP/margin yang masuk `atago-ffi`.
   - **Anti-Race Lifecycle Android & `SessionLocked` (`session_epoch`):** `PosViewModel` membuang seluruh `AppViewState`/`EngineEvent` dengan `session_epoch` lebih lama dari epoch aktif/terkunci. Saat `SessionLocked` tiba, `PosViewModel` langsung mengosongkan keranjang, ringkasan pembayaran terbuka, dan kredensial approver, serta memblokir intent terlambat.
   - **Batas Peran `BiometricPrompt` + `AndroidKeyStore` (`StrongBox`/`TEE`):** Perangkat tanpa hardware keystore ditolak (*fail-closed* sesuai `SAD-v0.4.7 §6.1`). Biometrik OS hanya membuka kunci pembungkus perangkat keras / percepatan unlock sesuai `VaultTierPolicy`, dan **tidak pernah** menggantikan PIN aktor saat ganti kasir maupun tanda tangan aktor kedua `StepUpApproverCredentials`.
   - **Kontrak HAL Printer/Scanner & Idempotent Reprint:** HAL printer ESC/POS hanya merender `ReceiptViewState` siap cetak dari Rust tanpa menghitung ulang subtotal/total/kembalian. Kegagalan printer (kertas habis / Bluetooth putus) ditangani tombol **Cetak Ulang** yang mencetak ulang snapshot `ReceiptViewState` terakhir tanpa memanggil ulang `CheckoutIntent`.

4. **Perbaikan CI `2-P` (`.github/workflows/ci.yml` & `fuzz/fuzz_targets/`):**
   - Memperbaiki `std::process::abort()` dan borrow split pada target fuzz serta memastikan `g++` tersedia di job `p1-core-and-fuzz` tanpa melemahkan satu pun dari 13 gerbang `scripts/gates.sh`.

## Alternatif yang Ditolak

- **Menghitung subtotal, diskon, pajak, atau format struk di Kotlin/Compose:** Ditolak karena melanggar invarian *Zero-Logic UI* (`SAD-v0.4.7 §1 & §6.2`) dan berisiko memunculkan perbedaan pembulatan antar-platform.
- **Menyimpan PIN pengguna sebagai `String` di state Compose atau menggantikan PIN *shift*/*step-up* dengan biometrik:** Ditolak karena `String` *immutable* bertahan di heap JVM dan biometrik perangkat tidak dapat memverifikasi tanda tangan aktor kedua `sig_approver_ed25519` (`SAD-v0.4.7 §5.2`).
- **Mengizinkan perangkat tanpa hardware keystore (`StrongBox`/`TEE`) berjalan pada mode perangkat lunak di Android:** Ditolak karena kebijakan Android mewajibkan *fail-closed* tanpa keystore perangkat keras (`SAD-v0.4.7 §6.1`).

## Konsekuensi

- Seluruh logika uang (`i64`), kuantitas (`QTY_SCALE = 10_000`), dan rendering struk ESC/POS tetap terpusat di Rust, sementara lapisan Android (`apps/android/`) hanya mengirim *Intent*, memvalidasi batas perangkat keras/biometrik, dan merender `AppViewState`/`ReceiptViewState`.
- Job CI `p2-android-gradle` menjalankan `testDebugUnitTest assembleDebug` pada setiap *push*/*pull request* ke `main` tanpa melonggarkan 13 gerbang Rust *workspace*.

## Bukti

- **Gerbang Workspace & Keamanan (`scripts/gates.sh`):** 13/13 gerbang (`fmt`, `secrets`, `produksi`, `clippy`, `test`, `test workspace`, `core no getrandom`, `uji core no getrandom`, `uji check_secrets`, `uji gates`, `uji gates strict`, `uji check_deny`, `deny`) lulus dengan 0 peringatan (`68/68` `test_check_deny.sh`).
- **Konfigurasi CI Android (`.github/workflows/ci.yml`):** Job `p2-android-gradle` terpasang untuk memverifikasi `AtagoPosSecurityAndBoundaryTest`, `ExampleRobolectricTest`, dan kompilasi `assembleDebug` di GitHub Actions.

## Batas Bukti

- **Eksekusi Gradle Lokal vs CI:** Lingkungan Ubuntu lokal memiliki keterbatasan resolusi jaringan ke repositori plugin/Maven Gradle; verifikasi eksekusi penuh `testDebugUnitTest assembleDebug` berjalan melalui job `p2-android-gradle` di GitHub Actions CI.
- **Integrasi Pustaka Native `.so` UniFFI Penuh & Perangkat Fisik:** Lapisan Android pada `11A-2` diverifikasi di atas antarmuka kontrak `AtagoEnginePort` (`LocalContractEngine`); kompilasi silang `cargo ndk` dan pengujian pada chip `StrongBox` serta printer thermal Bluetooth nyata dijadwalkan pada siklus integrasi native berikutnya.
