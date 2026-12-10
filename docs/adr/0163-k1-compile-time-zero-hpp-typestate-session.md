# ADR-0163: K1 — Compile-Time Zero-HPP (`Typestate Session<Role>`) pada `atago-client-engine`

- **Status:** Diterima & Diverifikasi
- **Tanggal:** 2026-12-10
- **Cakupan:** Tahap I `SAD v0.5.0 §6.1, §8.2, §9, §10` (`ROADMAP.md §2.1 K1`, turunan `ADR-0162`)

## 1. Konteks
`SAD v0.5.0 §8.2` mensyaratkan isolasi harga pokok penjualan (HPP MAC), nilai modal persediaan, dan margin keuntungan pada tiga lapisan independen: basis data (`FORCE RLS` / hak peran SQL), kontrak FFI (`atago-ffi`), dan tipe kompiler Rust pada klien Kelas A (`atago-client-engine`). Sebelumnya, sesi terbuka pada `ClientEngineCore` hanya dimodelkan oleh `UnlockedMetadata` tanpa pembedaan peran di tingkat tipe kompiler maupun pemisahan jalur buka sesi kasir vs sesi *owner*.

## 2. Keputusan Arsitektur
1. **Modul `session` dengan *Sealed Typestate* (`crates/atago-client-engine/src/session.rs`):**
   - Mendefinisikan *trait* tersegel `SessionRole` (`private::Sealed`) yang hanya diimplementasikan oleh penanda tipe `Cashier` (`NoCostAccess`) dan `Owner` (`OwnerCostState`).
   - `Session<Cashier>` tidak memiliki field maupun metode pembacaan HPP/margin sehingga akses HPP pada jalur kasir gagal dikompilasi.
   - `Session<Owner>` menyediakan `cost_items()`, `margin_summary()` (perhitungan integer `i64`/`i128` terperiksa tanpa `f32`/`f64`), dan `downgrade_to_cashier()` yang mengonsumsi kepemilikan `Session<Owner>` lalu menolkan (`Zeroize`) `OwnerCostState` sebelum mengembalikan `Session<Cashier>`.
   - `Session<R>` mengimplementasikan `Drop` untuk menolkan memori internal sesi saat keluar lingkup, *idle lock*, atau ganti shift.
2. **Otorisasi Kriptografis *Fail-Closed* untuk Sesi *Owner* (`engine_core.rs`, `types.rs`, `constants.rs`, `error.rs`):**
   - Menambahkan konstanta aksi khusus `OWNER_HPP_CAPABILITY_ACTION = "owner_hpp_read"`, varian `ClientEngineError::OwnerRoleRequired` (dipetakan ke HTTP `403 FORBIDDEN_OWNER_ROLE` pada `atago-agent/src/ipc_router.rs`), serta `Intent::{UnlockOwnerVault, DowngradeToCashier, LoadOwnerCostItems}`.
   - `UnlockVault` selalu membuka `Session<Cashier>`.
   - `UnlockOwnerVault` mewajibkan `OwnerSessionProof` (`DirectOwnerKey` atau `OwnerSignedDelegation`), di mana **keduanya** wajib menyertakan sertifikat kapabilitas bertanda tangan *owner* (`cert_cbor` + `owner_sig_ed25519`), terikat tepat pada aksi `"owner_hpp_read"`, terverifikasi oleh `atago_core::capability_check::check_certificate` terhadap kunci *owner* tepercaya (`Active`/`Grace` dari `store_roster`, atau `trusted_owner_pub` saat belum ada roster), serta dipastikan aktif dan tidak dicabut di `store_roster`. Kegagalan verifikasi memicu `fail_closed_vault_reset` yang mengunci vault dan membersihkan RAM.
   - Baik `active_owner_session()` maupun `Intent::LoadOwnerCostItems` melewati `require_unlocked_guard` sebelum memeriksa `ActiveSession::Owner`, sehingga selalu *fail-closed* saat vault terkunci, *idle lock*, menunggu *wipe*, atau turun ke `Session<Cashier>`.
   - Menjaga `#![forbid(unsafe_code)]`, 0 `#[allow(...)]`, dan tidak menyentuh satu byte pun kontrak `SAD §4.1`–`§4.10`, `atago_core::admit()`, maupun Vektor Emas `001`–`004`.

## 3. Alternatif yang Ditolak
- **Memeriksa peran `Owner` hanya lewat flag `bool` runtime atau string peran pada `body`:** Ditolak karena melanggar `SAD §1 #7` dan membuka peluang kebocoran akses HPP pada jalur UI/kasir di tingkat tipe.
- **Membebaskan `DirectOwnerKey` dari pemeriksaan sertifikat kapabilitas dan daftar pencabutan:** Ditolak karena inkonsisten dengan `SAD §1 #7` dan `§4.7`; pemalsuan klaim peran lokal tidak boleh menggantikan verifikasi sertifikat bertanda tangan *owner* yang belum dicabut.
- **Menggunakan `#[allow(clippy::type_complexity)]` pada helper verifikasi:** Ditolak sesuai aturan `CLAUDE.md §7`; tipe kembalian difaktorkan secara bersih ke alias `AuthorizedOwnerProof<'a>`.

## 4. Konsekuensi
- Pembacaan HPP MAC, modal, dan margin di `atago-client-engine` terisolasi secara kompilasi ke `Session<Owner>`, sementara UI kasir dan `Session<Cashier>` hanya mengakses proyeksi bebas HPP.
- Sesi *owner* otomatis terhapus dan di-*zeroize* dari RAM saat `DowngradeToCashier`, *idle lock* 5 menit, maupun `lock_shift_change`.
- Butir `K1` pada `ROADMAP.md` ditutup selesai, membuka jalur berurutan ke `K2` (*Zero-Copy `rkyv` Cache & `Zstd Dictionary`*).

## 5. Bukti
- `cargo fmt`
- `cargo test -p atago-client-engine --doc`: seluruh *doctest* (`4` kasus negatif `compile_fail` Zero-HPP + `1` kasus positif `downgrade_to_cashier`) lulus.
- `cargo test -p atago-client-engine --test typestate_zero_hpp`: 3 uji integrasi (*unlock cashier denies owner ops*, *direct owner key cert & revocation fail-closed*, *delegation/downgrade/idle-lock zero-HPP*) lulus.
- `./scripts/gates.sh`: **13/13 LULUS** (`fmt`, `secrets`, `produksi` via `check_no_foundation.sh`, `clippy --all-targets --features foundation-ed25519 -- -D warnings`, `test`, `test workspace`, `core no getrandom`, `uji core no getrandom`, `uji check_secrets`, `uji gates`, `uji gates strict`, `uji check_deny` 68/68, `deny`).

## 6. Batas Bukti
- Uji integrasi pada `typestate_zero_hpp.rs` dijalankan memakai vault SQLCipher lokal sementara dan roster uji `StoreRosterSnapshot` (bukan perangkat keras keystore fisik `TPM 2.0`/`Android Keystore`/`Secure Enclave` maupun instans PostgreSQL produksi yang dicakup terpisah oleh uji peran server).
- Penguncian halaman memori OS (`mlock`/`VirtualLock` via `SecretMemoryLocker` di `atago-vault-platform`) dijadwalkan pada irisan **`K3`**, dan format cache *zero-copy* `rkyv` + `Zstd Dictionary` dijadwalkan pada irisan **`K2`**.
