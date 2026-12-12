# ADR-0165: K3 — RAM Key Locking (`SecretMemoryLocker`), `SQLCipher auto_vacuum = INCREMENTAL`, & *Blackbox Ring Buffer*

- **Status:** Dalam Pengerjaan Bertahap — **`K3-α` dan `K3-β` Diterima & Diverifikasi**; `K3-γ` terjadwal menyusul.
- **Tanggal:** 2026-12-12
- **Acuan:** `docs/SAD-v0.5.0.md` §0.0, §2.1, §6.1, §9, §10, §12; `ROADMAP.md` §2.1 (`K3`); `ADR-0162`; `ADR-0139`; `CLAUDE.md`.
- **Basis commit:** `d71f8dd` (`K2-γ`).

---

## 1. Konteks

`SAD v0.5.0 §6.1` dan `ADR-0162` mewajibkan tiga penguatan operasional pada klien Kelas A (`K3`):
1. **`K3-α` — RAM Key Locking (`SecretMemoryLocker`):** Halaman kunci kecil (4–16 KiB) yang menyimpan DEK aktif dan benih tanda tangan dikunci dari *swap* OS memakai `mlock` (Linux/Android/iOS) atau `VirtualLock` (Windows), diisolasi dari `atago-core` dan `atago-client-engine` (tetap `#![forbid(unsafe_code)]`), dengan degradasi anggun non-rahasia bila kuota `RLIMIT_MEMLOCK` terbatas, serta urutan *zeroize* lalu lepas kunci pada *idle lock* 5 menit atau ganti *shift*.
2. **`K3-β` — `SQLCipher PRAGMA auto_vacuum = INCREMENTAL`:** Memastikan berkas `.db` baru maupun vault lama pasca-`DROP` (`ADR-0164 §15`) menggunakan mode `INCREMENTAL` dan memadatkan *freelist* secara berkala berbatas halaman.
3. **`K3-γ` — *Blackbox Ring Buffer* Terenkripsi:** Buffer telemetri biner siklik 1–2 MiB di RAM bebas rahasia yang hanya ditulis terenkripsi ke disk saat galat kritis atau `QUARANTINE`.

Sesuai persetujuan eksekusi bertahap, bagian di bawah ini mencatat keputusan dan bukti **`K3-α`**.

---

## 2. Keputusan (`K3-α`)

1. **Isolasi FFI OS pada Crate Perbatasan `crates/atago-memlock-sys`:**
   - Mengikuti preseden `atago-win-cng-sys` (`ADR-0139`, `CLAUDE.md §3`), seluruh deklarasi `extern` dan pemanggilan `unsafe` (`mlock`/`munlock` pada `cfg(unix)` untuk Linux/Android/iOS/macOS, serta `VirtualLock`/`VirtualUnlock` dari `kernel32` pada `cfg(windows)`) dikurung eksklusif di crate nol-dependensi `crates/atago-memlock-sys`.
   - Dengan demikian, `atago-core`, `atago-vault-store`, `atago-vault-platform`, `atago-vault-sql`, dan `atago-client-engine` seluruhnya mempertahankan `#![forbid(unsafe_code)]` tanpa melonggarkan pagar kompiler (`CLAUDE.md §7`).
   - `atago-memlock-sys` didaftarkan pada `Cargo.toml` workspace dan `LOCAL_UNLICENSED` di `scripts/check_deny.sh` tanpa mengubah `deny.toml` maupun menambah paket eksternal di `Cargo.lock`.
2. **Abstraksi Aman `SecretMemoryLocker` & `LockedKeyPage` (`crates/atago-vault-platform/src/memlock/`):**
   - Mendefinisikan trait objek-aman `SecretMemoryLocker` (`lock_page` / `unlock_page`), implementasi produksi `OsSecretMemoryLocker`, dan status non-rahasia `MemlockStatus` (`Locked { locked_bytes }`, `Degraded { reason }`, `Unlocked`).
   - `LockedKeyPage` mengalokasikan halaman rata-halaman (`Box<AlignedKeyPage>` dengan alamat virtual stabil lintas perpindahan struct) berukuran **4 KiB (`4_096` byte, `align(4096)`)** pada target 4K dan **16 KiB (`16_384` byte, `align(16384)`)** pada `aarch64`/Apple — berada tepat dalam rentang `4–16 KiB` (`SAD §6.1`) sehingga `munlock` tidak pernah melepas halaman objek *heap* lain.
   - Bila OS mengembalikan kuota habis (`ENOMEM`/`EAGAIN`/`ERROR_WORKING_SET_QUOTA`) atau izin ditolak (`EPERM`/`ERROR_ACCESS_DENIED`), `LockedKeyPage::new_locked` mencatat `MemlockStatus::Degraded { reason }` secara non-rahasia tanpa menggagalkan pembukaan sesi.
   - `LockedKeyPage::zeroize_and_unlock()` wajib menolkan seluruh byte halaman kunci (`Zeroize::zeroize`) **sebelum** memanggil `unlock_page`, bersifat idempoten, dan juga dipanggil pada `Drop`.
3. **Pemindahan Tunggal Rahasia Sesi Tanpa Duplikat Tidak Terkunci:**
   - Menambahkan helper murni `sign_ed25519_with_seed`, `sign_mldsa65_with_seed_hedged`, `into_parts()` pada penanda tangan perangkat lunak (`crates/atago-core/src/signer.rs`), serta `take_dek_for_locked_page()` pada `VaultSession` (`atago-core`) dan `DiskVault` (`atago-vault-store`).
   - `GuardedDb::open_with_mldsa_builder` (`crates/atago-vault-sql/src/guarded.rs`) membungkus pembukaan SQLCipher dan pemindahan benih ML-DSA-65 keluar dari *closure* `with_dek` (menghindari *re-entrant mutex* pada `SharedLockedKeyPage`).
   - `ClientEngineCore` (`crates/atago-client-engine/src/engine_core.rs`) memindahkan DEK aktif, benih Ed25519 aktor, dan benih ML-DSA-65 perangkat ke satu `SharedLockedKeyPage` melalui `LockedActorSigner`, `LockedMldsa65DeviceSigner`, dan `PageBackedVaultSession`. Pada *idle lock* 5 menit, ganti *shift*, *clock rollback*, *wipe* 5 PIN, kegagalan bukti *owner*, maupun `Drop`, halaman kunci langsung di-*zeroize* lalu di-`munlock`.
   - `AppViewState.memlock_status` mengekspos status penguncian non-rahasia ke lapisan UI/diagnostik tanpa mengubah `atago-ffi` maupun kontrak byte Bagian 4.
4. **Pagar Mekanis Isolasi `atago-core` (`scripts/check_no_foundation.sh`):**
   - Menambahkan `tree_has_forbidden_memlock`, `self_test_memlock_matcher`, dan `check_core_no_memlock` yang memastikan `atago-core` (`--all-features --target all`) tidak pernah bergantung pada `atago-memlock-sys` atau `atago-vault-platform`, disertai 8 kasus uji di `scripts/test_check_no_foundation.sh`.

---

## 3. Alternatif yang Ditolak

1. **Mencabut `#![forbid(unsafe_code)]` dari `atago-vault-platform`:** Ditolak karena `CLAUDE.md §3` dan `§7` melarang pelonggaran `#![forbid(unsafe_code)]` pada crate terawasi dan sudah ada preseden isolasi crate `-sys` murni (`atago-win-cng-sys`, `ADR-0139`).
2. **Menyimpan salinan DEK/benih terpisah di `LockedKeyPage` sambil tetap membiarkan salinan aktif di `VaultSession` / `SoftwareEd25519ActorSigner`:** Ditolak karena menyisakan rahasia aktif di memori *heap*/struct yang dapat di-*swap*, melemahkan tujuan `SAD §10`.
3. **Menarik crate eksternal (`libc` / `region` / `memsec`) ke `atago-memlock-sys`:** Ditolak demi dependensi minimal (`CLAUDE.md §8`) dan nol perubahan graf pihak ketiga pada `Cargo.lock` maupun `deny.toml`.
4. **Gagal membuka aplikasi saat `RLIMIT_MEMLOCK` habis:** Ditolak karena melanggar mandat degradasi anggun `SAD v0.5.0 §6.1`.

---

## 4. Konsekuensi

- **Berubah (`K3-α`):** crate baru `crates/atago-memlock-sys`, modul baru `crates/atago-vault-platform/src/memlock/{mod.rs,signers.rs}`, uji baru `crates/atago-vault-platform/tests/memlock_tests.rs` dan `crates/atago-client-engine/tests/k3_alpha_memlock_session.rs`, pembaruan `Cargo.toml`, `Cargo.lock` (hanya entri paket lokal `atago-memlock-sys`), `atago-core/src/{signer.rs,vault_unlock.rs}`, `atago-vault-store/{Cargo.toml,src/session.rs}`, `atago-vault-sql/src/guarded.rs`, `atago-client-engine/src/{lib.rs,types.rs,engine_core.rs,engine_core/lan_sync.rs}`, `scripts/{check_deny.sh,check_no_foundation.sh,test_check_no_foundation.sh}`, `ROADMAP.md`, dan ADR ini.
- **Tidak berubah:** kontrak byte Bagian 4, fungsi murni `atago_core::admit()`, Vektor Emas `001`–`005`, migrasi SQL PostgreSQL, `deny.toml`, dan perilaku `K3-β` / `K3-γ` (terjadwal pada sub-irisan berikutnya).

---

## 5. Bukti (`K3-α`)

- `cargo test -p atago-memlock-sys --offline` & `cargo clippy -p atago-memlock-sys --all-targets --offline -- -D warnings`: 2/2 lulus, 0 peringatan.
- `bash scripts/test_check_no_foundation.sh`: **70/70 lulus** (termasuk 8 kasus baru isolasi `atago-memlock-sys`/`atago-vault-platform` dari `atago-core`).
- `cargo test -p atago-core --test vault_gate_integration --features foundation-ed25519 --offline`: 27/27 lulus.
- `cargo test -p atago-vault-store --offline`: seluruh uji lulus (termasuk `take_dek_for_locked_page_evicts_disk_vault_dek_and_keeps_idle_tracking`).
- `cargo test -p atago-vault-platform --offline`: seluruh uji lulus (termasuk `memlock_tests` 4/4: perataan & stabilitas alamat halaman 4–16 KiB, urutan ketat *zeroize* sebelum `unlock_page`, degradasi anggun `QuotaExceeded`, dan redaksi `Debug`).
- `cargo test -p atago-vault-sql --offline`: seluruh uji lulus.
- `cargo test -p atago-client-engine --test k3_alpha_memlock_session --test typestate_zero_hpp --offline`: `k3_alpha_memlock_session` **4/4 lulus** dan `typestate_zero_hpp` **5/5 lulus**.
- `cargo test -p atago-sim --offline`: **2/2 lulus** (`sad_section9_all_scenarios_pass` dan determinisme lintas seed).
- Seluruh **13/13 gerbang `scripts/gates.sh`** lulus pada perubahan aktif (`fmt`, `secrets`, `produksi` via `scripts/check_no_foundation.sh`, `clippy --all-targets --features foundation-ed25519 -- -D warnings` 0 peringatan, `test` `atago-core`, `test workspace`, `core no getrandom`, `uji core no getrandom`, `uji check_secrets`, `uji gates`, `uji gates strict`, `uji check_deny` 68/68, `deny` `advisories ok, bans ok, licenses ok, sources ok`).

---

## 6. Batas Bukti (`K3-α`)

- Pengujian `mlock` nyata berjalan pada host Linux x86_64 (`PAGESIZE = 4096`, `RLIMIT_MEMLOCK = 8192 KiB`). Jalur `VirtualLock`/`VirtualUnlock` Windows dan halaman `16 KiB` pada perangkat fisik ARM64 (Android/iOS) diverifikasi secara statis & terstruktur, belum dijalankan pada perangkat keras fisik tersebut (`ROADMAP.md §6 #1`).
- Kunci sementara internal pustaka kriptografi/SQLCipher selama panggilan `LocalDb::open` atau `SigningKey::from_bytes` dikelola oleh pustaka hulu (`SQLCipher`, `ml-dsa` dengan fitur `zeroize`, `ed25519-dalek`); `K3-α` mengunci dan menolkan halaman pemegang DEK, benih Ed25519 aktor, dan benih ML-DSA-65 perangkat selama sesi aktif.
- `K3-β` (`SQLCipher PRAGMA auto_vacuum = INCREMENTAL`) dan `K3-γ` (*Blackbox Ring Buffer* 1–2 MiB terenkripsi + penutupan K3) belum dikerjakan pada sub-irisan ini.

---

## 7. Keputusan (`K3-β`)

1. **Penyiapan mode pada `LocalDb::open` (`crates/atago-vault-sql/src/vacuum.rs`):** setelah kunci terverifikasi dan sebelum tabel pertama dibuat, berkas baru (`page_count = 0`) langsung diberi `PRAGMA auto_vacuum = INCREMENTAL`. Setelah `apply_schema` (termasuk `DROP` `K2-γ`), mode dibaca ulang: `INCREMENTAL` tidak diapa-apakan; `FULL` cukup dialihkan dengan pragma; `NONE` (vault pra-K3) dibangun ulang **satu kali** dengan `VACUUM;` di luar transaksi lalu diverifikasi `== INCREMENTAL`. Pembukaan berikutnya tidak menjalankan `VACUUM` penuh lagi.
2. **Fail-soft yang terlihat:** kegagalan `VACUUM` selain `DatabaseCorrupt` (misalnya disk penuh atau berkas sibuk) tidak menggagalkan pembukaan sesi; hasilnya dicatat sebagai `AutoVacuumOutcome::Deferred`, dicoba ulang pada pembukaan berikutnya, dan dapat dibaca melalui `GuardedDb::auto_vacuum_outcome()`. `DatabaseCorrupt` tetap *fail-closed*.
3. **Pemeliharaan berkala berbatas:** `GuardedDb::run_storage_maintenance(&self)` menjalankan satu langkah `PRAGMA incremental_vacuum(N)` hanya bila `freelist_count` mencapai `INCREMENTAL_VACUUM_FREELIST_THRESHOLD_PAGES` (256 halaman), dibatasi `INCREMENTAL_VACUUM_PAGES_PER_STEP` (128 halaman). Metode ini tidak menerima sesi dan tidak menyentuh *idle timer*, sehingga *idle lock* 5 menit tetap berlaku; saat terkunci hasilnya `VaultLocked`.
4. **Penyambungan di klien:** `ClientEngineCore::run_storage_maintenance_tick` (throttle `STORAGE_MAINTENANCE_MIN_INTERVAL_MICROS` = 60 detik, jam dari `TimeSource`, keputusan murni di `storage_maintenance::maintenance_due`) dipanggil pada cabang *tick* worker hanya bila `poll_lock_state` tidak mengunci sesi. Tidak pernah dijalankan di dalam jalur dispatch/`checkout` kasir.
5. **Pengurasan baris pragma:** `incremental_vacuum` mengembalikan satu baris per halaman dan hanya membebaskan halaman saat barisnya dilangkahi; implementasi wajib menguras seluruh baris (`drain_incremental_vacuum`). Uji batas langkah gagal sebelum perbaikan ini dan lulus sesudahnya.
6. **Invarian urutan rantai:** `local_events` dan `sync_outbox` memakai `rowid` implisit dan `recovery.rs` mengurutkan dengan `ORDER BY ... rowid`. Urutan dibuktikan tidak berubah oleh migrasi `VACUUM` lewat uji yang memakai SQL persis `recovery.rs`.

## 8. Alternatif yang Ditolak (`K3-β`)

1. **`VACUUM INTO` lalu *rename* atas berkas asli:** menambah risiko baru (kunci SQLCipher pada berkas keluaran, *rename* atas berkas terbuka di Windows, berkas sementara) lebih besar daripada risiko yang dihindari.
2. **Sidik urutan `rowid` saat runtime sebelum/sesudah `VACUUM`:** `VACUUM` tidak dapat di-*rollback* setelah commit, sehingga hanya memberi rasa aman palsu; invarian dibuktikan oleh uji.
3. **`VACUUM` penuh pada setiap pembukaan:** membebani kasir; pembangunan ulang cukup sekali karena mode persisten.
4. **Menjalankan pemeliharaan di jalur dispatch/`checkout`:** melanggar prinsip *hot path* kasir tanpa hambatan.
5. **Menambah varian `DomainError` baru:** akan menyentuh `atago-core`; varian yang ada (`DatabaseFailed`, `DatabaseUnavailable`, `DatabaseCorrupt`, `VaultLocked`) mencukupi.
6. **Menampilkan `Deferred` di `AppViewState`:** mengubah kontrak UI/FFI; ditunda ke keputusan terpisah.

## 9. Konsekuensi (`K3-β`)

- **Berubah:** `crates/atago-vault-sql/src/{vacuum.rs,lib.rs,guarded.rs}`, `crates/atago-client-engine/src/{storage_maintenance.rs,constants.rs,engine_core.rs,lib.rs,worker.rs}`, uji baru `crates/atago-vault-sql/tests/k3_beta_auto_vacuum.rs`, uji tambahan pada `crates/atago-client-engine/tests/k3_alpha_memlock_session.rs`, `ROADMAP.md`, dan ADR ini.
- **Tidak berubah:** `atago-core`, `atago_core::admit()`, kontrak byte Bagian 4, Vektor Emas `001`–`005`, migrasi SQL (PostgreSQL maupun skema lokal), `deny.toml`, `Cargo.toml`/`Cargo.lock`, `AppViewState`/`atago-ffi`, dan perilaku `K3-γ`.

## 10. Bukti (`K3-β`)

- `cargo test -p atago-vault-sql --test k3_beta_auto_vacuum`: **9/9 lulus** (berkas baru berstatus `INCREMENTAL` sebelum tabel pertama; vault `NONE` dibangun ulang sekali, freelist 0 dan ukuran menyusut; `FULL` beralih tanpa kehilangan urutan; urutan rantai dan outbox identik sebelum/sesudah; pembukaan kedua tidak menulis ulang berkas; DEK salah tidak mengubah berkas; berkas hasil tidak berawalan header *plaintext*; pemeliharaan berbatas ambang dan langkah serta menyusutkan berkas; pemeliharaan ditolak saat terkunci).
- `cargo test -p atago-vault-sql`: seluruh uji lulus (tanpa regresi `K2`/`recovery`/`guarded_db`).
- `cargo test -p atago-client-engine --lib storage_maintenance`: 4/4; `k3_alpha_memlock_session` 5/5 (termasuk uji bahwa *tick* tidak memperpanjang *idle lock*), `typestate_zero_hpp` 5/5, `cashier_flow_and_security` 2/2.
- `cargo test -p atago-sim`: 2/2 lulus.
- Seluruh **13/13 gerbang `scripts/gates.sh`** lulus pada perubahan aktif (`clippy` 0 peringatan, `uji check_deny` 68/68, `deny`: `advisories ok, bans ok, licenses ok, sources ok`).

## 11. Batas Bukti (`K3-β`)

- Durasi satu langkah `incremental_vacuum` (128 halaman) dan `VACUUM` pertama pada berkas lama besar belum diukur pada perangkat nyata RAM 3–4 GB; kebutuhan ruang disk sementara kira-kira sebesar berkas.
- Jalur `Deferred` (disk penuh / `SQLITE_BUSY`) tidak diuji secara injeksi galat; hasilnya hanya dapat dibaca lewat `GuardedDb::auto_vacuum_outcome()` dan belum tampil di UI. Kegagalan satu langkah pemeliharaan di worker dicoba ulang pada interval berikutnya tanpa pemberitahuan ke UI.
- Berkas sementara `VACUUM` diharapkan dienkripsi SQLCipher, tetapi isinya tidak dapat diaudit penuh; yang diuji hanya header berkas hasil.
- Halaman yang dibebaskan tetap terenkripsi DEK dan tidak dinolkan secara eksplisit (sejalan dengan catatan `ADR-0164 §15`).
- Angka 128 halaman / 256 halaman / 60 detik bukan dari SAD; ini keputusan implementasi yang dapat disetel lewat konstanta bernama.
- Tidak diuji pada perangkat fisik ARM64 (halaman 16 KiB), Android/iOS, maupun Windows.
- `K3-γ` (*Blackbox Ring Buffer*) belum dikerjakan.
