# ADR-0060: Spesifikasi kunci vault (Argon2id, DEK terbungkus, rahasia terikat perangkat)

## Status

> **Catatan (ADR-0065, 2026-11-21):** P5 dijawab oleh ADR-0065 (diimplementasikan dan diverifikasi, 2026-11-21). Status ADR ini **tetap Diusulkan**; syarat penutup #1 sampai #6 belum terpenuhi. Amandemen ini tidak membekukan byte dan tidak menutup ADR-0060.
**Diusulkan** (2026-11-20; diperbarui 2026-11-20 setelah keputusan pemilik SAD). Sebagian keputusan sudah
diambil (P1, P2, P3, P4, K2, K3, K4); P5 tetap terbuka. Status tetap **Diusulkan** karena syarat penutup
#1 sampai #6 belum terpenuhi. Keputusan di bawah berstatus **diputuskan, belum diimplementasikan**.
Tidak ada kode, kontrak byte, sidik jari korpus, atau Vektor Emas yang berubah oleh keputusan ini.
Pembekuan byte K3 tetap menuntut syarat penutup #4 dan #6.

## Konteks
SAD v0.4.3 Bagian 6 menulis: "Satu berkas SQLCipher per perangkat. DEK 256-bit terbungkus.
KEK = Argon2id(PIN || secret keystore perangkat). Lima PIN gagal berturut-turut menghapus bungkus DEK."
Tabel ADR arsitektur nomor 003 menulis: "DEK terbungkus keystore + Argon2id, wipe 5 PIN".
Bagian 14 tidak memuat butir tentang vault, parameter Argon2id, format DEK terbungkus, arti "secret keystore",
atau daftar platform. Semuanya `TODO(spec)` baru.

Titik sambung ke kode yang sudah ada: `VaultGate::submit_pin` menerima verifier
`FnOnce() -> Result<PinAttempt, DomainError>` (ADR-0055, ADR-0059). Verifier itulah yang membuka DEK.
Hitungan PIN ditulis sebelum verifikasi (write-ahead), dan `Err` dari verifier tetap menghabiskan satu
percobaan (ADR-0059 butir 6). Pemetaan kegagalan pembukaan DEK ke `Wrong` atau `Err` karena itu punya
akibat nyata bagi kasir yang sah.

## Keputusan pemilik SAD (2026-11-20)

Keputusan berikut **diputuskan, belum diimplementasikan**. Tidak ada kode, kontrak byte, sidik jari korpus,
atau Vektor Emas yang berubah. Status ADR tetap **Diusulkan**; syarat penutup butir 1–6 belum terpenuhi.

- **P1 → P1-B** (K4-A). PIN sebagai *password*, rahasia perangkat sebagai *secret parameter* Argon2
  (`new_with_secret`). Alasan: konstruksi standar (RFC 9106 §3.1, vektor §5 tersedia), panjang input
  di-encode Argon2 sehingga tidak butuh panjang PIN tetap. **K4-A** ikut diputuskan.
- **K2 → berbeda per tingkat.** Perangkat keras: 19 MiB, `t=2`, `p=1`. Perangkat lunak: 64 MiB, `t=3`,
  `p=4`, wajib, tolak vault bila RAM di bawah ambang. Alasan: pada tingkat perangkat lunak, KDF adalah
  satu-satunya biaya yang tersisa setelah rahasia dapat diekstrak. **Ambang RAM tetap `TODO(spec)`**
  (SAD §14); angka adalah keluaran pengukuran perangkat (Syarat penutup #2), bukan masukan.
- **K3 → K3-A** (XChaCha20-Poly1305). Satu-satunya crate dengan bukti T di tabel bukti; nonce masuk
  lewat port.
- **P2 → P2-D** (sudah). Android, iOS, Windows; Windows menerima tingkat perangkat lunak dengan label
  "perlindungan kasual".
- **P3 → fail-closed di Android/iOS; terima tingkat perangkat lunak di Windows** dengan label eksplisit.
  Bukan karena konsistensi dengan P2-D, melainkan karena pada tingkat perangkat lunak keamanan bergantung
  sepenuhnya pada PIN dan Argon2id, dan itu harus dinyatakan, bukan disamarkan.
- **P4 → varian P4-C.** Wajib di iOS, sangat dianjurkan di Android dan Windows; status dicatat. Passcode
  tidak menggantikan PIN dan tidak mengubah ketahanan terhadap serangan offline.
- **P5 → tetap terbuka.** Tidak ada yang diputuskan. P5-A adalah status quo spesifikasi ADR-0059 butir 6,
  bukan pilihan. Ditinjau setelah K1 punya bentuk. P5-B/C/D menuntut amandemen ADR-0059, yang tidak boleh
  disisipkan ke ADR ini.

**Klausul pembuka-kembali** (pola ADR-0051): bila tinjauan kripto (syarat penutup #6) atau pembuktian
perangkat (#1–#3) membantah P1-B, K2, atau K3-A, ADR baru wajib membuka kembali keputusan itu sebelum
byte dibekukan. Keputusan ini tidak membekukan byte; pembekuan tetap menuntut syarat penutup #4 dan #6.

**Yang masih harus diputuskan pemilik dan tidak dijawab di sini:** apakah "perlindungan kasual" cukup
untuk tenant yang datanya bernilai tinggi, atau tingkat perangkat lunak harus dilarang untuk tenant
semacam itu. SAD belum punya konsep itu (lihat SAD §14, butir "Vault: tenant bernilai tinggi").

## Model ancaman
| Skenario | Yang harus dijawab opsi |
|---|---|
| Tablet dicuri, vault terkunci | Apakah rahasia perangkat bisa diekstrak? Bila tidak, PIN pendek masih terlindungi. |
| Berkas vault disalin tanpa perangkat | Tanpa rahasia perangkat, PIN saja tidak boleh cukup untuk tebak-semua-kombinasi. |
| Berkas vault dan rahasia perangkat sama-sama diperoleh | Keamanan sepenuhnya bergantung pada kekuatan PIN dan biaya Argon2id. Harus diterima secara eksplisit. |
| Tablet dipinjam saat vault terbuka | Sudah ditangani idle lock (SAD 6). |
Batas lima PIN hanya melindungi serangan langsung di perangkat. PIN pendek (4 sampai 6 digit) bisa dicoba
semua kombinasinya oleh penyerang offline yang memegang berkas dan rahasia. Ini risiko sisa, bukan
sesuatu yang disamarkan.

## Bukti yang sudah ada (2026-11-20)
Tingkat bukti: **T** = terbukti di mesin pengembang; **D** = dokumentasi primer atau kode sumber crate;
**S** = sumber sekunder atau klaim vendor; **B** = belum terbukti.

| Hal | Tingkat | Catatan |
|---|---|---|
| `argon2` 0.6.0 (`default-features = false`, fitur `alloc`) dan `chacha20poly1305` 0.11.0 (`default-features = false`, fitur `alloc`) tidak menimbulkan versi ganda | T | `cargo tree -d` kosong. |
| `scripts/check_deny.sh` lulus dengan kedua crate | T | advisories, bans, licenses, sources ok. |
| `argon2` tanpa `getrandom` (sesuai ADR-0034) | T | Fitur `getrandom` tidak aktif pada percobaan. Salt dan nonce harus masuk lewat port. |
| `Argon2::new_with_secret(secret, algorithm, version, params)` ada | D | Kode sumber `argon2-0.6.0/src/lib.rs:256-274` (menolak `secret.len() > u32::MAX` dengan `Error::SecretTooLong`). |
| Pada `argon2` 0.6.0, panjang `secret` ikut di-encode ke hash awal | D | Kode sumber `argon2-0.6.0/src/lib.rs:605-610` (`(secret.len() as u32).to_le_bytes()` diikuti byte `secret` di `Blake2b512`). |
| `Params::DEFAULT` pada `argon2` 0.6.0 bernilai 19 MiB, 2 iterasi, 1 lane, 32 byte | D | Kode sumber `argon2-0.6.0/src/params.rs:46-83` (`DEFAULT_M_COST = 19 * 1024`, `t = 2`, `p = 1`, `out = 32`). |
| `argon2` 0.6.0 menjalankan multi-lane (`p > 1`) secara sekuensial tanpa fitur `parallel` | D | Kode sumber `argon2-0.6.0/src/lib.rs:354-435` (`for_each_segment` tanpa wajib fitur `rayon`). |
| Pembanding independen Python untuk `Argon2id` + `secret` tersedia di mesin ini | T | `cryptography 46.0.5` menghasilkan tag KAT RFC 9106 (`tests/kat.rs:275`) yang cocok byte-per-byte. |
| Waktu & RAM K2-A (`19 MiB, t=2, p=1`) dan K2-B (`64 MiB, t=3, p=4`) pada `argon2` 0.6.0 (`--release`, tanpa `parallel`) di WSL | T | WSL (4 inti, RAM 1.811 MB): K2-A median 38,2 ms (min 35,6 ms, max 71,8 ms); K2-B median 195,5 ms (min 183,9 ms, max 261,7 ms), `VmHWM` 87.408 kB (~85,4 MiB), swap 0 MB. Cocok byte-per-byte dengan `cryptography 46.0.5`. |
| Waktu & tekanan RAM Argon2id di perangkat nyata (kelas Android 7.1 RAM 2 GB / Sunmi V2 Pro) | B | Pengukuran WSL (`x86_64`) tidak mewakili CPU ARM kelas kasir maupun tekanan RAM bersamaan dengan Flutter UI dan SQLCipher. |
| `atago-core` lolos `cargo check` untuk `aarch64-apple-ios` dengan `blake3/pure` | T | Hanya pemeriksaan kode, belum ditautkan atau dijalankan. |
| `blake3` tanpa `pure` gagal di iOS dan Android di mesin ini | T | Butuh `xcrun` atau Android NDK `clang`. Android dengan `pure` belum dicoba. |
| Kecepatan `blake3/pure` | B | Belum diukur. Hash tetap sama, tetapi Vektor Emas dengan fitur itu belum dijalankan. |
| Android Keystore: kunci AES dan HMAC-SHA256 sejak API 23 | S | Dari sesi pengerjaan sebelumnya. Verifikasi ulang ke dokumentasi Android sebelum Diterima. |
| Android 7.1 pada Sunmi V2 Pro punya keystore berbasis perangkat keras | B | Tidak boleh diasumsikan. |
| Secure Enclave: hanya P-256, tidak bisa impor kunci, kunci hanya dipakai di perangkat pembuatnya | D | developer.apple.com, "Protecting keys with the Secure Enclave". |
| Secure Enclave mendukung `eciesEncryptionCofactorX963SHA256AESGCM` | D | Halaman Apple yang sama. |
| `SecKeyCreateEncryptedData` dan `SecKeyCreateDecryptedData` tersedia di iOS | D | Binding `security-framework-sys`. |
| Contoh aturan akses `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` dengan `privateKeyUsage` | S | Forum pengembang Apple (staf DTS). |
| Perilaku iPhone tanpa passcode, setelah restore, atau pindah perangkat | B | Lihat "Syarat penutup". |
| Windows: `Microsoft Platform Crypto Provider` dan `Microsoft Software Key Storage Provider` terdaftar di OS | T | `certutil -csplist` di host Windows menampilkan keduanya aktif secara baku. |
| Windows: `Get-Tpm` mengembalikan nilai kosong pada akun standar tanpa Administrator | T | Terbukti di PowerShell pengguna standar; deteksi TPM di aplikasi harus lewat `NCryptOpenStorageProvider`, bukan `Get-Tpm`. |
| Windows: sifat non-ekspor & non-portabel kunci KSP TPM/DPAPI | S | Rujukan sekunder; perlu verifikasi dokumen primer Microsoft Learn sebelum Diterima. |
| Dekripsi RSA-OAEP / ECDH dengan kunci TPM lewat CNG (`NCryptDecrypt`) | B | Kompilasi & tautan `ncrypt` berhasil, tetapi eksekusi biner uji tak bertanda tangan diblokir kebijakan Application Control Windows (`os error 4551`). Distribusi Windows wajib memakai *code signing*. |
| `atago-core` dikompilasi untuk target Windows (`x86_64-pc-windows-msvc`) | T | Lulus `cargo check --locked --features blake3/pure` (4,95s); tanpa `blake3/pure` gagal mencari `ml64.exe` di WSL. |

## Keputusan yang dibutuhkan, dengan opsi

### K1. Titik sambung ke platform
Inti Rust tidak menyentuh Secure Enclave, Keystore, atau TPM. Platform memberi inti byte lewat port.
- **K1-A. Satu port "rahasia perangkat 32 byte".** Platform menghasilkan 32 byte terikat perangkat. Inti
  memakainya sebagai "secret keystore". Plus: satu bentuk untuk semua platform. Minus: rahasia berada di RAM
  inti selama dipakai (perlu zeroize), dan kegagalan platform hanya terlihat sebagai galat generik.
- **K1-B. Port "buka DEK terbungkus".** Platform sendiri yang membungkus dan membuka DEK. Plus: DEK tidak
  melewati batas. Minus: logika pembungkus berbeda di tiap platform, sulit dibuktikan dengan satu vektor.

Gambaran per platform untuk K1-A (semuanya bergantung pada bukti B di atas):
- **Android:** HMAC-SHA256 dengan kunci Keystore yang tidak bisa diekspor, atas konstanta tetap.
- **iOS:** kunci P-256 di Secure Enclave. 32 byte acak dienkripsi dengan kunci publiknya (ECIES, algoritma
  yang disebut dokumen Apple), ciphertext disimpan, dan dekripsi lewat Secure Enclave menghasilkan 32 byte.
- **Windows:** kunci CNG di Microsoft Platform Crypto Provider (TPM) bila ada, cadangan Software KSP bila
  tidak. Cara menurunkan 32 byte dari kunci itu belum terverifikasi (lihat tabel bukti).
Platform wajib melaporkan tingkat perlindungan yang didapat (perangkat keras atau perangkat lunak). Cara
inti memakai laporan itu bergantung pada P3.

### K2. Parameter Argon2id
- **K2-A.** Mengikuti batas bawah panduan OWASP (dilaporkan sesi sebelumnya 19 MiB, 2 iterasi, 1 lane).
- **K2-B.** Mengikuti opsi RFC 9106 dengan memori 64 MiB (nilai iterasi dan paralelisme belum diverifikasi
  di sesi ini, tidak ditulis).
Angka OWASP dan RFC harus diverifikasi ulang ke sumber aslinya sebelum Diterima. Perangkat terlemah yang
diasumsikan adalah kelas Android 7.1 dengan RAM 2 GB. Parameter produksi dan parameter uji dipisahkan
secara eksplisit, karena WSL pengembang hanya melihat sekitar 1,8 GB RAM. Parameter yang dipakai ditulis di
kepala blob (K3), supaya vault lama tetap terbuka bila parameter dinaikkan kelak. Pengukuran waktu di
perangkat nyata belum ada.

### K3. Format DEK terbungkus
Bentuk di bawah hanya usulan, belum dikunci. Byte baru dikunci setelah ada vektor independen.
- Kepala berversi (byte versi, penanda algoritma, parameter Argon2id, salt), lalu nonce, lalu ciphertext dan tag.
- Data terasosiasi AEAD mengikat konteks (awalan domain `ATAGO_VAULT_V1:`, `device_id`, `tenant_id`, versi),
  mengikuti pola awalan domain yang sudah dipakai di SAD.
- **K3-A. ChaCha20-Poly1305 / XChaCha20-Poly1305** (`chacha20poly1305` 0.11.0, terbukti lolos gerbang).
  Minus: nonce 24 byte untuk varian X harus datang lewat port (tanpa `getrandom` di inti).
- **K3-B. AES-256-GCM.** Crate-nya belum diperiksa terhadap `Cargo.lock` dan `deny.toml`. Tidak ada bukti.
KEK hanya membungkus DEK dan tidak dipakai untuk fungsi lain.

### K4. Penggabungan PIN dengan rahasia perangkat
- **K4-A.** PIN sebagai `password`, rahasia perangkat sebagai input rahasia Argon2 (`new_with_secret`).
  Plus: tidak ada penggabungan buatan sendiri, dan panjang input sudah di-encode oleh Argon2 (dikonfirmasi
  pada kode sumber 0.6.0, `src/lib.rs:605-610`). Minus: bergantung pada fitur yang dipakai sedikit orang,
  perlu uji vektor RFC 9106 untuk input rahasia.
- **K4-B.** Dua tahap: Argon2id(PIN) lalu digabung dengan rahasia perangkat lewat fungsi turunan kunci
  berawalan domain (BLAKE3 sudah ada di proyek). Plus: terpisah jelas. Minus: konstruksi buatan sendiri,
  butuh tinjauan.
- **K4-C.** `PIN || rahasia` dengan awalan panjang dan pemisah domain, seperti rumusan literal Bagian 6.
  Minus: paling rawan ambigu bila panjang tidak dikunci.

### K5. Pemetaan hasil pembukaan DEK
Usulan awal untuk diputuskan (bergantung pada P5):
- Tag AEAD tidak cocok (PIN salah atau data diubah) menjadi `Wrong`.
- Blob rusak, versi tidak dikenal, atau platform gagal menjadi `Err`, yang tetap menghabiskan satu percobaan
  (ADR-0059 butir 6).
Akibat yang perlu disadari: kegagalan platform bisa menghabiskan percobaan kasir yang sah. `TODO(spec)`.

## Dependensi yang dibutuhkan
`argon2` 0.6.0 beserta `password-hash` 0.6.1, `phc` 0.6.1, dan `blake2` 0.11.0 (BLAKE2b adalah bagian internal
Argon2, tidak mengubah kontrak byte yang memakai BLAKE3). `chacha20poly1305` 0.11.0 beserta `aead` 0.6.1,
`chacha20` 0.10.2, `cipher` 0.5.2, `inout` 0.2.6, `poly1305` 0.9.1, dan `universal-hash` 0.6.1.
Fitur `zeroize` belum diaktifkan pada percobaan dan belum diputuskan. `blake3/pure` hanya dipakai pada
percobaan target iOS dan belum ada di `Cargo.toml`. Memasukkan salah satunya menjadi perubahan terpisah.

## Syarat penutup (sebelum status boleh Diterima)
Catatan setelah keputusan pemilik SAD (2026-11-20): P1-B, K2, dan K3-A sudah diputuskan, tetapi
pembekuan byte K3 tetap menunggu butir #4 dan #6. P5 tetap terbuka; butir #1–#3 tidak berubah.

**Bukti byte-identik P1-B (2026-11-20).** Konstruksi P1-B (K4-A) diuji byte-identik antara `argon2 0.6.0` (Rust) dan `cryptography 46.0.5` (Python) pada input tetap berikut:

| Parameter | Nilai |
|---|---|
| Algoritma | Argon2id, versi `0x13` |
| `m`, `t`, `p` | 65536 KiB, 3, 4 |
| `output_len` | 32 |
| Salt | `000102030405060708090a0b0c0d0e0f` (16 byte) |
| Secret | `202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f` (32 byte) |
| Password | `1234` (4 byte ASCII) |
| Tag | `eadee8192fdf9ac38d25d3378dd7c2d45df7690e9709ce58db960e6e590416bc` |

Kedua implementasi menghasilkan tag yang sama persis. Bukti ini menutup Syarat penutup #4 bagian (a) untuk P1-B.

Syarat penutup #4 bagian (b) (vektor RFC 9106 §5.3) **belum tertutup**: §5.3 memakai associated data 12 byte, dan tidak ada dari tiga pustaka yang diperiksa (`argon2 0.6.0` Rust, `cryptography 46.0.5`, `argon2-cffi` Python) yang mengekspos parameter associated data Argon2. P1-B sendiri tidak memakai associated data Argon2, sehingga #4(a) sudah memverifikasi konstruksi P1-B sebagaimana adanya. Menutup #4(b) menuntut pustaka tambahan (ADR dependensi terpisah) atau kompilasi referensi C `phc-winner-argon2`; keputusan itu milik pemilik SAD dan belum diambil.


1. **iOS: belum terbukti, wajib dibuktikan.** Berkas uji lepas `SecureEnclaveSpike.swift` ada, belum pernah
   dikompilasi atau dijalankan. Jalur yang sedang dikaji: bangun `.ipa` di GitHub Actions (runner macOS),
   jalankan di iPhone nyata (milik orang lain atau layanan cloud iPhone). Tiga hal wajib terjawab: kunci
   Secure Enclave bisa dibuat dan dipakai, perilaku tanpa passcode, dan perilaku setelah restore atau pindah
   perangkat. Hasil belum ada.
2. **Android: belum terbukti.** Ukur di perangkat kelas Sunmi V2 Pro: apakah kunci Keystore berbasis
   perangkat keras, dan waktu Argon2id pada parameter K2.
3. **Windows: belum terbukti.** Buktikan bahwa `atago-core` dikompilasi untuk Windows, dan cara menurunkan
   rahasia terikat perangkat dari kunci TPM atau cadangannya. Jalur CNG tidak bisa diuji di WSL.
4. Vektor byte independen (skrip Python gaya `hitung_vektor_*.py`) dan vektor RFC 9106 untuk Argon2id.
5. Uji negatif: ubah satu bit pada blob, versi, konteks, atau PIN, hasilnya harus gagal buka. Uji lima PIN
   salah menghapus bungkus DEK dan tahan restart (ADR-0059). Mutasi seperti ADR-0054 sampai ADR-0059.
6. Tinjauan kripto oleh orang lain. Tanpa itu, risiko diterima secara sadar oleh pemilik dan dicatat di sini.

## Terbuka (`TODO(spec)`)
- P1 sampai P5 di atas.
- Perlindungan kunci ML-DSA-65 dan Ed25519 di klien (SAD 4.10, ADR-0034): kunci Ed25519 aktor dan perangkat
  diasumsikan berupa kunci perangkat lunak yang dibungkus DEK, karena Secure Enclave hanya P-256.
- Pemulihan setelah penggantian atau restore perangkat: kunci terikat satu perangkat, sehingga vault tidak
  dapat dipulihkan di perangkat pengganti. Selaras dengan ADR-0059 butir 9 (event belum ACKED hilang setelah
  wipe), tetapi harus tertulis di SAD.
- Zeroize sungguhan untuk DEK dan kunci aktor di RAM (SAD 6, ADR-0055).
- Letak kode vault: tetap di `atago-core` atau crate terpisah. SQLCipher adalah pustaka C, sehingga
  `#![forbid(unsafe_code)]` hanya aman bila bagian itu berada di crate tersendiri.
- Revisi SAD yang dibutuhkan bila disetujui: Bagian 6, Bagian 8.1 ("Privat tetap di keystore" tidak berlaku
  apa adanya di iOS), dan Bagian 14.

## Konsekuensi
- Menerima ADR ini membekukan kontrak byte vault. Mengubahnya setelah ada vault di perangkat membuat vault
  lama tidak terbuka tanpa migrasi, itulah alasan byte versi di K3.
- Tidak ada perubahan pada `admit()`, Vektor Emas 001 sampai 004, atau sidik jari korpus Foundation dan Production.
- Langkah 4 tetap Berjalan. Tidak ada butir ROADMAP yang berubah menjadi Selesai karena ADR ini.
