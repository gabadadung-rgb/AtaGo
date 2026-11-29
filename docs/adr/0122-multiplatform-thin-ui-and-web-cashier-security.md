# ADR-0122: Arsitektur Klien Multiplatform (*Shared Rust Core + Thin UI*), Kebijakan Linux, dan Keamanan Web Kasir

- **Status:** Disetujui — Siap diarsipkan ke `docs/adr/0122-multiplatform-thin-ui-and-web-cashier-security.md` (2026-11-29)
- **Acuan SAD:** `docs/SAD-v0.4.7.md` Bagian 1, 2, 2.1, 3, 4.11, 6, 8.1, 8.3, 10, 11, 12, 13, 14
- **Berkaitan dengan:** `ADR-0034`, `ADR-0035`, `ADR-0060`, `ADR-0065`, `ADR-0086`, `ADR-0093`, `ADR-0102`, `ADR-0103`, `ADR-0104`, `ADR-0113`, `ADR-0116`, `ADR-0121`

## Konteks

`docs/SAD-v0.4.6.md` dan `CLAUDE.md` sebelumnya mengunci lapisan klien pada satu kerangka UI (`Flutter UI`) serta membatasi target *vault* lokal pada Android, iOS, dan Windows (`ADR-0104`, `ADR-0116`). Kebutuhan produk kini berkembang untuk menjangkau **lima platform sekaligus**: **Android, iOS, Windows, Linux, dan Web App**, tanpa mengorbankan invarian keamanan memori (*zeroize* DEK dan kunci aktor), akses *hardware keystore* langsung, akurasi aritmetika uang/stok, maupun kemampuan transaksi *offline* 0 ms.

Enam pertanyaan arsitektural utama yang harus dijawab sebelum pengembangan aplikasi klien dimulai:
1. Bagaimana membagi peran antara kode Rust dan lapisan UI di 5 platform agar logika bisnis (uang `i64`, stok `Decimal`, jurnal, HLC, CRDT, dan pemulihan rantai) tidak terduplikasi dan tidak memakai *floating point* di UI.
2. Bagaimana posisi VM/GC pihak ketiga (Dart/Flutter) terhadap *hardware keystore* dan kebersihan memori *vault* pada Android dan iOS.
3. Bagaimana kebijakan perangkat **Linux** yang tidak memiliki TPM 2.0 (`fail-closed` vs `"perlindungan kasual"`).
4. Bagaimana **Web App** di browser dapat melayani baik *Backoffice Owner* maupun **Kasir** tanpa menaruh DEK, SQLCipher, atau kunci privat Ed25519/ML-DSA-65 jangka panjang di memori JavaScript/WASM atau penyimpanan browser (`IndexedDB`/`OPFS`).
5. Spesifikasi enkripsi apa yang wajib mengawal setiap *hop* lalu lintas data sensitif (klien–server, browser–`atago-agent` *loopback*/LAN, serta integrasi server ke PostgreSQL/KMS/WORM) agar tiap jalur memakai primitif yang kuat dan tepat guna.
6. Jaring pengaman apa yang wajib ditegakkan secara eksplisit agar perluasan ini tidak melemahkan kontrak biner Bagian 4 maupun model ancaman Bagian 8.3 dan 10.

## Keputusan

### 1. Pola *Shared Rust Core (`atago-client-engine`) + Thin UI* (Menggantikan `Flutter UI`)
1. Lapis 1 (`Kasir` / `Klien`) resmi beralih dari `Flutter UI` menjadi arsitektur **Shared Rust Core + Thin UI**.
2. Memperkenalkan konsep *crate* **`atago-client-engine`** (Rust, bebas I/O layar) sebagai pengendali *state* klien tunggal berpola searah (*Intent $\rightarrow$ AppViewState*). Seluruh perhitungan keranjang, uang (`i64`), stok (`Decimal`/`QTY_SCALE`), pembentukan `body.entries`, HLC, `GuardedDb` SQLCipher, `rebuild_projection_cache`, sinkronisasi Jalur A, dan alur `NEEDS_RECOVERY` berjalan di Rust.
3. Lapisan UI per platform hanya bertugas mengirim *Intent* dan merender `AppViewState` siap tampil, serta menyediakan jembatan *callback* tipis untuk *hardware keystore* dan periferal lokal (printer thermal, *scanner*):
   - **Android:** Kotlin + Jetpack Compose terhubung langsung ke Rust lewat `UniFFI` (`atago-ffi`) + `Android Keystore` (`StrongBox`/`TEE`, *fail-closed*).
   - **iOS:** Swift + SwiftUI terhubung langsung ke Rust lewat `UniFFI` (`atago-ffi`) + `Secure Enclave` (wajib passcode, *fail-closed*).
   - **Windows & Linux Desktop:** Rust Native Desktop UI (*Slint* / *Iced* dalam satu basis kode UI tanpa WebView/GC JS), **atau** `Web UI + atago-agent` lokal.
   - **Web App:** TypeScript UI (*React*/*Svelte*) yang dilarang menghitung uang atau menyimpan rahasia lokal; dapat memanfaatkan kompilasi *read-only* `atago-core` ke WebAssembly (`atago-wasm`) hanya untuk verifikasi/validasi deterministik non-rahasia.

### 2. Kebijakan Vault Lokal Linux (Pilihan `1B`: Konsisten dengan Windows)
1. `VaultPlatform` diperluas mencakup `Linux`.
2. **Tingkat Perangkat Keras:** TPM 2.0 melalui `/dev/tpmrm0`.
3. **Tingkat Perangkat Lunak (Tanpa TPM 2.0):** Diizinkan pada `VaultTierPolicy::Standard` dengan jaring pengaman yang **sama ketatnya** dengan Windows (`ADR-0104`, `ADR-0116`):
   - Wajib Argon2id **`64 MiB`, `t=3`, `p=4`** (anti-*downgrade*; dilarang memakai parameter hardware `19 MiB`).
   - Wajib lolos cek ambang RAM minimum (**`1.536 MiB` fisik total dan `256 MiB` tersedia**), jika tidak maka *fail-closed*.
   - Wajib menampilkan label **`"perlindungan kasual"`** di metadata pra-login (`vault_meta.bin`) dan mencatat `LinuxFallbackReason` di `local_meta` agar terlihat oleh *owner*.
   - Izin berkas rahasia perangkat dibatasi ketat (`0600`) atau disimpan di *kernel keyring* milik pengguna terkait.
   - **Wajib *fail-closed* (menolak tanpa TPM 2.0)** apabila *tenant* memakai kebijakan **`VaultTierPolicy::HighValue`**.

### 3. Klasifikasi Dua Kelas Klien & Dua Mode Web Kasir (Pilihan `2B`)
Browser tidak memiliki SQLCipher *native*, tidak menjamin *zeroize* RAM bebas GC/XSS, dan tidak memiliki *hardware keystore* untuk menandatangani preimage Bagian 4.2 + ML-DSA-65. Karena itu klien dibagi menjadi dua kelas:

1. **Kelas A — *Offline Vault Terminal* (Android, iOS, Windows, Linux, serta `Web UI + atago-agent` lokal):**
   - Menjalankan vault SQLCipher penuh + Ed25519 + ML-DSA-65, offline 0 ms melalui Jalur A.
   - Pada mode **`Web UI + atago-agent`**: browser hanya menjadi kaca penampil atas daemon Rust lokal `atago-agent` (yang memegang SQLCipher dan keystore OS).
     - **Jaring pengaman wajib `atago-agent`:** (a) PIN wajib masuk melalui dialog native OS/`atago-agent` atau token keras, **tidak pernah** lewat `<input>` DOM atau state JS; (b) berkas Web UI yang disajikan lokal wajib terverifikasi tanda tangan Ed25519-nya (atau *Strict CSP* + *Subresource Integrity* tanpa *script* eksternal); (c) komunikasi *loopback* browser $\leftrightarrow$ `atago-agent` memakai **Local Root CA** per perangkat (dipasang saat instalasi *agent*, atau disajikan *same-origin* dari `localhost`/`127.0.0.1`) + *pairing token* + validasi ketat `Origin`/`Host` + *header* **Private Network Access (PNA)** untuk mencegah pemblokiran sertifikat/PNA browser modern, *CSRF*, maupun *DNS rebinding*; (d) akses periferal toko (printer ESC/POS, *cash drawer*, *scanner* serial/USB) dijalankan lewat HAL lokal di dalam `atago-agent`.
2. **Kelas B — *Web Backoffice & Online-Only Terminal* (Browser murni tanpa `atago-agent`):**
   - **Backoffice Owner / Admin / Auditor:** Mengakses laporan HPP, manajemen RBAC/sertifikat, rilis karantina, dan audit via Jalur B.
   - **Kasir Web Online-Only (`WEB_VIRTUAL_TERMINAL`):** Diizinkan sebagai cadangan bila perangkat kasir tidak bisa memasang `atago-agent`, dengan **5 jaring pengaman wajib**:
     1. Browser **dilarang keras** menyimpan DEK, SQLCipher, kunci privat perangkat/aktor jangka panjang, ataupun antrean penjualan offline di `IndexedDB`, `localStorage`, `OPFS`, atau memori JS/WASM.
     2. Wajib *fail-closed* saat offline: begitu koneksi ke server terputus, antarmuka wajib mengunci dan menolak transaksi baru.
     3. Autentikasi kasir **dan** otorisasi *step-up* (dari aktor kedua berbeda) wajib melalui **WebAuthn/FIDO2 (`userVerification = required`)** dengan sesi cookie pendek `HttpOnly; Secure; SameSite=Strict`.
     4. **Jalur Buku Besar & Audit:** Setelah memverifikasi *assertion* FIDO2 dan menyimpannya sebagai bukti kriptografis pada log sesi/audit server, Jalur B (`atago-server`) merakit serta menandatangani amplop Bagian 4.5 melalui **KMS-backed Virtual Terminal Signer** yang terdaftar pada `tenant_devices` dengan **`device_kind = 'WEB_VIRTUAL_TERMINAL'`** sebelum masuk ke `atago-admit` $\rightarrow$ `apply_admitted()`. `atago-auditor` wajib mencocokkan event ber-`device_kind = 'WEB_VIRTUAL_TERMINAL'` dengan bukti *assertion* FIDO2 server agar tidak pernah menyamar sebagai perangkat offline otonom (`OFFLINE_VAULT`).
     5. Dapat **dinonaktifkan per *tenant*** oleh *owner* (bawaan nonaktif pada `VaultTierPolicy::HighValue`).

### 4. Jaring Pengaman Umum (*Zero-Logic UI*, *Non-Blocking Thread*, HAL, & Higiene PIN)
1. **Dilarang menghitung uang, stok, atau isi total struk di UI:** Kotlin, Swift, Rust UI, maupun TypeScript/JS tidak boleh melakukan kalkulasi subtotal, diskon, pajak, atau menyusun `body.entries` (khususnya dengan tipe *floating point* `Double`/`Float`/`Number`). Data cetak struk (**`ReceiptViewState`** / baris ESC/POS siap cetak) disusun sepenuhnya oleh `atago-client-engine`; adaptor printer/scanner/biometrik OS tinggal di HAL tipis per OS atau `atago-agent` tanpa menyentuh `atago-core`.
2. **Eksekusi *Off-Main-Thread* & Sinkronisasi *Idle Lock*:** Seluruh operasi berat (`Argon2id`, transaksi SQLCipher, sinkronisasi) wajib berjalan asinkron di luar *UI Main Thread* agar tampilan tetap 60–120 fps. Ketika *idle lock* 5 menit atau ganti *shift* me-*zeroize* DEK, Rust memancarkan sinyal **`SessionLocked`** agar UI langsung mengunci layar.
3. **Higiene PIN di UI mobile:** Keypad PIN di Kotlin/Swift wajib memakai buffer byte yang langsung ditimpa nol setelah dikirim ke Rust (atau mengirim digit per ketukan), bukan `String` *immutable* jangka panjang.
4. **Keterbatasan perubahan inti:** Tidak ada perubahan pada kontrak byte Bagian 4, Vektor Emas `001`–`004`, `atago_core::admit()`, maupun urutan `#1`–`#15`.

### 5. Spesifikasi Enkripsi Lalu Lintas Data Sensitif (Seluruh Jalur Klien)
1. **Jalur A & Jalur B (Klien $\leftrightarrow$ Edge / `atago-server`):** Wajib **TLS 1.3** (*AEAD* ketat `TLS_AES_256_GCM_SHA384` atau `TLS_CHACHA20_POLY1305_SHA256`, pertukaran kunci `X25519`, siap *hybrid post-quantum* `X25519MLKEM768`). Klien Kelas A (`atago-client-engine` & `atago-agent`) wajib **SPKI Pinning** (minimal 2 pin: utama + cadangan rotasi); Web Kelas B wajib **HSTS** dan menolak HTTP polos.
2. **Saluran Lokal Browser $\leftrightarrow$ `atago-agent` & Sinkronisasi LAN:**
   - **Loopback (`127.0.0.1`):** Wajib **TLS 1.3 (`https://` / `wss://`)** memakai **Local Root CA** per perangkat (atau *same-origin* dari `atago-agent`) + token sesi/*pairing* ber-entropi tinggi + validasi ketat *header* `Origin`/`Host` + dukungan *preflight* **Private Network Access (PNA)**.
   - **LAN Toko (tablet browser $\leftrightarrow$ mini-PC `atago-agent` & sinkronisasi LAN):** Dilarang keras memakai `http://`/`ws://` polos; wajib **Mutual TLS 1.3 (mTLS)** sertifikat CA internal *tenant*/toko **atau** saluran terenkripsi **Noise Protocol (`Noise_XX`)** dengan *AEAD* (`ChaCha20-Poly1305` / `AES-256-GCM`).
3. **Pemisahan Peran Primitif Kriptografi:** Enkripsi lalu lintas memakai **TLS 1.3 / mTLS / `Noise_XX`**; enkripsi *at-rest* lokal memakai **Argon2id + XChaCha20-Poly1305 + SQLCipher (`AES-256-CBC` + `HMAC-SHA512`)**; *hashing* rantai, KDF domain, dan MAC metadata memakai **BLAKE3** (bukan dipakai sebagai *cipher* transpor); otentikasi & segel memakai **Ed25519 + ML-DSA-65** (atau **FIDO2** + *KMS Virtual Terminal Signer* pada `WEB_VIRTUAL_TERMINAL`).
4. **Higiene Log & Rahasia:** PIN, DEK, kunci privat, token sesi, dan *payload* transaksi tidak pernah melintasi jaringan dalam bentuk polos dan dilarang dicatat ke `RejectLog`, `RoundLogger`, atau log aplikasi.

### 6. Urutan Prioritas Implementasi Bertahap (`SAD §12`)
1. **Penutupan Server & Fondasi Lanjutan:** (a) uji negatif PostgreSQL `0020`, `ADR-0118` Butir 1.1, dan CI `2-P`; (b) Jalur B (`atago-server` termasuk `device_kind` + *FIDO2 witness* + KMS *Virtual Terminal Signer*) + `atago-auditor` + KMS cloud (`ADR-0098`); (c) modul Katalog/Harga `StrictLww` + `item_cost_projections`.
2. **Inti Klien Terpusat:** Perluasan `VaultPlatform::Linux` (`1B`) dan pembangunan *crate* **`atago-client-engine`** (`AppViewState`, `ReceiptViewState`, sinyal `SessionLocked`, eksekusi *off-main-thread*).
3. **Peluncuran UI Bertahap (satu platform per siklus):** UI tipis pertama (**Android** Kotlin/Compose via `atago-ffi`, atau **Desktop/Web** via Rust UI / `atago-agent`), disusul platform desktop/iOS berikutnya, lalu **Web Backoffice** & `WEB_VIRTUAL_TERMINAL` (`atago-wasm` *read-only* + FIDO2).

## Alternatif yang ditolak

- **Mempertahankan Flutter + Dart *Platform Channels* untuk 5 platform:** Ditolak untuk target utama karena menambah lapisan GC/VM perantara di antara *hardware keystore* OS dan Rust serta membuat jalur integrasi *Windows CNG/TPM* dan *Linux TPM 2.0* kurang langsung dibanding UI tipis per OS / Rust Desktop.
- **Menyimpan DEK, SQLCipher-WASM, atau kunci privat Ed25519/ML-DSA-65 di `IndexedDB`/`OPFS` agar Web Tab murni bisa offline:** Ditolak karena melanggar invarian `SAD §6` dan `§8.1` (rentan terhadap XSS, ekstensi browser, dan ketiadaan *hardware keystore* serta *zeroize* RAM).
- **Memaksa Linux selalu *fail-closed* tanpa TPM 2.0:** Ditolak untuk profil `Standard` karena banyak perangkat kasir ritel/UMKM Linux berjalan pada perangkat keras lama tanpa TPM 2.0; risiko diimbangi dengan pagar `"perlindungan kasual"` seketat Windows dan pembatasan untuk `HighValue`.

## Konsekuensi

- Kode pondasi `atago-core`, `atago-vault-store`, `atago-vault-platform`, `atago-vault-sql`, `atago-admit`, `atago-server` (Jalur A), dan `atago-projector` (`M-1`) **tetap utuh** dan langsung dipakai ulang di bawah `atago-client-engine`.
- Implementasi aplikasi klien membutuhkan:
  1. Perluasan `VaultPlatform::Linux` + `LinuxFallbackReason` di `atago-core` & `atago-vault-platform` (TPM 2.0 `tss-esapi` + fallback terkontrol).
  2. Pembangunan *crate* `atago-client-engine`, `atago-ffi` (`UniFFI`), `atago-wasm` (*read-only*), `atago-agent`, serta dukungan Jalur B & `WEB_VIRTUAL_TERMINAL` (WebAuthn/FIDO2) di `atago-server`.
  3. Pembuatan UI tipis per platform dapat dicicil satu per satu tanpa menduplikasi logika bisnis maupun akuntansi.

## Batas bukti (jujur)

- ADR ini merupakan dokumen keputusan arsitektur (Tahap 0/Perencanaan); *crate* `atago-client-engine`, `atago-ffi`, `atago-wasm`, `atago-agent`, dan endpoint Jalur B (`WEB_VIRTUAL_TERMINAL` + FIDO2) **belum diimplementasikan** dan harus melewati siklus 4 tahap (`CLAUDE.md §2`) serta gerbang mesin (`scripts/gates.sh` 13/13) pada sesi implementasinya masing-masing.
- Rancangan ini belum mencakup detail *wire protocol* spesifik untuk *pairing* browser $\leftrightarrow$ `atago-agent`, *handshake* mTLS/`Noise_XX` di LAN, maupun struktur *snapshot* `AppViewState`, yang akan dikunci lewat ADR teknis khusus saat masing-masing *crate* mulai dibangun.
