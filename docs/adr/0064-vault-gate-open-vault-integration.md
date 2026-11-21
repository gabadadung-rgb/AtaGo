# ADR-0064: Integrasi `open_vault` ke `VaultGate` lewat `VaultSession`

## Status

> **Catatan (ADR-0065, 2026-11-21):** Dua uji yang mengunci status quo (`platform_error_still_consumes_an_attempt_until_p5_amends_adr_0059`, `five_platform_errors_reach_the_wipe_state_until_p5_amends_adr_0059`) diganti per ADR-0065 (diimplementasikan dan diverifikasi, 2026-11-21; kini `platform_error_does_not_consume_an_attempt` dan `five_platform_errors_do_not_reach_the_wipe_state`). Kalimat "`vault_gate.rs` tidak disentuh" **tetap benar**; amandemen memilih pre-flight di `VaultSession`, bukan rollback di `VaultGate`.
**Diterima** (2026-11-21). `scripts/gates.sh` 8/8 LULUS pada versi final berkas uji (22 uji integrasi).

ADR-0064 menambah kepercayaan fungsional pada pemetaan gate ↔ open_vault. Ia tidak menambah kepercayaan kriptografis pada blob atau vault. ADR-0060 tetap Diusulkan. Fuzzing vault_blob::parse, determinisme antar mesin, tinjauan kripto independen (ADR-0060 #6), dan adapter platform nyata tetap terbuka.

Tidak mengubah byte blob, layout 102 byte, AAD, Vektor Emas 005, `admit()`, Vektor Emas 001 sampai 004,
sidik jari korpus, ADR-0059, `Cargo.toml`, maupun `Cargo.lock`. `vault_gate.rs` tidak disentuh.

## Konteks
ADR-0063 butir 4 menetapkan pemetaan K5: tag tidak cocok adalah `WrongCredentials`, sedangkan blob cacat,
parameter KDF di luar batas, atau kegagalan port adalah `Err`. ADR-0059 butir 6 menetapkan bahwa `Err` dari
verifier tetap menghabiskan satu percobaan, karena hitungan ditulis lebih dulu (write-ahead). ADR-0055 butir 8
dan 9 menetapkan sinyal hapus kunci dari RAM (`take_key_wipe_request`) yang satu kali per transisi terbuka
ke terkunci.

`VaultGate::submit_pin` menerima `FnOnce() -> Result<PinAttempt, DomainError>`. `PinAttempt::Correct` tidak
membawa muatan, sehingga DEK dari `OpenOutcome::Opened` tidak punya jalan keluar lewat verifier. `VaultGate`
juga memakai `#[derive(Debug)]`, sehingga DEK yang disimpan sebagai field-nya akan tercetak oleh `{:?}`.

## Keputusan
1. **`VaultSession<S: PinAttemptStore>`** (`src/vault_unlock.rs`) membungkus `VaultGate<S>` dan memegang
   `Option<Zeroizing<[u8; 32]>>`. `VaultGate` tidak diubah. Alternatif yang ditolak: pemanggil memegang DEK
   (penghapusan saat terkunci menjadi tanggung jawab pemanggil sepenuhnya dan tidak bisa dijaga tipe).
2. **Pemetaan** `unlock_with_pin(blob: &[u8], pin, ctx, secret_port, now)`:

   | `open_vault` | Ke gate | Akibat |
   |---|---|---|
   | `Ok(Opened(dek))` | `Correct` | Buka. DEK dipindahkan ke sesi, tanpa salinan. |
   | `Ok(WrongCredentials)` | `Wrong` | Menghabiskan satu percobaan. |
   | `Err(e)` | `Err(e)` diteruskan | Menghabiskan satu percobaan (ADR-0059 butir 6). |
   | `Opened`, lalu `persist(0)` gagal | `Err(PinStoreUnavailable)` | DEK dibuang, vault terkunci. |

   Parsing dan batas KDF diperiksa di `open_vault` sebelum port rahasia dipanggil. Pada keadaan wipe,
   `submit_pin` menolak sebelum verifier berjalan, sehingga `open_vault` dan Argon2id tidak dijalankan.
3. **`SubmitPinOutcome` dipakai langsung.** Tipe hasil terpisah (`UnlockOutcome`) tidak dibuat: hasil gate
   tidak membawa DEK, sehingga tidak ada alasan menduplikasinya.
4. **Kepemilikan DEK.** `Debug` ditulis manual dan mencetak `<redacted>` atau `<none>`. `Drop` ditulis
   eksplisit agar niatnya terbaca; penghapusan sebenarnya dilakukan `Zeroizing`. `with_dek(now, f)` memberi
   `&[u8; 32]` di dalam closure. Pemanggil tidak boleh menyalin byte keluar. `has_dek()` bertanda
   `#[doc(hidden)]` dan bukan API stabil.
5. **DEK mengikuti kunci lewat `state(now)`, bukan lewat sinyal.** Helper `drop_dek_if_locked(now)` memakai
   `gate.state(now)` yang idempoten. Memakai `take_key_wipe_request` di sana akan menelan sinyal sekali pakai
   milik pemanggil, yang masih perlu menghapus kunci aktor (ADR-0055 butir 8). Helper dipanggil di akhir
   `unlock_with_pin`, `state`, `touch`, dan `require_unlocked`. `lock_on_shift_change` membuang DEK langsung
   karena tidak menerima `now`. `with_dek` yang menemukan vault terkunci juga membuang DEK.
6. **`take_key_wipe_request()` milik sesi** memanggil milik gate. Bila `true`, sesi membuang DEK, mengunci
   gate, lalu mengonsumsi sinyal yang mungkin timbul dari penguncian itu sendiri, dan tetap mengembalikan
   `true` kepada pemanggil. Sinyal tidak ditelan.
   **Sinyal basi.** `IdleLock::unlock` tidak membersihkan sinyal (`TODO(spec)` di `IdleLock`). Bila vault
   dibuka lagi sebelum pemanggil mengambil sinyal, sinyal itu basi, dan DEK yang baru dipasang ikut terbuang
   bersama penguncian ulang. Kasir membayar dengan memasukkan PIN sekali lagi. Ini gagal tertutup, dan
   keadaan alternatifnya, gate terbuka tanpa DEK, lebih buruk. Akar masalahnya ada di hulu (`IdleLock`), bukan
   di sesi.
7. **"Gate terbuka tetapi slot kosong"** tidak terjangkau lewat API. Bila terjadi, sesi mengunci gate dan
   mengembalikan `Err(VaultLocked)`. Tidak ada varian `DomainError` baru.

## Konsekuensi
- Pemetaan butir 2 membawa dampak yang **menunggu P5**, bukan keputusan baru dan bukan amandemen ADR-0059:
  blob yang rusak, atau perangkat yang gagal memberi rahasia (misalnya keystore belum siap saat boot),
  menghabiskan percobaan walau PIN-nya benar. Lima kejadian seperti itu memicu keadaan wipe. Blob yang rusak
  satu bit pada bagian terautentikasi bahkan tampil sebagai `WrongCredentials`, jadi tidak dapat dibedakan
  dari PIN salah. Amandemen ADR-0059 untuk P5 adalah ADR terpisah.
- Uji `platform_error_still_consumes_an_attempt_until_p5_amends_adr_0059` dan
  `five_platform_errors_reach_the_wipe_state_until_p5_amends_adr_0059` mengunci perilaku ini sampai P5
  diamandemen. Perubahan perilakunya wajib mengubah uji itu dengan sadar.
- `with_dek` tidak dapat mencegah closure mengembalikan salinan DEK. Itu dijaga komentar dokumen, bukan tipe.
- Terbuka (`TODO(spec)`):
  - DEK tetap di RAM sampai pemanggil memanggil `state(now)`, `touch(now)`, atau metode lain yang menerima
    `now` setelah idle lewat. Ini keterbatasan `VaultGate` saat ini, bukan regresi sesi ini, dan dikarakterisasi
    uji `idle_expiry_is_not_noticed_until_the_session_is_polled_todo_spec`. Vault sungguhan wajib memanggil
    `state(now)` secara berkala.
  - Aturan sinyal basi di `IdleLock` (butir 6).
  - P5; panjang PIN; pembuatan vault wajib memanggil `persist(0)` (ADR-0059); dua gate pada satu penyimpanan
    tidak dilindungi; tipe `ids` pada `VaultContext` (ADR-0063 butir 6); adapter platform nyata; vault SQLCipher.

## Bukti (mesin pengembang, WSL, 2026-11-21)
Tingkat: **T** terbukti di mesin pengembang, **B** belum terbukti.

| Hal | Tingkat | Catatan |
|---|---|---|
| Fase merah | T | `E0432: unresolved import atago_core::vault_unlock`, satu galat, tanpa galat lain. |
| `tests/vault_gate_integration.rs` | T | 22 uji lulus. |
| Suite lama tidak berubah | T | `vault_blob_golden` 9, `vault_gate` 22, `vault_pin_persistence` 22, semua lulus. |
| clippy `--features foundation-ed25519 -D warnings`, `cargo tree -d`, `check_deny.sh` | T | Bersih, kosong, hijau (dijalankan pada 21 uji). |
| `scripts/gates.sh` | T | 8/8 LULUS pada 21 uji. Ulang pada 22 uji: 8/8 LULUS (2026-11-21). |
| Mutasi manual (`/tmp/mutation_check_unlock.py`, 14 mutan pada `vault_unlock.rs`) | T | Putaran 1: 11 terbunuh, 2 selamat setara (U06, U10), U14 selamat. Putaran 2 setelah uji tambahan: 12 terbunuh, 2 selamat setara. Berkas dipulihkan (`restore=clean`). |
| Zeroize nyata setelah `drop` | B | Butuh `unsafe` atau `miri`. Yang terbukti hanya DEK tidak dapat diakses lewat API dan tipenya `Zeroizing`. |

Mutan setara, dinilai lewat penalaran dan bukan pembuktian formal: **U06** (`leftover` tetap jatuh di akhir
blok), **U10** (jalur "gate terbuka, slot kosong" tidak terjangkau lewat API).

## Batas bukti (jujur)
- Bukan red-green murni di dua tempat. Pertama, dua uji (`a_backwards_clock_drops_the_dek`,
  `the_dek_is_dropped_when_idle_expiry_is_noticed_through_with_dek`) gagal pada hijau pertama karena helper
  uji memeriksa `has_dek()` sebelum poll yang pertama kali menemukan kunci. Kesalahan ada di uji, dan
  diperbaiki dengan helper kedua (`assert_with_dek_refuses_and_drops`). Kedua, uji ke-22
  (`require_unlocked_keeps_the_dek_while_open_and_drops_it_when_it_finds_the_vault_locked`) ditambahkan di
  fase hijau setelah mutan U14 selamat. Bukti pengganti untuk keduanya: mutasi putaran 2.
- Penyimpanan adalah tiruan di memori (`FakeStore`). Durabilitas disk tidak diuji.
- Hanya tingkat hardware Argon2id (19 MiB) yang dipakai uji integrasi. Tingkat software tercakup di Vektor
  Emas 005, bukan di sini.
- Pemetaan `Err` ke percobaan terbukti lewat `FakeStore`. Perilaku pada penyimpanan dan platform nyata belum
  terbukti.
- Mutan dipilih tangan. Itu bukan pengganti fuzzing, dan tidak ada uji properti untuk modul ini.
- Satu mesin, satu build. Keseragaman antar mesin menunggu CI (Langkah 7).
