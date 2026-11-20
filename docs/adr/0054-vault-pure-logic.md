# ADR-0054: Logika murni vault (idle lock dan penghitung PIN), Langkah 4 bagian pertama

## Status
Diterima. Hanya menambah modul murni di `atago-core`. Tidak mengubah kontrak byte,
sidik jari korpus, maupun Vektor Emas 001 sampai 004.

## Konteks
SAD v0.4.3 Bagian 6 menetapkan: lima PIN gagal berturut-turut menghapus bungkus DEK; setelah
menganggur 5 menit, atau saat ganti shift, DEK dan kunci aktor dihapus dari RAM; penjualan
berikutnya gagal sampai buka kunci; nilai 5 menit boleh diturunkan per tenant, tidak boleh
dimatikan. ROADMAP menyerahkan skenario Bagian 9 nomor 15 (idle 5 menit) kepada Langkah 4.

Vault sungguhan (SQLCipher, Argon2id, zeroize, keystore) butuh dependensi dan ADR sendiri.
Aturan waktunya sudah jelas dan bisa dibuktikan sebagai logika murni tanpa I/O, dengan jam
sebagai argumen (pola sama dengan `clock_now` pada `admit()`).

## Keputusan
1. Dua modul murni di `atago-core`: `idle_lock.rs` dan `pin_guard.rs`. Tanpa I/O, tanpa
   dependensi baru, tanpa jam tersembunyi.
2. Jam: `MonotonicMicros(u64)` diberikan pemanggil. Jam monotonik dipilih agar pengaturan
   jam tablet tidak bisa dipakai memperpanjang sesi.
3. Konstanta bernama: `IDLE_LOCK_TIMEOUT_SECS = 300` dan `MAX_PIN_ATTEMPTS = 5`.
   Konversi detik ke mikrodetik memakai `MICROS_PER_SEC` yang sudah ada, dengan `checked_mul`.
4. Batas: terkunci bila waktu menganggur `>=` batas. Alasan: lebih aman, dan SAD hanya
   menulis "setelah menganggur 5 menit".
5. Timeout per tenant: `new(timeout_secs)` menolak 0 dan nilai di atas
   `IDLE_LOCK_TIMEOUT_SECS` (boleh diturunkan, tidak boleh dimatikan atau dilonggarkan).
6. Latch eksplisit. Sekali terkunci (idle, ganti shift, atau jam mundur), tetap terkunci
   sampai `unlock` dipanggil setelah PIN benar. Status tidak dihitung ulang dari waktu saja,
   sehingga jam yang mundur lalu maju tidak bisa membuka vault. Jam mundur gagal tertutup.
7. `touch` saat terkunci tidak membuka kunci. `require_unlocked` adalah gerbang untuk
   `record_*`.
8. `PinGuard`: `record_failure` mengembalikan `PinOutcome` (`Rejected { remaining }` atau
   `WipeRequired`). `record_success` mengembalikan `Result<(), DomainError>` dan mereset
   penghitung (kata "berturut-turut"). Setelah `WipeRequired`, keadaan final: PIN benar pun
   ditolak. Idle lock tidak mereset penghitung.
9. Galat memakai `DomainError` (CLAUDE.md bagian 2). Varian baru: `VaultLocked`,
   `InvalidIdleTimeout`, `ClockOverflow`, `PinWipeRequired`. Dua `match` pemetaan di
   `payload_shape.rs` dan `capability_check.rs` memasukkannya ke cabang yang tidak terjangkau,
   dengan komentar, mengikuti ADR-0012 dan ADR-0013. Pesan galat bahasa Indonesia netral.

## Konsekuensi
- Skenario Bagian 9 nomor 15 terbukti di level logika. Pembuktian penuh (record gagal pada
  vault sungguhan) menunggu vault di langkah berikutnya.
- Langkah 4 di ROADMAP menjadi "Berjalan", bukan "Selesai".
- Terbuka (`TODO(spec)`): penghitung PIN harus tahan restart aplikasi, kalau tidak penyerang
  bisa menebak PIN tanpa batas. Penyimpanannya milik vault sungguhan.
- Terbuka (`TODO(spec)`): penghapusan DEK dan kunci aktor dari RAM (zeroize) butuh ADR
  dependensi. Di sini hanya sinyal (`WipeRequired`, `Locked`).
- Terbuka (`TODO(spec)`): apakah modul ini kelak pindah ke crate vault tersendiri. SAD belum
  menjawab letak kode vault.
- Aturan CLAUDE.md bahwa perubahan `atago-core` wajib lolos `atago-sim` belum bisa dipenuhi
  karena crate itu belum ada (Langkah 7). Tertunda, bukan dilewati.
- Penutup: mutasi seperti pola ADR-0048 dan ADR-0053, lalu `scripts/gates.sh`.

## Bukti (mesin)
- `tests/vault_idle_lock.rs`: 16 uji. `tests/vault_pin_guard.rs`: 10 uji. Keduanya ditulis lebih
  dulu dan terbukti merah (galat kompilasi karena modul dan varian belum ada), lalu hijau.
- `scripts/gates.sh`: fmt, produksi, clippy, dan test lulus.
- Mutasi: 22 mutan (14 pada `idle_lock.rs`, 8 pada `pin_guard.rs`), tiap mutan hanya diuji
  terhadap berkas ujinya sendiri. Hasil: 21 terbunuh, 1 selamat (P02). Berkas `src/` pulih
  (sha256 sama, `git status` kosong).
- P02 (`.min(MAX_PIN_ATTEMPTS)` dihapus) setara menurut penalaran: `saturating_add` pada `u8`
  sudah berhenti di 255, dan hitungan di atas batas tetap `WipeRequired`. Penjaga `.min` dibiarkan
  sebagai pertahanan berlapis.

## Batas bukti (jujur)
- Mutasi hanya sekuat mutan yang dipilih. Mutan yang tidak terpikirkan masih bisa lolos.
- Status setara P02 adalah hasil penalaran, bukan pembuktian formal.
- Uji ditulis sebelum kode, tetapi riwayat git baru memuat satu commit gabungan.
- Hanya satu mesin dan satu build. Keseragaman antar mesin menunggu CI (Langkah 7).
- `atago-sim` belum ada, jadi syarat CLAUDE.md bagian 4 tertunda, bukan dilewati.
- Modul ini belum terhubung ke apa pun: tidak ada `record_*`, vault, atau penyimpanan.
  Skenario Bagian 9 nomor 15 baru terbukti di tingkat logika.

## Pembaruan (ADR-0055)
Butir 6 dan 7 tetap berlaku, tetapi `IdleLock::unlock` tidak lagi `pub`: ADR-0055 menjadikannya
`pub(crate)` dan menyediakan `VaultGate::submit_pin` sebagai satu-satunya pintu membuka vault.
Butir 8 tidak berubah (`record_success` tetap `Result<(), DomainError>`).
Koreksi butir 9: varian `ClockOverflow` tidak ada di `error.rs`. Kegagalan `checked_mul` pada
`IdleLock::new` memakai `InvalidIdleTimeout`.
