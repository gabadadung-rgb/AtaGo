# ADR-0046: Gerbang rantai pasok `cargo-deny` dan audit lisensi independen

## Status
Diterima (2026-11-19). Tidak mengubah kontrak byte, `src/`, uji kripto, maupun Vektor Emas 001
sampai 004. Hanya menambah `deny.toml` dan tiga skrip di `scripts/`.

## Konteks
ROADMAP "Syarat produksi `admit()`" mencantumkan `cargo-deny` (ADR-0034, ADR-0035, ADR-0036).
Pustaka `ml-dsa` belum diaudit independen, sehingga rantai dependensi perlu dijaga. Percobaan di
`/tmp` sebelum menulis berkas mengubah rancangan awal:
1. `cargo deny check` tidak memeriksa lisensi paket yang hanya dev-dependency. Dengan daftar lisensi
   kosong ada 38 galat `rejected` tanpa `zmij`, `memchr`, `serde_json`, atau `hex`, dan melepas "MIT"
   dari daftar tidak menggagalkan apa pun walau `zmij` hanya berlisensi MIT. Pemeriksaan `bans` dan
   `advisories` memeriksa dev-dependency (terbukti dengan advisory sintetis untuk `serde_json`).
2. Peringatan tidak menggagalkan secara bawaan: lisensi yang tidak terpakai memberi kode 0. Dengan
   `-D warnings` kodenya 4.
3. `cargo deny check` mengunduh basis data advisory sendiri, di luar percobaan ulang kita (proxy mati:
   kode 1). Dengan `--offline` setelah unduhan berhasil, kode 0.
4. Unduhan bisa menggantung tanpa batas. `timeout` (uutils coreutils 0.10.0) memotongnya dengan kode
   124 dan seluruh proses anak ikut mati.
5. Tes yang meneruskan unduhan ke jaringan nyata kadang merah karena DNS WSL putus. Diatasi dengan
   shim: hanya kasus `repo asli lolos` yang memakai unduhan nyata.

## Keputusan
1. Alat: `cargo-deny` versi persis 0.21.0. Versi lain ditolak gerbang.
2. `deny.toml` terkunci: `advisories.ignore = []`; delapan lisensi yang diizinkan; `licenses.private`
   mengabaikan crate privat; `bans.multiple-versions = "deny"` dan `wildcards = "deny"`;
   `sources.unknown-registry` dan `unknown-git` = `"deny"`, hanya indeks crates.io. Setiap
   pengecualian `bans.skip` wajib beralasan tertulis. Saat ini tidak ada. Tes mengunci baris efektif
   berkas ini, jadi perubahan hanya lewat ADR baru.
3. Audit lisensi independen atas seluruh paket (termasuk dev) lewat `cargo metadata --locked`. Hanya
   10 ekspresi lisensi yang dikunci, ditambah `atago-core` sebagai satu-satunya crate lokal tanpa
   lisensi. Ekspresi baru, crate lokal baru, atau lisensi kosong pada paket registry ditolak.
4. Basis data advisory wajib berhasil diunduh: maksimal 3 percobaan, jeda 2 detik, batas 60 detik per
   percobaan (`FETCH_TIMEOUT_SECS`), lalu dimatikan paksa setelah 3 detik tambahan
   (`FETCH_KILL_GRACE_SECS`). Gagal setelah percobaan ketiga adalah kegagalan gerbang. Batas waktu
   tidak dapat diatur lewat variabel lingkungan.
5. `cargo deny check` dijalankan dengan `--locked --workspace --offline -D warnings`. Kode keluar bukan
   0, atau ringkasan `advisories ok, bans ok, licenses ok, sources ok` tidak ada utuh, berarti gagal.
6. Tes `scripts/test_check_deny.sh` (56 kasus) dan pemeriksa mutasi `scripts/mutation_check_deny.sh`
   (22 mutan) adalah bagian dari kontrak gerbang. Tiap kasus dan mutan dinilai berdasarkan sebab yang
   spesifik, bukan sekadar kode bukan 0.

## Bukti
- Hasil terakhir (2026-11-19, WSL laptop pengembangan): 56 lolos, 0 gagal, dan 22 dari 22 mutan
  terbunuh (kira-kira 12 menit).
- Kontrol positif: repo asli lolos. Kontrol negatif: lisensi tidak terpakai, lisensi ditolak, crate
  terlarang, registry ditolak, versi alat berbeda, unduhan gagal, ringkasan tidak lengkap, audit
  independen menolak walau `cargo-deny` lolos, `Cargo.lock` usang.
- Advisory sintetis lewat gerbang: basis data salinan tanpa advisory palsu lolos, dan satu advisory
  palsu untuk `blake3` (produksi) atau `serde_json` (dev) menggagalkan gerbang dengan
  `error[vulnerability]`.
- Unduhan menggantung (proxy lubang hitam lokal): gerbang gagal dalam waktu terbatas, mencatat
  "waktu habis", dan tidak meninggalkan proses sisa. Menggantung sekali lalu pulih: lolos pada
  percobaan ke-2.
- Dengan jaringan mati sebelum kasus menggantung ditambahkan: 46 lolos, 1 gagal, dan satu-satunya
  yang gagal adalah `repo asli lolos`.
- Advisory `ml-dsa` (RUSTSEC-2025-0144, aman mulai `>= 0.1.0-rc.3`) dan `ed25519-dalek`
  (RUSTSEC-2022-0093, aman mulai `>= 2`): gerbang lolos terhadap keduanya.

## Batas bukti (jujur)
- Perilaku nyata `multiple-versions`, `wildcards`, dan `unknown-git` belum diuji. Hanya isi
  `deny.toml` yang dikunci.
- Mutan `--locked` pada `check` dan `--workspace` tidak dibuat karena setara hari ini (satu crate,
  dan `cargo metadata --locked` sudah menolak `Cargo.lock` usang lebih dulu). Tinjau saat crate kedua
  ada (Langkah 5 sampai 7).
- Tidak ada mutan "gerbang mengabaikan advisory": sintaks memilih pemeriksaan belum terbukti. Yang
  membuktikan alat bisa merah adalah uji basis data sintetis.
- Uji sintetis memakai shim untuk unduhan. Ia tidak membuktikan bahwa pembaruan basis data nyata
  menangkap advisory baru. Unduhan berhasil juga tidak membuktikan ada data baru.
- Kode keluar `timeout` selain 124 belum diamati (semua kode bukan 0 tetap gagal tertutup). `timeout`
  tidak ada di mesin tidak diuji (gagal tertutup setelah 3 percobaan). Hanya `timeout` uutils yang
  diuji, bukan versi GNU.
- Selisih 2 antara 38 galat `rejected` dan 36 crate non-lokal di graf produksi belum dijelaskan.
- Determinisme baru terbukti di satu mesin. Penegakan resmi hanya CI Langkah 7. Gerbang butuh jaringan,
  `git`, `python3`, dan port lokal 18081 untuk tes.

## Konsekuensi
- Dependensi baru (Langkah 5 sampai 7) bisa memerahkan gerbang: lisensi baru, duplikat versi, atau
  advisory. Itu keputusan manual: ADR baru untuk lisensi, `skip` beralasan untuk duplikat.
- CI Langkah 7 wajib menjalankan `scripts/check_deny.sh` dan `scripts/test_check_deny.sh`. Pemeriksa
  mutasi dijalankan manual setiap gerbang diubah.
- Menutup syarat produksi `cargo-deny` di ROADMAP untuk kondisi sekarang. Syarat produksi lain tetap
  terbuka.
