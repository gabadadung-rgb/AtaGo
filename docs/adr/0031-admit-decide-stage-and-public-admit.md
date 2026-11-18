# ADR-0031: Tahap D dan fungsi publik `admit()`, dengan gerbang fitur `foundation-ed25519`

## Konteks
ADR-0026 membagi perakitan `admit()` menjadi irisan A sampai D. Irisan A sampai C sudah ada. Irisan D
merakit #14 (status perangkat), #13 (induk reversal), hasil `ADMIT_LEDGER`, dan fungsi publik `admit()`.
Dua hal belum ditulis SAD: pemeriksaan #5 (ML-DSA-65) belum ada, dan arti `ParentLookup::Found` belum jelas.
Tanpa #5, `admit()` bisa mengembalikan `ADMIT_LEDGER` untuk event yang tanda tangan ML-DSA-65-nya tidak
pernah diperiksa. Profil `production` wajib menolak tanda tangan itu bila nol (CLAUDE.md 5.3).

## Keputusan
1. Urutan eksekusi mengikuti ADR-0027: #1, #2, #3, #7, #4, #6, #8, #9, #10, #11, #12, #14, #13, #15.
   `admit()` hanya merangkai empat tahap dengan `?`. Tidak ada aturan baru dan tidak ada kode tolak baru.
2. Status perangkat `Stale` atau `Revoked` menghasilkan `QUARANTINE` tanpa membaca induk reversal
   (ADR-0027 butir 2). Akibatnya, event dari perangkat itu dengan `reversal_of` yang cacat juga
   `QUARANTINE`, dan baru menjadi `MALFORMED` saat karantina dilepas dan `admit()` diulang.
3. Pemanggil memberi bukti induk lewat `ParentEvidence { parent, lookup }`. `admit()` membandingkan
   `parent` dengan id di payload. Bukti kosong atau untuk id lain dihitung `NotFound`, hasilnya
   `PENDING_CAUSAL`, bukan `REJECT`: pending bisa dicoba ulang, sedangkan `REJECT` permanen
   (`processed_at` terisi, SAD 7.3). Bukti untuk event non-reversal diabaikan.
4. Gerbang fitur: modul `admit_stages_decide` dan `admit` hanya dikompilasi dengan cargo feature
   `foundation-ed25519` (SAD bagian 0: profil uji). Fitur ini bukan `default`. Build tanpa fitur tidak
   memiliki fungsi itu, jadi tidak bisa terpakai sebelum #5 selesai. Uji `foundation_profile_guard.rs`
   membuat `cargo test` tanpa fitur gagal dikompilasi, supaya tidak ada hijau palsu karena uji terlewat.
5. Perintah gerbang mesin sekarang: `cargo clippy --all-targets --features foundation-ed25519 -- -D warnings`
   dan `cargo test -p atago-core --features foundation-ed25519`.
6. Kontrak untuk Langkah 6 (`TODO(spec)` di SAD): `ParentLookup::Found` berarti induk sudah berstatus
   APPLIED di ledger, bukan sekadar ada atau dikarantina. `admit()` murni dan tidak dapat memaksakan ini;
   ia mempercayai bukti. Penegakannya milik worker dan uji integrasi Langkah 6.

## Konsekuensi
- Syarat Langkah 6: batas jumlah dan alarm untuk event `PENDING_CAUSAL` yang menggantung (ADR-0024 dan
  ADR-0027 masih `TODO(spec)`). Pemanggil yang keliru mengisi bukti bisa menahan event tanpa batas.
- `admit()` belum boleh dipakai di produksi. Gerbang fitur menjaga itu, dan `TODO(spec)` menunggu #5 dan
  profil `production`.
- Dari 17 skenario Bagian 9, irisan D menutup 1 sampai 9 dan separuh 17 (`REJECT/CLOCK_DRIFT`). Sisanya
  milik Langkah 4 sampai 6, dan baru penuh di Langkah 7.
- Perilaku pelepasan karantina dan reversal ganda untuk satu induk tetap terbuka (ADR-0024, ADR-0027).

## Pembaruan (ADR-0036)
Butir 4 digantikan oleh ADR-0036 butir 3: `admit()` dan tahap D kini selalu dikompilasi karena #5
sudah ada. Yang digerbang fitur hanya `AdmitProfile::Foundation`. Perintah gerbang butir 5 tetap
berlaku untuk uji.
