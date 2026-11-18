# ADR-0014: Pemeriksaan #4, tanda tangan Ed25519 perangkat

## Konteks
SAD bagian 5 baris #4 menulis "Ed25519 perangkat sah" dengan kode tolak `REJECT/BAD_DEVICE_SIG`.
Bagian 4.2 dan Vektor Emas K1 menetapkan pesan yang ditandatangani: preimage perangkat utuh,
bukan `event_hash`, tanpa prefix domain. `verify_ed25519` (ADR-0008) sudah ketat.

## Keputusan
1. `check_device_signature` merakit `device_preimage` lalu memanggil `verify_ed25519`. Fungsi murni.
2. Kunci publik yang tidak valid (`InvalidPublicKey`) dan tanda tangan yang tidak cocok (`BadSignature`)
   sama-sama menjadi `BAD_DEVICE_SIG`. Bagian 5 hanya menyediakan satu kode tolak di posisi #4, dan
   menambah kode baru berarti mengubah SAD. Kunci lemah (titik identitas, orde kecil) ikut ditolak oleh
   verifikasi ketat.
3. Panjang kunci dan tanda tangan sudah dijamin pemeriksaan #1, sehingga tipe parameter berupa array tetap.
4. `RawEnvelope` tidak diubah. `occurred_at` dan `payload` datang sebagai argumen terpisah sampai
   pemeriksaan #2 menyatukannya.
5. Tanda tangan aktor (#6) dan ML-DSA-65 (#5) bukan bagian dari pemeriksaan ini.

## Konsekuensi
- Semua kegagalan kripto perangkat menghasilkan satu kode yang sama. Pembedaan sebabnya, bila perlu,
  hanya lewat log worker, bukan lewat kode tolak.
- Perubahan satu bit pada field mana pun di preimage menggagalkan pemeriksaan ini (uji `admit_check_04`).
