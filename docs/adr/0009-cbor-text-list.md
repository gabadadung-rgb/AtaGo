# ADR-0009: Daftar teks pada encoder CBOR deterministik

## Konteks
ADR-0006 menetapkan bahwa isi sertifikat kapabilitas memuat `actions`, yaitu daftar teks. Encoder ADR-0002 hanya mendukung integer tak bertanda, byte string, teks, dan map berkunci teks, sehingga sertifikat belum bisa dikodekan. ADR-0006 meminta perluasan encoder dan ADR pelengkap sebelum implementasi sertifikat.

## Keputusan
1. `CborValue` mendapat varian `TextList(Vec<&str>)`. Hanya elemen teks yang bisa dikodekan, sehingga tipe elemen lain (float, tag, array bersarang) tetap tidak bisa dihasilkan.
2. Pengodean mengikuti RFC 8949 §4.2.1: major type 4, panjang definit, kepala dalam bentuk terpendek (0 sampai 23 elemen satu byte, 24 elemen `0x98 0x18`).
3. Urutan elemen dipertahankan persis seperti yang diberikan. Encoder tidak mengurutkan dan tidak membuang elemen ganda. Array CBOR memang berurutan, dan urutan yang benar secara bisnis bukan urusan lapisan byte.
4. Daftar kosong boleh dikodekan (`0x80`). Encoder hanya mengurus bentuk byte. Aturan bisnis seperti "sertifikat harus memuat minimal satu aksi" bila ada, hidup di `admit()` (CLAUDE.md Bagian 5, butir 3), bukan di encoder.
5. Panjang teks dan panjang daftar dihitung dalam byte dan elemen, memakai `len_to_u64` yang sudah ada.

## Alternatif yang ditolak
- Encoder menolak daftar kosong: menaruh aturan bisnis yang tidak tertulis di SAD ke lapisan byte, dan menyulitkan perubahan di masa depan karena yang diubah adalah kode penentu byte beku.
- Mengurutkan elemen `actions` di encoder: mengubah byte tanpa keputusan SAD, dan membuat dua implementasi bisa berbeda tanpa disadari.

## Konsekuensi
- Keluaran encoder untuk nilai lama tidak berubah. Vektor Emas 001 dan 002 tetap hijau.
- Tetap tidak ada decoder. Pemeriksaan CBOR deterministik sisi masuk (`admit()` #2) dan penguraian sertifikat mentah dibahas di Langkah 2.
- Byte sertifikat belum dikunci sampai Vektor Emas 003 dibuat.
- Terbuka (`TODO(spec)`):
  - apakah daftar `actions` kosong sah (keputusan `admit()`, Langkah 2);
  - batas panjang daftar dan panjang tiap teks (SAD belum menentukan, tidak ditebak);
  - urutan elemen `actions` dan nama-nama aksi (sudah tercatat di ADR-0006).
