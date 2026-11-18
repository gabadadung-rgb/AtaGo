# ADR-0020: Daftar map pada encoder dan pembaca CBOR deterministik

## Konteks
ADR-0019 menetapkan `body.entries` sebagai array berisi map. `CborValue` hanya mengenal `Uint`, `Text`,
`Bytes`, `TextList`, dan `Map` (ADR-0002, ADR-0009). Akibatnya `decode_deterministic` menolak payload
berjurnal sebagai `MalformedCbor`, sehingga #2 menolaknya sebagai `MALFORMED` sebelum #10 sempat berjalan.
ADR-0010 sudah mencatat bahwa pembaca belum mendukung `body.entries`.

## Keputusan
1. `CborValue` mendapat varian `MapList(Vec<Vec<(&str, CborValue)>>)`: array berpanjang definit yang semua
   elemennya map. Array bersarang umum tetap tidak bisa dihasilkan (sikap ADR-0009 dipertahankan).
2. Pengodean: kepala major type 4 bentuk terpendek, lalu tiap elemen dikodekan seperti `Map` (kunci diurutkan
   menurut encoding kunci, kunci ganda ditolak `DuplicateMapKey`). Urutan elemen dipertahankan persis.
3. Pembacaan: untuk array tak kosong, jenis elemen pertama menentukan varian. Semua elemen teks menjadi
   `TextList`, semua elemen map menjadi `MapList`. Array campuran atau berelemen lain ditolak `MalformedCbor`.
   Array kosong (`0x80`) tetap terbaca sebagai `TextList` kosong, sehingga pengodean ulang tetap byte yang sama.
   Pemeriksaan #10 memperlakukan `TextList` kosong sebagai nol baris.
4. Pembaca tetap memakai cara kode ulang dan bandingkan (ADR-0010 butir 1). Bentuk terpendek dan urutan
   kunci tidak ditulis dua kali. Batas kedalaman `MAX_NESTING_DEPTH` tetap 16 dan elemen `MapList` dihitung
   sebagai satu tingkat lebih dalam dari array-nya.
5. Isi map di dalam elemen mengikuti himpunan `CborValue` yang sama. Tidak ada tipe baru selain `MapList`.

## Konsekuensi
- Keluaran encoder untuk nilai lama tidak berubah. Vektor Emas 001 dan 002 harus tetap hijau tanpa
  perubahan uji.
- Payload yang memuat array berisi map di mana pun di bawah `body` kini terbaca. Itu memperluas apa yang
  diterima #2. Perluasan ini hanya menerima bentuk yang deterministik, tanpa float, tag, atau panjang tak tentu.
- Keputusan baru yang perlu dicatat di ADR-0010: butir "pembaca belum mendukung body.entries" sudah
  diselesaikan oleh ADR ini.
- Byte jurnal dibuktikan dengan skrip Python independen sebelum fixture Rust ditulis (disiplin Vektor Emas).
- Terbuka: batas jumlah baris per event dan batas ukuran payload belum ditentukan SAD, dan tidak ditebak.
