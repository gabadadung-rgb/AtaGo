# ADR-0002: Encoder CBOR deterministik minimal buatan sendiri

## Konteks
SAD 4.1 mewajibkan CBOR deterministik (RFC 8949 §4.2.1) tanpa float, tanpa indefinite length, dan tanpa tag. Pustaka CBOR umum tidak menjamin pelarangan itu secara bawaan.

## Keputusan
`atago-core` memakai encoder kecil di `src/cbor.rs` yang hanya mendukung integer tak bertanda, byte string, teks, dan map berkunci teks. Integer memakai bentuk terpendek. Kunci map diurutkan menurut urutan bytewise encoding kuncinya. Kunci ganda ditolak.

## Konsekuensi
- Bentuk terlarang (float, indefinite length, tag) tidak bisa dihasilkan.
- Tidak ada decoder. Pemeriksaan CBOR deterministik pada sisi masuk (admit() #2) akan dibahas di Langkah 2.
- Encoder wajib diuji ketat. Uji unit ada di `src/cbor.rs` dan dicocokkan dengan Vektor Emas 001.
