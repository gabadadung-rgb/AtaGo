# ADR-0012: Pemetaan galat pembaca payload ke kode tolak

## Konteks
Pemeriksaan #2 (SAD bagian 5) membaca byte payload lewat `decode_deterministic`, lalu memeriksa bentuknya.
Galat decoder bertipe `DomainError` harus menjadi `RejectCode`. REJECT bersifat final: tidak ada ledger,
karantina, atau pending, dan baris inbox ditandai selesai. Karena itu pemetaan salah dapat membuang event sah.
Dari kode `cbor.rs`, `decode_deterministic` hanya dapat mengeluarkan `MalformedCbor`: satu-satunya
pemanggilan ke encoder dibungkus menjadi `MalformedCbor`.

## Keputusan
Opsi B+. Satu `match` eksplisit tanpa cabang `_ =>` memetakan `DomainError` ke `RejectCode::Malformed`.
- `MalformedCbor`, `DuplicateMapKey`, `CborLengthOverflow` mewakili data yang tidak sah.
- `InvalidLength`, `InvalidSchemaVersion`, `InvalidPublicKey`, `BadSignature` tidak dapat keluar dari decoder.
  Cabangnya dipisah dan diberi komentar agar asumsinya terbaca.
- Tidak ada keluaran baru pada `admit()`. SAD bagian 5 hanya mengenal keputusan dan kode REJECT.

## Konsekuensi
- Varian baru pada `DomainError` memutus kompilasi di `match` ini dan memaksa keputusan sadar.
- Jika kelak decoder bisa mengeluarkan galat internal, pemetaan ke `Malformed` menjadi keliru. Saat itu
  opsi D dipertimbangkan: tipe galat khusus untuk decoder, atau tipe galat terpisah (opsi A).
- Opsi A (`PayloadError` dengan `Reject` dan `Internal`) ditolak untuk saat ini: menambah keluaran yang belum
  ada di SAD dan perilaku worker yang belum ditentukan, untuk kasus yang tidak dapat terjadi.
- Opsi D ditunda: mengubah API `cbor.rs` dan sekitar 22 tes yang sudah ada.
