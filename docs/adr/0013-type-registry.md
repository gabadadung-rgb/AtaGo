# ADR-0013: Registri tipe untuk pemeriksaan #3 (UNKNOWN_TYPE)

## Konteks
SAD bagian 5 hanya menulis "Tipe dikenal" pada pemeriksaan #3. Daftar tipe tidak didefinisikan, dan Vektor Emas
K5 menegaskan `sale` hanyalah fixture. Bagian 5.2 dan 5.3 menyerahkan pendaftaran tipe kepada modul.
ADR-0011 butir 6 menyerahkan nasib versi `schema` yang tidak didukung kepada #3.

## Keputusan
1. Daftar tipe berupa `TypeRegistry` yang dilewatkan sebagai argumen ke `admit()`. Tidak ada global dan tidak ada
   daftar tetap di `atago-core`. Registri memetakan nama tipe ke himpunan versi `schema` yang didukung.
2. Tipe dikenal bila terdaftar dan `schema` ada di himpunan versinya. Tipe tidak terdaftar, tipe kosong, dan
   `schema` tidak didukung semuanya menjadi `REJECT/UNKNOWN_TYPE`. Tidak ada kode tolak lain yang tersedia di
   posisi #3, dan akibatnya sama: pondasi ini belum dapat memproses event tersebut.
3. Pencocokan peka huruf besar-kecil, konsisten dengan ADR-0011.
4. `register` mengembalikan galat dan tidak menimpa: `EmptyEventType`, `EmptySchemaVersions`,
   `DuplicateTypeRegistration`. Nama tipe kosong tidak dapat didaftarkan.
5. Registri belum memuat penanda step-up atau nama aksi kapabilitas. Itu milik #11 dan #12.

## Usulan revisi SAD (belum berlaku)
Tambahkan "registri tipe" ke daftar masukan `admit()` pada bagian 5. Perubahan SAD adalah wewenang pemilik
dokumen; ADR ini hanya mengusulkan.

## Konsekuensi
- `admit()` tetap murni dan dapat diuji dengan registri uji.
- Tiga varian baru pada `DomainError` memutus kompilasi `map_decode_error` (ADR-0012) dan dipetakan ke cabang
  yang tidak terjangkau dari decoder.
- Tipe yang dibatalkan modul di masa depan atau versi `schema` baru ditangani lewat registri, bukan ubah pondasi.
