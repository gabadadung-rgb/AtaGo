# ADR-0006: Byte sertifikat kapabilitas dan masa berlakunya

## Konteks
SAD Bagian 5 menyebut sertifikat kapabilitas berisi actor_id, daftar aksi, dan masa berlaku, ditandatangani owner tenant, tetapi tidak mendefinisikan byte-nya. SAD juga tidak konsisten: daftar masukan menyebut sertifikat "sudah terverifikasi", sedangkan teks sesudahnya dan Bagian 7.5 mengatakan `admit()` memverifikasi ulang.

## Keputusan
1. `admit()` menerima sertifikat sebagai byte mentah beserta kunci publik owner, lalu memverifikasi tanda tangannya sendiri. Tidak ada status cache yang dipercaya.
2. Isi sertifikat: satu map CBOR deterministik (ADR-0002) dengan kunci `schema`, `tenant_id` (bstr 16), `actor_id` (bstr 16), `actions` (daftar teks), `not_before` dan `not_after` (mikrodetik Unix UTC).
3. Tanda tangan: Ed25519 owner atas UTF-8 `"ATAGO_CAP_CERT_V1:"` || bytes CBOR. Prefix hanya berlaku pada tanda tangan sertifikat.
4. Masa berlaku: `not_before <= occurred_at <= not_after`. Pembanding adalah `occurred_at` event, bukan `clock_now`, supaya event offline yang sah tidak ditolak karena telat diproses. Batas `occurred_at` dijaga oleh pemeriksaan drift (#9).
5. Sertifikat bertanda tangan salah, bertenant salah, atau di luar masa berlaku menghasilkan `ForbiddenCapability` (tidak ada kode baru).

## Konsekuensi
- Encoder ADR-0002 belum mendukung array. Perlu perluasan encoder (daftar teks saja) dan ADR pelengkap sebelum implementasi.
- Butuh Vektor Emas baru untuk byte sertifikat sebelum `admit()` memakainya. Vektor tidak boleh diubah setelah dikunci.
- Prefix `ATAGO_CAP_CERT_V1:` menjadi kontrak beku.
- Terbuka (`TODO(spec)`): urutan elemen `actions`, nama-nama aksi, dan cara pencabutan sertifikat sebelum `not_after` sampai ke `admit()`.
