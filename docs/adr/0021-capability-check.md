# ADR-0021: Pemeriksaan #11, sertifikat aktor mencakup aksi tipe ini

## Konteks
SAD v0.4.1 bagian 5 baris #11 menulis "Sertifikat aktor sah (tanda tangan owner, tenant, masa berlaku) dan mencakup aksi tipe ini" dengan kode tolak `REJECT/FORBIDDEN_CAPABILITY`. Bagian 4.7 dan ADR-0006 sudah mengunci byte sertifikat, prefix tanda tangan `ATAGO_CAP_CERT_V1:`, dan masa berlaku terhadap `occurred_at`. ADR-0013 butir 5 menyerahkan nama aksi kepada pemeriksaan ini. Encoder dan pembaca daftar teks sudah tersedia (ADR-0009, ADR-0010, ADR-0020).

Yang belum ditulis SAD: pemetaan `event_type` ke aksi, asal `tenant_id` yang dibandingkan, nilai `schema` sertifikat, tipe waktu sertifikat, kode tolak untuk sertifikat cacat bentuk, dan perlakuan daftar `actions` yang kosong atau berulang. Isi sertifikat ditandatangani, sehingga aturan yang diperketat belakangan akan menolak sertifikat sah yang sudah diterbitkan (alasan sama dengan ADR-0011 dan ADR-0019).

## Keputusan
1. Pemetaan tipe ke aksi memakai satu fungsi `required_action(event_type)` yang mengembalikan nama tipe apa adanya. Pencocokan persis, peka huruf besar-kecil, tanpa wildcard, tanpa awalan, tanpa pemangkasan spasi.
2. `check_capability` adalah fungsi murni. Masukannya: byte sertifikat mentah, tanda tangan owner 64 byte (dibawa terpisah dari byte CBOR, sesuai SAD 4.7 dan 5), kunci publik owner, `tenant_id` dari sesi (16 byte), hasil pemeriksaan #2 (`PayloadView`), dan `occurred_at`. `tenant_id` menjadi masukan `admit()` karena tidak masuk preimage mana pun (K12).
3. Urutan di dalam pemeriksaan: (a) tanda tangan owner atas UTF-8 `"ATAGO_CAP_CERT_V1:"` || byte sertifikat, diverifikasi mode ketat (ADR-0008, SAD 4.9) sebelum byte diurai; (b) bentuk sertifikat; (c) `tenant_id` dan `actor_id` sertifikat sama dengan masukan; (d) masa berlaku; (e) aksi.
4. Bentuk sertifikat: satu map CBOR deterministik dengan tepat enam kunci (`schema`, `tenant_id`, `actor_id`, `actions`, `not_before`, `not_after`). `schema` bernilai tepat 1. `tenant_id` dan `actor_id` berupa bstr 16 byte. `actions` berupa daftar teks. `not_before` dan `not_after` berupa integer tak bertanda yang tidak melebihi `i64::MAX`, lalu dibaca sebagai `i64`, dan `not_before` tidak boleh lebih besar dari `not_after`.
5. Masa berlaku: `not_before <= occurred_at <= not_after`, kedua batas inklusif, dibandingkan dengan `occurred_at`, bukan `clock_now` (SAD 4.7).
6. Daftar `actions` yang kosong sah dikodekan (ADR-0009) dan tidak memberi hak apa pun, sehingga tidak butuh aturan tambahan. Elemen ganda tidak ditolak. Urutan elemen tidak memengaruhi pencocokan, tetapi byte yang ditandatangani tetap apa adanya.
7. Semua kegagalan menghasilkan `ForbiddenCapability`: tanda tangan salah, kunci owner tidak valid, sertifikat cacat bentuk, tenant atau aktor berbeda, di luar masa berlaku, dan aksi tidak tercakup. Tidak ada kode tolak baru dan tidak ada varian `DomainError` baru. Galat dari pembaca CBOR dipetakan dengan satu `match` eksplisit tanpa cabang `_ =>`, mengikuti ADR-0012.
8. Jabatan atau role yang tertulis di `body` tidak pernah dibaca oleh pemeriksaan ini (SAD 5, CLAUDE.md 5.3).
9. Penomoran vektor: Vektor Emas 003 mengunci byte sertifikat kapabilitas, Vektor Emas 004 dicadangkan untuk event step-up (ADR-0007).

## Alternatif yang ditolak
- Nama aksi disimpan di `TypeRegistry` (satu tipe, satu aksi): lebih fleksibel, tetapi mengubah `register()` dan tes ADR-0013 sebelum ada kebutuhan. Fungsi `required_action` menjaga pintu itu tetap terbuka karena hanya satu tempat yang perlu diganti.
- Wildcard `*` atau pencocokan awalan: memperluas hak secara diam-diam.
- `MALFORMED` untuk sertifikat cacat bentuk: kode itu milik cacat event, bukan cacat sertifikat.
- Tanda tangan di dalam map sertifikat atau disambung di akhir byte: mengubah bentuk map yang sudah diputuskan SAD 4.7 dan membuat penguraian ambigu.
- Waktu sertifikat bertanda (boleh negatif): menuntut perubahan encoder dan pembaca beku, padahal `occurred_at` negatif sudah ditolak pemeriksaan #9 (ADR-0018).
- Memercayai sertifikat yang "sudah terverifikasi" dari pemanggil: ditolak oleh SAD 5 dan ADR-0006 butir 1.

## Konsekuensi
- Aturan pencocokan aksi (butir 1) menjadi kontrak: mengubahnya mengubah event mana yang sah. Perubahan hanya lewat ADR baru.
- Vektor Emas 003 wajib dikunci sebelum pemeriksaan ini dianggap selesai, dihitung dengan skrip Python independen sebelum kode Rust ditulis.
- Kebenaran hasil bergantung pada pemanggil: `tenant_id` atau kunci owner yang keliru membuat event sah ditolak atau sertifikat palsu lolos. Uji perakitan `admit()` harus mencakup sumber keduanya (seperti ADR-0017).
- Terbuka (`TODO(spec)`): cara pencabutan sertifikat sebelum `not_after` sampai ke `admit()`. Sertifikat yang dicabut tetap sah sampai `not_after`, sehingga masa berlaku pendek lewat jalur B adalah satu-satunya mitigasi saat ini.
- Terbuka (`TODO(spec)`): batas ukuran sertifikat, jumlah aksi, dan panjang teks aksi. SAD belum menentukan dan tidak ditebak.
- Terbuka (`TODO(spec)`): nama string aksi diserahkan kepada modul. Pada pemetaan butir 1, aksi `approve` (SAD 5.2) bisa bertabrakan dengan tipe bernama `approve`. Diputuskan bersama pemeriksaan #12.
- Pertanyaan untuk pemilik SAD: ADR-0006 menaruh masa berlaku pada `occurred_at` agar event offline yang telat diproses tidak ditolak, sedangkan pemeriksaan #9 menolak `occurred_at` yang berjarak lebih dari 15 menit dari `clock_now`. Apakah event offline berhari-hari memang harus ditolak, atau ada mode replay dengan `clock_now` berbeda?
- SAD perlu direvisi, dibatch dengan revisi berikutnya: bagian 5 (masukan `tenant_id`, pemetaan tipe ke aksi, sertifikat cacat bentuk), bagian 9.1 (penomoran vektor 003 dan 004), dan bagian 14 (pencabutan, batas ukuran, serta baris encoder daftar teks yang sudah selesai).
- Menyelesaikan `TODO(spec)` ADR-0006 dan ADR-0009 tentang daftar `actions` kosong dan urutan elemen.
