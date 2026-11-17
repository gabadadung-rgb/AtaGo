# ADR-0011: Aturan bentuk payload (akar tertutup, kunci terlarang di body)

## Konteks
SAD v0.4.1 Bagian 4.1 mewajibkan kunci `schema`, `type`, `body`, tetapi tidak menyatakan apakah
kunci lain boleh ada di akar. SAD juga melarang `body` memuat tanda tangan, event_id, dan
device_prev_hash tanpa menyebut nama kunci. Perangkat offline menyimpan event bertanda tangan
berhari-hari, sehingga aturan yang diperketat belakangan akan menolak event sah yang sudah tersimpan.
Pembaca CBOR ketat sudah ada (ADR-0010); ADR ini hanya mengatur bentuk hasil decode.

## Keputusan
1. Akar payload memuat tepat tiga kunci: `schema`, `type`, `body`. Kunci lain di akar = MALFORMED.
   Evolusi format dilakukan lewat kenaikan `schema`.
2. `body` boleh memuat kunci tambahan milik modul.
3. `body` dilarang memuat kunci: `event_id`, `device_prev_hash`, dan kunci berawalan `sig_`.
   (Penafsiran "tanda tangan" sebagai awalan `sig_` mengikuti nama field amplop SAD 4.5.)
   Penegakan di sub-langkah 3c, kode MALFORMED.
4. `type` kosong lolos pemeriksaan #2 dan ditolak #3 sebagai UNKNOWN_TYPE.
5. Kesamaan `type` dengan kolom `event_type` tidak diperiksa di #2. Ditentukan di Langkah 5.
6. Versi `schema` yang tidak didukung: keputusan di #3 (TODO(spec)).

## Konsekuensi
- SAD perlu direvisi: Bagian 4.1 ("Akar payload memuat tepat tiga kunci: schema, type, body." dan
  "body tidak memuat kunci event_id, device_prev_hash, maupun kunci berawalan sig_."), tabel 11.1
  (tambah ADR 0009 sampai 0011), dan Bagian 14 (butir 5 dan 6 di atas). Dibatch dengan revisi berikutnya.
- Event dengan kunci akar tambahan tidak bisa diterima. Longgarkan hanya lewat revisi SAD.
- Daftar kunci terlarang adalah kontrak beku baru. Menambah kunci terlarang lain butuh ADR baru.

## Penegasan (sub-langkah 3c)
- Larangan butir 3 berlaku pada kunci yang langsung berada di `body`. Peta bersarang di bawah `body`
  adalah milik modul dan tidak diperiksa pondasi.
- `approver_actor_id` tidak dilarang di `body`. Pemeriksaan #12 hanya boleh membaca approver dari
  amplop (SAD 4.5), tidak pernah dari `body`. Uji untuk ini ditulis bersama #12.
