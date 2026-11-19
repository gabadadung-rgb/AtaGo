# ADR-0044: Implementasi penolakan reversal ke diri sendiri (ADR-0041 butir 3)

## Status
Diterima (retrospektif). Implementasi sudah ada di `9405f84` sebelum ADR ini ditulis. Tidak mengubah
kontrak byte, tidak mengubah `src/`, tidak mengubah `tests/`, dan tidak mengubah Vektor Emas 001
sampai 004. Aturan itu sendiri tetap milik ADR-0041 butir 3; ADR ini hanya mencatat keputusan teknis
yang diambil saat implementasi (CLAUDE.md Bagian 6).

## Konteks
ADR-0041 butir 3 memutuskan bahwa `reversal_of` yang sama dengan `event_id` event itu sendiri adalah
`MALFORMED`, menggantikan ADR-0024 butir 5 (pending selamanya). ADR-0041 Konsekuensi mensyaratkan
implementasi dan pengujiannya dikerjakan di ADR tersendiri, dan mewajibkan pemeriksaan sidik jari
ADR-0033 dan ADR-0037 sebelum implementasi. Implementasi dikerjakan di `9405f84` (2026-11-18) tanpa
ADR itu. ADR-0042 mencatatnya sebagai utang dokumentasi terpisah. ADR ini menutup utang tersebut.
Ia tidak memutuskan ulang aturan dan tidak mengubah perilaku.

## Keputusan
1. Pemeriksa baru `check_reversal_not_self(parent: Option<EventId>, event_id: &EventId) ->
   Result<(), RejectCode>` di `src/reversal_check.rs`. Murni: tanpa SQL, jaringan, maupun jam.
   Hasilnya `Err(RejectCode::Malformed)` hanya bila `parent` ada dan sama dengan `event_id`
   (perbandingan nilai `EventId`, 16 byte mentah). Selain itu `Ok(())`.
2. Dipanggil dari `decide_causal` di `src/admit_stages_decide.rs`, tepat setelah
   `extract_reversal_parent` dan sebelum `lookup_for` serta `check_reversal_parent`. `decide_causal`
   hanya berjalan bila #14 menghasilkan `Clear`, sehingga perangkat REVOKED atau STALE tetap
   `QUARANTINE` lebih dulu (ADR-0027 butir 2, ADR-0031 butir 2). Urutan eksekusi pada SAD bagian 5
   tidak berubah.
3. `event_id` dibaca dari `Shaped` lewat `proof.shaped().event_id()` (ADR-0028), bukan dari `body`.
4. Karena pemeriksaan berjalan sebelum pencarian induk, `ParentEvidence` dari pemanggil tidak dapat
   mengubah hasil: reversal ke diri sendiri tetap `MALFORMED` walau bukti induk `Found` diberikan.
5. Tidak ada `RejectCode` baru dan tidak ada konstanta baru. Hasil `MALFORMED` sejalan dengan cacat
   bentuk `reversal_of` (ADR-0024 butir 2).
6. Cacat bentuk `reversal_of` (bukan bstr, atau panjang bukan 16) tetap ditangkap `read_parent` di
   dalam `extract_reversal_parent`, yang berjalan lebih dulu. Fungsi baru tidak menyentuhnya.
7. Komentar dokumentasi `extract_reversal_parent` diperbarui: tidak lagi menyatakan id tidak
   dibandingkan (ADR-0024 butir 5), tetapi merujuk `check_reversal_not_self`.
8. Uji di `tests/admit_reversal.rs` (7 uji):
   - Uji karakterisasi lama (hasil `PendingCausal`, ADR-0024 butir 5) diganti menjadi
     `a_reversal_of_its_own_event_id_is_malformed` dengan hasil `Reject(Malformed)`.
   - Uji baru `a_self_reversal_with_parent_evidence_is_still_malformed` mengunci urutan terhadap
     bukti induk.
   - Uji `quarantine_wins_over_a_missing_parent_and_over_a_malformed_reversal_of` ditambah kasus
     `reversal_of_self` untuk perangkat STALE dan REVOKED, sehingga presedensi #14 terbukti.
   - Fixture `reversal_of_self` sudah ada di `tests/vector_tahap_d/mod.rs` (dihasilkan
     `hitung_vektor_tahap_d.py`, baris 186) dan tidak diubah.
9. Ruang lingkup: hanya butir 3 ADR-0041. Butir 1 dan 2 (`DUPLICATE_REVERSAL`, bentuk kolom
   karantina) tidak disentuh: `admit()` murni tidak punya keadaan ledger, dan skema v0.3.2 belum
   tersedia.

## Bukti
- Commit `9405f84`: 3 berkas, +41/-8: `src/admit_stages_decide.rs`, `src/reversal_check.rs`, dan
  `tests/admit_reversal.rs`. Berkas vektor emas, fixture, dan berkas sidik jari tidak ada di daftar itu.
- Pesan commit mencatat fmt OK dan clippy `-D warnings` bersih dengan `--features foundation-ed25519`.
  Keduanya klaim commit dan tidak diulang pada sesi ini (sesi ini hanya dokumen).
- Pengulangan pada 2026-11-19, HEAD `2cadcf4`, pohon kerja bersih saat ADR ini ditulis, rustc 1.100.0 (0ef1bc386 2026-11-09) dan
  cargo 1.100.0 (3acc79c0c 2026-11-05): `cargo test -p atago-core --features foundation-ed25519`. Hasil: 47 binary uji,
  379 uji lulus, 0 gagal, 3 diabaikan. Berkas yang terkait perkara ini:

| Berkas uji | Lulus |
|---|---|
| `admit_reversal.rs` | 7 |
| `admit_determinism.rs` | 6 |
| `admit_determinism_production.rs` | 5 |
| `admit_section9.rs` | 10 |
| `admit_section9_production.rs` | 11 |
| `admit_check_13.rs` | 9 |
| `admit_stages_decide.rs` | 5 |

- `admit_determinism` dan `admit_determinism_production` membandingkan sidik jari korpus dengan nilai
  terkunci (ADR-0033 butir 5, ADR-0037 butir 6). Hijau berarti nilai itu tidak bergeser.

## Batas bukti (jujur)
- Ini bukan red-green yang terbukti oleh riwayat git: perilaku dan ujinya masuk dalam satu commit,
  dan tidak ada commit terpisah yang menunjukkan uji merah lebih dulu. Uji karakterisasi lama yang
  mengharapkan `PendingCausal` secara logika akan gagal terhadap perilaku baru, tetapi hal itu tidak
  dijalankan di sini.
- Pencarian `reversal_of_self` di `crates/`, `scripts/`, dan `docs/` hanya menemukannya di
  `tests/admit_reversal.rs` dan `tests/vector_tahap_d/mod.rs`, serta di generator
  `hitung_vektor_tahap_d.py`. Pencarian itu tidak membuktikan bahwa korpus sidik jari bebas dari
  reversal ke diri sendiri. Yang membuktikan sidik jari tidak bergeser adalah uji sidik jari yang
  hijau pada pengulangan di atas.
- `tests/admit_reversal.rs` berjalan pada profil Foundation. Tahap D dipakai bersama oleh profil
  Production, tetapi tidak ada uji reversal ke diri sendiri yang berjalan pada Production.
- Determinisme dan hasil uji baru terbukti pada satu mesin dan satu build (WSL laptop pengembangan).
  Keseragaman antar mesin menunggu CI (Langkah 7).
- `MALFORMED` bersifat permanen dan memutus rantai perangkat (ADR-0004). Pemulihannya tetap terbuka
  (ADR-0041 Terbuka).
- Komentar di kepala `src/admit_stages_decide.rs` ("assembles existing checks only: no new rule")
  tidak lagi sepenuhnya menggambarkan tahap ini, karena kini memanggil `check_reversal_not_self`.
  Memperbaikinya butuh perubahan `src/` dan tidak dikerjakan di sesi dokumen ini.

## Konsekuensi
- Status ADR-0041 diperbarui: butir 3 diimplementasikan (`9405f84`), rincian di ADR ini.
- Utang dokumentasi di ADR-0042 (butir terakhir Konsekuensi) ditutup oleh ADR ini.
- Butir 1 dan 2 ADR-0041 tetap `TODO(spec)`, menunggu Langkah 5 dan Langkah 6.
- Himpunan event sah menyempit: reversal ke diri sendiri tidak lagi menjadi `PENDING_CAUSAL`. Sidik
  jari tidak bergeser, sehingga tidak ada ADR penguncian ulang (ADR-0033 butir 6).
- SAD v0.4.2 tidak diubah. Teks usulan di bawah dibatch ke v0.4.3.

## Teks usulan revisi SAD (dibatch ke v0.4.3, belum berlaku)
Bagian 5.1, paragraf baru setelah paragraf `body.reversal_of`:

> `body.reversal_of` yang sama dengan `event_id` event itu sendiri adalah REJECT/MALFORMED. Pemeriksaan
> ini berjalan setelah #14 dan sebelum pencarian induk (#13): perangkat REVOKED atau STALE tetap
> QUARANTINE lebih dulu, dan bukti induk dari pemanggil tidak mengubah hasilnya. `event_id` dibaca dari
> amplop, bukan dari `body`. (Asal: 0041, 0044)

Bagian 0.1 pada v0.4.3, butir baru: "Bagian 5.1: `reversal_of` sama dengan `event_id` sendiri adalah
MALFORMED. (Asal: 0041, 0044)".

Bagian 14, baris "Reversal", diganti menjadi (kalimat tentang pending selamanya dihapus):

> | Reversal | Reversal ganda untuk satu induk membalik jurnal dua kali (penegakan di skema; ADR-0041 butir 1
> memutuskan karantina `DUPLICATE_REVERSAL`, belum masuk SAD). Siapa memverifikasi pembalikan arah jurnal
> induk belum jelas. (Asal: 0024, 0041) |

Baris itu berubah lagi bila ADR-0041 butir 1 diratifikasi di batch yang sama.

Tidak dimasukkan ke usulan ini:
- Posisi eksekusi cacat bentuk `reversal_of` (setelah #14). SAD 5.1 belum menyebutnya dan posisi itu
  hanya tertulis di ADR-0031 butir 2. Ini celah yang masih terbuka.
- Baris ADR-0038 sampai ADR-0044 pada tabel 11.1 SAD, yang ikut batch v0.4.3.
