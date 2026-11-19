# ADR-0053: Pengerasan uji kontrak jurnal (`journal_contract.rs`) dengan mutasi

## Status
Diterima. Hanya menambah uji pada `crates/atago-core/tests/journal_contract.rs`.
Tidak mengubah `src/`, kontrak byte, sidik jari korpus, maupun Vektor Emas 001
sampai 004. Melanjutkan pola ADR-0048 pada berkas yang berbeda.

## Konteks
ADR-0052 menutup Langkah 3 sebagai kontrak dan menetapkan `journal_contract.rs`
sebagai dokumentasi yang dieksekusi. Sebelum ADR ini, berkas itu berisi 13 uji.
Jumlah uji hijau tidak mengukur apakah uji menolak perubahan perilaku, sehingga
kekuatan uji diukur dengan mutasi (alasan sama dengan ADR-0048).

Lima celah pada 13 uji awal diketahui dari perintah kerja sesi dan dari
perancangan mutan:
- belum ada kasus selisih 1 satuan pada nominal besar (`i64::MAX` vs `i64::MAX - 1`);
- ketidakseimbangan saldo hanya diuji pada satu sisi (debit lebih besar);
- belum ada oracle saldo independen di berkas ini;
- `"acc_a"` tidak membedakan `is_ascii_uppercase` dari `is_ascii_alphanumeric`
  karena `_` sudah menolak keduanya; diperlukan `"abc"`;
- perlindungan `i128` terhadap luapan belum dijalankan lewat `check_journal`,
  hanya lewat oracle.

Satu celah tambahan ditemukan dari mutasi putaran pertama (13 uji): mutan
`08_skip_minrows` (`if rows.len() < JOURNAL_MIN_ENTRIES {` menjadi `if false {`)
SURVIVED. Analisis: `MapList([])` dengan cek minimal baris dihapus menghasilkan
saldo 0 dan lolos `check_journal`. Klaim awal bahwa mutan ini setara **salah**.
Penalaran "setara" di ADR-0048 berlaku untuk mutan `JOURNAL_MIN_ENTRIES 2 -> 1`
(cek tetap aktif dengan ambang 1, sehingga nol baris ditolak `0 < 1`), bukan
untuk penghapusan cek sepenuhnya. Dua mutan berbeda, penalaran berbeda.

Reachability di jalur wire: byte CBOR `0x80` di-decode sebagai `TextList([])`,
bukan `MapList([])`, dan `check_entries` menolak `TextList([])` lewat match arm
`_ => Err(Unbalanced)`. Jadi `MapList([])` hanya bisa muncul lewat pemanggilan
langsung `check_journal(&CborValue)` oleh modul Rust atau kode uji. `admit_check_10.rs`
sudah menutupi kasus ini; `journal_contract.rs` belum, dan itulah sebabnya
mutan itu bertahan terhadap berkas ini saja.

## Keputusan
1. Menambah 6 uji ke `journal_contract.rs`:
   a. `balance_off_by_one_at_large_scale_is_unbalanced_in_both_directions`
      (`i64::MAX` vs `i64::MAX - 1`, dua sisi, plus kontrol seimbang).
   b. `lowercase_account_code_without_underscore_is_unbalanced` (`"abc"`).
   c. `two_max_debits_and_two_max_credits_balance_via_i128` (dijalankan lewat
      `check_journal`, bukan hanya oracle).
   d. `oracle_balance_cross_checks_check_journal_on_curated_cases` (oracle `u128`
      di-cross-check ke `check_journal`).
   e. `single_row_is_unbalanced_regardless_of_amount` (dokumentasi kontrak).
   f. `empty_map_list_entries_are_unbalanced` (menutup celah yang ditemukan
      mutan `08_skip_minrows`).
2. Menambah type alias `CuratedBalanceCase<'a>` agar `clippy::type_complexity`
   tidak menyala pada literal kasus kurasi. Ini perubahan tipe bantu, bukan
   perilaku.
3. Menjalankan 13 mutan pada `journal_check.rs`, hanya terhadap
   `journal_contract.rs`. Skrip memakai backup + verifikasi `sha256` + `trap EXIT`
   dan memulihkan `journal_check.rs` setelah tiap mutan. `FINAL` diff kosong.

## Bukti (mesin)
Baseline sebelum mutasi putaran kedua: `journal_contract` 19 lulus, 0 gagal.
Orig SHA `journal_check.rs`: `f02ca4b2d018d7930a34e8b0c03dee963b7bf5929f7ebe7a37cd051596dcdcca`.

| Mutan | Perubahan | Hasil v1 (13 uji) | Hasil v2 (19 uji) | Uji pembunuh utama |
|---|---|---|---|---|
| 01 | `amount > 0` -> `>= 0` | KILLED | KILLED | `amount_boundaries` |
| 02 | `amount > 0` -> `> 1` | KILLED | KILLED | `amount_boundaries`, oracle kurasi |
| 03 | `<= MAX` -> `< MAX` | KILLED | KILLED | `amount_boundaries`, off-by-one, oracle kurasi |
| 04 | hapus `check_unique_entry_ids` | KILLED | KILLED | `duplicate_entry_id_in_one_event_is_unbalanced` |
| 05 | `== DEBIT` -> `starts_with` | KILLED | KILLED | `invalid_direction_strings_are_unbalanced_in_both_slots` |
| 06 | `== CREDIT` -> `starts_with` | KILLED | KILLED | idem |
| 07 | `is_ascii_uppercase \|\| is_ascii_digit` -> `is_ascii_alphanumeric` | KILLED | KILLED | `account_code_boundaries_match_oracle`, `lowercase_account_code_without_underscore_is_unbalanced` |
| 08 | hapus cek minimal baris (`if false`) | **SURVIVED** | **KILLED** | **`empty_map_list_entries_are_unbalanced`** |
| 08b | `<` -> `<=` pada minimal baris | KILLED | KILLED | `a_canonical_debit_credit_pair_passes` dan lainnya |
| 09 | izinkan `account_code` kosong | KILLED | KILLED | `account_code_boundaries_match_oracle` |
| 10 | `Side::Debit => balance += 0` | KILLED | KILLED | `a_canonical_debit_credit_pair_passes` dan lainnya |
| 11 | `MapList(rows) => Ok(())` | KILLED | KILLED | `amount_boundaries`, off-by-one, oracle kurasi |
| 12 | hapus batas atas `account_code` | KILLED | KILLED | `account_code_boundaries_match_oracle` (`ACCOUNT_CODE_33`) |

Hasil akhir v2: **13 KILLED, 0 SURVIVED**. Uji baru menambah lapis pada mutan 02,
03, 07, dan 11; untuk 07, uji `"abc"` adalah pembeda krusial; untuk 08, uji
`empty_map_list_entries_are_unbalanced` adalah satu-satunya pembunuh.

## Batas bukti (jujur)
- Mutasi hanya sekuat mutan yang dipilih. Mutan yang tidak terpikirkan masih
  bisa lolos.
- Putaran pertama (13 uji) menghasilkan satu mutan selamat. Klaim awal bahwa
  mutan itu setara adalah kesalahan penalaran; koreksinya ditutup dengan uji
  baru, bukan dengan mengubah mutan atau menghapus uji.
- `empty_map_list_entries_are_unbalanced` membangun `MapList([])` lewat
  konstruksi langsung `CborValue`, bukan lewat decoder. Ini sesuai kontrak
  `check_journal(&CborValue)` yang menerima `CborValue` apa pun, tetapi tidak
  membuktikan bahwa jalur wire bisa menghasilkan `MapList([])` (ia tidak bisa,
  menurut `cbor_map_list.rs`).
- Tidak ada mutan yang hanya dibunuh oleh satu uji baru secara eksklusif kecuali
  07 (uji `"abc"`) dan 08 (uji `empty_map_list_entries_are_unbalanced`).
- Mutasi hanya dijalankan pada satu mesin dan satu build. Determinisme antar
  mesin menunggu CI (Langkah 7).
- Uji baru ditulis sebelum mutasi sebagai respons perintah kerja, bukan dari
  merah awal riwayat git. Bukti negatifnya berasal dari mutasi.
- Mutan 08 menghapus cek minimal baris sepenuhnya; mutan 08b mengubah ambang.
  Keduanya terpisah dan keduanya KILLED.

## Konsekuensi
- `journal_contract.rs` naik dari 13 menjadi 19 uji; dokumen kontrak Langkah 3
  kini punya penjaga gigi untuk invarian yang disebut SAD 5.3, termasuk kasus
  `MapList([])` yang tidak tertutup oleh decoder.
- `journal_check.rs` tidak berubah. Sidik jari Foundation `06e89a20...2b92` dan
  Production `e33ea560...0f99` tidak bergeser (diverifikasi sesi ini).
- Jika nanti ADR-0052 dibuka kembali (mis. builder jurnal ditambahkan), mutan
  dan uji di sini tetap berlaku; tidak ada yang perlu dihapus.
- Status #10 dan Langkah 3 tidak berubah; ini pengerasan dokumentasi, bukan
  perubahan kontrak.
