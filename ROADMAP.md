# Roadmap AtaGO (mengikuti SAD v0.4.1 Bagian 12)

Aturan: status hanya diubah menjadi **Selesai** setelah bukti kompilasi dan pengujian lulus 100% (CLAUDE.md Bagian 6). Satu langkah satu sesi.

| Langkah | Isi | Status |
|---|---|---|
| 1 | Vektor emas Bagian 4 (preimage, hash rantai, tanda tangan) | **Selesai** (fmt, clippy, test hijau) |
| 2 | `admit()` Bagian 5 dan uji Bagian 9 | **Berjalan**: pemeriksaan #1, #2, #3, #4, #6, #7, #8, #9, #10, #11, #12, #13, #14 selesai (fmt, clippy, test hijau). #5 selesai (5a sampai 5c-2; ADR-0034 sampai ADR-0037; fmt, clippy, test hijau). #15 (`ADMIT_LEDGER` dari perakitan) selesai di irisan D1. Perakitan `admit()` bertahap (ADR-0026): irisan A (#1 sampai #3, `check_shape`) selesai (fmt, clippy, test hijau). Irisan B (#7, #4, #6, #8, `check_device_stage`, ADR-0028) selesai (fmt, clippy, test hijau). Irisan C (#9 sampai #12, `check_authorize_stage`, ADR-0030) selesai (fmt, clippy, test hijau). Irisan D1 (`check_decide_stage` #14 lalu #13 lalu #15, `admit()` publik, ADR-0031, gerbang fitur `foundation-ed25519`) selesai (fmt, clippy, test hijau dengan fitur). Irisan D2 selesai (fmt, clippy, test hijau dengan fitur): tabel dua cacat (75 pasangan, `tests/admit_first_failure_wins.rs`), skenario Bagian 9 nomor 1 sampai 9 serta separuh "ditolak" nomor 17 (`tests/admit_section9.rs`, ADR-0032), dan uji ketahanan (`tests/admit_robustness.rs`, 11 uji) serta determinisme dengan sidik jari keputusan (`tests/admit_determinism.rs`, 6 uji, ADR-0033). Skenario Bagian 9 lain diserahkan ke Langkah 4 sampai 7 (lihat bagian di bawah). `admit()` belum siap produksi: audit independen `ml-dsa`, `cargo-deny`, `cargo-fuzz`, penolakan kunci degenerate saat enrollment (SAD 8.1), dan perluasan gerbang build ke seluruh workspace masih terbuka |
| 3 | Mesin jurnal tanpa bagan akun | Belum mulai |
| 4 | Vault, kunci aktor, idle lock (tanpa HTTP) | Belum mulai |
| 5 | Migrasi skema Bagian 7, uji role, uji harga pokok | Belum mulai |
| 6 | Worker, KMS (atau kunci uji), retry, pending | Belum mulai |
| 7 | `atago-sim` hijau | Belum mulai |

## Pertanyaan spesifikasi yang masih terbuka
- K14: diputuskan ADR-0004 (prefix `ATAGO_DEVICE_HEAD_V1:`), dikunci Vektor Emas 002. Sudah masuk SAD v0.4.1 Bagian 4.6.
- K8: diresmikan ADR-0004. Sudah masuk SAD v0.4.1 Bagian 4.2.
- `occurred_at` negatif: diputuskan ADR-0008 (tertangani pemeriksaan #9 `CLOCK_DRIFT`, tanpa aturan baru). `TODO(spec)` di `preimage.rs` dihapus saat Langkah 2.
- Mode verifikasi Ed25519: **selesai**. ADR-0008 (`verify_strict`) sudah diimplementasikan di `signature.rs`, `TODO(spec)` dihapus, uji kunci lemah ditambahkan, Vektor Emas 001 dan 002 tetap hijau.
- Skema v0.3.2 (Bagian 7.5) belum tersedia sebagai teks. Dibutuhkan untuk Langkah 5.
- ADR-0005 (enum `Decision`, string segel): diimplementasikan di `decision.rs`. ADR-0006 (sertifikat kapabilitas) dan ADR-0007 (approver): diputuskan dan sudah masuk SAD v0.4.1 (Bagian 4.7, 4.8, 5), belum diimplementasikan.
- ADR-0006 butuh perluasan encoder CBOR untuk daftar teks dan Vektor Emas sertifikat sebelum dipakai `admit()`. Urutan elemen `actions`, nama aksi, dan pencabutan sertifikat masih `TODO(spec)`.
- ADR-0007: Vektor Emas 004 (event step-up) dikunci dan dipakai #12. Selesai (ADR-0023).
- Pemulihan perangkat setelah satu event di-REJECT dan arti "sudah diterima": `TODO(spec)` (ADR-0004).
- Urutan #4 versus #7: **ditutup** ADR-0027 (rekaman perangkat dicari lebih dulu, `UNKNOWN_DEVICE` sebelum #4). SAD bagian 5 perlu catatan, dibatch dengan revisi berikutnya.

## Terbuka dari #9 (ADR-0018)
- Pembungkus tipe untuk mikrodetik: **tidak dipakai**. `occurred_at` dibaca dari `Shaped`, `clock_now_micros` medan bernama di `AuthorizeInput` (ADR-0030 butir 5).
- Perakitan `admit()` dan Langkah 6: uji Bagian 9 "Jam dimajukan 16 menit: ditolak, kepala tidak bergerak".

## Terbuka dari #10 (ADR-0019, ADR-0020)
- `entry_id` ganda dalam satu event lolos `admit()`. Putuskan sebelum Langkah 5 dan 6 (unik di `ledger_entries`? perilaku worker untuk galat unik selain tabrakan rantai?).
- Batas jumlah baris `entries` dan ukuran payload belum ditentukan SAD.
- Revisi SAD yang menunggu: bagian 5.3 (kunci `direction`, `entry_id` 16 byte, baris tertutup empat kunci) dan Bagian 14.
- Perakitan `admit()`: uji bahwa `check_journal` hanya dipanggil setelah #2 lolos.

## Terbuka dari #12 (ADR-0022, ADR-0023)
- Tipe non-step-up yang membawa field approver: sementara diabaikan (`TODO(spec)`). Field approver tidak ditandatangani perangkat, jadi menolaknya membuka celah DoS.
- Kunci publik approver sama dengan kunci aktor tidak dilarang SAD (Vektor Emas 004 A6). Uji hanya mencatat perilakunya.
- Tabrakan nama aksi `approve` dengan nama tipe event (ADR-0022): perlu revisi SAD. Nama aksi dan nama tipe berisiko hanyalah fixture.
- Perakitan `admit()`: uji bahwa `check_step_up` hanya dipanggil setelah #11 lolos, dan bahwa `approver_actor_id` dibaca dari amplop, bukan dari `body`.

## Terbuka dari #13 (ADR-0024)
- Reversal ganda untuk satu induk membalik jurnal dua kali. Risiko uang; penegakannya di skema. Putuskan sebelum Langkah 5 (`TODO(spec)`).
- Arti "induk sudah masuk" (`ParentLookup::Found`): apakah induk berstatus QUARANTINE dihitung? SAD 5.1 belum menjawab. Kode #13 tidak terpengaruh, tetapi pemanggil (worker, Langkah 6) membutuhkannya.
- `reversal_of` sama dengan `event_id` sendiri akan pending selamanya. #13 tidak menolaknya karena tidak tahu `event_id` (uji karakterisasi, `TODO(spec)`).
- Ulangan `admit()` pada event pending (SAD 7.4) bisa menolak event sah lewat #9 (jam lewat 15 menit) atau #8 (kepala perangkat).
- Batas jumlah event pending per tenant belum ditentukan.
- Pembalikan arah jurnal induk (SAD 5.1): `admit()` tidak punya entri induk sebagai masukan, jadi belum jelas siapa yang memverifikasi.
- Revisi SAD yang menunggu: 5.1 (tipe dan nama kunci `reversal_of`, bstr 16 byte) dan Bagian 14. Dibatch dengan revisi berikutnya.
- Perakitan `admit()`: uji bahwa `extract_reversal_parent` hanya dipanggil setelah #2 lolos, dan bahwa `ParentMissing` dipetakan ke `Decision::PendingCausal`.
- Vektor Emas bernomor untuk event ber-`reversal_of` ditunda sampai perakitan `admit()` (ADR-0024 butir 8).

## Terbuka dari #14 (ADR-0025)
- Urutan #13 dan #14: **ditutup** ADR-0027 (#14 berjalan sebelum #13, perangkat REVOKED atau STALE langsung QUARANTINE). SAD bagian 5 perlu penukaran baris 13 dan 14, dibatch dengan revisi berikutnya.
- Status yang dipakai adalah status saat ini, bukan status pada `occurred_at`. Event sah yang dibuat sebelum pencabutan tetapi disinkronkan sesudahnya ikut dikarantina (`TODO(spec)`).
- Perangkat STALE yang menyinkronkan event lama: batas "horizon" belum ada (SAD bagian 11, ADR 002).
- Nasib event yang sudah dikarantina bila perangkat kembali ACTIVE lewat heartbeat (SAD 8.1) belum ditulis.
- Perakitan `admit()`: uji bahwa REVOKED dengan kripto rusak menjadi REJECT, bukan QUARANTINE (SAD 9), dan bahwa `Quarantine` dipetakan ke `Decision::Quarantine`.
- Revisi SAD yang menunggu: bagian 5 baris 14 dan bagian 8.1, dibatch dengan revisi berikutnya.

## Terbuka dari perakitan (ADR-0026)
- Dua keputusan urutan sudah diputuskan (ADR-0027). Irisan B memakai urutan #7, #4, #6, #8. Irisan D memakai #14 sebelum #13.
- Syarat irisan D: tabel "kegagalan pertama menang" (dua cacat sekaligus untuk tiap pasangan bertetangga), uji bahwa `check_journal` dan `extract_reversal_parent` hanya dipanggil setelah #2 lolos, uji bahwa `approver_actor_id` dibaca dari amplop, dan 17 skenario Bagian 9.
- Tidak ada fungsi publik `admit()` sampai irisan D. Tahap berikutnya menerima nilai bukti tahap sebelumnya (`Shaped`).
- Profil `production` yang wajib menolak tanda tangan ML-DSA-65 bernilai nol dan profil uji `foundation-ed25519` belum diimplementasikan (bersama #5, `TODO(spec)`).

## Terbuka dari irisan B (ADR-0028)
- `occurred_at` dibawa `Shaped` dan rekaman aktor mengikat kunci ke `actor_id`: **selesai** (ADR-0029; fmt, clippy, test hijau).
- Kode tolak khusus aktor tak dikenal dan status aktor: `TODO(spec)` (sementara `BAD_ACTOR_SIG`, ADR-0029).
- #5 (ML-DSA-65) tetap ditunda.
- Urutan #7, #4, #6, #8 baru terbukti per tahap. Urutan keseluruhan terbukti di irisan D.

## Terbuka dari irisan C (ADR-0030)
- Kontrak untuk Langkah 6 (`TODO(spec)`): `None` pada `actor_cert`, rekaman aktor, atau material approver berarti "sudah dicari dan memang tidak ada". Galat pencarian database wajib ditangani pemanggil tanpa memanggil `admit()`, karena `REJECT` mengisi `processed_at` dan event sah tidak diproses lagi (SAD 7.3).
- Terbukti di irisan C: #9 sebelum #10 sebelum #11 sebelum #12, `check_journal` hanya setelah #2 lolos, dan `approver_actor_id` dibaca dari amplop. Urutan keseluruhan #1 sampai #14 tetap baru terbukti di irisan D.
- Urutan #11 sebelum #12 dijamin oleh urutan dalam satu fungsi dan uji, bukan oleh tipe.
- Fixture jurnal bertanda tangan: `hitung_vektor_tahap_c.py` menulis `tests/vector_tahap_c/mod.rs`.

## Terbuka dari irisan D1 (ADR-0031)
- Perintah gerbang mesin kini memakai `--features foundation-ed25519` (clippy dan test). Tanpa fitur, `cargo test` sengaja gagal dikompilasi (`foundation_profile_guard.rs`).
- Kontrak untuk Langkah 6 (`TODO(spec)`): `ParentLookup::Found` berarti induk sudah APPLIED di ledger, bukan sekadar ada atau dikarantina. `admit()` mempercayai bukti dan tidak dapat memaksakannya.
- Syarat Langkah 6: batas jumlah dan alarm untuk event `PENDING_CAUSAL` yang menggantung. Bukti induk yang keliru dihitung `NotFound`, jadi event bisa tertahan tanpa batas.
- Terbukti di D1: #14 sebelum #13 (karantina menang atas induk hilang dan atas `reversal_of` cacat), `PENDING_CAUSAL` lalu `ADMIT_LEDGER` setelah bukti `Found`, bukti untuk id lain tidak membuka event, dan tanda tangan rusak dari perangkat REVOKED menjadi REJECT. Uji reversal diperiksa dengan mutasi satu baris (empat uji gagal, lalu kembali hijau).
- Belum di D1 (milik D2): tabel "kegagalan pertama menang" untuk pasangan bertetangga, uji `price_change` dengan `role = Owner` (skenario 3), `void` dengan `approver_actor_id` di `body` (skenario 4), uji ketahanan (prefiks dan byte acak seed tetap), uji determinisme. Semuanya sudah ditutup di irisan D2 (ADR-0032, ADR-0033).
- Fuzzing sungguhan (`cargo-fuzz` atau `proptest`) dicatat sebagai syarat sebelum produksi. Tidak dikerjakan sekarang karena dependensi baru dan laptop 4 GB.
- 17 skenario Bagian 9: 1 sampai 9 dan separuh 17 milik `admit()`. Sisanya (10 sampai 16 dan separuh 17) ditunda ke Langkah 4 sampai 6.
- Fixture irisan D: `hitung_vektor_tahap_d.py` menulis `tests/vector_tahap_d/mod.rs`.

## Kewajiban skenario Bagian 9 per langkah (ADR-0032)
Sebuah langkah tidak boleh ditandai Selesai selama skenario yang diserahkan kepadanya belum hijau.
- Langkah 2 (admit): skenario 1 sampai 9 dan separuh "ditolak" nomor 17. Hijau.
- Langkah 4 (vault): skenario 15, idle 5 menit membuat `record` gagal sampai buka kunci.
- Langkah 5 (skema, role): skenario 12 (insert mentah ke ledger ditolak), 13 (segel salah, nol baris), 14 (sesi kasir tidak membaca harga pokok), dan sisi skema dari skenario 10 (dua genesis, dua anak untuk satu induk).
- Langkah 6 (worker): skenario 10 (retry tidak membuat fork), 11 (`ALREADY_APPLIED`), 16 (dua worker, satu rantai), dan separuh "kepala tidak bergerak" nomor 17.
- Langkah 7 (`atago-sim`): skenario 16 dalam simulasi deterministik, dan seluruh 17 skenario dijalankan ulang.
- Skenario 3 sebelumnya belum punya uji (fixture `price_change_owner_role` tidak dipakai). Sudah ditutup di `tests/admit_section9.rs`.

## Terbuka dari irisan D2 (ADR-0032)
- Uji ketahanan dan determinisme `admit()`: **selesai** (ADR-0033; fmt, clippy, test hijau). Sidik jari keputusan korpus tetap (170 keputusan skenario ditambah 1.500 acak) dikunci di `tests/admit_determinism.rs`. Perubahan perilaku `admit()` yang disengaja mengubah sidik jari dan hanya boleh dikunci ulang lewat ADR baru.
- Determinisme baru terbukti di satu mesin dan satu build (WSL laptop pengembangan). Keseragaman antar mesin dan build menunggu CI (Langkah 7).
- Batas ukuran payload dan jumlah baris `entries` belum ditentukan SAD (`TODO(spec)`). Uji ketahanan hanya membuktikan tidak panik dan tidak kehabisan memori.
- Belum dikerjakan: `proptest` sebagai `dev-dependency` (butuh ADR sendiri dan uji kompilasi di laptop 4 GB), dan `cargo-fuzz` (syarat sebelum produksi, butuh Rust nightly dan mesin yang lebih kuat).
- Revisi SAD yang menunggu: Bagian 9 mendapat kolom "dibuktikan pada langkah". Dibatch dengan revisi berikutnya.
- Pemeriksaan #5 (ML-DSA-65) dan profil `production` masih `TODO(spec)`. Skenario Bagian 9 belum menguji profil `production`.
- #5: 5b-1 dan 5b-2 selesai (fungsi `verify_mldsa65`, penjaga kunci degenerate, pemalsuan `t1 = 0`, Wycheproof dengan empat penyimpangan sadar terkunci per tcId; ADR-0034, ADR-0035; fmt, clippy, test hijau). 5c belum: `admit()` belum memanggil #5, jadi #5 belum Selesai.
- #5 5c-1 (ADR-0036): `admit()` memanggil #5 lewat `AdmitProfile`, `DeviceRecord.mldsa65_pub`, uji profil Production, skrip `scripts/check_no_foundation.sh`. Belum Selesai: sidik jari korpus Production dan skenario Bagian 9 pada Production menunggu 5c-2.
- #5 5c-2 (ADR-0037): skenario Bagian 9 nomor 1 sampai 9 dan separuh nomor 17 hijau pada `Production`, sidik jari korpus Production `e33ea560...0f99` dikunci (532 keputusan), mutasi `src/` terdeteksi. Sidik jari Foundation tidak berubah. Langkah 2 belum Selesai: `admit()` belum siap produksi (lihat baris Langkah 2).
