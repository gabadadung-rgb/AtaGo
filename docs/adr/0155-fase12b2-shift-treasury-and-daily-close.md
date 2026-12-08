# ADR-0155 — Fase 12B-2: siklus laci, treasury, modal/prive, dan tutup buku cabang

- **Status:** Diterima (2026-12-08)
- **Terkait:** SAD v0.4.7, `ADR-0120`, `ADR-0154`, kontrak `12B-0 v5` §10.5, errata `E-090` s.d. `E-103`, `SPEC-12B2-001` s.d. `-007`

## Konteks

Fase 12B-2 menambah tujuh `event_type` untuk uang tunai harian cabang: `shift_open`, `shift_close`, `cash_payout`, `treasury_expense`, `treasury_transfer`, `equity_movement`, dan `daily_close`. Kontrak `12B-0 v5` hanya menetapkan bentuk data (§10.5) dan kebijakan tiap tipe. Batas nilai, aturan ID, perilaku proyektor, dan perilaku Jalur B tidak tertulis di kontrak, sehingga perlu dicatat dan diratifikasi agar tidak ada aturan yang berjalan tanpa dasar tertulis.

## Keputusan

1. Tujuh tipe didaftarkan lewat `register_12b2_types` ke registri klien, admisi, dan simulator. Enam tipe berjurnal `Required` dan berwaktu `OfflinePos`; `daily_close` berjurnal `Forbidden` dan berwaktu `StrictLww`. Hanya `shift_open` tanpa step-up (`E-102`).
2. Aturan yang diterapkan kode tetapi tidak tertulis di kontrak diratifikasi pemilik pada 2026-12-08: ID nol ditolak, jumlah uang `1..=MAX_AMOUNT_MINOR` (modal awal 0 ditolak), batas teks, akun treasury terbatas dua kode, kecocokan alasan step-up, aturan selisih kas, dan aturan tanggal serta daftar shift pada tutup buku (`E-090` s.d. `E-097`).
3. Laci kosong saat tutup shift (`counted_cash_minor = 0` dan `variance_minor = 0`) tetap ditolak (Opsi A, `E-096`, `SPEC-12B2-001`).
4. Proyektor menandai `needs_review` dan tidak menolak event untuk anomali urutan (`E-098`, `E-100`), sesuai pola `SPEC-12B1B-006`.
5. `daily_close` yang membawa baris jurnal masuk karantina `UNEXPECTED_JOURNAL_ROWS`, sesuai SAD dan `ADR-0120` (`E-101`). Ekspektasi skenario simulator 25 diperbaiki mengikuti SAD; kode admisi tidak diubah.
6. Jalur B memeriksa lebih awal untuk `daily_close`: payload lolos `parse_daily_close`, `actor_id` terikat ke aktor FIDO2, dan approver wajib ada, sebelum assertion FIDO2 dipakai (`E-099`). Daftar step-up server memuat enam tipe 12B-2 dan lima tipe 12B-1A sesuai kolom step-up kontrak.
7. Migrasi `0037` membuat `cashier_shifts`, `treasury_account_balances`, `treasury_movements`, dan `daily_closes` (`E-103`). Migrasi yang sudah diterapkan tidak diubah.

## Alternatif yang Ditolak

- **Opsi B untuk laci kosong (jurnal opsional pada `shift_close`).** Membutuhkan jenis kebijakan jurnal baru, perubahan SAD, `admit()`, worker, dan migrasi `0038`, yaitu menyentuh invarian jurnal paling keras demi kasus yang jarang. Ditunda sebagai irisan terpisah bila lapangan membutuhkannya.
- **Menghapus pemeriksaan `actor_id` dan approver di handler Jalur B.** Pemeriksaan approver di `admit()` hanya memastikan aktor approver aktif dan sama dengan amplop; tidak ada pemeriksaan yang mengikat `body.actor_id` ke aktor yang lolos FIDO2. Pemeriksaan di handler adalah pengikatan identitas di batas autentikasi, bukan aturan bisnis yang disalin.
- **Mengubah kode agar `daily_close` berjurnal ditolak sebagai `Unbalanced`.** Bertentangan dengan SAD dan `ADR-0120`.
- **Menolak (bukan menandai) event dengan urutan janggal.** Buku besar bersifat append-only; penolakan di proyektor akan memutus kesesuaian dengan ledger. Penandaan `needs_review` memberi jalur tinjauan.

## Konsekuensi

- Kasir yang laci kosongnya tepat bernilai nol tidak bisa menutup shift lewat `shift_close` sampai ada keputusan Opsi B. Penolakannya tertutup (fail-closed): shift tetap terbuka dan `daily_close` menandai `needs_review`.
- Tutup buku harian dapat diulang untuk hari yang sama; yang terbaru menang dengan jejak pemenangnya.
- Lima tipe 12B-1A kini wajib persetujuan kedua di Jalur B, arah yang lebih ketat (fail-closed).

## Bukti

- Commit: `6a17221` (F1-F2: kontrak inti, migrasi 0037, proyektor), `cda713b` (F3: registri, jalur server, skenario simulator 25), `d5937ce` (tes kasus tepi).
- `scripts/gates.sh`: 13/13 lulus dengan seluruh kode dan berkas tes 12B-2.
- `scripts/test_db_projector.sh`, `scripts/test_db_roles.sh`, dan `scripts/test_db_lane_b.sh` lulus.
- `crates/atago-core/tests/fase12b2_shift_treasury_contracts.rs` (5 tes) dan `fase12b2_edge_cases.rs` (7 tes) lulus.
- Skenario simulator 25 (`scenarios_12b2.rs`) lulus dalam `sad_section9_all_scenarios_pass`.

## Batas Bukti

- Tabel 12B-2 belum disegel checkpoint epoch (`SPEC-12B2-005`).
- Anomali urutan proyektor hanya terjamin lewat kode; uji database hanya satu tes ujung ke ujung (`SPEC-12B2-006`).
- `daily_close` tidak menyaring `location_id` shift dan tidak mendeteksi shift yang tidak dicantumkan; penguncian penjualan setelah tutup buku belum ada (`SPEC-12B2-002`, `-003`).
- `expected_cash_minor` adalah klaim klien dan tidak dicocokkan dengan buku besar (`SPEC-12B2-004`).
- `total_net_sales_minor = 0` diterima dan belum diputuskan (`SPEC-12B2-007`).
- Tes jumlah nol memakai jurnal bernilai nol, sehingga belum memisahkan penolakan aturan jumlah dari penolakan aturan jurnal.
- Utang terbuka: `project_daily_close` melebihi sekitar 40 baris per fungsi (CLAUDE.md Bagian 2).
- Uji perangkat keras nyata dan uji beban belum dilakukan.
