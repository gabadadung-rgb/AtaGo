# ADR-0076: Kerangka crate atago-admit (irisan 6B-1)

Status: Diterima (2026-11-22). Irisan 6B-1 lulus `scripts/gates.sh` 12/12 sebelum di-commit.

## Konteks

Langkah 6 (SAD 7.2 sampai 7.4) membutuhkan worker yang mengklaim baris `sync_inbox`, memanggil `admit()`, menerapkan hasilnya lewat `apply_admitted()`, dan mengulang saat rantai bentrok. Irisan 6B-1 hanya memuat bagian murni: konstanta, port, dan klasifikasi `unique_violation`. Tidak ada SQL, jaringan, atau jam.

## Keputusan

1. Crate baru `crates/atago-admit` dengan atribut keselamatan CLAUDE.md bagian 3. Tanpa dependensi sama sekali di irisan ini.
2. Tipe galat `WorkerError` bersifat lokal di crate ini, bukan varian baru `DomainError`. Menambah varian ke `DomainError` memaksa perubahan `match` eksplisit di `atago-core` (ADR-0012), padahal irisan ini tidak membutuhkannya.
3. Dependensi `atago-core` ditunda ke irisan 6C, saat benar-benar dipakai. Gerbang clippy `-D warnings` menolak dependensi yang tidak terpakai.
4. Konstanta: `CLAIM_BATCH_LIMIT = 32`, `CLAIM_STALE_SECS = 120` (SAD 7.2), `MAX_CHAIN_RETRIES = 8`, `POLL_INTERVAL_MS = 1000`. Dua yang terakhir adalah asumsi, bukan fakta SAD:
   - `MAX_CHAIN_RETRIES`: SAD tidak menjelaskan apakah "maks. 8 kali" menghitung percobaan pertama. Kode membacanya sebagai 8 percobaan ulang setelah percobaan pertama. Ditandai `TODO(spec)`.
   - `POLL_INTERVAL_MS`: SAD tidak memberi angka. Nilai awal, disetel ulang saat ada beban nyata. Ditandai `TODO(spec)`.
5. `classify_unique_violation` mencocokkan nama constraint secara persis. Nama tidak dikenal, kosong, atau berbeda huruf besar-kecil menjadi `Other`. Hanya `ChainFork` yang boleh retry (`retry_allowed`). Ini fail-closed.
6. Port `SealSigner` dan `TrustedOwnerKeys` memisahkan "tidak ada kunci" (`Ok(None)`) dari "pencarian gagal" (`Err`). Setelah `Err`, worker tidak boleh memanggil `admit()` (SAD 5.5 butir 4).
7. `atago-admit` didaftarkan di `LOCAL_UNLICENSED` pada `scripts/check_deny.sh` (satu nama ditambahkan, mengikuti pola tiga crate vault). Logika gerbang tidak berubah.
8. Penomoran: ADR-0077 dialokasikan untuk dependensi klien postgres (6B-2), ADR-0078 untuk aturan K1 (pemrosesan ulang event pending).

## Konsekuensi

- Pemetaan nama constraint dijaga uji yang membaca `db/migrations/0004_ledger_and_chain_heads.sql`, sehingga mengganti nama di SQL akan memutus uji.
- Nama `append_only_ledger_pkey` adalah nama baku PostgreSQL, belum dibuktikan. Tingkat B sampai uji `pg_constraint` di 6B-2.
- Hak kolom cukup untuk `FOR UPDATE SKIP LOCKED` masih tingkat B sampai uji DB 6B-2.

## Bukti

- 14 uji lulus (3 constants, 4 ports, 7 unique_violation). Pemeriksaan batas `POLL_INTERVAL_MS` dilakukan saat kompilasi.
- 10 mutan buatan tangan pada `unique.rs` dan `constants.rs`: 10 terbunuh.
- `error.rs`, `signer.rs`, `owner_keys.rs` tidak punya logika untuk dimutasi. Port diuji dengan tiruan uji, bukan implementasi nyata.

## Temuan terpisah (bukan bagian keputusan ini)

- ROADMAP menyebut `uq_quarantined_deltas_duplicate_reversal`, tetapi indeks itu tidak ada di `db/migrations`. Teks ROADMAP perlu dikoreksi.
- Sesi WORKER kedaluwarsa tidak menimbulkan galat: `current_tenant()` menjadi NULL dan RLS menyembunyikan semua baris. Worker 6B-2 harus memeriksa `current_tenant()` dan menganggap ketidakcocokan sebagai galat.
- `mldsa65_pub` boleh NULL di tabel, tetapi `DeviceRecord` mewajibkan 1952 byte. Pemetaan untuk profil Production belum didefinisikan SAD: `TODO(spec)` untuk 6D.
- Kunci JSON `p_entries` (`side`, `amount_minor`, `entry_id` teks UUID, `account_code`) berbeda dari payload CBOR (`direction`). Dikerjakan di 6C.
- `scripts/test_check_deny.sh` tidak dijalankan oleh `gates.sh`, dan kebijakan terkunci di dalamnya basis sejak commit `807f348` (lisensi `Zlib`, `blessing`, `WTFPL` dan `bans.skip` belum tercermin). Perlu ADR sendiri.
