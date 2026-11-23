# ADR-0084: Perakitan AdmitInput dan pemetaan Decision (Irisan 6D-2)

Status: Diterima (2026-11-23). Bukti ada di bagian Bukti. Nomor 0083 tetap dicadangkan untuk migrasi kepala perangkat (syarat 6D-3).

## Konteks

Irisan 6D-1 (ADR-0082) menyediakan pembaca baca-saja. Yang belum ada: (a) memutuskan pembaca mana yang dipanggil untuk satu baris inbox, (b) menyusun `AdmitInput` dari baris dan hasil bacaan, (c) menerjemahkan `Decision` menjadi sesuatu yang boleh dikerjakan worker. SAD 5.5 mewajibkan `admit()` tetap murni dan galat pencarian menghentikan perakitan sebelum `admit()` dipanggil. SAD 7.3 butir 2: REJECT tidak disegel dan tidak menulis ledger. SAD 7.4: `PENDING_CAUSAL` dan `QUARANTINE`. Tidak ada aturan baru; semua pembacaan payload memakai fungsi `atago-core`.

## Keputusan

1. `admit_material.rs` (`payload_hints`, `AdmitMaterial`, `gather_material`): satu-satunya tempat yang menyentuh database di irisan ini, hanya lewat pembaca 6D-1 dan port `TrustedOwnerKeys`. `tenant_id` diambil dari `VerifiedTx`, bukan dari baris inbox atau payload.
2. `admit_input.rs` (`AdmitContext`, `build_admit_input`): murni. Profil selalu `Production`. `prev_hash` baris menjadi `device_prev_hash`. Perangkat tidak ada memakai kepala nol karena #7 menolak lebih dulu dan nilainya tidak pernah dibaca. Registri tipe dan jam diberikan pemanggil.
3. `apply_plan.rs` (`ApplyPlan`, `Disposition`, `plan_disposition`): murni. `Decision::Reject(code)` menjadi `Disposition::Reject(code)`, tanpa `AdmittedEvent`. Selain itu menjadi `ApplyPlan` dengan `new_device_head = next_device_head(device_preimage(...))`, `reversal_of`, `quarantine_reason`, dan `rows` (hanya `AdmitLedger`, lewat `extract_journal_rows`).
4. Pencarian: aktor dicari dari `actor_id` payload (`decode_payload`); sertifikat aktor dicari hanya bila rekaman aktor ada (tanpa rekaman, #6 gagal sebelum #11); approver dicari dari `approver_actor_id` amplop dan menjadi `Some` hanya bila rekaman dan sertifikatnya ada; induk reversal dicari hanya bila `extract_reversal_parent` berhasil. `parent: None` berarti tidak dicari.
5. Keputusan D1 sampai D6 yang disetujui pemilik pada 2026-11-23:
   - D1: kunci owner `Ok(None)` menjadi `Err(OwnerKeyUnavailable)`; `admit()` tidak dipanggil; kunci nol dilarang.
   - D2: `DUPLICATE_REVERSAL` tidak masuk irisan ini (6E, ADR sendiri). Alasan karantina hanya `RevokedOrStaleDevice`.
   - D3: payload tidak terbaca membuat `payload_hints` mengembalikan `None`, pencarian aktor dan induk dilewati, `admit()` tetap dipanggil dan menolak MALFORMED di #2.
   - D4: registri tipe dan jam masuk lewat `AdmitContext`; sumber produksi registri `TODO(spec)`.
   - D5: `ADMIT_LEDGER` tanpa `body.entries` meneruskan `rows` kosong; database menolaknya dan penanganannya milik 6D-3.
   - D6: varian baru `WorkerError::AdmissionInconsistent` untuk keadaan yang seharusnya mustahil. Event tidak boleh ditandai selesai.
6. Penajaman D6 yang ditemukan saat menulis uji (perlu dikonfirmasi pemilik): `reversal_of` yang tidak terbaca dianggap tidak konsisten untuk `AdmitLedger` dan `PendingCausal` (#13 sudah berjalan), tetapi untuk `Quarantine` menjadi `None` tanpa galat, karena #14 memutus sebelum #13 (ADR-0027) sehingga payload semacam itu sah sampai ke sini. `PendingCausal` tanpa induk juga tidak konsisten karena `apply_admitted()` menolaknya.

## Konsekuensi

- Tidak ada migrasi dan tidak ada perubahan `atago-core`. Satu varian galat baru di `atago-admit`.
- `TODO(spec)` baru: baris inbox untuk tenant tanpa kunci owner tetap belum diproses dan diklaim ulang tanpa batas atau alarm (sama seperti `mldsa65_pub` NULL, ADR-0082).
- Batas bukti: jalur sukses utuh dari baris inbox sampai `Decision::AdmitLedger` lewat `admit()` profil `Production` belum terbukti. Check #5 butuh tanda tangan ML-DSA-65 sah, dan `atago-admit` tidak punya penanda tangan ML-DSA serta tidak boleh memakai `Foundation`. Pemetaan `Decision` ke `ApplyPlan` diuji dengan `Decision` yang diberikan langsung. Jalur utuh dibuktikan di 6D-3 atau Langkah 7 dengan satu fixture Production terekam yang dipilih bersama (keputusan terpisah).
- Pekerjaan berikutnya (6D-3): loop klaim dan tandai, penanganan hasil `AdmissionInconsistent`, ADR-0083 (migrasi kepala perangkat). ADR-0078 (aturan K1) wajib dibereskan sebelum 6E.

## Bukti

Dijalankan oleh pemilik di WSL pada 2026-11-23 (PostgreSQL 18.6 sementara untuk uji database):

- `cargo clippy --all-targets --features foundation-ed25519 -- -D warnings` bersih. `scripts/gates.sh` 13/13 LULUS (`OK gates`).
- `cargo test -p atago-admit`: `admit_input_pure` 19 lulus, `apply_plan_pure` 15 lulus, `errors` 3 lulus, uji lama tetap hijau.
- `scripts/test_db_worker.sh`: `db_material` 13/13 lulus, `db_lookup` 15/15 dan uji lama tetap hijau; ditutup `WORKER DATABASE TEST PASSED`.
- `scripts/mut6d2.sh`: M1 sampai M10 semuanya TERBUNUH; `git status` sesudah mutasi sama seperti sebelumnya. M1 dan M3 berbeda dari rencana awal (lihat catatan pemilik di sesi): `build_admit_input` hanya punya satu `device_prev_hash` dan tidak mengenal kepala tenant, sehingga M1 mengambil kolom lain untuk `device_prev_hash` dan M3 membuat kepala perangkat selalu nol. M8 sampai M10 ditambahkan untuk cabang `apply_plan`.
- Satu cacat fixture ditemukan dan diperbaiki pada putaran pertama: kode akun uji `1-1000` dan `4-1000` ditolak #10 (hanya `A-Z`, `0-9`, `_`), sehingga empat uji `AdmitLedger` gagal. Kode produksi tidak berubah; fixture memakai `ACC_A` dan `ACC_B`.

Batas bukti yang tetap berlaku: jalur sukses utuh dari baris inbox sampai `Decision::AdmitLedger` lewat `admit()` profil `Production` belum terbukti (lihat Konsekuensi). Mutasi dijalankan manual, bukan alat mutasi otomatis.
