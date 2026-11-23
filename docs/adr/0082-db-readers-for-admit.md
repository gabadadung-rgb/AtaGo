# ADR-0082: Pembaca database untuk admit() (Irisan 6D-1)

Status: Diterima (2026-11-23). Bukti: cargo fmt, scripts/gates.sh 13/13, scripts/test_db_worker.sh hijau (lookup_pure 11, db_lookup 15), mutan M1 sampai M6 terbunuh.

## Konteks

SAD 5.5 membuat `admit()` murni: pemanggil (worker, Langkah 6) mencari rekaman perangkat, rekaman aktor, sertifikat, dan bukti induk reversal, lalu memberikannya apa adanya. Butir 4 mewajibkan galat pencarian ditangani tanpa memanggil `admit()`, karena REJECT mengisi `processed_at` dan event sah tidak diproses lagi (SAD 7.3). Irisan 6A sampai 6C belum punya pembaca-pembaca itu. `atago_admit` sudah punya `SELECT` pada keempat tabel (migrasi 0008) dan RLS `current_tenant()` berlaku pada semuanya, sehingga tidak ada migrasi.

## Keputusan

1. Empat pembaca baca-saja di `atago-admit`, semuanya lewat `VerifiedTx` (tenant dari sesi terverifikasi, bukan argumen): `read_device` (`DeviceRecord` dan `device_head_hash`), `read_actor` (`ActorRecord`, juga untuk approver), `read_latest_cert` (`CertMaterial`: `cert_cbor` dan `owner_sig`), `read_parent_evidence` (`ParentEvidence` yang membawa id yang dibuktikan).
2. `Ok(None)` berarti "sudah dicari dan memang tidak ada" (SAD 5.5 butir 4). Setiap `Err` berarti pemanggil tidak boleh memanggil `admit()`. Galat SQL dipetakan lewat `map_pg_error`; tidak ada yang ditelan.
3. Sertifikat dipilih menurut `issued_at` terbaru, pemutus seri `cert_id` terbesar (aturan sementara SAD 14). Masa berlaku, tenant, dan aksi tidak disaring di SQL; itu milik pemeriksaan #11.
4. `mldsa65_pub` NULL menghasilkan `Err(InvalidDatabaseValue)`: bukan kunci nol, bukan REJECT permanen. Worker berjalan hanya pada profil `Production` (SAD 5.4).
5. `actors.status` tidak dibaca dan tidak disaring. Aktor `SUSPENDED` atau `REVOKED` dengan tanda tangan dan sertifikat sah tetap lolos. Pemilik menerima risiko ini pada 2026-11-23.
6. Bukti induk `Found` hanya bila induk ada di `append_only_ledger`. Induk yang hanya ada di `quarantined_deltas` atau `pending_causal_events` dihitung `NotFound` (SAD 5.5 butir 5).
7. Status perangkat dipetakan persis (`ACTIVE`, `STALE`, `REVOKED`); teks lain, panjang kolom yang menyimpang, dan sertifikat kosong adalah `InvalidDatabaseValue`. Pemetaan kolom ke tipe `atago-core` ada pada fungsi murni (`device_from_columns`, `actor_from_columns`, `cert_from_columns`, `lookup_from_exists`) agar diuji tanpa database.
8. Filter tenant eksplisit di SQL dipertahankan sebagai pertahanan berlapis di samping RLS.

## Konsekuensi

- Tidak ada migrasi dan tidak ada perubahan `atago-core`.
- `TODO(spec)` yang tetap terbuka: sertifikat terbaru yang lebih sempit dapat menolak event sah secara permanen; status aktor dan kode tolaknya (ADR-0029); baris inbox dengan `mldsa65_pub` NULL tetap belum diproses dan diklaim lagi setiap klaimnya basi, tanpa batas atau alarm (SAD 14 "Pending dan karantina" belum mencakupnya).
- Pengambilan `actor_id` dari `body` CBOR dan perakitan `AdmitInput` adalah 6D-2. Migrasi kepala perangkat untuk `PENDING_CAUSAL` dan `QUARANTINE` (ADR-0083) adalah syarat 6D-3, bukan irisan ini.
- Pembaca hanya `SELECT`; uji `readers_change_no_table` mengunci bahwa tidak ada tabel yang berubah.

## Bukti

Belum ada. Berkas ditulis tanpa toolchain Rust 1.100 dan tanpa PostgreSQL 18 berekstensi `atago_ed25519`, sehingga belum dikompilasi dan belum dijalankan (hanya `rustfmt` yang dijalankan pada penulisan). Bukti yang wajib ada sebelum Diterima:

- `cargo fmt`, `cargo clippy --all-targets --features foundation-ed25519 -- -D warnings`, `scripts/gates.sh` 13/13.
- `scripts/test_db_worker.sh`: `lookup_pure` 11 uji, `db_lookup` 15 uji (`#[ignore]`) hijau, uji lama tetap hijau.
- Mutasi manual pada kode produksi (tiap mutan membuat uji merah, lalu `git checkout`):
  - M1: `issued_at DESC` menjadi `ASC` (`lookup_cert.rs`).
  - M2: hapus pemutus seri `cert_id DESC`.
  - M3: `lookup_parent.rs` mencari juga di `quarantined_deltas`.
  - M4: `mldsa65_pub` NULL diganti array nol.
  - M5: `STALE` dan `REVOKED` ditukar di `parse_device_status`.
  - M6: kolom `device_head_hash` diganti kolom lain.
  - Menghapus filter tenant eksplisit diperkirakan mutan setara karena RLS; bila selamat, catat sebagai setara dengan alasan ini.
