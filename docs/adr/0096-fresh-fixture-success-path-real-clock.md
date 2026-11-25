# ADR-0096: Jalur sukses dengan jam asli dan fixture segar (Irisan 6F-6)

**Status:** Diterima (2026-11-25) setelah verifikasi pemilik di WSL.
**Konteks:** Irisan 6F-6, SAD v0.4.4 Bagian 4.7, 5 #9, 5.5, 7.3.
**Terkait:** ADR-0085 (D1), ADR-0088, ADR-0093, ADR-0094, ADR-0095.

## Konteks
ADR-0095 mencatat dua batas bukti yang belum tertutup: (1) jalur sukses dengan `SystemClock`
tidak terbukti karena fixture Production bertanggal 2026-11-01, dan (2) uji `real_clock_*`
bergantung pada tanggal mesin (jam harus setelah 2026-11-01T00:15Z). Alternatif "re-sign
sertifikat fixture dengan owner fixture" tidak bisa ditempuh karena `production_fixture`
hanya memuat `OWNER_PUB_HEX` tanpa `OWNER_SEED`. Alternatif "tambahkan cert dengan owner
baru di tenant fixture" akan mengganggu uji lain karena `FixedOwnerKeys` global di
`db_process.rs` selalu mengembalikan `OWNER_PUB_HEX` fixture.

Juga, sertifikat fixture (`NOT_BEFORE_US = 1_790_812_800_000_000` = 2026-10-01,
`NOT_AFTER_US = 1_796_083_200_000_000` = 2026-12-01) akan kedaluwarsa tanggal 2026-12-01;
tanpa irisan ini seluruh jalur sukses berbasis fixture akan mati pada tanggal tersebut.

## Keputusan
1. Cakupan hanya uji. Tanpa perubahan `src/`, migrasi, vektor emas, sidik jari korpus, atau
   `Cargo.toml`. Satu uji baru: `fresh_fixture_success_path_with_real_clock`.
2. **Fixture segar sepenuhnya** (tenant 0x90, device, actor, owner, cert, session baru)
   dengan seed uji statis berlabel NOT-SECRET. Owner key baru ditanam di dalam uji;
   `FixedOwnerKeys` diarahkan ke `owner_pub` fixture segar sehingga tidak bergantung pada
   `OWNER_PUB_HEX`.
3. **Waktu:** `occurred_at_us` = `micros_now()` sebelum pass. Sertifikat segar diberi
   `not_before = occurred_at - 1 jam` dan `not_after = occurred_at + 1 jam` sehingga lolos
   pemeriksaan #11 (`not_before <= occurred_at <= not_after`) dan #9 (drift = ±0 µs, jauh di
   bawah 15 menit).
4. **Penandatanganan:** Ed25519 perangkat dan aktor dengan seed uji statis; ML-DSA-65 lewat
   `SoftwareMldsa65DeviceSigner` + `FixedEntropy` (pola ADR-0093/0094); tanda tangan cert
   lewat `ATAGO_CAP_CERT_V1:` || CBOR cert.
5. **Pembersihan tenant fixture:** helper baru `truncate_shared_state` yang TRUNCATE semua
   tabel sementara **termasuk** `atago.capability_certs` (bypass trigger append-only) dan
   mereset `device_head_hash` semua perangkat. Hanya uji 6F-6 yang memakai helper ini;
   `reset_fixture_tenant` lama tidak diubah sehingga uji lain tidak terkena dampak.
6. **Asersi wajib:**
   - `claimed == 1`, `events.len() == 1`, `Completion::Applied` + `MarkOutcome::Marked`,
     tanpa `Stuck`, tanpa panggilan `RejectLog`.
   - `processed_at` terisi.
   - `append_only_ledger` tepat 1 baris.
   - `device_head_hash` sama dengan `next_device_head(occurred_at)` dan berbeda dari genesis.
   - `occurred_at_us <= clock_after` dan `occurred_at_us + 15 menit >= clock_before`.
   - `processed_at` berada dalam `[clock_before, clock_after]`.

## Konsekuensi
- Jalur sukses `SystemClock` lewat `process_batch` terbukti ujung-ke-ujung untuk profile
  `Production` (ML-DSA-65 nyata).
- Uji ini **melepas** ketergantungan pada fixture 2026-11-01 untuk jalur sukses. Uji
  `real_clock_*` ADR-0095 tetap memakai fixture lama dan tetap bergantung pada tanggal mesin
  (batas itu tidak ditutup, karena jalur tolak memerlukan fixture yang sudah basi).
- Tidak ada perubahan kontrak byte, skema, atau perilaku `admit()`.
- Skrip baru: `scripts/mut6f6.sh` (mode 100755).

## Bukti (dijalankan pemilik di WSL, 2026-11-25)
- `cargo check -p atago-admit --tests`: Finished tanpa error.
- `bash -n scripts/mut6f6.sh`: syntax ok. `git ls-files -s scripts/mut6f6.sh`: mode 100755.
- `scripts/test_db_worker.sh` penuh: `=== WORKER DATABASE TEST PASSED ===`.
- `scripts/gates.sh`: **13/13 LULUS (`OK gates`)**, termasuk `deny`.
  Gerbang `fmt` sempat gagal pada dua baris uji baru; ditambal dua baris tanpa `cargo fmt` global.
- `scripts/mut6f6.sh`:
  - BASE selamat.
  - M1 (`Ok(0)`): terbunuh, termasuk `fresh_fixture_success_path_with_real_clock` (`Rejected(ClockDrift)`).
  - M2 (`Ok(i64::MAX)`): terbunuh, termasuk uji baru (`DatabaseOther { sqlstate: "22008" }`).
  - M3 (tanggal fixture 2026-11-01): terbunuh, termasuk uji baru (`Rejected(ClockDrift)`).
  - Pemulihan: `OK: batch_ports.rs sama dengan git`.

## Batas bukti (jujur)
- Uji tidak akan merah karena perilaku awal (kode produksi sudah benar). Daya tangkapnya
  berasal dari mutan M1–M3 di `scripts/mut6f6.sh`, yang dibuat dengan tangan.
- **M1–M3 menyentuh `SystemClock::now_micros` sebagai `clock_now` untuk #9, bukan sebagai
  `occurred_at_us`.** Yang dibuktikan bila ketiganya terbunuh: #9 benar-benar memakai
  `SystemClock` dan menolak event yang tidak selaras dengan jam asli. Yang **tidak**
  dibuktikan oleh M1–M3: "jam asli menghasilkan segel yang benar" — itu dibuktikan oleh
  ADR-0095 `real_clock_stamps_processed_at_inside_the_pass_window` (aplikatif ke `occurred_at_us`
  fixture lama) dan oleh asersi `processed_at ∈ [clock_before, clock_after]` pada uji ini.
- **M2 membunuh lewat jalur berbeda.** `Ok(i64::MAX)` tidak sampai ke #9 sebagai `CLOCK_DRIFT`:
  nilainya meluap di `timestamptz` PostgreSQL (`sqlstate 22008`) saat `processed_at` ditulis.
  Uji tetap terbukti peka terhadap jam rusak, tetapi bukan lewat jalur ClockDrift seperti M1 dan M3.
- Tanda tangan ML-DSA-65 dibuat di dalam uji dengan `SoftwareMldsa65DeviceSigner` dari
  `atago-core`, bukan alat kriptografi independen; uji independen #5 tetap bertumpu pada
  ADR-0037/ADR-0043.
- CBOR cert divalidasi silang oleh `encode()` → `admit()` (di dalam `atago-core`). Kalau uji
  hijau, artinya `CborValue::TextList` diterima oleh parser CBOR deterministik di `atago-core`,
  bukan bahwa byte-nya sesuai RFC 8949 secara independen. Ini cukup karena parser itulah yang
  dipakai produksi.
- `Zeroizing` seed tidak diverifikasi dengan instrumen memori; hanya mengandalkan `Drop`.
- Uji memakai `SystemClock` nyata; tidak diuji lintas mesin atau terhadap jam tersinkron.
- M4 (kalau ada) tidak diuji di sini; seluruhnya manual, bukan mutasi otomatis berbasis
  `cargo-mutants`.

## TODO(spec) tetap terbuka
- Biner worker, sumber kunci owner produksi (ADR-0098), penanda tangan segel produksi
  (ADR-0098), sesi worker per tenant (ADR-0097), kebijakan NTP (ADR-0097), retensi log audit
  (ADR-0098).

## Koreksi (2026-11-25)
- Bagian Konteks menulis bahwa sertifikat fixture kedaluwarsa 2026-12-01 dan karenanya seluruh
  jalur sukses berbasis fixture "akan mati". Itu keliru. `check_validity` di
  `crates/atago-core/src/capability_check.rs` membandingkan `not_before <= occurred_at <= not_after`
  dengan `occurred_at` event, bukan `clock_now` (SAD 4.7). Fixture lama ber-`occurred_at`
  2026-11-01, tetap di dalam jendela sertifikat (2026-10-01 sampai 2026-12-01), sehingga
  kedaluwarsa sertifikat tidak memengaruhi uji yang memakai `FixedClock`.
- Alasan sebenarnya jalur sukses fixture lama tidak dapat dibuktikan dengan `SystemClock`: #9
  membandingkan `occurred_at` dengan jam asli dan menolak selisih lebih dari 15 menit, sehingga
  fixture lama ditolak `CLOCK_DRIFT` sejak 2026-11-01T00:15Z. Itulah yang diatasi uji
  `fresh_fixture_success_path_with_real_clock` dengan `occurred_at` dan sertifikat yang
  ditandatangani dari jam asli saat uji berjalan.
- Keputusan, bukti, dan status ADR ini tidak berubah. Pesan commit `795bf31` memuat frasa lama
  ("cert expires 2026-12-01") dan tidak diubah karena sudah di-push.
