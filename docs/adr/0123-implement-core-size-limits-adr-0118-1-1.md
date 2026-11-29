# ADR-0123: Implementasi Batas Ukuran Inti (`ADR-0118` Butir `1.1`)

- **Status:** Diterima & diimplementasikan (Fase 8B)
- **Tanggal:** 2026-11-29
- **Acuan:** `docs/SAD-v0.4.7.md` Bagian 4.1, 4.7, 5, 5.3, 12, 14; `docs/adr/0118-size-limits-and-worker-guards.md` Butir `1.1`

## Konteks

`ADR-0118` Butir `1.2` telah menutup batas kapasitas *pending* di worker dan promosi perangkat `STALE -> REVOKED`, sedangkan Butir `1.1` (batas ukuran inti di `atago-core`) masih terbuka dan ditandai `TODO(spec)` di `cbor.rs`, `docs/SAD-v0.4.7.md`, dan `ROADMAP.md`. Tanpa batas atas eksplisit pada lapisan dekode dan validasi murni, input payload CBOR atau sertifikat kapabilitas berukuran besar dapat memicu alokasi *heap* berlebihan atau komputasi kriptografi yang mahal sebelum ditolak.

## Keputusan

Menutup `ADR-0118` Butir `1.1` di `crates/atago-core` dengan tujuh konstanta batas inklusif bernama di `crates/atago-core/src/constants.rs` tanpa mengubah satu byte pun pada kontrak Bagian 4 maupun Vektor Emas `001`–`004`:

1. **`MAX_EVENT_PAYLOAD_BYTES = 65_536` (64 KiB):**
   - Diperiksa di awal `payload_shape::decode_payload` (tahap `#2`, sebelum `cbor::decode_deterministic` dan sebelum verifikasi tanda tangan `#4`–`#6`); pelanggaran menghasilkan `RejectCode::Malformed`.
   - Diperiksa pula saat pembentukan payload di `payload::encode_validated_payload` dan `payload::encode_root` (`DomainError::CborLengthOverflow`).
2. **`MAX_CBOR_NESTING_DEPTH = 16`:**
   - Meresmikan batas kedalaman sarang CBOR di `cbor.rs` menggantikan konstanta lokal sebelumnya; pelanggaran (`depth > 16`) menghasilkan `DomainError::MalformedCbor` $ightarrow$ `RejectCode::Malformed`.
3. **`MAX_CBOR_COLLECTION_ELEMENTS = 256`:**
   - Ditegakkan di `cbor::Reader` (`check_collection_len`) untuk map dan array (`TextList`/`MapList`) sebelum `Vec::with_capacity` dipanggil, sehingga header koleksi palsu (mis. `u64::MAX`) langsung ditolak tanpa alokasi `heap`; menghasilkan `DomainError::MalformedCbor` $ightarrow$ `RejectCode::Malformed`.
4. **`MAX_JOURNAL_ENTRIES = 128`:**
   - Ditegakkan di `journal_check::check_balance` (`!(JOURNAL_MIN_ENTRIES..=MAX_JOURNAL_ENTRIES).contains(&rows.len())`) **sebelum** `check_unique_entry_ids` mengalokasikan `HashSet`; rentang sah adalah `2..=128` baris bila `body.entries` ada, dan pelanggaran menghasilkan `RejectCode::Unbalanced` (`#10`).
5. **`MAX_CAPABILITY_CERT_BYTES = 4_096` (4 KiB):**
   - Ditegakkan di `capability_check::check_certificate` **sebelum** `verify_signature` (verifikasi Ed25519 kunci *owner*) dan di `capability_check::parse_cert` sebelum `decode_deterministic`.
   - Pada `#11` (aktor) pelanggaran menghasilkan `RejectCode::ForbiddenCapability`; pada `#12` (*approver step-up* lewat `step_up_check.rs`) pelanggaran menghasilkan `RejectCode::StepUpRequired`.
6. **`MAX_CAPABILITY_ACTIONS = 64` dan `MAX_ACTION_NAME_BYTES = 64` (byte UTF-8):**
   - Ditegakkan di `capability_check::read_actions` sebelum alokasi `Vec<String>` dan per elemen sebelum menyalin `String`; pelanggaran menghasilkan `RejectCode::ForbiddenCapability` (`#11`) atau `RejectCode::StepUpRequired` (`#12`).

Pemetaan galat memakai varian `DomainError::CborLengthOverflow` dan `DomainError::MalformedCbor` yang sudah ada agar pencocokan menyeluruh (*exhaustive match*) di `payload_shape.rs` dan `capability_check.rs` tetap terjaga.

## Alternatif yang Ditolak

1. **Memeriksa ukuran sertifikat setelah verifikasi tanda tangan Ed25519 *owner*:** Ditolak karena sertifikat sangat besar yang tidak bertanda tangan sah tetap akan membebani verifikasi tanda tangan sebelum ditolak.
2. **Menambah varian `RejectCode` baru khusus pelanggaran ukuran:** Ditolak karena enum `RejectCode` pada SAD Bagian 5 bersifat tertutup; tetap menggunakan `Malformed`, `Unbalanced`, `ForbiddenCapability`, dan `StepUpRequired`.
3. **Menyamakan `MAX_CBOR_COLLECTION_ELEMENTS` di bawah `MAX_JOURNAL_ENTRIES`:** Ditolak; nilai `256` menjaga agar `128` baris jurnal tetap dapat didekode hingga `#10` dan ditolak secara semantik sebagai `Unbalanced`, bukan `Malformed`.

## Konsekuensi

- Alokasi memori di `atago-core` dibatasi ketat oleh konstanta eksplisit bahkan untuk payload atau header CBOR berbahaya.
- Urutan `#1`–`#15` tetap utuh: payload $> 64	ext{ KiB}$ atau koleksi $> 256$ atau kedalaman $> 16$ selalu gagal di `#2` (`REJECT/MALFORMED`) sebelum `#3` (`UNKNOWN_TYPE`), `#4`/`#5`/`#6` (kripto), maupun `#7` (`UNKNOWN_DEVICE`).
- `Langkah 2` pada `SAD` Bagian 12 dan `ROADMAP.md` kembali ke status **Selesai**.

## Bukti

- Implementasi & uji unit pada 6 berkas `crates/atago-core/src/`: `constants.rs`, `cbor.rs`, `payload.rs`, `payload_shape.rs`, `journal_check.rs`, dan `capability_check.rs`.
- Uji integrasi batas pada `crates/atago-core/tests/admit_size_limits_0118.rs` (`support/mod.rs`) dan `crates/atago-core/tests/admit_check_12.rs`.
- Lulus penuh: `cargo fmt --check`, `cargo clippy --all-targets --features foundation-ed25519 -- -D warnings`, `cargo test -p atago-sim`, dan `13/13` gerbang `./scripts/gates.sh`.

## Batas Bukti

- `atago-sim` menguji alur deterministik event normal dan pemulihan standar; pengujian *fuzz* berdurasi panjang (`cargo-fuzz` target `#4`–`#15`) atas batas ukuran dan CI lintas mesin tetap dijadwalkan pada **Fase 9C** (`2-P`).
- Batas ukuran pesan terkompresi/permintaan di lapisan transpor HTTP `atago-server` tetap diatur terpisah oleh `ADR-0113`.
