# ADR-0118: Batas Ukuran Inti (Butir 1.1) dan Penjaga Operasional Worker (Butir 1.2)

- **Status:** Diterima
- **Tanggal:** 2026-11-28
- **Acuan SAD:** `docs/SAD-v0.4.5.md` Bagian 4.1, 4.7, 5.3, 5.5, 7.4, 7.5, 8.1, dan 14

## Konteks

Pada `docs/SAD-v0.4.5.md` Bagian 14 terdapat dua kelompok butir terbuka (`TODO(spec)`) yang perlu dikunci sebelum pondasi masuk ke tahap integrasi modul POS:

1. **Butir 1.1 (Batas Ukuran Inti):** Belum adanya batas eksplisit di `atago-core` untuk ukuran byte *payload* event tunggal, kedalaman sarang serta jumlah elemen koleksi CBOR, jumlah baris jurnal `body.entries`, ukuran CBOR sertifikat kapabilitas, jumlah aksi di dalam sertifikat, serta panjang nama aksi. Tanpa batas tegas sebelum alokasi memori atau verifikasi kriptografi, input berukuran besar dapat memicu tekanan memori dan beban verifikasi tanda tangan yang tidak proporsional.
2. **Butir 1.2 (Penjaga Operasional Worker dan Daur Perangkat):**
   - Belum adanya batas horizon umur bagi perangkat berstatus `STALE` setelah masa *lease* aktif 30 hari berakhir (SAD Bagian 8.1), sehingga perangkat yang hilang atau tidak terhubung berbulan-bulan masih berpotensi aktif kembali lewat *heartbeat* biasa.
   - Belum adanya batas keras jumlah antrean `PENDING_CAUSAL` per *tenant* (SAD Bagian 5.5 dan 14), sehingga *reversal* yatim berulang dapat menumpuk tanpa batas.
   - Belum adanya alarm transisi status ke `stderr` untuk baris macet `U3` (`Stuck`, ADR-0085) yang tertahan pada antrean perangkat.

## Keputusan

### 1. Batas Ukuran pada Inti Admisi (`atago-core` — Butir 1.1)

Seluruh batas di bawah bersifat inklusif (`<= MAX_*` diterima; `> MAX_*` ditolak) dan tidak mengubah format byte maupun Vektor Emas 001–004:

1. **`MAX_EVENT_PAYLOAD_BYTES = 65_536` (64 KiB):** Ukuran maksimum byte mentah `payload` CBOR per event. Diperiksa sebelum dekode CBOR dan sebelum verifikasi tanda tangan pada tahap bentuk (`#1`/`#2`), menghasilkan `REJECT/MALFORMED`.
2. **`MAX_CBOR_NESTING_DEPTH = 16`:** Meresmikan batas kedalaman sarang CBOR yang sudah ada (`depth > 16` menghasilkan `REJECT/MALFORMED`).
3. **`MAX_CBOR_COLLECTION_ELEMENTS = 256`:** Jumlah maksimum pasangan kunci-nilai dalam satu *map* CBOR atau elemen dalam satu *array* CBOR (`TextList`/`MapList`), diperiksa sebelum alokasi koleksi (`REJECT/MALFORMED`).
4. **`MAX_JOURNAL_ENTRIES = 128`:** Jumlah maksimum baris pada `body.entries` (batas bawah tetap `2` baris apabila `entries` hadir), diperiksa sebelum alokasi struktur pemeriksaan keunikan `entry_id` pada `#10` (`REJECT/UNBALANCED`).
5. **`MAX_CAPABILITY_CERT_BYTES = 4_096` (4 KiB):** Ukuran maksimum byte mentah CBOR sertifikat kapabilitas, diperiksa **sebelum** verifikasi tanda tangan Ed25519 *owner* pada `#11` (`REJECT/FORBIDDEN_CAPABILITY`) dan `#12` (`REJECT/STEP_UP_REQUIRED`).
6. **`MAX_CAPABILITY_ACTIONS = 64` dan `MAX_ACTION_NAME_BYTES = 64`:** Jumlah maksimum entri pada daftar `actions` dan panjang maksimum byte UTF-8 setiap nama aksi di dalam sertifikat kapabilitas, diperiksa sebelum alokasi daftar aksi (`REJECT/FORBIDDEN_CAPABILITY` pada `#11` dan `REJECT/STEP_UP_REQUIRED` pada `#12`).

### 2. Penjaga Operasional Worker dan Skema (`atago-admit` & Migrasi `0018` — Butir 1.2)

1. **Batas Horizon Perangkat `STALE` (Opsi A — `STALE_GRACE_DAYS = 90` hari):**
   - Perangkat yang telah melewati masa *lease* aktif 30 hari dan berstatus `STALE` memiliki masa tenggang maksimum **90 hari** setelah `lease_expires_at` (total 120 hari sejak aktivitas sah terakhir).
   - Apabila `lease_expires_at + 90 hari <= waktu_sekarang`, perangkat dipromosikan secara permanen menjadi `REVOKED` (`revoked_at` diisi) melalui prosedur `SECURITY DEFINER atago.expire_stale_devices_beyond_horizon` (khusus `atago_admit`, dengan verifikasi `p_tenant_id = atago.current_tenant()` sesuai ADR-0109) sehingga tidak lagi dapat dipulihkan lewat *heartbeat* biasa dan wajib melalui *re-enrollment* Jalur B.
   - Selama masih berada di dalam jendela `< 90 hari`, delta sah dari perangkat `STALE` tetap diarahkan ke `QUARANTINE (REVOKED_OR_STALE_DEVICE)` dengan pergeseran `device_head_hash` agar rantai perangkat tidak terputus.

2. **Batas Keras `PENDING_CAUSAL` per Tenant (`max_pending_per_tenant`):**
   - Berkas konfigurasi `worker.conf` mewajibkan parameter `max_pending_per_tenant` (`>= 1`, tanpa nilai bawaan; rekomendasi operasional `1_000` baris per *tenant*).
   - Ketika `admit()` menghasilkan `PENDING_CAUSAL` namun jumlah baris aktif di `atago.pending_causal_events` untuk *tenant* terkait telah mencapai atau melampaui `max_pending_per_tenant`, *worker* mengalihkan keputusan menjadi `QUARANTINE` dengan alasan baru `PENDING_CAPACITY_EXCEEDED` **sebelum** meminta tanda tangan segel KMS `ATAGO_ADMIT_SEAL_V1:QUARANTINE:...`.
   - Prosedur `atago.apply_admitted()` turut menegakkan pagar batas keras lapisan kedua di basis data untuk mencegah pelampauan batas saat dua *worker* berjalan bersamaan pada satu *tenant*, tanpa menggunakan `pg_advisory_xact_lock`.

3. **Alarm Baris Macet `U3` (`STUCK_ALARM`):**
   - Berkas konfigurasi `worker.conf` mewajibkan parameter `stuck_alarm_max_age_secs` (`>= 1`, tanpa nilai bawaan).
   - Pada setiap putaran *tenant*, *worker* memeriksa baris `sync_inbox` yang belum selesai (`processed_at IS NULL`) yang usianya sejak `received_at` telah mencapai atau melampaui `stuck_alarm_max_age_secs`, lalu melacak perubahan status `Normal <-> Alarm` per *tenant*.
   - Setiap transisi status ditulis ke `stderr` dalam format `STUCK_ALARM tenant=<hex> state=alarm|normal count=<n> oldest_age_secs=<s>` dengan `flush()` pada setiap baris dan perilaku gagal-tertutup (`LoopStopError::RoundLogFailed`) sepola ADR-0108, tanpa mencantumkan *payload*, tanda tangan, atau kunci.

## Konsekuensi

- **Urutan Eksekusi Aman:** Butir 1.2 dikerjakan lebih dulu pada `db/migrations/0018_pending_cap_and_stale_horizon.sql` dan `crates/atago-admit` tanpa mengubah `atago-core`. Butir 1.1 dikerjakan berikutnya dengan membuka kembali Langkah 2 secara terkendali sesuai ADR-0051 butir 4, menjaga seluruh Vektor Emas 001–004 tetap utuh, lalu menutup kembali Langkah 2 setelah 13/13 gerbang `scripts/gates.sh` dan `atago-sim` lulus.
- **Konfigurasi Eksplisit:** Operator *worker* wajib menambahkan `max_pending_per_tenant` dan `stuck_alarm_max_age_secs` ke `worker.conf` agar proses tidak gagal saat mulai.
- **Batas Bukti:** Seluruh pengujian migrasi dan *worker* dijalankan pada klaster PostgreSQL 18 sementara; penyelarasan dokumen `docs/SAD-v0.4.5.md` dan `ROADMAP.md` dilakukan bersamaan dengan penyelesaian irisan terkait.
