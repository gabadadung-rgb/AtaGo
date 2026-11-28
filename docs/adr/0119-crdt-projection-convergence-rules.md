# ADR-0119: Kontrak Reduksi Proyeksi CRDT, Tie-Breaking HLC, dan Batas Proyeksi Optimistis Klien

- **Status:** Diterima (Diratifikasi ke `docs/SAD-v0.4.6.md`)
- **Tanggal:** 2026-11-29
- **Acuan SAD:** `docs/SAD-v0.4.6.md` (Bagian 0.0, 3, 3.1, 5, 6, 7.1, 7.5, 8.2, 11.1, 12, 13, 14)
- **Berkaitan dengan:** `ADR-0004`, `ADR-0039`, `ADR-0041`, `ADR-0073`, `ADR-0074`, `ADR-0078`, `ADR-0111`, `ADR-0112`, `ADR-0114`, `ADR-0117`, `ADR-0118`

## Konteks

Seluruh pondasi jalur log *append-only*, admisi murni (`atago_core::admit()`), skema PostgreSQL 18+ dengan `FORCE ROW LEVEL SECURITY` (`0001`–`0018`), pekerja (*worker*) `atago-admit`, transport Jalur A `atago-server`, serta simulator deterministik `atago-sim` (21 skenario) telah selesai dibangun dan terverifikasi. Sesuai urutan pembangunan SAD Bagian 12, tahap berikutnya adalah implementasi modul POS pertama (`M-1`) yang dimulai dari satu *event* penjualan dan satu *event* pembatalan (*reversal*).

Dalam SAD v0.4.5 Bagian 3, struktur CRDT untuk tiga domain operasional (penjualan/void, stok, dan katalog/harga) baru ditetapkan secara garis besar. Tabel proyeksi di server (`atago.projection_offsets`, `atago.cashier_catalog_projections`, `atago.item_cost_projections`) maupun tabel lokal di klien (`projection_cache`) belum memiliki kontrak reduksi formal. Analisis silang terhadap mekanisme yang sudah terkunci mengungkap enam celah teknis apabila implementasi proyektor langsung ditulis tanpa spesifikasi formal:

1. **Tabrakan `ADR-0114` (`NO_JOURNAL_ROWS`) pada *event* katalog/harga:** pekerja `atago-admit` (`normalize_empty_ledger_plan`) mengalihkan semua *event* `ADMIT_LEDGER` tanpa `body.entries` ke karantina permanen `NO_JOURNAL_ROWS`, padahal mutasi katalog dan harga tidak memindahkan uang.
2. **Ketiadaan metadata pemenang LWW per kolom (*field-level*):** `atago.cashier_catalog_projections` hanya menyimpan nilai akhir tanpa tuple pemenang `(occurred_at, event_id)` per atribut, sehingga pembaruan harga luring lebih lama yang tiba terlambat di ledger berisiko menimpa harga terbaru.
3. **Potensi selisih pembalikan stok pada *reversal*:** jika *event* *reversal* membawa kuantitas barang sendiri di `body`, mutasi stok bisa menyimpang dari jurnal akuntansi induknya.
4. **Kerentanan *clock-skew poisoning* (+15 menit) pada `StrictLww`:** perangkat dengan jam meleset hingga `+14 menit` dapat mengunci harga pada `LWW-Register` dan mengalahkan pembaruan *owner* yang jamnya akurat selama 14 menit berikutnya.
5. **Pemulihan `projection_cache` klien pasca-`REJECT`:** pengurangan delta inkremental tidak dapat memulihkan domain `LWW-Register` ketika suatu cabang lokal ditandai `NEEDS_RECOVERY` atau `REJECTED` (`ADR-0112`).
6. **Ketiadaan *role* PostgreSQL khusus proyektor:** belum ada *role* non-superuser berprinsip hak minimal (`atago_projector`) yang terpisah dari `atago_admit` maupun `atago_migrator`.

## Keputusan

Menetapkan kontrak reduksi proyeksi CRDT (*Pure Operation-Based CRDT / CmRDT*) beserta enam mekanisme penutup celah di atas pada lapisan tampilan baca (*read-model*) di atas buku besar *append-only*, tanpa mengubah satu byte pun pada kontrak biner SAD Bagian 4 maupun urutan pemeriksaan `#1`–`#15` pada fungsi murni `atago_core::admit()`:

### 1. Invarian Umum Lapisan Proyeksi
1. **Buku Besar sebagai Sumber Kebenaran Tunggal:** Tabel proyeksi server (`atago.cashier_catalog_projections`, `atago.item_cost_projections`) dan klien (`projection_cache`) bersifat turunan (*derived*) dan wajib dapat dihapus serta dibangun ulang sepenuhnya (*full replay*) dari `atago.append_only_ledger` (server) atau `local_events` (klien) dengan hasil bit-identik.
2. **Fungsi Reduksi Murni dan Komutatif:** Setiap fungsi proyektor wajib berbentuk reduksi deterministik murni $R(\text{state}, \text{event}) \rightarrow \text{state}'$ tanpa bergantung pada jam dinding saat *replay* (`clock_now`). Untuk seluruh operasi yang sah secara kausal, hasil akhir wajib identik terlepas dari urutan kedatangan *batch* antar-perangkat.
3. **Idempotensi Berbasis Offset dan `event_id`:** Proyektor server wajib mencatat kemajuan pemrosesan per konsumen di `atago.projection_offsets` dalam transaksi PostgreSQL yang sama dengan pembaruan baris proyeksi (*UPSERT*), serta menjaga idempotensi berdasarkan `event_id` sehingga pemrosesan ulang baris yang sama tidak menggandakan mutasi saldo.
4. **Pemisahan dari `admit()`:** Proyektor tidak boleh mengulang, melonggarkan, atau menggantikan pemeriksaan kriptografi, kapabilitas, maupun keseimbangan jurnal milik `atago_core::admit()`.

### 2. Kebijakan Jurnal pada `TypeRegistry` (`JournalPolicy`)
1. `TypeRegistry` (`atago-core`) dan konfigurasi pekerja (`worker.conf` di `atago-admit`) mencatat `JournalPolicy` untuk setiap `event_type` terdaftar:
   - `JournalPolicy::Required`: untuk *event* finansial (seperti penjualan dan *reversal*). Pada `apply_plan` (`atago-admit`), *event* `ADMIT_LEDGER` bertipe ini yang tidak memiliki baris jurnal tetap dialihkan ke karantina permanen `NO_JOURNAL_ROWS` (`ADR-0114`, migrasi `0016`).
   - `JournalPolicy::Forbidden`: untuk *event* non-finansial (seperti mutasi katalog dan harga jual). *Event* bertipe ini diteruskan ke `atago.apply_admitted()` dengan `p_entries = []`, dan apabila membawa `body.entries` tidak kosong maka dialihkan ke karantina permanen `UNEXPECTED_JOURNAL_ROWS` (migrasi `0019`) agar mutasi non-finansial tidak memindahkan uang.
2. Pemeriksaan `#10` di dalam fungsi murni `admit()` tidak diubah sehingga sidik jari determinisme Bagian 9 tetap utuh.

### 3. Penjualan & Void (`G-Set` + `1:1 Reversal`) serta Inversi Stok Induk
1. **Himpunan Tambah-Saja (*Grow-Only Set*):** Setiap *event* penjualan yang sah menambah entitas transaksi baru ke dalam proyeksi dengan status awal `ACTIVE`. Baris transaksi lama tidak pernah di-`UPDATE` isinya secara langsung oleh *event* penjualan baru.
2. **Pembatalan Melalui Kompensasi:** *Event* dengan `body.reversal_of` mentransisikan status transaksi induk dari `ACTIVE` menjadi `REVERSED` dan membalik dampak finansial serta stok induknya. Keunikan satu *reversal* per induk dijamin oleh `uq_ledger_single_reversal_per_parent` (dan karantina `DUPLICATE_REVERSAL`), sementara *reversal* yang mendahului induk diparkir pada `PENDING_CAUSAL`.
3. **Inversi Stok Deterministik dari Induk:** *Payload* `body` pada *event* *reversal* **dilarang** membawa daftar kuantitas barang independen; `body` hanya memuat `reversal_of` (16-byte `event_id` induk) dan `body.entries` yang membalik arah jurnal induknya. Proyektor menurunkan mutasi stok *reversal* langsung dari *event* induk yang dirujuk `body.reversal_of` dengan membalik tandanya ($-\Delta \text{qty}$). Di sisi klien (`atago-vault-sql`), pembangun transaksi *reversal* menyalin `entries` induk dari `local_events` dengan menukar `DEBIT` $\leftrightarrow$ `CREDIT` pada `amount_minor` yang sama persis.

### 4. Stok Barang (`PN-Counter` Presisi Tetap & Penanda *Oversell*)
1. **Operasi Delta Relatif:** Seluruh mutasi stok wajib dimodelkan sebagai delta positif ($P$, penambahan) atau delta negatif ($N$, pengurangan) bertipe `NUMERIC(18,4)` (`rust_decimal::Decimal`), dilarang memakai penimpaan angka absolut (`set_stock`).
2. **Saldo Efektif & *Oversell Flag*:** Saldo stok efektif adalah $\sum P - \sum N$. Jika transaksi luring bersamaan menyebabkan `stock_qty < 0`, proyektor **wajib tetap menerapkan** delta tersebut agar catatan uang dan buku besar tetap sinkron, sambil menyalakan kolom `oversell_flag = true` pada `atago.cashier_catalog_projections` (migrasi `0019`) untuk ditinjau *owner*.

### 5. Katalog & Harga (`LWW-Register` Field-Level Berbasis HLC) & *Server-Assisted HLC Advance*
1. **Kebijakan Waktu:** *Event* mutasi atribut katalog dan harga jual (`i64` / `BIGINT` satuan minor rupiah) wajib didaftarkan dengan `TimePolicy::StrictLww` (batas *clock drift* $\pm 15$ menit).
2. **Metadata Pemenang per Atribut (*Field-Level Watermark*):** Tabel `atago.cashier_catalog_projections` (migrasi `0019`) menyimpan pasangan pemenang `(X_hlc_us BIGINT, X_event_id BYTEA)` untuk setiap atribut independen: `sku`, `item_name`, `selling_price_minor`, serta penanda penghapusan logis (*tombstone*) `is_active`.
3. **Aturan *Tie-Breaking* Total:** Pembaruan atribut $X$ menimpa nilai lama **jika dan hanya jika** `(event.occurred_at, event.event_id) > (row.X_hlc_us, row.X_event_id)`, dengan perbandingan bilangan bulat bertanda pada `occurred_at` dan urutan leksikografis *bytewise* pada 16 byte mentah `event_id` dalam urutan jaringan.
4. **Penangkal *Clock-Skew Poisoning* (`server_now_micros`):** Respons protokol Jalur A (`POST /v1/sync/ingest` dan `POST /v1/sync/status` pada `atago-server`) dan Jalur B menyertakan `server_now_micros: i64`. Setiap menerima respons server, klien (`atago-vault-sql`) memperbarui `local_meta.last_local_occurred_at = max(last_local_occurred_at, server_now_micros)` secara atomik sehingga perangkat yang terhubung ke server selalu memajukan HLC-nya melewati *event* masa depan (`+15 menit`) yang terlanjur tercatat sebelumnya, serta menampilkan peringatan netral bila `|physical_micros - server_now_micros| > 60 detik`.

### 6. Proyeksi Optimistis Klien (`rebuild_projection_cache`)
1. **Penyimpanan *Snapshot* Dasar + *Deterministic Full-Fold*:** Klien menyimpan *snapshot* katalog/stok terakhir dari server beserta pasangan watermark `(X_hlc_us, X_event_id)` dan *horizon* ledger di SQLCipher lokal.
2. **Rekonstruksi Atomik Pasca-Rekonsiliasi:** Setiap kali `reconcile_sync_status`, `resign_after_reject`, `abandon_recovery_event` (`ADR-0112`), atau pembaruan *snapshot* server selesai dijalankan, klien menjalankan `rebuild_projection_cache` di dalam transaksi SQLCipher yang sama dengan melipat (*fold*) ulang *event* lokal dari `local_events` yang berstatus `{ACKED, PENDING, SENT}` di atas *snapshot* server menggunakan aturan pembanding `(occurred_at, event_id)` yang identik dengan server.
3. **Pengecualian Status Tidak Sah & Karantina:** Baris `sync_outbox` berstatus `REJECTED`, `SUPERSEDED`, dan `NEEDS_RECOVERY`, serta *event* yang berstatus karantina (`ADR-0111`) sebelum dilepas oleh *owner* lewat `ATAGO_QUARANTINE_RELEASE_V1:`, wajib dikecualikan seluruhnya dari `projection_cache` maupun proyeksi server.

### 7. *Role* Runtime Khusus `atago_projector` & Isolasi Harga Pokok (Migrasi `0019`)
1. Menambahkan *role* runtime non-superuser `atago_projector` (`NOSUPERUSER NOCREATEDB NOCREATEROLE`) yang tunduk pada `FORCE ROW LEVEL SECURITY` berbasis `atago.current_tenant()`.
2. `atago_projector` hanya diberi hak `SELECT` pada `atago.append_only_ledger`, `atago.ledger_entries`, dan `atago.quarantine_resolutions`, serta hak `SELECT, INSERT, UPDATE` pada `atago.projection_offsets`, `atago.cashier_catalog_projections`, dan `atago.item_cost_projections` (tanpa hak `DELETE` maupun hak tulis ke buku besar/inbox/perangkat).
3. Pembaruan harga jual dan stok ditulis ke `atago.cashier_catalog_projections` (`atago_cashier_reader`), sedangkan perhitungan harga pokok, margin, dan *payout* ditulis terpisah ke `atago.item_cost_projections` (`atago_owner_reader` dan `atago_auditor`) sesuai `ADR-0074`.

## Konsekuensi

- **Positif:** Seluruh aturan konvergensi proyeksi CRDT terkunci secara matematis dan tahan terhadap keterlambatan jaringan, *clock skew* `+15 menit`, *oversell* luring, serta pemulihan rantai pasca-`REJECT`, tanpa membuka ulang kontrak biner Bagian 4 maupun fungsi murni `admit()` Bagian 5.
- **Negatif / Batasan:** Membutuhkan migrasi `0019` (`atago_projector`, kolom *watermark* LWW & `oversell_flag` di `cashier_catalog_projections`, serta nilai karantina permanen `UNEXPECTED_JOURNAL_ROWS`), pembaruan konfigurasi `JournalPolicy` di `TypeRegistry`, dan penambahan field `server_now_micros` pada respons protokol Jalur A sebelum modul katalog/harga diaktifkan.
