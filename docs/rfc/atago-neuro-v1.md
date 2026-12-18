# RFC: Arsitektur `atago-neuro v1` (Noisy-Input Compiler, Vanishing AI, & Sovereign HeavyBrain)

- **Status:** Draf Revisi v1 (Menggantikan `docs/rfc/atago-neuro-v0.md`)
- **Acuan Arsitektur Inti:** `docs/SAD-v0.5.0.md` (`ADR-0001`–`ADR-0170`)
- **Posisi di Roadmap:** Dipecah dua gelombang melalui batas trait `HeavyBrainPort`:
  - **Gelombang MVP (Sebelum `12B-5`):** `13A` (Pure Rust Core + *Vanishing AI*) -> `13B` (OS Sensors `(x, y)` + Sandbox `:neuro` + *Proof-Carrying `DraftTicket`* + Adaptor Cloud VLM) -> **`12B-5`** (*Onboarding* Lapangan & Preset Industri langsung menunggangi `DraftTicket::BootstrapAndStockIn`).
  - **Gelombang Sovereign Pasca-Pilot (Setelah `12B-5`):** `13C-1` (*Epoch-Anchored `RWKV-7` Living State*), `13C-2` (*Vocab Surgery* + `T-MAC` + *Dynamic Catalog Grammar*), dan `13C-3` (*LAN Tensor-Swarm* Teks 14B & VLM 7B–11B di atas `12A` mTLS).
- **Komponen Crate:** `atago-neuro-core` (Pure Rust, `#![forbid(unsafe_code)]`), `atago-neuro-memory` (Pure Rust, `#![forbid(unsafe_code)]`), `atago-neuro-eval` (harness uji), `atago-neuro-runtime` (proses terisolasi `:neuro` / worker), `atago-neuro-swarm` (ekstensi `12A` LAN mTLS), dan opsional `/v1/b/ai/...` (`atago-server` Kelas B).

---

## 1. Filosofi Inti & Pergeseran Paradigma dari `v0`

`atago-neuro v1` **membuang pola generatif tanggung (SLM 0.5B–1.5B di HP kasir)** dan menggantinya dengan arsitektur **Kompiler Input Berisik (*Noisy-Input Compiler*) + *Vanishing AI***:

1. **Compiler-First, AI-Last (*Typed Holes*):** Foto nota, suara, dan teks kotor diurai terlebih dahulu oleh *2D Layout AST*, *Algebraic Self-Healing Solver*, *HDC Binary Hypervectors*, dan *Episodic Alias Graph* (`0 MB` ML, `< 5 ms`). `HeavyBrainPort` hanya dipanggil untuk mengisi "lubang ambigu" (*typed holes*) yang gagal dipecahkan secara aljabar/leksikal.
2. ***Vanishing AI* (*Self-Compiling Crystallizer*):** Kecerdasan model berat (VLM/14B) saat memecahkan pola nota pemasok atau slang toko dikompilasi menjadi aturan deterministik *Non-Turing Bounded DAG* di `Tier-0` (`rkyv`, ukuran kilobyte, `< 1 ms`) setelah lolos verifikasi `SymbolicCritic`. Makin lama toko beroperasi, makin sedikit AI berat yang perlu bangun.
3. **Satu Antarmuka `HeavyBrainPort`:** UI tipis, `atago-client-engine`, dan `12B-5` hanya berbicara dengan `DraftTicket`. Backend berat di balik `HeavyBrainPort` dapat ditukar secara mulus tanpa mengubah UI atau logika bisnis (Cloud VLM di MVP -> *Living State* `RWKV-7` + `T-MAC` + *LAN Tensor-Swarm* 14B/VLM pasca-pilot).
4. **Zero-Float & Zero-Hallucination Math:** Seluruh koordinat, skor, kuantitas, dan uang di `atago-neuro-core` wajib integer (`0..=10_000` normalisasi koordinat & bps, `QTY_SCALE = 10_000` untuk `NUMERIC(18,4)`, `amount_minor: i64`). Model bahasa/vision dilarang menjadi sumber kebenaran hitung-hitungan.

---

## 2. Arsitektur 4 Lapis `atago-neuro v1`

### 2.1 Lapis 1 — `atago-neuro-core` & `atago-neuro-memory` (`13A`, `0 MB` ML, Pure Rust)
Berjalan di semua perangkat termasuk HP RAM 3 GB (`#![forbid(unsafe_code)]`, bebas `f32`/`f64`):
1. **2D Geometric Layout AST (`0..=10_000` Fixed-Point):** Mengonsumsi kotak teks `(x, y, w, h)` dari OCR OS, mengestimasi kemiringan kertas dengan *integer median slope*, mengelompokkan baris via *interval sweep-line* `O(N log N)`, dan memetakan kolom `qty / satuan / harga / subtotal` lewat proyeksi histogram `x` serta *Supplier Structural Prior*.
2. **Algebraic Self-Healing OCR Solver:** Memperbaiki salah baca digit/tanda baca OCR (`0<->O/D`, `1<->I/l`, `5<->S`, `8<->B/3`, titik/koma ribuan Indonesia) dengan *bounded confusion-graph search* (maks. 2 edit digit per baris) hingga memenuhi `qty * unit_price - disc == line_total` dan `sum(line_total) + fee - disc + rounding == grand_total` secara unik.
3. **Hyperdimensional Computing (`HDC` `10.000-bit`) + `aho-corasick`/BM25:** Representasi vektor biner `1.25 KB` per SKU/pemasok/pola shift memakai operasi `XOR`, *bit-shift*, dan `POPCNT` untuk *fuzzy SKU matching* ekstrem serta radar anomali operasional Owner dalam hitungan mikrodetik (`us`).
4. **`SymbolicCritic` & *Confidence Router*:**
   - Menegakkan *Zero Hallucinated SKU* (`item_id` wajib eksis di `rkyv` `SnapshotCatalogIndex`, atau secara eksplisit bertanda `UNMAPPED_NEW_ITEM`), ketepatan aljabar `math_exact`, batas pembulatan tenant, cek stok, dan penanda kuning deviasi HPP historis.
   - Merutekan hasil: `math_exact && skor >= ambang` -> selesai offline `< 5 ms`; jika ada *typed holes* -> kirim **hanya lubang ambigu** ke `HeavyBrainPort`.
5. ***Vanishing AI Crystallizer*:** Menyimpan *Non-Turing Bounded DAG* (parser kolom pemasok + *alias rewrite rule* FST) hasil ekstraksi/koreksi yang lulus *replay verification* `SymbolicCritic` (`0` regresi) ke `rkyv` + `neuro_episodic_memory` (SQLCipher terenkripsi per peran).
   - **Self-Invalidating Guard:** Jika *geometric signature* nota pemasok bergeser atau gagal `math_exact` **1 kali saja**, aturan otomatis diturunkan ke status `SUSPECT` dan memicu pembelajaran ulang.

### 2.2 Lapis 2 — Sensor OS, Sandbox `:neuro`, & *Proof-Carrying `DraftTicket`* (`13B`)
1. **`SensorAdapter` (`0 MB` APK):** Memakai Google ML Kit (Android) / Apple Vision & Speech (iOS) untuk OCR `(x, y)`, barcode, dan STT suara, didahului pra-proses gambar non-AI (`< 2 MB`: *dewarp*, reduksi bayangan, segmentasi baris). Desktop (`11B`) memakai adaptor lokal fallback.
2. ***Proof-Carrying `DraftTicket`* & *Attention-Budget UX*:**
   - Setiap field wajib membawa bukti asal: `(crop_bbox_xy, source_tier, confidence_bps, epoch_session_gen, catalog_snapshot_hash)`.
   - Baris hijau (`Tier0Exact` / `AlgebraicRepair`) dilipat ringkas; UI tipis memfokuskan mata manusia hanya pada 1–3 baris kuning/merah dengan potongan *crop* foto asli di sebelah kolom angka.
   - Mendukung **`DraftTicket::BootstrapAndStockIn`** (1 konfirmasi Owner untuk membuat item katalog baru + UoM + HPP + `stock_in` sekaligus) sebagai fondasi *auto-onboarding* `12B-5`.
3. **Jalur Warung 1-HP Tanpa Sinyal (*Zero Dead-End Fallback*):**
   - **Interactive Crop-Assist (Offline, `0 MB`):** Menampilkan *crop* 2–3 baris buram tepat di atas keypad angka cepat (input < 5 detik).
   - **Deferred Encrypted VLM Inbox:** Foto disimpan terenkripsi di SQLCipher (`deferred_neuro_queue`), diproses otomatis lewat `HeavyBrainPort` saat sinyal/LAN tersedia, lalu muncul sebagai notifikasi `DraftTicket` siap 1 ketuk konfirmasi.
4. **Adaptor Awal `HeavyBrainPort` (MVP — Cloud VLM `/v1/b/ai/...`):** Khusus 5–15% kasus nota cakar ayam / foto kemasan barang saat online; hanya mengekstrak JSON baris mentah `{teks_item, qty, uom, harga}` (pencocokan SKU tetap lokal di `Tier-0`), dengan kompresi + deduplikasi `BLAKE3` dan kuota per tenant.

### 2.3 Lapis 3 — *Sovereign Alien Engine* di Balik `HeavyBrainPort` (`13C`, Pasca-Pilot)
Semua backend berikut memakai model *open-weights* berlisensi komersial bebas (`Apache-2.0`/`MIT`) tanpa mengubah UI maupun `12B-5`:
1. **`13C-1` — *Epoch-Anchored Living State* (`RWKV-7`, Memori Konteks `O(1)`):**
   - Memelihara *hidden state* berukuran tetap (`~16–24 MB`, bukan KV-Cache yang membengkak) terpisah antara `CashierBrainState` dan `OwnerBrainState`, disimpan terenkripsi di SQLCipher.
   - **Anti-*State Poisoning* & *Drift*:** Selain jangkar penuh lintas-epoch pada **`Checkpoint Epoch V6`** (`SAD §3.2`), *state* menjalani ***rolling local re-seed* harian** (atau tiap `N` event) dari *snapshot* proyeksi lokal terverifikasi agar potensi *drift*/*poisoning* tidak bertahan selama jendela `>= 90 hari`.
2. **`13C-2` — *Vocab Surgery* + *Mixed Quantization* + `T-MAC` + *Dynamic Catalog Grammar*:**
   - **Vocabulary Surgery Indonesia (~16k–24k token):** Memangkas tabel `embed_tokens`/`lm_head` hingga ~85% tanpa mengubah bobot inti.
   - **Sensitivity-Aware Mixed Precision + `T-MAC`:** FFN tengah ditekan ke `1.58–2.2 bit` (*immatrix* korpus nota Indonesia), Attention tetap `Q4/Q6`, dieksekusi dengan **T-MAC** (*Lookup-Table* di L1 Cache CPU tanpa perkalian float) dan `max_ctx = 1024`.
   - **Dynamic Catalog-Compiled Grammar:** Sebelum *token sampling*, `Tier-0` mengompilasi grammar/FST mini (< 1 ms) dari *Top-K* SKU `rkyv` + pasangan `uom_id` sah + `"UNMAPPED_NEW_ITEM"` sehingga halusinasi SKU mustahil lahir sejak level token.
3. **`13C-3` — *LAN Tensor-Swarm* (Teks 14B & VLM 7B–11B) di atas `12A` mTLS:**
   - Memotong lapisan model (*heterogeneous pipeline sharding*) melintasi 2–5 perangkat toko (`Android`/`iOS`/PC `atago-agent`) sesuai sisa RAM & CPU/NPU masing-masing, dengan pengiriman aktivasi terkompresi `INT8` (`~5–15 KB/token`) melalui saluran `12A` **`mTLS 1.3 + X25519MLKEM768`**.
   - Untuk **foto cakar ayam/kemasan (VLM):** perangkat pemotret menjalankan *Vision Encoder* ringan untuk menghasilkan *visual tokens* (`~30–60 KB`), lalu memproses lapisan bahasa VLM melintasi *Swarm* secara 100% offline.
   - **Elastic Graceful Degradation:** Jika 1 node keluar/mati, *ring* menyusut otomatis atau *fail-open* mulus ke Tier-0 / Cloud / *Deferred Queue*.

---

## 3. Batasan Keras (*Hard Boundaries & Physical Limits*)

Pelanggaran terhadap salah satu batasan berikut adalah cacat arsitektur (dilarang keras):

1. **Draft-Only & Persetujuan Manusia Wajib (*Human-in-the-Loop*):**
   - AI **dilarang keras** menulis langsung ke `append_only_ledger`, memanggil `atago_core::admit()`, menandatangani amplop (`Ed25519`, `ML-DSA-65`, `Approver`), atau melewati kebijakan *Step-Up*.
   - Setiap keluaran AI wajib berakhir sebagai `DraftTicket` tidak mengikat yang baru dieksekusi oleh `atago-client-engine` setelah **1 ketukan konfirmasi eksplisit manusia**.
2. **Isolasi Mutlak dari Jalur Kritis Kasir (`0 ms` Fail-Open):**
   - Jalur penjualan tunai reguler (`SAD §6.2`, maks. 2 aksi) **dilarang** bergantung pada `atago-neuro`.
   - Setiap tugas AI wajib memiliki `CancellationToken` (`< 50 ms`) dan `hard_deadline_ms`. Ketukan bayar manual, `onTrimMemory`, OOM, atau kegagalan sensor/Swarm/Cloud wajib langsung ***fail-open* ke input manual kasir (`0 ms` lag)**.
3. **Kontrak Inti & Vektor Emas Tak Tersentuh:**
   - Kontrak byte `SAD §4`, Vektor Emas `001`–`004`, fungsi murni `admit()`, dan `JournalPolicy` tidak boleh berubah satu byte pun karena Fase 13.
4. **Batasan Fisika & Perangkat Keras (Jujur & Terukur):**
   - **Batas Memori Proses `:neuro`:** `<= 150 MB` pada Mode Tier-0/MVP (`13A`–`13B`); `<= 650–900 MB` *peak RSS* pada node *Swarm* / `T-MAC` (`13C`).
   - **Batas Media Penyimpanan:** APK dasar bertambah `0 MB` bobot ML. Paket model `13C` (`~1.2–4 GB`) adalah *Wi-Fi Pack* opsional.
   - **Auto-Probe Storage (`UFS` vs `eMMC`):** *Flash streaming / expert paging* otomatis dinonaktifkan pada perangkat ber-eMMC lambat (otomatis turun ke Mode Tier-0 + LAN/Cloud).
   - **Batas Input & Eksekusi:** Ukuran foto pra-proses `<= 2 MiB`; konteks LLM `max_ctx <= 1024`; aturan *Crystallizer* memiliki *hard gas limit* (maks. `4.096` langkah DAG); panjang antrean *deferred queue* berbatas eksplisit.
   - **Batas Kognitif:** Teks-LLM (sebesar 14B sekalipun) **tidak diklaim** mampu membaca tulisan tangan cakar ayam parah tanpa *Vision Encoder* (VLM); akurasi lapangan tidak pernah diklaim 100% tanpa konfirmasi manusia.

---

## 4. Arsitektur Keamanan Berlapis AI (*Defense-in-Depth & Threat Model*)

### 4.1 Tujuh Pagar Keamanan Wajib
1. **Isolasi Proses OS (*Process Sandboxing `:neuro`*):**
   - Seluruh kode C/C++/runtime ML (`T-MAC`, `RWKV-7`, VLM, codec gambar) dikurung dalam proses OS terpisah (`android:process=":neuro"` dengan `isolatedProcess="true"` di Android; *child process* IPC berbatas di Desktop).
   - Proses `:neuro` **secara fisik tidak berbagi *virtual address space*** dengan `LockedKeyPage` (`mlock`), DEK SQLCipher, PIN, maupun kunci privat Ed25519/ML-DSA-65. Bug *memory corruption* atau OOM di runtime ML tidak dapat mencuri kunci dan tidak menjatuhkan proses utama kasir.
2. **Zero-HPP 4-Lapis + Pertahanan *Activation Inversion* di *Swarm*:**
   - **Lapis 1–3 (Warisan `SAD §8.2`):** SQL `FORCE RLS`, kontrak `atago-ffi`, dan `RoleScopedNeuroBridge` (`CashierContextView` tanpa field HPP/margin vs `OwnerContextView` `ZeroizeOnDrop`) + pemisahan tabel `neuro_episodic_memory` per peran di SQLCipher.
   - **Lapis 4 (*Role-Bound Swarm* Mutlak):** Seluruh inferensi **`OwnerContextView`** (HPP MAC, modal, margin, laba, arus kas) **dilarang keras** melewati node ber-role `Cashier` di *LAN Tensor-Swarm* (karena aktivasi teks bisnis pada node kasir yang di-*root* tetap rentan inferensi statistik); kueri Owner hanya dieksekusi pada perangkat Owner atau node berotorisasi `Owner`. *Numeric Blindness Wrapper* diturunkan perannya menjadi lapis pengaman tambahan khusus untuk narasi non-HPP.
3. **Anti-TOCTOU & Pembersihan Sesi (`epoch_session_gen`):**
   - Setiap tugas inferensi, *state* `RWKV-7`, paket *Swarm*, dan `DraftTicket` mengikat `epoch_session_gen: u64`.
   - Saat `SessionLocked` (*idle lock* 5 menit, ganti shift, atau `PinWipe`), proses segera membatalkan semua tugas in-flight (`< 50 ms`), memutus sesi *Swarm*, memanggil `zeroize` + `munmap`/`madvise(MADV_DONTNEED)` pada seluruh buffer/state di RAM, dan menolak semua hasil ber-generasi lama.
4. **Pertahanan *Prompt Injection* Nota & *Non-Turing Crystallizer*:**
   - Seluruh teks dari foto nota, OCR, barcode, dan suara diperlakukan sebagai **data tidak tepercaya (*untrusted data plane*)** yang terpisah secara struktural dari instruksi sistem.
   - Aturan hasil *Vanishing AI Crystallizer* wajib berupa **Non-Turing Bounded DAG** (tanpa loop tak terbatas, tanpa rekursi, tanpa regex eksponensial/ReDoS, dengan *hard gas limit*) dan tidak dapat mengaktifkan aksi di luar daftar `DraftTicket` legal.
5. **Keamanan Transpor *LAN Tensor-Swarm* (`12A` mTLS):**
   - Berjalan eksklusif di atas `mTLS 1.3 + X25519MLKEM768` dengan sertifikat *roster-first* milik `tenant_id` yang sama dan status perangkat `ACTIVE`. Perangkat `STALE`/`REVOKED` langsung ditolak pada jabat tangan TLS. Dilarang keras memakai `http://`/`ws://`/UDP polos di LAN.
6. **Zero-Trust Streaming Verifier & Anti-Rollback OTA:**
   - Unduhan paket model/adaptor diverifikasi `BLAKE3` per potongan `1 MiB` (`<= 2 MiB` RAM), disahkan manifes `Ed25519` dengan `manifest_seq` monoton anti-*downgrade*, dilindungi `kill_switch_mask`, dan dilengkapi *crash-loop guard* (2x crash/OOM pada `:neuro` otomatis turun mulus ke Mode Tier-0 Deterministik).
7. **Privasi Cloud (`UU PDP`), *PII Redactor*, & Higiene Log:**
   - Cloud Escalation (`/v1/b/ai/...`) **mati secara bawaan (*opt-in*)**, wajib melewati *Structural Allowlist PII Redactor* (nama/telepon/alamat disamarkan ke `CUST_01`/`<REDACTED>`) + pratinjau layar sebelum kirim, hanya mengirim baris mentah (bukan katalog penuh/HPP), menegakkan kuota + `max_output_tokens` per tenant, dan melarang pencatatan foto, teks nota mentah, token, PIN, DEK, atau aktivasi ke `RejectLog`, *Blackbox Ring Buffer*, `VictoriaLogs`, `stdout`, atau `stderr`.
   - **Batas Redaksi Piksel *Crop* (`<= 512 KiB`):** *Allowlist PII Redactor* menyaring bidang teks terstruktur, namun piksel gambar potongan nota tetap berisiko memuat nama, nomor HP, rekening, atau tanda tangan. Pengiriman *crop* gambar ke Cloud VLM mewajibkan *bounding-box masking* pra-kirim atas area header/identitas (atau persetujuan eksplisit `UU PDP` di pratinjau layar).

### 4.2 Threat Model Ringkas Khusus AI

| Ancaman | Mekanisme Pertahanan `atago-neuro v1` |
|---|---|
| **Halusinasi SKU / salah hitung uang oleh AI** | Diblokir *Dynamic Catalog Grammar* + *Zero-Float `SymbolicCritic`* + persetujuan 1 ketuk manusia (tidak pernah menyentuh `admit()`). |
| **Kebocoran HPP ke kasir via AI / memori episodik** | `RoleScopedNeuroBridge` (*typestate*), SQLCipher per peran, `epoch_session_gen` zeroize saat ganti shift. |
| **HP kasir di-*root* mencoba *activation inversion* di *LAN Swarm*** | *Role-Bound Swarm* Mutlak (inferensi `OwnerContextView` dilarang menyentuh node `Cashier`); *Numeric Blindness Wrapper* khusus tambahan narasi non-HPP. |
| **Bug C++ / OOM di `llama.cpp` / `T-MAC` / codec gambar** | Proses OS terisolasi `:neuro` (`isolatedProcess`): nol akses ke `LockedKeyPage`/DEK, kasir tidak ikut crash, *crash-loop guard* turun ke Tier-0. |
| ***Prompt injection* tersembunyi di cetakan nota palsu** | Pemisahan *data plane*, *Non-Turing Bounded DAG* dengan *gas limit*, validasi `SymbolicCritic`, dan manusia tetap mengonfirmasi `DraftTicket`. |
| **Racun memori *Living State* akibat `sale_reversal` / *drift*** | *Epoch-Anchored Re-Seeding* pada `Checkpoint Epoch V6` + kunci `BLAKE3(model_sha256 \|\| role_tag \|\| schema_version \|\| last_server_seq)`. |
| **Model OTA dimodifikasi / *downgrade* ke versi rentan** | Verifikasi *streaming* `BLAKE3` + tanda tangan `Ed25519` + `manifest_seq` monoton + `kill_switch_mask`. |
| **Penyadapan paket *LAN Swarm* di Wi-Fi toko** | Wajib `12A` `mTLS 1.3 + X25519MLKEM768` + sertifikat *roster-first* perangkat `ACTIVE`. |

---

## 5. *Automated Eval Gate* (`atago-neuro-eval`) & Syarat Lulus (*DoD*)

Tidak ada perubahan aturan `Tier-0`, DAG *Crystallizer*, grammar, atau paket model yang boleh dirilis sebelum lulus `Golden Benchmark` (`>= 200` kasus nyata Sembako, Toko Bangunan, & F&B):
- `hallucinated_sku == 0%` (mutlak)
- `zero_hpp_leak_tests == 100%` (mutlak, termasuk uji `SessionLocked`, `ShiftChange`, dan *Numeric Blindness*)
- `math_exact >= 98%` pada nota cetak/semi-rapi
- `fail_open_cashier_lag_ms == 0` saat `:neuro` di-kill/OOM
- `peak_rss_mb` dan `p95_latency_ms` lolos anggaran perangkat target, serta `./scripts/gates.sh` penuh `13/13` hijau (0 peringatan).
