# ADR-0030: Tahap C `admit()`: pemeriksaan #9 sampai #12

## Konteks
ADR-0026 membagi perakitan `admit()` menjadi irisan A, B, C, D. Tahap A (#1 sampai #3) dan B (#7, #4, #6, #8) sudah ada. Tahap C merakit #9 (drift jam), #10 (jurnal), #11 (kapabilitas aktor), dan #12 (step-up) dari fungsi yang sudah teruji. SAD bagian 5 mendaftar masukan tahap ini, tetapi tidak menentukan perilaku saat masukan tidak ada.

## Keputusan
1. `Shaped` membawa `&'a TypeRegistry` dari `ShapeInput`. Pemeriksaan #3 dan #12 memakai registry yang sama, sejalan dengan ADR-0028 (nilai bukti tidak boleh dipasangkan dengan masukan lain).
2. Tenant, kunci publik owner, sertifikat aktor, dan material approver datang dari pemanggil lewat `AuthorizeInput`. Tahap ini tidak mencari apa pun. `tenant_id` berasal dari sesi (ADR-0021 butir 2).
3. Masukan tidak ada gagal tertutup, tanpa kode tolak baru:
   - `actor_cert = None` menghasilkan `FORBIDDEN_CAPABILITY`.
   - Untuk tipe step-up, material approver, `sig_approver_ed25519`, atau `approver_actor_id` yang kurang menghasilkan `STEP_UP_REQUIRED`.
   - Tipe non-step-up mengabaikan semua field approver. `TODO(spec)` ADR-0023 tetap terbuka.
4. Kunci approver terikat ke id amplop lewat `ActorRecord`. Jika `record.actor_id` berbeda dari `approver_actor_id` di amplop, hasilnya `STEP_UP_REQUIRED` (sejajar dengan ADR-0029).
5. `occurred_at` dibaca hanya dari `Shaped`. `clock_now_micros` adalah medan bernama di `AuthorizeInput`, sehingga keduanya tidak bisa tertukar.
6. Tahap C hidup di berkas baru `admit_stages_authorize.rs`, karena `admit_stages.rs` sudah lebih dari 200 baris. Ini menyimpang kecil dari ADR-0026 butir 2.
7. Data uji dengan payload baru dibuat oleh skrip independen (gaya `hitung_vektor_*.py`), bukan oleh tanda tangan di dalam uji, supaya pembuat dan pemeriksa tidak sama.

## Konsekuensi
- Kontrak untuk Langkah 6 (worker), `TODO(spec)`: `None` berarti "sudah dicari dan memang tidak ada". Galat pencarian database wajib ditangani pemanggil tanpa memanggil `admit()`. Jika tidak, event sah bisa ditolak permanen karena `REJECT` mengisi `processed_at` (SAD 7.3). Hal yang sama berlaku untuk `ActorRecord` (ADR-0029).
- Urutan #11 sebelum #12 dijamin oleh urutan dalam satu fungsi dan oleh uji, bukan oleh tipe.
- Kunci approver yang sama dengan kunci aktor tidak dilarang SAD. Perilakunya hanya dicatat.
- Kasus #10 dan pasangan "#9 lawan #10", "#10 lawan #11" belum diuji. Keduanya menunggu skrip fixture.
