# ADR-0091: Dua koneksi berebut satu rantai (Irisan 6F-3)

**Status:** Diterima (2026-11-24).
**Konteks:** Langkah 6, SAD v0.4.4 Bagian 7.2, 7.3 butir 4, Bagian 9.2 baris 16.
**Terkait:** ADR-0085, ADR-0089, ADR-0090; `scripts/mut6f3.sh`.

## Konteks
Skenario 16 meminta dua worker pada satu tenant menghasilkan satu rantai dari genesis. Skenario 10
(ADR-0089) sudah membuktikan retry lewat loop, tetapi dengan tabrakan yang disuntik secara
berurutan tanpa thread. Belum ada bukti dengan dua koneksi nyata yang bersaing.

## Keputusan
1. Satu uji, `two_threads_race_one_chain` di `db_process.rs`, hanya uji tanpa kode produksi.
   Thread A menjalankan `process_batch` untuk event `C1` (jalur `admit()` Production penuh).
   Thread B menerapkan satu event pesaing lewat `apply_event_with_retry`. Koneksi dan peran
   terpisah.
2. `GatedSigner` membuat segel pertama tiap pihak menunggu sampai kedua pihak tiba, setelah
   kepala dibaca dan sebelum `apply_admitted()`. Keduanya menyegel di atas kepala yang sama dan
   indeks unik memutuskan pemenang. Batas tunggu 10 detik; waktu habis menjadi galat, sehingga
   uji gagal dan tidak lolos tanpa balapan nyata. Segel retry tidak menunggu.
3. Asersi tidak bergantung pada pemenang: dua baris di ledger, tepat satu genesis, anak berbeda
   untuk induk berbeda, rantai menyambung dengan hash yang dihitung ulang, baris inbox ditandai,
   tidak ada `Stuck`, dan jumlah segel tepat 3 (dua pertama bertabrakan, satu retry).
4. Tidak ada fixture baru. Pesaing memakai `make_rival` yang sudah ada.

## Alternatif yang ditolak
- Perangkat kedua dengan tanda tangan Production (generator baru, kunci baru, `dilithium-py`):
  biaya besar, tidak menambah bukti, karena properti yang diuji hidup di `apply_admitted()` dan
  retry, bukan di `admit()`.

## Konsekuensi
- Tidak ada migrasi, tidak ada perubahan kode produksi.
- SAD 7.2 melarang dua proses per tenant di produksi. Uji ini membuktikan indeks unik dan retry
  menjaga satu rantai bila aturan itu dilanggar, bukan bahwa dua worker aman dipakai.

## Bukti (dijalankan pemilik di WSL, 2026-11-24)
- Enam putaran berturut-turut hijau; `db_process` 17/17.
- `scripts/mut6f3.sh` (mutasi manual):

| Mutan | Isi | Dibunuh oleh |
|---|---|---|
| M1 | `MAX_CHAIN_RETRIES` 8 menjadi 0 | `loop_retries_a_chain_collision_without_forking`, `two_threads_race_one_chain` |
| M2 | `retry_allowed` menolak `ChainFork` | `loop_marks_stuck_when_every_chain_attempt_forks`, `loop_retries_a_chain_collision_without_forking`, `two_threads_race_one_chain` |
| M3 | gerbang dimatikan | `two_threads_race_one_chain` (asersi jumlah segel), tiga putaran |
| M4 | `claim_batch` tanpa `SKIP LOCKED` | `db_process` selamat; `db_worker`: `concurrent_workers_claim_disjoint_rows_with_skip_locked` (timeout) |

## Batas bukti (jujur)
- Satu loop dan satu penerap, bukan dua loop penuh. Skenario 16 penuh menunggu Langkah 7.
- Uji tidak pernah merah karena perilaku (kode sudah benar); buktinya mutan.
- Kepala perangkat sengaja tidak diasersi: pesaing mengirim kepala nol, sehingga nilainya
  bergantung pada pemenang dan merupakan artefak uji.
- Dua worker pada perangkat yang sama tidak diuji (ADR-0085 butir 3).
- M4 terbunuh lewat timeout, bukan klaim ganda, dan oleh uji lama, bukan uji baru.
- Jalur sukses utuh untuk dua loop lewat `admit()` Production tidak terbukti.
- Skrip mutasi awalnya salah menangkap nama uji (hanya `panicked`); diperbaiki. Mutasi manual.

## TODO(spec)
- "Maks. 8 kali" menghitung percobaan pertama atau tidak (SAD 7.3 butir 4).
