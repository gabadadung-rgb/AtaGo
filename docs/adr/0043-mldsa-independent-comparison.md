# ADR-0043: Syarat produksi `ml-dsa` lewat pembanding independen

## Status
Diterima. Bukan audit pihak ketiga. Tidak mengubah kontrak byte, `src/`, `tests/`, Vektor Emas 001
sampai 004, atau SAD v0.4.2.

## Konteks
ADR-0034 Konsekuensi menulis syarat sebelum produksi: "audit pihak ketiga atau pembanding independen
yang lulus pada korpus yang lebih luas". Keduanya setara. Proyek belum punya auditor, kriteria audit,
atau anggaran audit, sehingga jalur audit belum bisa dimulai. `ROADMAP` menulis "Audit independen
pustaka `ml-dsa`", yang menyiratkan jalur audit saja.

Tiga lapis bukti ADR-0034 Keputusan 3 sudah dieksekusi di sub-langkah 5b dan 5c-2:
- 3a: Wycheproof `mldsa_65_verify_test.json`, 210 kasus (`tests/mldsa_wycheproof.rs`, ADR-0035 butir 10a).
- 3b: tanda tangan `dilithium-py` 1.5.1 diterima `ml-dsa` (ADR-0035 butir 10b, ADR-0037).
- 3c: masukan acak dan rusak tidak menimbulkan panik (ADR-0035 butir 10c).

## Keputusan
1. Syarat produksi `ml-dsa` dipenuhi lewat jalur "pembanding independen pada korpus lebih luas",
   bukan audit pihak ketiga.
2. "Korpus lebih luas" berarti tiga lapis di atas.
3. Ini bukan audit. Tidak ada laporan pihak ketiga dan tidak ada klaim "pustaka bebas cacat". Bukti
   berupa eksekusi pada korpus tertentu yang dapat diulang lewat `cargo test`.
4. Risiko diterima: pembanding membuktikan kesesuaian pada korpus, bukan kebebasan cacat.
5. Pemicu tinjauan ulang audit pihak ketiga:
   a. Advisory atau CVE untuk `ml-dsa` atau dependensi transitifnya.
   b. `ml-dsa` dinaikkan melampaui 0.1.2 di `Cargo.lock`.
   c. `cargo-fuzz` menemukan crash atau perilaku tak terduga di jalur verifikasi.
6. Tidak ada perubahan kode. ADR ini hanya mencatat keputusan.

## Bukti
- Wycheproof (commit `65ca4947...`, SHA-256 `1ca235f6...`): `ml-dsa` mentah selaras pada 205 dari 210
  kasus, nol ketidakcocokan. Lima kasus dilewati karena konteks lebih dari 255 byte, sedangkan kode kita
  selalu memakai konteks kosong (ADR-0035 butir 2). `verify_mldsa65` menolak 131 dari 131 kasus tidak
  sah dan menerima 75 dari 79 kasus sah. Empat penyimpangan sadar dikunci per tcId: 73 dan 161
  (`t1` nol), 3 dan 4 (konteks tidak kosong).
- `dilithium-py`: tanda tangan atas preimage perangkat, termasuk pemalsuan `t1 = 0` dan kunci nol
  (ADR-0035 butir 10b). Sembilan pasang preimage dan tanda tangan di ADR-0037.
- Uji acak dan rusak tanpa panik (ADR-0035 butir 10c).

## Batas bukti (jujur)
- Bukan audit pihak ketiga. Kata "audit" tidak boleh dipakai untuk merujuk ADR ini.
- `dilithium-py` hanya pembuat tanda tangan. Yang diuji adalah penerimaan `ml-dsa`, bukan kebenaran
  `dilithium-py`.
- Wycheproof adalah korpus terbatas, bukan bukti untuk semua masukan.
- `ml-dsa` adalah pustaka pihak ketiga (RustCrypto) dan tetap tidak diaudit independen.
- Determinisme antar mesin belum terbukti (menunggu CI, Langkah 7).

## Konsekuensi
- `ROADMAP` butir syarat produksi direkonsiliasi ke ADR ini.
- `ADR-0034` mendapat rujukan ke ADR ini. ADR-0035 dan ADR-0037 tidak diubah.
- Syarat produksi lain (`cargo-deny`, `cargo-fuzz`, penolakan kunci degenerate saat enrollment,
  perluasan gerbang build, determinisme antar mesin) tidak berubah.
