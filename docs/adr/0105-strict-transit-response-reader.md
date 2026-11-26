# ADR-0105: Pembaca respons Transit yang ketat dan bukti zeroize kunci uji

## Konteks
`parse_transit_signature_response` (ADR-0102) mengambil tanda tangan dengan memotong string pada kata
`"signature"` di mana saja pada badan respons. Fungsi itu tidak membedakan kunci dari nilai, tidak
mendeteksi kunci ganda, tidak menolak kunci `errors`, menerima base64 yang tidak kanonis, dan menerima
versi seperti `v00`. Keputusan pemilik (2026-11-26): pembaca ditulis sendiri tanpa dependensi baru,
base64 harus kanonis, dan versi kunci mulai dari 1 tanpa nol di depan.

ADR-0101 mencatat kekhawatiran bahwa `ed25519-dalek` di `atago-admit` tidak dibersihkan dari RAM. Pemilik
menyetujui menyalakan fitur `zeroize`.

## Keputusan
1. Bentuk sah: satu objek JSON, `data` adalah objek, dan `data.signature` adalah string
   `vault:v<N>:<base64>` yang menghasilkan tepat 64 byte. Anggota lain dibaca sebagai JSON yang sah lalu
   dilewati.
2. Ditolak: tanda tangan di luar `data`, kunci `data` atau `signature` ganda, kunci `errors` di akar,
   kunci ber-escape pada akar dan pada `data`, teks setelah objek, badan terpotong, kedalaman sarang di
   atas `MAX_JSON_DEPTH` (16), karakter kontrol mentah dan escape tidak sah di dalam string, angka dengan
   nol di depan, base64 yang bit sisanya tidak nol, dan versi kunci selain angka tanpa nol di depan
   yang minimal 1.
3. Signature fungsi tidak berubah: `fn(&str) -> Option<[u8; 64]>`. Pemanggil (`sign_seal`) sudah memetakan
   semua kegagalan ke `SealSignerUnavailable`, sehingga sebab penolakan tidak dibedakan.
4. Kode dipindah ke `crates/atago-admit/src/transit_response.rs` dan diekspor ulang dari
   `openbao_seal_signer`, sehingga impor lama tidak berubah.
5. Dua pemeriksaan sengaja tidak dimutasi karena mutannya setara: pemeriksaan escape pada nilai
   `signature` (backslash bukan karakter base64, jadi dekoder sudah menolaknya) dan pemeriksaan bit sisa
   untuk padding satu `=` (hasilnya selalu 2 modulo 3 byte, sedangkan 64 adalah 1 modulo 3, jadi
   pemeriksaan panjang sudah menolaknya). Keduanya dinilai lewat penalaran, bukan alat.
6. `zeroize`: tidak ada perubahan `Cargo.toml`. `cargo tree -p atago-admit --features
   insecure-test-seal-key -e features -i ed25519-dalek` menunjukkan fitur `zeroize` aktif lewat fitur
   bawaan `ed25519-dalek` 3.0.0, dan sumbernya (`signing.rs`, di bawah `cfg(feature = "zeroize")`)
   menulis `impl Drop for SigningKey` yang menimpa `secret_key`, ditambah `ZeroizeOnDrop`.
7. Koreksi ADR-0102 butir yang menyebut `zeroize` "dipindahkan": `zeroize` ada di `[dependencies]` dan
   tetap ada di `[dev-dependencies]`.

## Konsekuensi
- Respons yang menaruh tanda tangan di tempat lain, menambah `errors`, atau berubah bentuk ditolak
  (gagal-tertutup) dan diperlakukan sebagai `SealSignerUnavailable`, tanpa penulisan ledger.
- Bukti: 27 uji di `openbao_response_parse_pure.rs`; `scripts/mut6g5a.sh` 15 mutan terbunuh, berkas
  pulih identik (`sha256`); `scripts/test_openbao_seal.sh` dan `scripts/test_openbao_tls.sh` lulus
  terhadap OpenBao v2.7.3 sungguhan; `scripts/gates.sh` 13/13.
- Batas bukti: mutasi manual dan hanya pada `transit_response.rs`; respons uji buatan sendiri ditambah
  satu mesin, satu versi OpenBao; `MAX_JSON_DEPTH` adalah pagar implementasi, bukan kontrak SAD.
- `zeroize` bergantung pada fitur bawaan `ed25519-dalek`. Bila suatu hari `default-features = false`
  dipasang, perlindungan itu hilang tanpa ada uji yang menggagalkan build. Penimpaan nol saat runtime
  juga belum diuji.
- SAD tidak perlu diubah oleh ADR ini.
