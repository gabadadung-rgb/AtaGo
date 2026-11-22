# ADR-0079a: Dependensi klien PostgreSQL sinkron dan pengecualian supply-chain

Status: Diterima (2026-11-22): `scripts/check_deny.sh` dan `scripts/gates.sh` 12/12
hijau dengan dependensi `postgres =0.19.14` di `atago-admit`. Irisan 6B-2 masih
berjalan (Langkah 6 belum Selesai, ADR-0032).

## Konteks

ADR-0077 memutuskan crate `postgres` (rust-postgres, API sinkron) untuk `atago-admit`.
Uji coba di salinan `/tmp` (bukan repo) memberi angka berikut:

- `Cargo.lock` naik dari 86 menjadi 145 paket (+59), hampir semuanya dari tumpukan
  tokio/tokio-postgres.
- `cargo deny check advisories`: ok. `sources`: ok. `licenses` (oleh cargo deny): ok.
- Audit lisensi independen di `scripts/check_deny.sh` menolak 6 paket karena 3 ekspresi
  SPDX belum ada di `ALLOWED_EXPRESSIONS`.
- `[bans] multiple-versions = "deny"` menolak 3 duplikat versi.

SAD v0.4.4 tidak menetapkan klien database maupun kebijakan supply-chain untuknya. Ini
keputusan pemilik proyek yang diikat oleh ADR ini.

## Keputusan

### 1. Lisensi: 3 ekspresi ditambahkan ke `ALLOWED_EXPRESSIONS`

`ALLOWED_EXPRESSIONS` di `scripts/check_deny.sh` adalah himpunan string SPDX persis
(audit independen, lebih ketat dari cargo-deny yang mengevaluasi OR). Tiga ekspresi
berikut ditambahkan, mengikuti pola entri yang sudah ada:

| Ekspresi | Paket yang membawanya |
|---|---|
| `Zlib OR Apache-2.0 OR MIT` | objc2-core-foundation, objc2-system-configuration, tinyvec |
| `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | r-efi |
| `Apache-2.0 OR BSL-1.0 OR MIT` | wasite, whoami |

`deny.toml [licenses] allow` **tidak** diubah. Ekspresi OR diterima karena minimal satu
alternatif ada di daftar allow (MIT, Apache-2.0, Zlib), sama seperti cara cargo deny
bekerja.

Catatan r-efi: string yang diizinkan memuat opsi `LGPL-2.1-or-later`. Kita memakai opsi
MIT. Opsi LGPL **tidak** dihapus dari string; hanya dinyatakan di sini agar pembaca tahu
apa yang ada di daftar.

### 2. Bans: 3 entri `skip`

`[bans] multiple-versions = "deny"` menolak tiga duplikat. Tabel berikut memisahkan
state verifikasi. "Lock HEAD" = `18ff481` (sebelum dependensi `postgres`).

| Crate | Versi lama (di lock HEAD) | Rantai lama | Versi baru (dari spike /tmp) | Alasan |
|---|---|---|---|---|
| getrandom | 0.2.17 (baris 327-329) | **terbukti**: `atago-vault-platform` | 0.4.3 (lewat `rand 0.10.4`) | lihat 2a |
| wasi | 0.11.1+wasi-snapshot-preview1 (baris 752-754) | **belum ditelusuri**: `cargo tree -i` di host kosong, paket target-specific; perlu `--target all` | 0.14.7 (lewat `wasite`, `whoami`) | target: paket hanya untuk target wasm; tidak dikompilasi di Linux, tetapi cargo deny memeriksa semua target |
| fallible-iterator | 0.3.0 (baris 297-299) | **terbukti**: `rusqlite 0.43.0` ke `atago-vault-sql` | 0.2.0 (`postgres`) | API: `postgres` mensyaratkan 0.2, `rusqlite` mensyaratkan 0.3; tidak ada jalur yang memakai keduanya di proses yang sama |

Tiga versi baru (0.4.3, 0.14.7, 0.2.0) **belum ada di `Cargo.lock` HEAD**; semua nilai
itu dari spike `/tmp` (Blok Q) dan akan dikonfirmasi saat dependensi ditambahkan.

Format `skip` dan alasan, terbukti di commit dependency (`cargo-deny 0.21.0`,
`postgres =0.19.14`, `check_deny exit: 0`, `gates 12/12`):

1. Skip satu versi per crate (versi lama) diterima. Versi ketiga di masa depan tetap
   memicu galat.
2. `wasi@0.11.1` (tanpa build-metadata) cocok. Lock memuat `0.11.1+wasi-snapshot-preview1`,
   dan `multiple-versions` tidak melaporkan `wasi`.
3. Kolom `reason` didukung dan parse. Entri `syn` yang ada tidak memakainya, tetapi
   entri baru kita parse tanpa galat.

### 2a. Dasar "dapat diterima" untuk getrandom

Fakta berujuk baris (dari uji coba `/tmp`, `postgres 0.19.14`, `rand 0.10.4`,
`postgres-protocol 0.6.12`):

1. Rantai hanya satu: `getrandom 0.4.3` ke `rand 0.10.4` ke `postgres-protocol 0.6.12` /
   `tokio-postgres 0.7.18` ke `postgres 0.19.14` ke `atago-admit`. Hanya `atago-admit`
   yang menariknya.
2. `rand` dipakai `postgres-protocol` di `src/authentication/sasl.rs:149,152` dan
   `src/password/mod.rs:32` (SCRAM-SHA-256). Sumbernya `rand::rng()`.
3. `ThreadRng` disemai dan di-reseed lewat `SysRng` -
   `rand-0.10.4/src/rngs/thread.rs:63` (reseed) dan `:184` (initial seeding). `SysRng`
   adalah re-ekspor `getrandom` (`rand-0.10.4/src/rngs/mod.rs:119`). Fitur
   `sys_rng = ["dep:getrandom", "getrandom/sys_rng"]` aktif secara default,
   `thread_rng` menariknya (`rand-0.10.4/Cargo.toml`).
4. `check_core_no_getrandom.sh` hanya menjaga `atago-core` (SAD 4.1, ADR-0068/0069).
   Jalur ini ada di `atago-admit`, di luar cakupan gerbang itu.

Framing keputusan: duplikasi versi `getrandom` (0.2.17 dan 0.4.3) dalam lockfile,
keduanya membaca OS CSPRNG. Risiko sesungguhnya adalah **higiene dependensi**, bukan
kelemahan kriptografis. Dasar "dapat diterima" adalah butir 4.

Hipotesis / TODO(spec), **tidak** diklaim sebagai fakta:

- Apakah jalur SCRAM benar-benar terpakai di produksi. Bergantung pada transport dan
  metode auth produksi, keduanya TODO(spec) di ADR-0077.
- Mekanisme `getrandom 0.2.17` (sisi `atago-vault-platform`). Di lock HEAD ia terbukti
  ada dan rantainya terbukti; mekanisme penyemaiannya belum dibaca di sesi ini.

## Alternatif yang tidak dipilih

- Menambah enam string persis ke `ALLOWED_EXPRESSIONS` (bukan tiga). Ditolak: hanya ada
  tiga ekspresi berbeda; enam paket berbagi tiga string.
- Mengubah logika audit menjadi evaluasi OR. Ditolak: pola yang ada memang himpunan
  string persis, dan cargo deny sudah mengevaluasi OR. Menambah string mengikuti pola.
- Menunda klien nyata dengan trait dan tiruan. Sudah ditolak pemilik di ADR-0077.

## Konsekuensi

- `deny.toml` dan `scripts/check_deny.sh` berubah. `scripts/test_check_deny.sh` mengunci
  baris efektif kedua berkas dan **sudah merah di HEAD bersih sejak `807f348`** (1 dari
  56 uji gagal) sebelum perubahan ini; setelah 0079a ia akan makin merah. Karena uji itu
  **tidak** dijalankan `scripts/gates.sh`, tidak ada gerbang yang menjadi merah.
  Perbaikan dan pemasangan uji itu masuk **ADR-0079b**, terpisah.
- Komentar header `deny.toml` saat ini menulis "Exceptions (bans.skip) must carry a
  written reason. There are none today.", padahal dua entri `syn` sudah ada. Diperbaiki
  di ADR-0079a ini (keputusan pemilik), karena 0079a yang menyentuh berkas itu dan
  perbaikan komentar tidak memengaruhi `effective_lines` yang dikunci uji.
- `atago-core` tidak terpengaruh; `check_core_no_getrandom.sh` tetap hijau karena
  `postgres` hanya masuk ke `atago-admit`.
- Build dan clippy dengan dependensi baru teruji di commit dependency (`gates 12/12`).
- Versi dipin eksak (`postgres = "=0.19.14"`) sesuai ADR-0077 butir 1 ("versi tepat").
  `cargo update` tidak menaikkan ke 0.19.15 tanpa commit baru. ADR-0077 sendiri belum
  diubah; amandemennya (status + versi eksak) menunggu 6B-2 lulus gates.
- Urutan commit dipisah (gate policy dasar dulu, dependency + skip kedua) karena
  `unnecessary-skip` menolak entri `skip` untuk crate yang belum punya duplikat. Itu
  perilaku `cargo-deny 0.21.0`, bukan kegagalan desain ADR; dicatat di sini agar
  ADR-0079b tidak mengulang percobaan yang sama.

## Di luar cakupan

Metode koneksi uji DB (superuser + `SET LOCAL ROLE atago_admit`, keterbatasannya, dan
`TODO(spec)` kredensial produksi) ditetapkan di Tahap 1 6B-2, bukan di sini. ADR ini
tidak membahas klien.
