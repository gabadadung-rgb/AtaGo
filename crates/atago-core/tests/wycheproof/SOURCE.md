# Sumber data Wycheproof

- Berkas: `mldsa_65_verify_test.json` (210 kasus: 79 sah, 131 tidak sah). Tidak diubah satu byte pun.
- Asal: https://github.com/C2SP/wycheproof, jalur `testvectors_v1/mldsa_65_verify_test.json`.
- Commit: `65ca494727a52944c204441c860b039e6786b99b` (diunduh 2026-11-18).
- SHA-256: `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034`.
- Lisensi: Apache-2.0. Salinannya ada di `LICENSE` di folder ini.
- Dipakai oleh: `tests/mldsa_wycheproof.rs` (ADR-0034 butir 3a, ADR-0035 butir 10a).
- Memeriksa keaslian: `sha256sum mldsa_65_verify_test.json` harus sama dengan nilai di atas.
