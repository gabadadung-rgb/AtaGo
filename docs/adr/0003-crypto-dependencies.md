# ADR-0003: Pustaka kriptografi Langkah 1

## Konteks
Langkah 1 membutuhkan BLAKE3 dan verifikasi Ed25519 murni (K1, K11). SAD tidak menyebut nama pustaka.

## Keputusan
- Hash: crate `blake3`.
- Ed25519: crate `ed25519-dalek`. Produksi memakai verifikasi standar RFC 8032 (`verify`). Penandatanganan dipakai hanya pada uji, dengan seed publik RFC 8032.
- Versi tepatnya dikunci oleh `Cargo.lock` yang di-commit.

## Konsekuensi
- Mode verifikasi ketat (penolakan input lemah atau malleable) diputuskan oleh ADR-0008 dan sudah diimplementasikan di `signature.rs`. `TODO(spec)` terkait sudah dihapus.
- ML-DSA-65 belum dipakai pada Langkah 1.

## Pembaruan
Butir verifikasi Ed25519 di atas digantikan oleh ADR-0008: mode ketat (`verify_strict`).
