# Changelog

Format mengikuti [Keep a Changelog](https://keepachangelog.com/). Versi mengikuti SAD v0.4.0.

## [Unreleased]

### Added
- Workspace Rust dengan crate `atago-core` (Langkah 1 SAD v0.4.0 Bagian 12).
- Encoder CBOR deterministik minimal (RFC 8949 §4.2.1), lihat ADR-0002.
- Penyusun payload `{schema, type, body{actor_id}}`.
- Preimage perangkat (123 byte) dan preimage rantai (139 byte) untuk Vektor Emas 001.
- Hash rantai `BLAKE3` dan verifikasi Ed25519 murni (RFC 8032), lihat ADR-0003.
- Uji vektor emas 001 (`crates/atago-core/tests/golden_vector_001.rs`).
- Dokumen acuan: `CLAUDE.md`, `docs/SAD-v0.4.0.md`, `docs/vektor-emas-001.md`.
- ADR-0001 sampai ADR-0003.

### Catatan
- Entri di atas baru dianggap sah setelah `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, dan `cargo test` lulus. Lihat `ROADMAP.md`.
