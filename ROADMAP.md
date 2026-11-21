
## Irisan 4E-1: record_event atomik (ADR-0071, Diusulkan)
- Modul `record` di `atago-vault-sql`: `RecordInput` dan `record_event(db, input)`. Satu transaksi: sisip `local_events`, upsert `device_head` (hex-64, `next_device_head`), sisip `sync_outbox` (status 0). Preimage pendek ditolak `InvalidLength`.
- Bukti: 7 tes integrasi (`tests/record_event.rs`), 9 mutan manual (M1 sampai M9): 8 terbunuh, M1 setara perilaku. `cargo fmt --check`, clippy `-D warnings`, dan `scripts/gates.sh` 12/12 hijau (2026-11-21).
- Belum (Irisan 4E-2): pemeriksaan `device_prev_hash` terhadap kepala tersimpan dan `event_id` preimage, gerbang `VaultSession::require_unlocked` (skenario 15), penandatanganan Ed25519 perangkat dan aktor (menunggu kunci aktor di keystore), skrip mutasi permanen di `scripts/`.
- Langkah 4 tetap **Berjalan**.
