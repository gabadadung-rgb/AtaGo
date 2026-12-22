# G-FIELD-0b Field Validation Report — Two-Device LAN Wire (`mTLS 1.3 + X25519MLKEM768` & `LanPiiSyncBatch`)

- **Date:** 2026-12-22 (`2026-12-22T01:58:56Z` – `2026-12-22T01:59:09Z`)
- **Topology:** Ubuntu host (`wlo1`, `192.168.88.42/24`, OpenSSL `3.5.5`) ↔ Samsung `SM-A085F` (`R9RL906P2CA`, `wlan0`, `192.168.88.28/24`, Android 17 / One UI 9.0, static OpenSSL `3.5.5` for `aarch64-linux-android`)
- **Harness:** `crates/atago-client-engine/examples/gfield0b_lan_wire.rs` (zero production `src/` changes, `LanAddressMode::Production`, ephemeral seed via `ATAGO_GFIELD0B_TEST_SEED` — zero hardcoded keys, zero raw PII logged)
- **Status:** **PASS (`G-FIELD-0b` marked `[x]` in `ROADMAP.md`)**

## Bidirectional Wire Verification (`3/3` Scenarios, Both Directions)

### Direction A — Host Listener (`192.168.88.42:30771`) ← SM-A085F Client (`192.168.88.28`)
- **Timestamp:** `2026-12-22T01:58:56Z` (`~/Downloads/gfield0_b_wire_dir_a.log`)
- **S1 Positive (`mTLS 1.3 + X25519MLKEM768`, `lan_hello` `pii_sync_v = 1`, `LanPiiSyncBatch`):**
  - Client cert SHA-256 prefix: `6f8b39c7f07e`, server cert SHA-256 prefix: `e7074a5e7096`
  - Uncompressed canonical CBOR exchange: client → host `647` bytes (1 signed `ATAGO_PII_V1:` upsert + 1 `ACTIVE` key, hash `13f8875ebb90`), host → client `858` bytes (1 historical tombstone + 2 verify keys incl. rotated `VERIFY_ONLY`, hash `5379df817478`)
- **S2 Negative (fail-closed):**
  - Unlisted rogue device cert: rejected (`RosterVerificationFailed`)
  - Valid `device_id` with mismatched Ed25519 key: rejected (`RosterVerificationFailed`)
  - Plain non-TLS TCP HTTP probe: rejected (`TlsHandshakeFailed`)
- **S3 Reconnect & Drain Contract:**
  - Abrupt TCP drop mid-session handled cleanly (`recv batch failed: Io`); listener stayed up and accepted reconnect
  - Session #2 completed `lan_hello` (`pii_sync_v = 1`) + `LanPiiSyncBatch` (`647` / `858` bytes, rx hash `daac7905cc43`)
  - `RecoveryDrainOnly` `upload_only: true` request encoding & fail-closed `ACTIVE` pull item check passed (`upload_only_drain_ok=true`)

### Direction B — SM-A085F Listener (`192.168.88.28:30771`) ← Host Client (`192.168.88.42`)
- **Timestamp:** `2026-12-22T01:59:09Z` (`~/Downloads/gfield0_b_wire_dir_b.log`)
- **S1 Positive:** server cert prefix `6ea4768264ec`, client cert prefix `c95b3c3e79a4`, `647` bytes upsert (hash `ffde97331cf8`) ↔ `858` bytes tombstone + rotated key (hash `8fe322341940`), `pii_sync_v = 1`
- **S2 Negative:** rogue rejected (`RosterVerificationFailed`), key mismatch rejected (`RosterVerificationFailed`), plain TCP rejected (`TlsHandshakeFailed`)
- **S3 Reconnect & Drain Contract:** abrupt drop recovered (`rx_hash=091b6867e875`), `upload_only_drain_ok=true`

## Host LAN & `H5` Suite (`51/51` Verified)

- `atago-client-engine`: `h5_eta1_pii_client` (`4/4`), `lan_certificate` (`7/7`), `lan_transport` (`32/32`)
- `atago-agent`: `h5_eta2_agent_pii` (`1/1`), `local_ca_name_constraints` (`1/1`)
- `atago-ffi`: `h5_eta2_ffi_pii` (`1/1`)
- `atago-sim`: `scenario_h5_pii_sidechannel` (`5/5`, bit-identical 2-run determinism)

## Honest Scope Notes & Remaining `G-FIELD-1` Risks

- **Wire carrier note:** Production `LanFrameKind` does not yet define a dedicated `LanPiiSyncBatch` enum variant, so the isolated harness transports canonical uncompressed `encode_lan_pii_batch` CBOR inside `LanFrameKind::LanEnvelopeBatch` with `negotiated_dict_id = None` (zero `AGZ\x01` compression). Dedicated `LanFrameKind` dispatch belongs to `12B-5γ`.
- **Android OpenSSL note:** Static OpenSSL `3.5.5` was built temporarily to validate `X25519MLKEM768` on `aarch64-linux-android` (matching host OpenSSL `3.5.5`); production Android APK packaging must likewise ship OpenSSL `>= 3.5` (or equivalent hybrid key-exchange provider).
- **Deferred to `G-FIELD-1`:** Multi-peer (`3+` devices) LAN contention, failover, sustained throughput, and power-loss / Wi-Fi roaming stress testing remain under `G-FIELD-1`.

## Cleanup

- Removed `/data/local/tmp/gfield0b_lan_wire` from `SM-A085F` and cleared temporary build caches (`~/.cache/atago-android-target`, `~/.cache/openssl-android-build`, `~/.opt/openssl-android-arm64`). Disk: `93G` avail.
- Logs saved under `~/Downloads/gfield0_b_wire_dir_a.log`, `~/Downloads/gfield0_b_wire_dir_b.log`, `~/Downloads/gfield0_b_openssl35.log`, and `~/Downloads/gfield0_b_android_build.log`.
