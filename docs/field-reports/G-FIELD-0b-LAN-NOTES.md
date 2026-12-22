# G-FIELD-0b Field Evidence Notes — Host LAN & PII Suite (Deferred Wire Check)

- **Date:** 2026-12-22
- **Topology:** Ubuntu host (`wlo1`, `192.168.88.42/24`) ↔ Samsung `SM-A085F` (`R9RL906P2CA`, `wlan0`, `192.168.88.28/24`, Android 17 / One UI 9.0)
- **Status:** **PARTIAL / DEFERRED (`G-FIELD-0b` remains `[ ]` in `ROADMAP.md`)** — 2-machine real socket/mTLS wire validation is deferred to `G-FIELD-1`.

## Verified Evidence

- **LAN Reachability:** Bidirectional ICMP `ping` passed with `0%` packet loss (`192.168.88.42` ↔ `192.168.88.28`).
- **Host LAN & `H5` Suite (`51/51` passed, `CARGO_BUILD_JOBS=2`):**
  - `atago-client-engine`: `h5_eta1_pii_client` (`4/4`), `lan_certificate` (`7/7`), `lan_transport` (`32/32`).
  - `atago-agent`: `h5_eta2_agent_pii` (`1/1`), `local_ca_name_constraints` (`1/1`).
  - `atago-ffi`: `h5_eta2_ffi_pii` (`1/1`).
  - `atago-sim`: `scenario_h5_pii_sidechannel` (`5/5`, including bit-identical 2-run determinism).

## Explicit Scope Gap (Deferred to `G-FIELD-1`)

- No standalone CLI/daemon socket-to-socket mTLS + `LanPiiSyncBatch` exchange was executed across the two physical devices without a test harness.
- Multi-peer (`3+` devices) LAN contention and failover remain under `G-FIELD-1`.
