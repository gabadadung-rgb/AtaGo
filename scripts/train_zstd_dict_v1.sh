#!/usr/bin/env bash
# Trains Zstd dictionary v1 (ADR-0164 K2-beta, SAD v0.5.0 section 6.1).
# Samples are synthetic and produced by production encoders only (rkyv cache pages,
# Jalur A ingest bodies, LAN envelope batches); no real tenant data.
# The committed dict_v1.bin is authoritative: retraining with another zstd CLI
# version may yield different bytes, and its hash is locked by tests.
set -euo pipefail

readonly REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly SAMPLES_DIR="${REPO_ROOT}/target/zstd-dict-samples"
readonly DICT_OUT="${REPO_ROOT}/crates/atago-zstd-frame/assets/dict_v1.bin"
readonly MAX_DICT_BYTES=32768
# zstd reserves internal dictionary ids 0..32767 for registration; 32768 is the
# first private-use id. Our wire registry id (v1 = 1) is separate.
readonly ZSTD_INTERNAL_DICT_ID=32768

if ! command -v zstd >/dev/null 2>&1; then
  echo "Perintah zstd tidak ditemukan. Pasang paket zstd terlebih dahulu." >&2
  exit 1
fi
echo "zstd CLI: $(zstd --version)"

rm -rf -- "${SAMPLES_DIR}"
mkdir -p -- "${SAMPLES_DIR}"
ATAGO_DICT_SAMPLES_DIR="${SAMPLES_DIR}" cargo test --locked -p atago-client-engine \
  --test peer_verify_and_ingest dict_samples_write_training_set -- --ignored --exact

sample_count="$(find "${SAMPLES_DIR}" -type f -name '*.bin' | wc -l)"
sample_bytes="$(du -sb "${SAMPLES_DIR}" | cut -f1)"
echo "sampel: ${sample_count} berkas, ${sample_bytes} byte"

mkdir -p -- "$(dirname "${DICT_OUT}")"
zstd --train -r "${SAMPLES_DIR}" -T1 --maxdict="${MAX_DICT_BYTES}" \
  --dictID="${ZSTD_INTERNAL_DICT_ID}" -f -o "${DICT_OUT}"
echo "kamus: $(stat -c %s "${DICT_OUT}") byte, sha256 $(sha256sum "${DICT_OUT}" | cut -d' ' -f1)"
