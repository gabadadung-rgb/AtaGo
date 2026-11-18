#!/usr/bin/env bash
# Production build gate (ADR-0036): the Foundation profile must not exist in a production build.
set -euo pipefail
cd "$(dirname "$0")/.."
features_of() {
  cargo tree -p atago-core -e normal --prefix none -f '{p} {f}' "$@" 2>&1 | grep -E '^atago-core ' || true
}
echo "== build produksi (tanpa fitur)"
cargo build -p atago-core --lib
echo "== clippy produksi (tanpa fitur, hanya lib)"
cargo clippy -p atago-core --lib -- -D warnings
echo "== foundation-ed25519 tidak boleh aktif"
prod=$(features_of)
echo "$prod"
if grep -q 'foundation-ed25519' <<<"$prod"; then
  echo "GAGAL: foundation-ed25519 aktif pada build produksi"; exit 1
fi
echo "== uji diri: pemeriksaan ini harus bisa gagal"
test_profile=$(features_of --features foundation-ed25519)
echo "$test_profile"
grep -q 'foundation-ed25519' <<<"$test_profile" \
  || { echo "GAGAL: pemeriksaan tidak mendeteksi fitur yang sengaja dinyalakan"; exit 1; }
echo "OK check_no_foundation"
