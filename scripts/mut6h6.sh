#!/usr/bin/env bash
# Uji mutasi pembanding eksplisit current_tenant() di apply_admitted() (ADR-0109).
set -euo pipefail
export LC_ALL=C

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

MIG="db/migrations/0013_apply_admitted_session_tenant.sql"
TMP_DIR="$(mktemp -d /tmp/atago_mut6h6.XXXXXX)"
cleanup() {
  cp "$TMP_DIR/0013.orig" "$MIG"
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT
cp "$MIG" "$TMP_DIR/0013.orig"

echo "=== BASE: tanpa mutasi (harus hijau) ==="
bash scripts/test_db_roles.sh >/dev/null
echo "  [BASE] hijau"

echo "=== M1: hapus pemeriksaan p_tenant_id IS DISTINCT FROM atago.current_tenant() ==="
python3 - "$MIG" <<'PY'
import sys
p = sys.argv[1]
s = open(p, encoding="utf-8").read()
old = "IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN"
new = "IF FALSE AND p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN"
assert s.count(old) == 1, f"jangkar ditemukan {s.count(old)}x"
open(p, "w", encoding="utf-8").write(s.replace(old, new, 1))
PY

if bash scripts/test_db_roles.sh >/dev/null 2>&1; then
  echo "GAGAL MUTASI: mutan M1 lolos tanpa terdeteksi!" >&2
  exit 1
fi
echo "  [M1] TERBUNUH oleh scripts/test_db_roles.sh"
echo "OK mut6h6 (1/1 mutan terbunuh)"
