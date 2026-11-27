#!/usr/bin/env bash
# Uji mutasi skema & keamanan migrasi 0014 (ADR-0111 A4).
set -euo pipefail
export LC_ALL=C

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TMP_DIR="$(mktemp -d /tmp/atago_mut_a2.XXXXXX)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

cp -r db scripts "$TMP_DIR/"
chmod -R a+rX "$TMP_DIR"

if ! bash "$TMP_DIR/scripts/test_db_roles.sh" >/dev/null 2>&1; then
  echo "ABORT: baseline test_db_roles.sh gagal sebelum mutasi" >&2
  exit 1
fi

MIG_FILE="db/migrations/0014_offline_window_and_quarantine_release.sql"
KILLED=0
TOTAL=0

run_mutant() {
  local name=$1 py_patch=$2
  TOTAL=$((TOTAL + 1))
  cp "$MIG_FILE" "$TMP_DIR/$MIG_FILE"
  TARGET="$TMP_DIR/$MIG_FILE" python3 - <<PY
from pathlib import Path
import os
p = Path(os.environ["TARGET"])
s = p.read_text(encoding="utf-8")
${py_patch}
p.write_text(s, encoding="utf-8")
PY
  if bash "$TMP_DIR/scripts/test_db_roles.sh" >/dev/null 2>&1; then
    echo "GAGAL MUTASI: mutan '${name}' lolos tanpa terdeteksi!" >&2
    exit 1
  fi
  KILLED=$((KILLED + 1))
  echo "  TERBUNUH  mutan: ${name}"
}

run_mutant "M1 bypass gerbang sesi tenant pada release_quarantined_to_ledger" \
  'n = s.replace("IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN", "IF false THEN"); assert n != s; s = n'

run_mutant "M2 bypass segel Ed25519 pada release_quarantined_to_ledger" \
  'n = s.replace("IF NOT atago.atago_ed25519_verify(p_seal_sig, v_seal_msg, v_seal_pub) THEN", "IF false THEN"); assert n != s; s = n'

run_mutant "M3 izinkan rilis REVOKED_OR_STALE_DEVICE" \
  'old = "'\''CLOCK_ROLLBACK_SUSPECTED'\'', '\''OFFLINE_WINDOW_EXCEEDED'\''"; new = "'\''REVOKED_OR_STALE_DEVICE'\'', '\''CLOCK_ROLLBACK_SUSPECTED'\'', '\''OFFLINE_WINDOW_EXCEEDED'\''"; n = s.replace(old, new, 1); assert n != s; s = n'

run_mutant "M4 matikan FORCE ROW LEVEL SECURITY pada quarantine_resolutions" \
  'old = "ALTER TABLE atago.quarantine_resolutions FORCE ROW LEVEL SECURITY;"; n = s.replace(old, "-- disabled", 1); assert n != s; s = n'

run_mutant "M5 izinkan last_accepted_occurred_at mundur (hapus GREATEST)" \
  'import re; n, c = re.subn(r"GREATEST\(\s*COALESCE\(last_accepted_occurred_at,\s*p_occurred_at_us\),\s*p_occurred_at_us\s*\)", "p_occurred_at_us", s); assert c == 3, c; s = n'

run_mutant "M6 ubah device_head_hash di release_quarantined_to_ledger" \
  'old = "RETURN '\''RELEASED'\'';"; new = "UPDATE atago.tenant_devices SET device_head_hash = atago.zero_hash32() WHERE tenant_id = p_tenant_id AND device_id = v_device_id;\n    RETURN '\''RELEASED'\'';"; assert old in s; s = s.replace(old, new, 1)'

echo "OK mut_a2_db_quarantine (${KILLED}/${TOTAL} mutan 0014 terbunuh)"
