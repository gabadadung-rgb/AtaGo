#!/usr/bin/env bash
# Uji mutasi ADR-0117: penegakan actors.status dan capability_cert_revocations di inti, DB 0017, dan atago-admit.
set -euo pipefail
export LC_ALL=C

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/atago-mut-0117.XXXXXX")"
export CARGO_TARGET_DIR="$TMP_DIR/target"

cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

tar --exclude='.git' --exclude='target' -cf - -C "$REPO_ROOT" . | tar -xf - -C "$TMP_DIR"
chmod -R a+rX "$TMP_DIR"
cd "$TMP_DIR"

echo "=== Baseline ADR-0117 (tanpa mutasi) ==="
cargo test -p atago-core --test admit_actor_status_and_cert_revocation --test admit_check_11 --features foundation-ed25519 --quiet
cargo test -p atago-admit --test lookup_pure --test quarantine_release_pure --quiet
bash "$TMP_DIR/scripts/test_db_roles.sh" >/dev/null
ATAGO_DB_TESTS="db_lookup db_quarantine_release" bash "$TMP_DIR/scripts/test_db_worker.sh" >/dev/null

KILLED=0
TOTAL=0

mutate_file() {
  local target_file="$1" py_code="$2"
  cp "$REPO_ROOT/$target_file" "$TMP_DIR/$target_file"
  chmod a+r "$TMP_DIR/$target_file"
  python3 - "$TMP_DIR/$target_file" "$py_code" <<'PY'
import sys
path, code = sys.argv[1], sys.argv[2]
with open(path, "r", encoding="utf-8") as f:
    s = f.read()
ns = {"s": s}
exec(code, ns)
with open(path, "w", encoding="utf-8") as f:
    f.write(ns["s"])
PY
}

restore_file() {
  local target_file="$1"
  cp "$REPO_ROOT/$target_file" "$TMP_DIR/$target_file"
  chmod a+r "$TMP_DIR/$target_file"
}

run_mutant() {
  local label="$1" kind="$2" target_file="$3" py_code="$4"
  TOTAL=$((TOTAL + 1))
  mutate_file "$target_file" "$py_code"
  local survived=0
  case "$kind" in
    core)
      cargo test -p atago-core --test admit_actor_status_and_cert_revocation --test admit_check_11 --features foundation-ed25519 --quiet >/dev/null 2>&1 && survived=1 || true
      ;;
    admit_pure)
      cargo test -p atago-admit --test lookup_pure --test quarantine_release_pure --quiet >/dev/null 2>&1 && survived=1 || true
      ;;
    db_roles)
      bash "$TMP_DIR/scripts/test_db_roles.sh" >/dev/null 2>&1 && survived=1 || true
      ;;
    db_worker)
      ATAGO_DB_TESTS="db_lookup db_quarantine_release" bash "$TMP_DIR/scripts/test_db_worker.sh" >/dev/null 2>&1 && survived=1 || true
      ;;
    *)
      echo "GAGAL: kind mutan tidak dikenal: $kind" >&2
      exit 2
      ;;
  esac
  if ((survived == 1)); then
    echo "GAGAL MUTASI (bertahan): $label" >&2
    exit 1
  fi
  KILLED=$((KILLED + 1))
  echo "  TERBUNUH [$kind]: $label"
  restore_file "$target_file"
}

echo "=== Menjalankan 10 mutan ADR-0117 ==="
run_mutant "M1 matikan cek cert_input.revoked di check_certificate" core \
  "crates/atago-core/src/capability_check.rs" \
  'old = "if cert_input.revoked {"; assert s.count(old) == 1; s = s.replace(old, "if false {", 1)'

run_mutant "M2 matikan cek ActorStatus::Active di check_actor_capability" core \
  "crates/atago-core/src/admit_stages_authorize.rs" \
  'old = "if proof.actor_record().status != ActorStatus::Active {"; assert s.count(old) == 1; s = s.replace(old, "if false {", 1)'

run_mutant "M3 matikan cek ActorStatus::Active di resolve_approver" core \
  "crates/atago-core/src/admit_stages_authorize.rs" \
  'old = "|| material.record.status != ActorStatus::Active"; assert s.count(old) == 1; s = s.replace(old, "", 1)'

run_mutant "M4 petakan SUSPENDED menjadi Active di parse_actor_status" admit_pure \
  "crates/atago-admit/src/lookup_actor.rs" \
  'old = "ACTOR_STATUS_SUSPENDED => Ok(ActorStatus::Suspended),"; assert s.count(old) == 1; s = s.replace(old, "ACTOR_STATUS_SUSPENDED => Ok(ActorStatus::Active),", 1)'

run_mutant "M5 matikan cek status aktor di verify_release_command_pure" admit_pure \
  "crates/atago-admit/src/quarantine_release.rs" \
  'old = "|| actor_record.status != ActorStatus::Active"; assert s.count(old) == 1; s = s.replace(old, "", 1)'

run_mutant "M6 paksa revoked = false di verify_release_command_pure" admit_pure \
  "crates/atago-admit/src/quarantine_release.rs" \
  'old = "cert.as_input(),"; assert s.count(old) == 1; s = s.replace(old, "atago_core::capability_check::CertificateInput { bytes: &cert.cert_cbor, owner_sig: &cert.owner_sig, revoked: false },", 1)'

run_mutant "M7 matikan FORCE ROW LEVEL SECURITY di migrasi 0017" db_roles \
  "db/migrations/0017_actor_status_and_cert_revocations.sql" \
  'old = "ALTER TABLE atago.capability_cert_revocations FORCE ROW LEVEL SECURITY;"; assert s.count(old) == 1; s = s.replace(old, "-- disabled", 1)'

run_mutant "M8 matikan trigger append-only di migrasi 0017" db_roles \
  "db/migrations/0017_actor_status_and_cert_revocations.sql" \
  'old = "BEFORE UPDATE OR DELETE ON atago.capability_cert_revocations"; assert s.count(old) == 1; s = s.replace(old, "BEFORE DELETE ON atago.capability_cert_revocations", 1)'

EXISTS_SQL='EXISTS (                         SELECT 1 FROM atago.capability_cert_revocations r                         WHERE r.tenant_id = c.tenant_id                           AND r.cert_id = c.cert_id                     )'
run_mutant "M9 selalu kembalikan revoked=false di read_latest_cert" db_worker \
  "crates/atago-admit/src/lookup_cert.rs" \
  'import re; m = list(re.finditer(r"EXISTS\s*\(\s*SELECT 1 FROM atago\.capability_cert_revocations.*?\)", s, re.S)); assert len(m) == 2; s = s[:m[0].start()] + "false" + s[m[0].end():]'

run_mutant "M10 selalu kembalikan revoked=false di read_all_certs" db_worker \
  "crates/atago-admit/src/lookup_cert.rs" \
  'import re; m = list(re.finditer(r"EXISTS\s*\(\s*SELECT 1 FROM atago\.capability_cert_revocations.*?\)", s, re.S)); assert len(m) == 2; s = s[:m[1].start()] + "false" + s[m[1].end():]'

echo "OK mut_adr0117 (${KILLED}/${TOTAL} mutan terbunuh)"
