#!/usr/bin/env bash
# Mutation gate for Irisan A3 (ADR-0111 worker offline window & quarantine release).
set -Eeuo pipefail
export LC_ALL=C

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/atago-mut-a3.XXXXXX")"

cleanup() {
    rm -rf -- "$TMP_DIR"
}
trap cleanup EXIT

tar -C "$ROOT_DIR" --exclude='target' --exclude='.git' -cf - . | tar -C "$TMP_DIR" -xf -
mkdir -p "$TMP_DIR/.orig"
cp "$TMP_DIR/crates/atago-admit/src/admit_input.rs" "$TMP_DIR/.orig/"
cp "$TMP_DIR/crates/atago-admit/src/pending_reprocess.rs" "$TMP_DIR/.orig/"
cp "$TMP_DIR/crates/atago-admit/src/quarantine_release.rs" "$TMP_DIR/.orig/"

export CARGO_TARGET_DIR="$TMP_DIR/target"

restore_originals() {
    cp "$TMP_DIR/.orig/admit_input.rs" "$TMP_DIR/crates/atago-admit/src/admit_input.rs"
    cp "$TMP_DIR/.orig/pending_reprocess.rs" "$TMP_DIR/crates/atago-admit/src/pending_reprocess.rs"
    cp "$TMP_DIR/.orig/quarantine_release.rs" "$TMP_DIR/crates/atago-admit/src/quarantine_release.rs"
}

run_mutant() {
    local name="$1"
    local mode="$2"
    shift 2
    restore_originals
    python3 - "$TMP_DIR" "$@" <<'PY'
import sys
from pathlib import Path
root, rel, old, new = Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
p = root / rel
s = p.read_text()
assert old in s, f"pattern missing in {rel}"
p.write_text(s.replace(old, new, 1))
PY

    local status=0
    if [[ "$mode" == "pure" ]]; then
        (cd "$TMP_DIR" && cargo test -p atago-admit --test quarantine_release_pure) >/dev/null 2>&1 || status=$?
    else
        (cd "$TMP_DIR" && ATAGO_DB_TESTS="db_quarantine_release" ./scripts/test_db_worker.sh) >/dev/null 2>&1 || status=$?
    fi

    if [[ "$status" -eq 0 ]]; then
        echo "BERTAHAN mutan: $name" >&2
        exit 1
    fi
    echo "  TERBUNUH mutan: $name"
}

echo "=== Baseline A3 (tanpa mutasi) ==="
(cd "$TMP_DIR" && cargo test -p atago-admit --test quarantine_release_pure >/dev/null)
(cd "$TMP_DIR" && ATAGO_DB_TESTS="db_quarantine_release" ./scripts/test_db_worker.sh >/dev/null)

echo "=== Menjalankan 6 mutan A3 ==="
run_mutant "M1 abaikan last_accepted_occurred_at di admit_input" "db" \
    "crates/atago-admit/src/admit_input.rs" \
    "prev_device_occurred_at," \
    "prev_device_occurred_at: None,"

run_mutant "M2 bypass verify_quarantine_release_signature" "pure" \
    "crates/atago-admit/src/quarantine_release.rs" \
    "verify_quarantine_release_signature(&cmd, &actor_record.ed25519_pub, &request.owner_sig_ed25519)" \
    "Ok(())"

run_mutant "M3 matikan idempotensi AlreadyReleased sebelum revalidasi" "db" \
    "crates/atago-admit/src/quarantine_release.rs" \
    "EventQuarantineState::AlreadyReleased => return Ok(EventReleaseOutcome::AlreadyApplied)," \
    "EventQuarantineState::AlreadyReleased => {}"

run_mutant "M4 matikan batas 16 release per ronde" "db" \
    "crates/atago-admit/src/quarantine_release.rs" \
    "if *remaining_budget == 0 {" \
    "if false {"

run_mutant "M5 pakai clock_now alih-alih parked_at saat reprocess PENDING_CAUSAL" "db" \
    "crates/atago-admit/src/pending_reprocess.rs" \
    "parked_at_micros: pending.parked_at_us," \
    "parked_at_micros: ctx.clock_now_micros,"

run_mutant "M6 izinkan rilis REVOKED_OR_STALE_DEVICE" "db" \
    "crates/atago-admit/src/quarantine_release.rs" \
    "Some(_) => EventQuarantineState::NonReleasable," \
    "Some(_) => EventQuarantineState::Releasable,"

echo "OK mut_a3_worker_offline (6/6 mutan terbunuh)"
