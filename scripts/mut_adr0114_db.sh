#!/usr/bin/env bash
# Mutasi jalur DB ADR-0114 (NO_JOURNAL_ROWS, parked_at reprocess, penanda tangan rilis).
# Bekerja di salinan sementara; repo asli tidak disentuh. Butuh PostgreSQL 18 lokal.
set -Eeuo pipefail
export LC_ALL=C

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/atago-mut-adr0114-db.XXXXXX")"
trap 'rm -rf -- "$TMP_DIR"' EXIT

tar --exclude='target' --exclude='.git' -cf - -C "$ROOT_DIR" . | tar -xf - -C "$TMP_DIR"
export CARGO_TARGET_DIR="$TMP_DIR/target"

mutate() {
    python3 -c 'import sys; from pathlib import Path; p=Path(sys.argv[1]); s=p.read_text().replace("\r\n", "\n"); o=sys.argv[2].replace("\r\n", "\n"); n=sys.argv[3].replace("\r\n", "\n"); c=s.count(o); assert c == 1, f"file={p} count={c} needle={o!r}"; p.write_text(s.replace(o, n))' "$1" "$2" "$3"
}

run_db() {
    (cd "$TMP_DIR" && ATAGO_DB_TESTS="$1" ./scripts/test_db_worker.sh) >"$2" 2>&1
}

control() {
    if ! run_db "$1" "/tmp/mut_db_control_$1.log"; then
        echo "ABORT: kontrol hijau gagal untuk $1 (lihat /tmp/mut_db_control_$1.log)" >&2
        exit 1
    fi
    echo "  KONTROL HIJAU: $1"
}

run_mutant() {
    local label=$1 rel=$2 old=$3 new=$4 testname=$5
    local target="$TMP_DIR/$rel"
    cp "$ROOT_DIR/$rel" "$target"
    mutate "$target" "$old" "$new"
    if ! (cd "$TMP_DIR" && cargo test -p atago-admit --test "$testname" --no-run) >"/tmp/mut_db_build_${label}.log" 2>&1; then
        echo "TIDAK VALID mutan ${label}: gagal kompilasi (lihat /tmp/mut_db_build_${label}.log)" >&2
        exit 1
    fi
    if run_db "$testname" "/tmp/mut_db_run_${label}.log"; then
        echo "BERTAHAN mutan: ${label} (tes ${testname} tetap hijau)" >&2
        exit 1
    fi
    if ! grep -q 'test result: FAILED' "/tmp/mut_db_run_${label}.log"; then
        echo "TIDAK VALID mutan ${label}: gagal bukan karena tes (lihat /tmp/mut_db_run_${label}.log)" >&2
        exit 1
    fi
    cp "$ROOT_DIR/$rel" "$target"
    echo "  TERBUNUH mutan: ${label}"
}

control db_quarantine_collision_empty
control db_quarantine_release

run_mutant "M6_no_journal_rows_tidak_dikarantina" \
    "crates/atago-admit/src/apply_plan.rs" \
    "extract_journal_rows(root).map_err(|_| inconsistent())" \
    "Ok(Vec::new())" \
    db_quarantine_collision_empty

run_mutant "M7_parked_at_diganti_jam_sekarang" \
    "crates/atago-admit/src/pending_reprocess.rs" \
    "parked_at_micros: pending.parked_at_us," \
    "parked_at_micros: ctx.clock_now_micros," \
    db_quarantine_release

run_mutant "M9_parked_at_diganti_nol" \
    "crates/atago-admit/src/pending_reprocess.rs" \
    "parked_at_micros: pending.parked_at_us," \
    "parked_at_micros: 0," \
    db_quarantine_release

run_mutant "M8_rilis_diverifikasi_kunci_owner" \
    "crates/atago-admit/src/quarantine_release.rs" \
    "verify_quarantine_release_signature(&cmd, &actor_record.ed25519_pub, &request.owner_sig_ed25519)" \
    "verify_quarantine_release_signature(&cmd, owner_pub, &request.owner_sig_ed25519)" \
    db_quarantine_release

echo "OK mut_adr0114_db (4 mutan DB terbunuh oleh tes merah)"
