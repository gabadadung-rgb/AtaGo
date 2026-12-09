#!/usr/bin/env bash
# Mutation test for irisan 3E-1b (full void of schema-2 sales).
# v2: no --features; baseline unit + e2e; compile-error detection; honest (unit)/(e2e)
# labels; exits non-zero on SURVIVED/SKIPPED/COMPILE_ERRORS. No `set -e`.
# Not a target: the DuplicateReversal branch in lock_parent (unreachable in e2e, the ledger
# constraint uq_ledger_single_reversal_per_parent rejects a second reversal first).

set -u

RESTORE="crates/atago-projector/src/sale_restore.rs"
REV2="crates/atago-projector/src/sale_reversal_v2.rs"
SERIAL="crates/atago-projector/src/serial_writer.rs"
WORKER="crates/atago-projector/src/worker.rs"
FILES=("$RESTORE" "$REV2" "$SERIAL" "$WORKER")
BK_DIR="/tmp/mut_12b3_3e1b_backup"
PKG="atago-projector"
UNIT_FILTER="sale_"

for f in "${FILES[@]}"; do
    if [ ! -f "$f" ]; then echo "ERR: target missing: $f"; exit 2; fi
done
if [ ! -f scripts/test_db_projector.sh ]; then echo "ERR: test_db_projector.sh missing"; exit 2; fi

mkdir -p "$BK_DIR"
for f in "${FILES[@]}"; do cp "$f" "$BK_DIR/$(basename "$f")"; done
restore() { for f in "${FILES[@]}"; do cp "$BK_DIR/$(basename "$f")" "$f"; done; }
cleanup() { restore; rm -rf "$BK_DIR"; }
trap cleanup EXIT INT TERM

echo "BASELINE unit: cargo test -p $PKG --lib $UNIT_FILTER"
if ! cargo test -p "$PKG" --locked --lib "$UNIT_FILTER" >/tmp/mut_baseline_unit.log 2>&1; then
    echo "BASELINE GAGAL (unit). Tidak menghitung mutan."
    tail -20 /tmp/mut_baseline_unit.log
    exit 2
fi
echo "BASELINE unit OK"

echo "BASELINE e2e: bash scripts/test_db_projector.sh"
if ! bash scripts/test_db_projector.sh >/tmp/mut_baseline_e2e.log 2>&1; then
    echo "BASELINE GAGAL (e2e). Tidak menghitung mutan."
    grep -n -A4 "FAILED\|panicked" /tmp/mut_baseline_e2e.log | tail -30
    exit 2
fi
echo "BASELINE e2e OK"
echo ""

killed=0; survived=0; total=0; skipped=0; compile_errors=0

run_mutant() {
    local name="$1"; local target="$2"; local anchor="$3"; local replacement="$4"
    total=$((total + 1))

    local count
    count=$(python3 -c "import sys; print(open(sys.argv[1], encoding='utf-8').read().count(sys.argv[2]))" "$target" "$anchor")
    if [ "$count" -ne 1 ]; then
        echo "SKIP       $name (anchor count=$count)"
        skipped=$((skipped + 1)); restore; return
    fi

    python3 - "$target" "$anchor" "$replacement" << 'PYEOF'
import sys
path, anchor, replacement = sys.argv[1], sys.argv[2], sys.argv[3]
src = open(path, encoding='utf-8').read()
assert src.count(anchor) == 1, f"anchor count={src.count(anchor)}"
open(path, 'w', encoding='utf-8').write(src.replace(anchor, replacement, 1))
PYEOF

    if ! cargo check --tests -p "$PKG" --locked >/tmp/mut_check.log 2>&1; then
        echo "COMPILEERR $name (mutan tidak bisa dikompilasi; bukan KILLED)"
        compile_errors=$((compile_errors + 1)); restore; return
    fi

    if ! cargo test -p "$PKG" --locked --lib "$UNIT_FILTER" >/tmp/mut_unit.log 2>&1; then
        echo "KILLED     $name (unit)"
        killed=$((killed + 1)); restore; return
    fi

    if bash scripts/test_db_projector.sh >/tmp/mut_e2e.log 2>&1; then
        echo "SURVIVED   $name (unit and e2e both passed)"
        survived=$((survived + 1))
    else
        echo "KILLED     $name (e2e)"
        killed=$((killed + 1))
    fi
    restore
}

# ---- sale_restore.rs: fungsi murni (target tes unit) ----
run_mutant "R01  fallback rounding becomes floor" "$RESTORE" \
    'const HALF_DIVISOR: i128 = 2;' \
    'const HALF_DIVISOR: i128 = 1_000_000_000_000;'

run_mutant "R02  fallback rounding offset too large" "$RESTORE" \
    'const HALF_DIVISOR: i128 = 2;' \
    'const HALF_DIVISOR: i128 = 1;'

# ---- sale_restore.rs: jalur cadangan (target e2e) ----
run_mutant "R03  fallback restores no cost" "$RESTORE" \
    'let cost = fallback_cost_minor(d.qty_scaled, state.avg_unit_cost_minor)?;' \
    'let cost = 0;'

run_mutant "R04  fallback HPP row not flagged for review" "$RESTORE" \
    'next.needs_review = true;' \
    'next.needs_review = next.needs_review;'

run_mutant "R05  fallback balance not flagged for review" "$RESTORE" \
    'needs_review: true,' \
    'needs_review: false,'

run_mutant "R06  fallback restores cost of consignment items" "$RESTORE" \
    'if matches!(tracking, Tracking::Tracked { consignment: true }) {' \
    'if matches!(tracking, Tracking::Tracked { consignment: false }) {'

run_mutant "R07  fallback restores untracked (service) items" "$RESTORE" \
    'if matches!(tracking, Tracking::Untracked) || d.qty_scaled == 0 {' \
    'if d.qty_scaled == 0 {'

# ---- sale_restore.rs: jalur alokasi (target e2e) ----
run_mutant "R08  costed slices not restored to HPP (inverted)" "$RESTORE" \
    'if slice.costed {' \
    'if !slice.costed {'

run_mutant "R09  slice balance not restored" "$RESTORE" \
    'restore_balance(tx, scope, slice)?;' \
    'if slice.qty_scaled == i64::MIN { restore_balance(tx, scope, slice)?; }'

run_mutant "R10  recorded cost not added back" "$RESTORE" \
    '.checked_add(slice.cost_minor)' \
    '.checked_add(0)'

run_mutant "R11  HPP quantity not added back" "$RESTORE" \
    '.checked_add(qty)' \
    '.checked_add(0)'

# ---- sale_reversal_v2.rs (target e2e) ----
run_mutant "V01  parent never detected as schema 2" "$REV2" \
    'is_sale_v2_event(view.event_type, view.schema)' \
    'false'

run_mutant "V02  every parent detected as schema 2" "$REV2" \
    'is_sale_v2_event(view.event_type, view.schema)' \
    'true'

run_mutant "V03  sale_authorized parent rejected" "$REV2" \
    ' && parent_type != EVENT_TYPE_SALE_AUTHORIZED' \
    ''

run_mutant "V05  parent not marked REVERSED" "$REV2" \
    "SET status = 'REVERSED', reversed_by_event_id" \
    "SET status = 'ACTIVE', reversed_by_event_id"

run_mutant "V07  reversal event recorded with wrong status" "$REV2" \
    "\$3, 'ACTIVE', NULL" \
    "\$3, 'REVERSED', NULL"

run_mutant "V08  parent journal not compared to reversal journal" "$REV2" \
    'verify_ledger_reversal_entries(&parent_entries, ledger_entries)?;' \
    'let _ = (&parent_entries, ledger_entries);'

run_mutant "V09  reversal payload not compared to its own journal" "$REV2" \
    'verify_ledger_entries_match(&reversal.entries, ledger_entries)?;' \
    'let _ = (&reversal.entries, ledger_entries);'

run_mutant "V10  line_no collapsed to 0 when reading allocations" "$REV2" \
    'let line_no = i32::try_from(idx).map_err(|_| ProjectorError::NumericOverflow)?;' \
    'let line_no = i32::try_from(idx).map_err(|_| ProjectorError::NumericOverflow)? * 0;'

# ---- serial_writer.rs dan worker.rs (target e2e) ----
run_mutant "S01  serial anomaly never flagged" "$SERIAL" \
    'needs_review: existing.needs_review || anomaly,' \
    'needs_review: existing.needs_review,'

run_mutant "W01  reversal router never uses the schema-2 path" "$WORKER" \
    'if parent_is_schema_two(tx, tenant_bytes, payload)? {' \
    'if false && parent_is_schema_two(tx, tenant_bytes, payload)? {'

echo ""
echo "TOTAL=$total KILLED=$killed SURVIVED=$survived SKIPPED=$skipped COMPILE_ERRORS=$compile_errors"
if [ "$survived" -ne 0 ] || [ "$skipped" -ne 0 ] || [ "$compile_errors" -ne 0 ]; then
    echo "MUTASI GAGAL"
    exit 1
fi
echo "MUTASI OK (100% KILLED, semua mutan divalidasi tes yang benar-benar berjalan)"
