#!/usr/bin/env bash
# Mutation test for irisan 3E-1a (allocation log of schema-2 sales).
# v2: no --features on atago-projector; baseline unit + e2e; compile-error detection;
# honest (unit)/(e2e) labels; exits non-zero on SURVIVED/SKIPPED/COMPILE_ERRORS. No `set -e`.

set -u

ALLOC="crates/atago-projector/src/sale_allocation.rs"
WRITER="crates/atago-projector/src/sale_stock_writer.rs"
BK_ALLOC="/tmp/mut_12b3_3e1a_alloc_backup.rs"
BK_WRITER="/tmp/mut_12b3_3e1a_writer_backup.rs"
PKG="atago-projector"
UNIT_FILTER="sale_"

for f in "$ALLOC" "$WRITER"; do
    if [ ! -f "$f" ]; then echo "ERR: target missing: $f"; exit 2; fi
done
if [ ! -x scripts/test_db_projector.sh ] && [ ! -f scripts/test_db_projector.sh ]; then
    echo "ERR: test_db_projector.sh missing"; exit 2
fi

cp "$ALLOC" "$BK_ALLOC"; cp "$WRITER" "$BK_WRITER"
restore() { cp "$BK_ALLOC" "$ALLOC"; cp "$BK_WRITER" "$WRITER"; }
cleanup() { restore; rm -f "$BK_ALLOC" "$BK_WRITER"; }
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
    count=$(python3 -c "import sys; print(open(sys.argv[1]).read().count(sys.argv[2]))" "$target" "$anchor")
    if [ "$count" -ne 1 ]; then
        echo "SKIP       $name (anchor count=$count)"
        skipped=$((skipped + 1)); restore; return
    fi

    python3 - "$target" "$anchor" "$replacement" << 'PYEOF'
import sys
path, anchor, replacement = sys.argv[1], sys.argv[2], sys.argv[3]
src = open(path).read()
assert src.count(anchor) == 1, f"anchor count={src.count(anchor)}"
open(path, 'w').write(src.replace(anchor, replacement, 1))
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

# ---- sale_allocation.rs: fungsi murni (target tes unit) ----
run_mutant "A01  half-up rounding becomes floor (half = 0)" "$ALLOC" \
    'const HALF_DIVISOR: i128 = 2;' \
    'const HALF_DIVISOR: i128 = 1_000_000_000_000;'

run_mutant "A02  rounding offset too large (half = total quantity)" "$ALLOC" \
    'const HALF_DIVISOR: i128 = 2;' \
    'const HALF_DIVISOR: i128 = 1;'

run_mutant "A03  merge does not add quantities" "$ALLOC" \
    '.checked_add(slice.deducted_qty_scaled)' \
    '.checked_add(0)'

run_mutant "A04  merge drops the needs_review flag" "$ALLOC" \
    'existing.needs_review = existing.needs_review || slice.needs_review;' \
    'existing.needs_review = existing.needs_review;'

run_mutant "A05  last slice gets no remainder (proportional share only)" "$ALLOC" \
    'let share = if idx == last {' \
    'let share = if idx == usize::MAX {'

run_mutant "A06  share not clamped to the remaining cost" "$ALLOC" \
    '?.min(remaining)' \
    '?'

# ---- sale_allocation.rs: sisi SQL (target e2e) ----
run_mutant "A07  costed flag inverted" "$ALLOC" \
    'let costed = cost_minor.is_some();' \
    'let costed = cost_minor.is_none();'

run_mutant "A08  cost never recorded (always 0)" "$ALLOC" \
    'split_cost_minor(&merged, cost_minor.unwrap_or(0))?' \
    'split_cost_minor(&merged, 0)?'

run_mutant "A09  line_no always 0 in the insert" "$ALLOC" \
    '&scope.line_no,' \
    '&0i32,'

run_mutant "A10  tenant column takes the sale event id" "$ALLOC" \
    '&scope.tenant,' \
    '&scope.sale_event,'

run_mutant "A11  needs_review never stored" "$ALLOC" \
    '&slice.needs_review,' \
    '&false,'

# ---- sale_stock_writer.rs: titik sambung (target e2e) ----
run_mutant "W01  allocation recording skipped" "$WRITER" \
    'record_allocations(tx, scope, &d.item_id, &slices, cost)' \
    'if slices.len() == usize::MAX { record_allocations(tx, scope, &d.item_id, &slices, cost) } else { Ok(()) }'

run_mutant "W02  line_no collapsed to 0 in the writer" "$WRITER" \
    'i32::try_from(idx).map_err(|_| ProjectorError::NumericOverflow)?;' \
    'i32::try_from(idx).map_err(|_| ProjectorError::NumericOverflow)? * 0;'

run_mutant "W03  consignment never detected (consignment recorded as costed)" "$WRITER" \
    'let consignment = matches!(tracking, Tracking::Tracked { consignment: true });' \
    'let consignment = matches!(tracking, Tracking::Tracked { consignment: false });'

run_mutant "W04  missing catalog no longer flags slices" "$WRITER" \
    'slice.needs_review = slice.needs_review || catalog_missing;' \
    'slice.needs_review = slice.needs_review;'

run_mutant "W05  shortage no longer flagged on the HPP row" "$WRITER" \
    'let short = slices.iter().any(|s| s.needs_review);' \
    'let short = false;'

run_mutant "W06  recorded cost is not the HPP taken" "$WRITER" \
    'Some(deduct_mac(tx, tenant, loc, d, short)?)' \
    'Some(deduct_mac(tx, tenant, loc, d, short)? * 0)'

echo ""
echo "TOTAL=$total KILLED=$killed SURVIVED=$survived SKIPPED=$skipped COMPILE_ERRORS=$compile_errors"
if [ "$survived" -ne 0 ] || [ "$skipped" -ne 0 ] || [ "$compile_errors" -ne 0 ]; then
    echo "MUTASI GAGAL"
    exit 1
fi
echo "MUTASI OK (100% KILLED, semua mutan divalidasi tes yang benar-benar berjalan)"
