#!/usr/bin/env bash
# Mutation test for irisan 3C (sale schema 2 stock projection: FEFO, HPP MAC, BOM, serial SOLD).
# v2: no --features on atago-projector (it has no [features]); baseline check; compile-error
# detection; M04-M09 are compilable wrong-behaviour mutants. No `set -e`.

set -u

TARGET="crates/atago-projector/src/sale_stock_writer.rs"
BACKUP="/tmp/mut_12b3_3c_sale_stock_backup.rs"
PKG="atago-projector"
UNIT_FILTER="sale_stock_writer::tests"

if [ ! -f "$TARGET" ]; then echo "ERR: target missing: $TARGET"; exit 2; fi
if [ ! -x scripts/test_db_projector.sh ]; then echo "ERR: test_db_projector.sh missing"; exit 2; fi

cp "$TARGET" "$BACKUP"

# ---- BASELINE: tests must pass on unmutated source first ----
echo "BASELINE unit: cargo test -p $PKG --lib $UNIT_FILTER"
if ! cargo test -p "$PKG" --locked --lib "$UNIT_FILTER" >/tmp/mut_baseline_unit.log 2>&1; then
    cp "$BACKUP" "$TARGET"; rm -f "$BACKUP"
    echo "BASELINE GAGAL (unit). Tidak menghitung mutan."
    tail -20 /tmp/mut_baseline_unit.log
    exit 2
fi
echo "BASELINE unit OK"

echo "BASELINE e2e: bash scripts/test_db_projector.sh"
if ! bash scripts/test_db_projector.sh >/tmp/mut_baseline_e2e.log 2>&1; then
    cp "$BACKUP" "$TARGET"; rm -f "$BACKUP"
    echo "BASELINE GAGAL (e2e). Tidak menghitung mutan."
    grep -n -A4 "FAILED\|panicked" /tmp/mut_baseline_e2e.log | tail -30
    exit 2
fi
echo "BASELINE e2e OK"
echo ""

killed=0; survived=0; total=0; skipped=0; compile_errors=0

run_mutant() {
    local name="$1"; local anchor="$2"; local replacement="$3"
    total=$((total + 1))

    local count
    count=$(python3 -c "import sys; print(open('$TARGET').read().count(sys.argv[1]))" "$anchor")
    if [ "$count" -ne 1 ]; then
        echo "SKIP       $name (anchor count=$count)"
        skipped=$((skipped + 1)); cp "$BACKUP" "$TARGET"; return
    fi

    python3 - "$TARGET" "$anchor" "$replacement" << 'PYEOF'
import sys
path, anchor, replacement = sys.argv[1], sys.argv[2], sys.argv[3]
src = open(path).read()
assert src.count(anchor) == 1, f"anchor count={src.count(anchor)}"
open(path, 'w').write(src.replace(anchor, replacement, 1))
PYEOF

    if ! cargo check --tests -p "$PKG" --locked >/tmp/mut_check.log 2>&1; then
        echo "COMPILEERR $name (mutan tidak bisa dikompilasi; bukan KILLED)"
        compile_errors=$((compile_errors + 1)); cp "$BACKUP" "$TARGET"; return
    fi

    if ! cargo test -p "$PKG" --locked --lib "$UNIT_FILTER" >/tmp/mut_unit.log 2>&1; then
        echo "KILLED     $name (unit)"
        killed=$((killed + 1)); cp "$BACKUP" "$TARGET"; return
    fi

    if bash scripts/test_db_projector.sh >/tmp/mut_e2e.log 2>&1; then
        echo "SURVIVED   $name (unit and e2e both passed)"
        survived=$((survived + 1))
    else
        echo "KILLED     $name (e2e)"
        killed=$((killed + 1))
    fi
    cp "$BACKUP" "$TARGET"
}

# ---- Mutan unit (cepat) ----
run_mutant "M01  HALF_DIVISOR 2 -> 3 (half-up rounding broken)" \
    'const HALF_DIVISOR: i128 = 2;' \
    'const HALF_DIVISOR: i128 = 3;'

run_mutant "M02  schema != 1 -> schema == 1 (schema-1 sale takes new path)" \
    'event_type == EVENT_TYPE_SALE_V2 && schema != POS_M1_SCHEMA_VERSION' \
    'event_type == EVENT_TYPE_SALE_V2 && schema == POS_M1_SCHEMA_VERSION'

run_mutant "M03  sale_authorized check inverted" \
    '|| event_type == EVENT_TYPE_SALE_AUTHORIZED' \
    '|| event_type != EVENT_TYPE_SALE_AUTHORIZED'

# ---- Mutan kompilasi bersih, dibunuh E2E ----
run_mutant "M04  Untracked guard misclassifies service as Missing (service deducts stock)" \
    'if matches!(tracking, Tracking::Untracked) {' \
    'if matches!(tracking, Tracking::Missing) {'

run_mutant "M05  consignment guard inverted (consignment updates HPP, plain skips HPP)" \
    'if matches!(tracking, Tracking::Tracked { consignment: true }) {' \
    'if matches!(tracking, Tracking::Tracked { consignment: false }) {'

run_mutant "M06  balance delta sign flipped (stock increases instead of decreases)" \
    'delta_scaled: -slice.deducted_qty_scaled,' \
    'delta_scaled: slice.deducted_qty_scaled,'

run_mutant "M07  journal verified against itself (ledger mismatch accepted)" \
    'verify_ledger_entries_match(&rows, ledger_entries)?;' \
    'verify_ledger_entries_match(&rows, &rows)?;'

run_mutant "M08  recipe-empty shortcut disabled (non-recipe items not deducted)" \
    'if recipe.is_empty() {' \
    'if recipe.len() == usize::MAX {'

run_mutant "M09  component qty doubled (recipe over-deducts)" \
    'let qty_scaled = component_qty_scaled(base_qty_scaled, component_scaled)?;' \
    'let qty_scaled = component_qty_scaled(base_qty_scaled, component_scaled)?.saturating_mul(2);'

cp "$BACKUP" "$TARGET"; rm -f "$BACKUP"

echo ""
echo "TOTAL=$total KILLED=$killed SURVIVED=$survived SKIPPED=$skipped COMPILE_ERRORS=$compile_errors"
if [ "$survived" -ne 0 ] || [ "$skipped" -ne 0 ] || [ "$compile_errors" -ne 0 ]; then
    echo "MUTASI GAGAL"
    exit 1
fi
echo "MUTASI OK (100% KILLED, semua mutan divalidasi tes yang benar-benar berjalan)"
