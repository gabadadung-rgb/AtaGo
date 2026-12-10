#!/usr/bin/env bash
# Mutation test for irisan 3E-3 (sales_return projector Option A + SPEC-12B3-038 + E-174).
# Baseline unit + e2e; compile-error detection; honest (unit)/(e2e) labels;
# exits non-zero on SURVIVED/SKIPPED/COMPILE_ERRORS. No `set -e`.

set -u

RET="crates/atago-projector/src/sales_return_writer.rs"
SERIAL="crates/atago-projector/src/serial_writer.rs"
REV2="crates/atago-projector/src/sale_reversal_v2.rs"
WORKER="crates/atago-projector/src/worker.rs"
FILES=("$RET" "$SERIAL" "$REV2" "$WORKER")
BK_DIR="/tmp/mut_12b3_3e3_backup"
PKG="atago-projector"
UNIT_FILTER="sales_return_"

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
if ! cargo test -p "$PKG" --locked --lib "$UNIT_FILTER" >/tmp/mut_3e3_baseline_unit.log 2>&1; then
    echo "BASELINE GAGAL (unit). Tidak menghitung mutan."
    tail -20 /tmp/mut_3e3_baseline_unit.log
    exit 2
fi
echo "BASELINE unit OK"

echo "BASELINE e2e: bash scripts/test_db_projector.sh"
if ! bash scripts/test_db_projector.sh >/tmp/mut_3e3_baseline_e2e.log 2>&1; then
    echo "BASELINE GAGAL (e2e). Tidak menghitung mutan."
    grep -n -A4 "FAILED\|panicked" /tmp/mut_3e3_baseline_e2e.log | tail -30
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

    python3 - "$target" "$anchor" "$replacement" << 'MUTATE_PY_END'
import sys
path, anchor, replacement = sys.argv[1], sys.argv[2], sys.argv[3]
src = open(path, encoding='utf-8').read()
assert src.count(anchor) == 1, f"anchor count={src.count(anchor)}"
open(path, 'w', encoding='utf-8').write(src.replace(anchor, replacement, 1))
MUTATE_PY_END

    if ! cargo check --tests -p "$PKG" --locked >/tmp/mut_3e3_check.log 2>&1; then
        echo "COMPILEERR $name (mutan tidak bisa dikompilasi; bukan KILLED)"
        compile_errors=$((compile_errors + 1)); restore; return
    fi

    if ! cargo test -p "$PKG" --locked --lib "$UNIT_FILTER" >/tmp/mut_3e3_unit.log 2>&1; then
        echo "KILLED     $name (unit)"
        killed=$((killed + 1)); restore; return
    fi

    if bash scripts/test_db_projector.sh >/tmp/mut_3e3_e2e.log 2>&1; then
        echo "SURVIVED   $name (unit and e2e both passed)"
        survived=$((survived + 1))
    else
        echo "KILLED     $name (e2e)"
        killed=$((killed + 1))
    fi
    restore
}

run_mutant "SR01 fallback rounding becomes floor" "$RET" \
    'const HALF_DIVISOR: i128 = 2;' \
    'const HALF_DIVISOR: i128 = 1_000_000_000_000;'

run_mutant "SR02 tax check allows excess over parent tax_minor" "$RET" \
    'Ok(claimed > u128::from(parent_tax_minor))' \
    'Ok(claimed > u128::from(parent_tax_minor) + 1_000)'

run_mutant "SR03 restock=false still restores stock" "$RET" \
    'if line.restock {' \
    'if true {'

run_mutant "SR04 restock=true skips stock restoration" "$RET" \
    'if line.restock {' \
    'if false {'

run_mutant "SR05 costed slice skipped in MAC inbound" "$RET" \
    'if slice.costed {' \
    'if !slice.costed {'

run_mutant "SR06 fallback MAC row not flagged needs_review" "$RET" \
    'next.needs_review = true;' \
    'next.needs_review = next.needs_review;'

run_mutant "SR07 consignment item updates MAC in fallback" "$RET" \
    'if matches!(tracking, Tracking::Tracked { consignment: true }) {' \
    'if matches!(tracking, Tracking::Tracked { consignment: false }) {'

run_mutant "SR08 untracked service item creates stock balance" "$RET" \
    'if matches!(tracking, Tracking::Untracked) || d.qty_scaled == 0 {' \
    'if d.qty_scaled == 0 {'

run_mutant "SR09 wrong location not flagged needs_review" "$RET" \
    'let wrong_loc = ctx.ret.location_id != sale.location_id;' \
    'let wrong_loc = false;'

run_mutant "SR10 tax excess flag bypassed in projector" "$RET" \
    'let tax_excess = is_tax_excess(*tax_minor, prior_tax, current_tax)?;' \
    'let tax_excess = { let _ = (tax_minor, prior_tax, current_tax); false };'

run_mutant "SR11 H1 missing parent returns InvalidReversalTarget" "$RET" \
    'return Ok(ParentState::Missing);' \
    'return Err(ProjectorError::InvalidReversalTarget);'

run_mutant "SR12 H2 or NonSchema2 parent still restores stock" "$RET" \
    'matches!(self, Self::Active { .. } | Self::Missing)' \
    'true'

run_mutant "SR13 NonSchema2 check bypassed" "$RET" \
    'if !is_sale_v2_event(view.event_type, view.schema) {' \
    'if false {'

run_mutant "SR14 force_review flag ignored in line review" "$RET" \
    'if ctx.force_review {' \
    'if false {'

run_mutant "SR15 non-active parent review flag cleared" "$RET" \
    'let non_active_review = true;' \
    'let non_active_review = false;'

run_mutant "SR16 H1 missing parent serial force_review dropped" "$RET" \
    'project_sales_return_serials(tx, ctx.tenant, &ser, line.restock, needs_review)?;' \
    'project_sales_return_serials(tx, ctx.tenant, &ser, line.restock, false)?;'

run_mutant "SR17 H2 or NonSchema2 mutates serial numbers" "$RET" \
    'if ctx.parent.is_restorable_parent() {' \
    'if true {'

run_mutant "SN01 restock=true serial goes to OUT instead of IN_STOCK" "$SERIAL" \
    'let target_status = if restock { STATUS_IN_STOCK } else { STATUS_OUT };' \
    'let target_status = STATUS_OUT;'

run_mutant "SN02 restock=false serial goes to IN_STOCK instead of OUT" "$SERIAL" \
    'let target_status = if restock { STATUS_IN_STOCK } else { STATUS_OUT };' \
    'let target_status = STATUS_IN_STOCK;'

run_mutant "SN03 unknown returned serial not flagged needs_review" "$SERIAL" \
    'status: policy.target_status,
                needs_review: true,' \
    'status: policy.target_status,
                needs_review: false,'

run_mutant "SN04 existing returned serial drops force_review flag" "$SERIAL" \
    'let flagged = anomaly || policy.catalog_mismatch || policy.force_review;' \
    'let flagged = anomaly || policy.catalog_mismatch;'

run_mutant "RV01 sale_reversal ignores prior partial returns" "$REV2" \
    'let prior_returns = has_prior_returns(tx, tenant, parent)?;' \
    'let prior_returns = false;'

run_mutant "WK01 worker skips sales_return projection" "$WORKER" \
    'EVENT_TYPE_SALES_RETURN => {' \
    'EVENT_TYPE_SALES_RETURN => { return Err(ProjectorError::InvalidReversalTarget);'

echo ""
echo "TOTAL=$total KILLED=$killed SURVIVED=$survived SKIPPED=$skipped COMPILE_ERRORS=$compile_errors"
if [ "$survived" -ne 0 ] || [ "$skipped" -ne 0 ] || [ "$compile_errors" -ne 0 ]; then
    echo "MUTASI GAGAL"
    exit 1
fi
echo "MUTASI OK (100% KILLED, semua mutan divalidasi tes yang benar-benar berjalan)"
