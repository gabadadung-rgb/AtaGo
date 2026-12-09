#!/usr/bin/env bash
# Mutation test for irisan 3B-5 (body.ext.container).
# Every mutant must be KILLED by tests/sale_v2_container_contract.rs.
# No `set -e`: failures on individual mutants must not abort the loop.

set -u

TARGET="crates/atago-core/src/sale_container.rs"
BACKUP="/tmp/mut_12b3_3b5_container_backup.rs"
TEST_NAME="sale_v2_container_contract"
PKG="atago-core"
FEATURES="foundation-ed25519"

if [ ! -f "$TARGET" ]; then
    echo "ERR: target file missing: $TARGET"
    exit 2
fi

cp "$TARGET" "$BACKUP"

killed=0
survived=0
total=0
skipped=0

run_mutant() {
    local name="$1"
    local anchor="$2"
    local replacement="$3"
    total=$((total + 1))

    local count
    count=$(python3 -c "import sys; print(open('$TARGET').read().count(sys.argv[1]))" "$anchor")
    if [ "$count" -ne 1 ]; then
        echo "SKIP     $name (anchor count=$count)"
        skipped=$((skipped + 1))
        cp "$BACKUP" "$TARGET"
        return
    fi

    python3 - "$TARGET" "$anchor" "$replacement" << 'PYEOF'
import sys
path, anchor, replacement = sys.argv[1], sys.argv[2], sys.argv[3]
src = open(path).read()
assert src.count(anchor) == 1, f"anchor count={src.count(anchor)}"
src = src.replace(anchor, replacement, 1)
open(path, 'w').write(src)
PYEOF

    if cargo test -p "$PKG" --features "$FEATURES" --locked --test "$TEST_NAME" >/dev/null 2>&1; then
        echo "SURVIVED $name"
        survived=$((survived + 1))
    else
        echo "KILLED   $name"
        killed=$((killed + 1))
    fi
    cp "$BACKUP" "$TARGET"
}

run_mutant "M01  MAX_CONTAINER_ROWS 64 -> 0" \
    'pub const MAX_CONTAINER_ROWS: usize = 64;' \
    'pub const MAX_CONTAINER_ROWS: usize = 0;'

run_mutant "M02  MIN_CONTAINER_ROWS 1 -> 0" \
    'pub const MIN_CONTAINER_ROWS: usize = 1;' \
    'pub const MIN_CONTAINER_ROWS: usize = 0;'

run_mutant "M03  duplicate-item-id check disabled" \
    '            if a.container_item_id == b.container_item_id {' \
    '            if false {'

run_mutant "M04  invariant == becomes >=" \
    '    Ok(sum == row.sold_full_qty_scaled)' \
    '    Ok(sum >= row.sold_full_qty_scaled)'

run_mutant "M05  loan-without-customer check disabled" \
    '    if row.loan_qty_scaled > 0 && sale.customer_id.is_none() {' \
    '    if false {'

run_mutant "M06  location-mismatch check disabled" \
    '    if LocationId::from_bytes(container.location_id) != sale.location_id {' \
    '    if false {'

run_mutant "M07  duplicate-row check disabled" \
    '    if has_duplicate_container_ids(&container.rows) {' \
    '    if false {'

run_mutant "M08  drop ext closed-keys check" \
    '    require_closed_keys(map, &ALLOWED_CONTAINER_EXT_KEYS)?;' \
    '    let _ = &ALLOWED_CONTAINER_EXT_KEYS;'

run_mutant "M09  drop row closed-keys check" \
    '    require_closed_keys(row, &ALLOWED_CONTAINER_ROW_KEYS)?;' \
    '    let _ = &ALLOWED_CONTAINER_ROW_KEYS;'

run_mutant "M10  location_id parsed as zeros" \
    '    let location_id = read_bytes16(map, KEY_LOCATION_ID)?;' \
    '    let location_id = [0u8; UUID_LEN];'

cp "$BACKUP" "$TARGET"
rm -f "$BACKUP"

echo ""
echo "TOTAL=$total KILLED=$killed SURVIVED=$survived SKIPPED=$skipped"
if [ "$survived" -ne 0 ] || [ "$skipped" -ne 0 ]; then
    echo "MUTASI GAGAL (ada mutan yang lolos atau jangkar tidak unik)"
    exit 1
fi
echo "MUTASI OK (100% KILLED)"
