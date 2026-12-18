//! Unit-of-measure templates of the `SembakoGrosir` preset (`RFC 12B-5 S1`).

use super::UomTemplate;
use crate::types::QtyInputRule;

/// Smallest representable step for weighed goods (`QTY_SCALE` units).
const SCALED_MIN_STEP: u64 = 1;

const fn whole(code: &'static str) -> UomTemplate {
    UomTemplate {
        code,
        rule: QtyInputRule::WholeUnitOnly,
        auto_unpack_from_parent: true,
    }
}

const fn scaled(code: &'static str) -> UomTemplate {
    UomTemplate {
        code,
        rule: QtyInputRule::FractionalScaled {
            min_step_scaled: SCALED_MIN_STEP,
        },
        auto_unpack_from_parent: false,
    }
}

/// Retail and bundle units, wholesale units, then bulk/weighed units.
pub(super) const SEMBAKO_GROSIR_UOM_TEMPLATES: [UomTemplate; 18] = [
    whole("pcs"),
    whole("bks"),
    whole("btl"),
    whole("sct"),
    whole("rcg"),
    whole("pak"),
    whole("slop"),
    whole("lsn"),
    whole("dus"),
    whole("krt"),
    whole("bal"),
    whole("krg"),
    whole("peti"),
    whole("krat"),
    scaled("kg"),
    scaled("ons"),
    scaled("gr"),
    scaled("ltr"),
];
