//! admit() assembly stages (SAD section 5; ADR-0026).
//!
//! Each stage runs a block of checks in SAD order and stops at the first failure. There is no
//! partial `admit()`: a function that returned `ADMIT_LEDGER` before every check exists would
//! admit unchecked events. A later stage takes the proof value of the earlier one, so running
//! stages out of order does not compile.

use crate::cbor::CborValue;
use crate::decision::RejectCode;
use crate::envelope::{check_fixed_lengths, RawEnvelope};
use crate::payload_shape::{decode_payload, PayloadView};
use crate::type_registry::{check_known_type, TypeRegistry};

/// Input of the shape stage: what checks #1, #2 and #3 need.
#[derive(Debug, Clone, Copy)]
pub struct ShapeInput<'a> {
    pub envelope: RawEnvelope<'a>,
    pub payload: &'a [u8],
    pub registry: &'a TypeRegistry,
}

/// Proof that checks #1 to #3 passed. Only `check_shape` can build it. It keeps the decoded
/// payload tree, so later checks (#10, #13) do not decode again.
#[derive(Debug)]
pub struct Shaped<'a> {
    root: CborValue<'a>,
    view: PayloadView<'a>,
}

impl<'a> Shaped<'a> {
    pub fn root(&self) -> &CborValue<'a> {
        &self.root
    }

    pub fn view(&self) -> &PayloadView<'a> {
        &self.view
    }
}

/// Checks #1 (fixed lengths), #2 (deterministic CBOR and required keys) and #3 (known type),
/// in that order. The first failure wins.
pub fn check_shape<'a>(input: &ShapeInput<'a>) -> Result<Shaped<'a>, RejectCode> {
    check_fixed_lengths(&input.envelope)?;
    let (root, view) = decode_payload(input.payload)?;
    check_known_type(&view, input.registry)?;
    Ok(Shaped { root, view })
}
