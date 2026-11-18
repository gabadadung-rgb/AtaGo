//! admit() assembly, authorize stage: checks #9 to #12 (SAD section 5; ADR-0026, ADR-0030).
//!
//! Takes the `Authenticated` proof by value, so running it before `check_device_stage` does not
//! compile. It assembles existing checks only: no new rule and no new reject code. Every input
//! comes from the caller; this stage looks nothing up. `occurred_at` is read from `Shaped` and
//! `clock_now_micros` is a named field, so the two times cannot be swapped.

use crate::actor_record::ActorRecord;
use crate::admit_stages::{Authenticated, Shaped};
use crate::capability_check::check_capability;
use crate::clock_drift_check::check_clock_drift;
use crate::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, UUID_LEN};
use crate::decision::RejectCode;
use crate::journal_check::check_journal;
use crate::step_up_check::{check_step_up, ApproverInput, StepUpContext};

/// A raw capability certificate and the owner signature over it (SAD section 5).
#[derive(Debug, Clone, Copy)]
pub struct CertificateInput<'a> {
    pub bytes: &'a [u8],
    pub owner_sig: &'a [u8; ED25519_SIG_LEN],
}

/// Approver material supplied by the caller: the registered record and its certificate.
#[derive(Debug, Clone, Copy)]
pub struct ApproverMaterial<'a> {
    pub record: &'a ActorRecord,
    pub cert: CertificateInput<'a>,
}

/// What checks #9 to #12 need besides the event. `None` means "looked up and not found";
/// a lookup error is the caller's to handle without calling `admit()` (ADR-0030).
#[derive(Debug, Clone, Copy)]
pub struct AuthorizeInput<'a> {
    /// From the session, never from the payload (ADR-0021 item 2).
    pub tenant_id: &'a [u8; UUID_LEN],
    pub owner_pub: &'a [u8; ED25519_PUBKEY_LEN],
    pub clock_now_micros: i64,
    pub actor_cert: Option<CertificateInput<'a>>,
    pub approver: Option<ApproverMaterial<'a>>,
}

/// Proof that #9 to #12 passed. Only `check_authorize_stage` can build it.
#[derive(Debug)]
pub struct Authorized<'s, 'a> {
    proof: Authenticated<'s, 'a>,
}

impl<'s, 'a> Authorized<'s, 'a> {
    pub fn shaped(&self) -> &'s Shaped<'a> {
        self.proof.shaped()
    }

    pub fn device_record(&self) -> &'a crate::device_record::DeviceRecord {
        self.proof.device_record()
    }

    pub fn actor_record(&self) -> &'a ActorRecord {
        self.proof.actor_record()
    }
}

/// Check #11. A missing actor certificate fails closed (ADR-0030 item 3).
fn check_actor_capability(
    shaped: &Shaped<'_>,
    input: &AuthorizeInput<'_>,
) -> Result<(), RejectCode> {
    let cert = input.actor_cert.ok_or(RejectCode::ForbiddenCapability)?;
    check_capability(
        cert.bytes,
        cert.owner_sig,
        input.owner_pub,
        input.tenant_id,
        shaped.view(),
        shaped.occurred_at_micros(),
    )
}

/// Builds the approver input only when everything is present and the record belongs to the
/// `approver_actor_id` of the envelope. Otherwise `None`, which check #12 turns into
/// STEP_UP_REQUIRED for a step-up type and ignores for any other type (ADR-0030 items 3, 4).
fn resolve_approver<'x>(
    shaped: &'x Shaped<'_>,
    material: Option<&'x ApproverMaterial<'x>>,
) -> Option<ApproverInput<'x>> {
    let material = material?;
    let signature = shaped.sig_approver_ed25519()?;
    let envelope_id = shaped.approver_actor_id()?;
    if material.record.actor_id != *envelope_id {
        return None;
    }
    Some(ApproverInput {
        approver_actor_id: envelope_id.as_bytes(),
        public_key: &material.record.ed25519_pub,
        cert_bytes: material.cert.bytes,
        cert_sig: material.cert.owner_sig,
        signature,
    })
}

/// Check #12.
fn check_approver(shaped: &Shaped<'_>, input: &AuthorizeInput<'_>) -> Result<(), RejectCode> {
    let context = StepUpContext {
        owner_pub: input.owner_pub,
        tenant_id: input.tenant_id,
        device_id: shaped.device_id(),
        event_id: shaped.event_id(),
        device_prev_hash: shaped.device_prev_hash(),
        occurred_at_micros: shaped.occurred_at_micros(),
        payload: shaped.payload(),
    };
    let approver = resolve_approver(shaped, input.approver.as_ref());
    check_step_up(
        shaped.registry(),
        shaped.view(),
        &context,
        approver.as_ref(),
    )
}

/// Checks #9, #10, #11 and #12 in SAD order. Runs after `check_device_stage`. The first
/// failure wins.
pub fn check_authorize_stage<'s, 'a>(
    proof: Authenticated<'s, 'a>,
    input: &AuthorizeInput<'a>,
) -> Result<Authorized<'s, 'a>, RejectCode> {
    let shaped = proof.shaped();
    check_clock_drift(shaped.occurred_at_micros(), input.clock_now_micros)?;
    check_journal(shaped.root())?;
    check_actor_capability(shaped, input)?;
    check_approver(shaped, input)?;
    Ok(Authorized { proof })
}
