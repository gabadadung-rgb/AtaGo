//! admit() assembly, authorize stage: checks #9 to #12 (SAD section 5; ADR-0026, ADR-0030, ADR-0111).

use crate::actor_record::ActorRecord;
use crate::admit_stages::{Authenticated, Shaped};
use crate::capability_check::check_capability;
use crate::clock_drift_check::{check_time_policy, AdmissionMode, OfflinePolicy};
use crate::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, UUID_LEN};
use crate::decision::{QuarantineReason, RejectCode};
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

/// What checks #9 to #12 need besides the event (ADR-0030, ADR-0111).
#[derive(Debug, Clone, Copy)]
pub struct AuthorizeInput<'a> {
    /// From the session, never from the payload (ADR-0021 item 2).
    pub tenant_id: &'a [u8; UUID_LEN],
    pub owner_pub: &'a [u8; ED25519_PUBKEY_LEN],
    pub clock_now_micros: i64,
    pub offline_policy: OfflinePolicy,
    pub admission_mode: AdmissionMode,
    pub actor_cert: Option<CertificateInput<'a>>,
    pub approver: Option<ApproverMaterial<'a>>,
}

/// Proof that #9 to #12 passed. Only `check_authorize_stage` can build it.
#[derive(Debug)]
pub struct Authorized<'s, 'a> {
    proof: Authenticated<'s, 'a>,
    time_quarantine: Option<QuarantineReason>,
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

    pub fn time_quarantine(&self) -> Option<QuarantineReason> {
        self.time_quarantine
    }
}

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

/// Checks #9, #10, #11 and #12 in SAD order. Runs after `check_device_stage`.
pub fn check_authorize_stage<'s, 'a>(
    proof: Authenticated<'s, 'a>,
    input: &AuthorizeInput<'a>,
) -> Result<Authorized<'s, 'a>, RejectCode> {
    let shaped = proof.shaped();
    let time_policy = shaped.registry().time_policy(shaped.view().event_type);
    let time_quarantine = check_time_policy(
        shaped.occurred_at_micros(),
        input.clock_now_micros,
        time_policy,
        input.offline_policy,
        input.admission_mode,
    )?;
    check_journal(shaped.root())?;
    check_actor_capability(shaped, input)?;
    check_approver(shaped, input)?;
    Ok(Authorized {
        proof,
        time_quarantine,
    })
}
