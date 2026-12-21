//! Live intake verification and the shared signature / capability checks (`U-04`).

use crate::capability_check::{check_certificate, CertificateInput};
use crate::constants::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, MAX_CLOCK_DRIFT_MICROS, PII_ERASE_ACTION,
    PII_UPSERT_ACTION, UUID_LEN,
};
use crate::signature::verify_ed25519;

use super::consts::PII_MAX_DRIFT_US;
use super::decode::decode_envelope;
use super::encode::{envelope_hash, envelope_preimage};
use super::reject::PiiRejectCode;
use super::types::{PiiEnvelope, PiiOp, VerifiedPii};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PiiChannel {
    JalurA,
    JalurB,
    Lan,
}

#[derive(Debug, Clone, Copy)]
pub struct PiiDevice {
    pub device_id: [u8; UUID_LEN],
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub active: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct PiiActor {
    pub actor_id: [u8; UUID_LEN],
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub active: bool,
    pub is_owner: bool,
}

/// Capability certificate kept outside the envelope (roster / DB), `U-04`.
#[derive(Debug, Clone, Copy)]
pub struct PiiCert<'a> {
    pub subject_actor_id: [u8; UUID_LEN],
    pub cert_cbor: &'a [u8],
    pub owner_sig: &'a [u8; ED25519_SIG_LEN],
    pub revoked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerKeyState {
    Active,
    VerifyOnly,
}

/// Entry of the append-only tombstone public key list (`N-03`).
#[derive(Debug, Clone, Copy)]
pub struct PiiServerKey {
    pub key_id: [u8; UUID_LEN],
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub state: ServerKeyState,
}

/// Everything the pure verifier may trust. The caller resolves it from DB or roster cache.
#[derive(Debug, Clone, Copy)]
pub struct PiiTrust<'a> {
    pub tenant_id: [u8; UUID_LEN],
    pub channel: PiiChannel,
    pub devices: &'a [PiiDevice],
    pub actors: &'a [PiiActor],
    pub certs: &'a [PiiCert<'a>],
    pub owner_pubs: &'a [[u8; ED25519_PUBKEY_LEN]],
    pub server_keys: &'a [PiiServerKey],
}

fn find_parties<'t>(
    env: &PiiEnvelope,
    trust: &'t PiiTrust<'_>,
) -> Result<(&'t PiiDevice, &'t PiiActor), PiiRejectCode> {
    let device = trust.devices.iter().find(|d| d.device_id == env.device_id);
    let actor = trust.actors.iter().find(|a| a.actor_id == env.actor_id);
    device.zip(actor).ok_or(PiiRejectCode::DeviceNotActive)
}

fn check_sig(
    key: &[u8; ED25519_PUBKEY_LEN],
    preimage: &[u8],
    sig: &[u8; ED25519_SIG_LEN],
) -> Result<(), PiiRejectCode> {
    verify_ed25519(key, preimage, sig).map_err(|_| PiiRejectCode::InvalidSignature)
}

fn cert_grants(cert: &PiiCert<'_>, env: &PiiEnvelope, trust: &PiiTrust<'_>, live: bool) -> bool {
    let action = match env.body.op() {
        PiiOp::Upsert => PII_UPSERT_ACTION,
        PiiOp::Erase => PII_ERASE_ACTION,
    };
    let input = CertificateInput {
        bytes: cert.cert_cbor,
        owner_sig: cert.owner_sig,
        revoked: live && cert.revoked,
    };
    trust.owner_pubs.iter().any(|owner| {
        check_certificate(
            input,
            owner,
            &env.tenant_id,
            &env.actor_id,
            action,
            env.occurred_at,
        )
        .is_ok()
    })
}

/// Signatures and capability certificate. `live = false` is the historical mode: it ignores
/// today's ACTIVE / revoked status and judges the certificate at `occurred_at` only.
pub(crate) fn verify_signed(
    env: &PiiEnvelope,
    preimage: &[u8],
    trust: &PiiTrust<'_>,
    live: bool,
) -> Result<(), PiiRejectCode> {
    let (device, actor) = find_parties(env, trust)?;
    if live && !(device.active && actor.active) {
        return Err(PiiRejectCode::DeviceNotActive);
    }
    check_sig(&device.ed25519_pub, preimage, &env.sig_device)?;
    check_sig(&actor.ed25519_pub, preimage, &env.sig_actor)?;
    let granted = trust
        .certs
        .iter()
        .filter(|cert| cert.subject_actor_id == env.actor_id)
        .any(|cert| cert_grants(cert, env, trust, live));
    if granted {
        Ok(())
    } else {
        Err(PiiRejectCode::MissingCapability)
    }
}

fn check_live_rules(
    env: &PiiEnvelope,
    trust: &PiiTrust<'_>,
    clock_now_us: i64,
) -> Result<(), PiiRejectCode> {
    match env.body.op() {
        PiiOp::Upsert if env.occurred_at.saturating_sub(clock_now_us) > PII_MAX_DRIFT_US => {
            Err(PiiRejectCode::ClockDrift)
        }
        PiiOp::Upsert => Ok(()),
        PiiOp::Erase => check_erase_rules(env, trust, clock_now_us),
    }
}

fn check_erase_rules(
    env: &PiiEnvelope,
    trust: &PiiTrust<'_>,
    clock_now_us: i64,
) -> Result<(), PiiRejectCode> {
    if trust.channel != PiiChannel::JalurB {
        return Err(PiiRejectCode::EraseMustBeOnline);
    }
    let is_owner = trust
        .actors
        .iter()
        .any(|actor| actor.actor_id == env.actor_id && actor.is_owner);
    if !is_owner {
        return Err(PiiRejectCode::MissingCapability);
    }
    if env.occurred_at.abs_diff(clock_now_us) > MAX_CLOCK_DRIFT_MICROS {
        return Err(PiiRejectCode::ClockDrift);
    }
    Ok(())
}

/// Live intake verification (fail-closed order, Addendum H5-beta B.1).
pub fn verify(
    bytes: &[u8],
    trust: &PiiTrust<'_>,
    clock_now_us: i64,
) -> Result<VerifiedPii, PiiRejectCode> {
    let env = decode_envelope(bytes)?;
    if env.tenant_id != trust.tenant_id {
        return Err(PiiRejectCode::MalformedEnvelope);
    }
    let preimage = envelope_preimage(&env)?;
    verify_signed(&env, &preimage, trust, true)?;
    check_live_rules(&env, trust, clock_now_us)?;
    Ok(VerifiedPii {
        op: env.body.op(),
        tenant_id: env.tenant_id,
        device_id: env.device_id,
        actor_id: env.actor_id,
        party_ref: env.party_ref,
        occurred_at_us: env.occurred_at,
        envelope_hash: envelope_hash(&preimage),
        body: env.body,
    })
}
