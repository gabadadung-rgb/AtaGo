//! Argon2id KDF primitive (ADR-0060 P1-B/K4-A, ADR-0062).
//!
//! Pure function: no entropy, no clock. The caller supplies password, secret, and salt.
//! Parameter bounds come from ADR-0062 (D1): values a tampered blob could request are
//! rejected here, not at the call site.

use crate::constants::{
    KDF_HARDWARE_M_COST_KIB, KDF_HARDWARE_P_COST, KDF_HARDWARE_T_COST, KDF_MAX_M_COST_KIB,
    KDF_MAX_P_COST, KDF_MAX_T_COST, KDF_MIN_M_COST_KIB, KDF_MIN_P_COST, KDF_MIN_T_COST,
    KDF_OUTPUT_LEN, KDF_SALT_LEN, KDF_SECRET_LEN, KDF_SOFTWARE_M_COST_KIB, KDF_SOFTWARE_P_COST,
    KDF_SOFTWARE_T_COST,
};
use crate::error::DomainError;
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

/// Validated Argon2id parameters.
///
/// Constructed only through [`KdfParams::new`] or the K2 tier presets, so every
/// `KdfParams` value satisfies the ADR-0062 bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

impl KdfParams {
    /// Construct from explicit Argon2id parameters. Rejects values outside the ADR-0062
    /// bounds as [`DomainError::InvalidKdfParams`].
    pub fn new(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<Self, DomainError> {
        if !(KDF_MIN_M_COST_KIB..=KDF_MAX_M_COST_KIB).contains(&m_cost_kib)
            || !(KDF_MIN_T_COST..=KDF_MAX_T_COST).contains(&t_cost)
            || !(KDF_MIN_P_COST..=KDF_MAX_P_COST).contains(&p_cost)
        {
            return Err(DomainError::InvalidKdfParams);
        }
        Ok(Self {
            m_cost_kib,
            t_cost,
            p_cost,
        })
    }

    /// K2 hardware tier (19 MiB, t=2, p=1).
    pub fn hardware_tier() -> Self {
        Self {
            m_cost_kib: KDF_HARDWARE_M_COST_KIB,
            t_cost: KDF_HARDWARE_T_COST,
            p_cost: KDF_HARDWARE_P_COST,
        }
    }

    /// K2 software tier (64 MiB, t=3, p=4).
    pub fn software_tier() -> Self {
        Self {
            m_cost_kib: KDF_SOFTWARE_M_COST_KIB,
            t_cost: KDF_SOFTWARE_T_COST,
            p_cost: KDF_SOFTWARE_P_COST,
        }
    }

    /// Memory cost in KiB.
    pub fn m_cost_kib(&self) -> u32 {
        self.m_cost_kib
    }

    /// Iteration count.
    pub fn t_cost(&self) -> u32 {
        self.t_cost
    }

    /// Parallelism (lanes).
    pub fn p_cost(&self) -> u32 {
        self.p_cost
    }
}

/// Derive a 32-byte KEK from `password`, `secret`, and `salt` at the given Argon2id
/// parameters. The output is wrapped in [`Zeroizing`] so the buffer is wiped on drop.
///
/// `password` and `secret` are not zeroized here; that is the buffer owner's duty at the
/// platform layer (see ROADMAP correction 2026-11-20).
pub fn derive_kek(
    password: &[u8],
    secret: &[u8; KDF_SECRET_LEN],
    salt: &[u8; KDF_SALT_LEN],
    params: KdfParams,
) -> Result<Zeroizing<[u8; KDF_OUTPUT_LEN]>, DomainError> {
    let argon2_params = Params::new(
        params.m_cost_kib(),
        params.t_cost(),
        params.p_cost(),
        Some(KDF_OUTPUT_LEN),
    )
    .map_err(|_| DomainError::InvalidKdfParams)?;
    let hasher =
        Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, argon2_params)
            .map_err(|_| DomainError::KdfFailed)?;
    let mut out = Zeroizing::new([0u8; KDF_OUTPUT_LEN]);
    hasher
        .hash_password_into(password, salt, &mut *out)
        .map_err(|_| DomainError::KdfFailed)?;
    Ok(out)
}
