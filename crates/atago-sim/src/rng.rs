//! Deterministic PRNG and `EntropyPort` implementation (never calls `getrandom`).

use atago_core::constants::{ED25519_SEED_LEN, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::ports::EntropyPort;
use zeroize::Zeroizing;

const SPLITMIX_ADD: u64 = 0x9e37_79b9_7f4a_7c15;
const SPLITMIX_MUL_1: u64 = 0xbf58_476d_1ce4_e5b9;
const SPLITMIX_MUL_2: u64 = 0x94d0_49bb_1331_11eb;
const HASH_LEN_BYTES: usize = 32;

/// Explicit simulation seed. Passed by caller or CLI `--seed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimSeed(pub u64);

/// Deterministic SplitMix64 + BLAKE3 key/stream generator.
#[derive(Debug, Clone)]
pub struct SimRng {
    state: u64,
    counter: u64,
}

impl SimRng {
    pub fn new(seed: SimSeed) -> Self {
        Self {
            state: seed.0 ^ SPLITMIX_ADD,
            counter: 0,
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(SPLITMIX_ADD);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(SPLITMIX_MUL_1);
        z = (z ^ (z >> 27)).wrapping_mul(SPLITMIX_MUL_2);
        z ^ (z >> 31)
    }

    pub fn next_usize_bounded(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        let val = self.next_u64();
        let b = u64::try_from(bound).unwrap_or(1);
        usize::try_from(val % b).unwrap_or(0)
    }

    pub fn derive_32(&mut self, label: &[u8]) -> [u8; HASH_LEN_BYTES] {
        self.counter = self.counter.wrapping_add(1);
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ATAGO_SIM_DERIVE_V1:");
        hasher.update(label);
        hasher.update(&self.state.to_le_bytes());
        hasher.update(&self.counter.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    pub fn derive_uuid(&mut self, label: &[u8]) -> [u8; UUID_LEN] {
        let full = self.derive_32(label);
        let mut out = [0u8; UUID_LEN];
        if let Some(prefix) = full.get(..UUID_LEN) {
            out.copy_from_slice(prefix);
        }
        out
    }

    pub fn derive_ed25519_seed(&mut self, label: &[u8]) -> Zeroizing<[u8; ED25519_SEED_LEN]> {
        Zeroizing::new(self.derive_32(label))
    }

    pub fn fork_entropy(&mut self, label: &[u8]) -> DeterministicEntropy {
        DeterministicEntropy::new(self.derive_32(label))
    }
}

/// Deterministic `EntropyPort` backed by BLAKE3 counter-mode stream (SAD §9 hedged ML-DSA-65).
#[derive(Debug, Clone)]
pub struct DeterministicEntropy {
    seed: [u8; HASH_LEN_BYTES],
    counter: u64,
}

impl DeterministicEntropy {
    pub fn new(seed: [u8; HASH_LEN_BYTES]) -> Self {
        Self { seed, counter: 0 }
    }
}

impl EntropyPort for DeterministicEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        let mut offset = 0usize;
        while offset < out.len() {
            self.counter = self.counter.wrapping_add(1);
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"ATAGO_SIM_ENTROPY_V1:");
            hasher.update(&self.seed);
            hasher.update(&self.counter.to_le_bytes());
            let block = hasher.finalize();
            let src = block.as_bytes();
            let remain = out.len() - offset;
            let take = remain.min(src.len());
            if let (Some(dst_slice), Some(src_slice)) =
                (out.get_mut(offset..offset + take), src.get(..take))
            {
                dst_slice.copy_from_slice(src_slice);
            }
            offset += take;
        }
        Ok(())
    }
}
