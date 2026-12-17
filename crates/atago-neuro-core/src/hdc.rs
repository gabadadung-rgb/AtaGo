//! 10,000-bit binary Hyperdimensional Computing (HDC) with exact modulo-10,000 bit rotation.

use crate::constants::{HDC_BITS, HDC_LAST_WORD_MASK, HDC_WORDS, MAX_LEXICAL_TOKENS};

const WORD_BITS: usize = 64;
const HDC_BYTE_LEN: usize = HDC_WORDS * 8;
const DOMAIN_TOKEN: &[u8] = b"ATAGO_NEURO_HDC_TOKEN_V1";
const DOMAIN_NGRAM: &[u8] = b"ATAGO_NEURO_HDC_NGRAM_V1";
const NGRAM_LEN: usize = 3;
const WORD_ROTATE_STRIDE: usize = 13;
const NGRAM_ROTATE_STRIDE: usize = 7;

/// Deterministic 10,000-bit binary hypervector (`157` `u64` words, top 48 bits masked to `0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HyperVector {
    words: [u64; HDC_WORDS],
}

fn read_bits_at(words: &[u64; HDC_WORDS], bit_pos: usize, width: usize) -> u64 {
    let word_idx = bit_pos / WORD_BITS;
    let bit_off = bit_pos % WORD_BITS;
    let lo = words.get(word_idx).copied().unwrap_or(0) >> bit_off;
    let combined = if bit_off > 0 && bit_off.saturating_add(width) > WORD_BITS {
        let hi =
            words.get(word_idx.saturating_add(1)).copied().unwrap_or(0) << (WORD_BITS - bit_off);
        lo | hi
    } else {
        lo
    };
    if width >= WORD_BITS {
        combined
    } else {
        combined & ((1u64 << width) - 1)
    }
}

fn or_bits_at(words: &mut [u64; HDC_WORDS], bit_pos: usize, width: usize, value: u64) {
    let word_idx = bit_pos / WORD_BITS;
    let bit_off = bit_pos % WORD_BITS;
    if let Some(slot) = words.get_mut(word_idx) {
        *slot |= value << bit_off;
    }
    if bit_off > 0 && bit_off.saturating_add(width) > WORD_BITS {
        if let Some(next) = words.get_mut(word_idx.saturating_add(1)) {
            *next |= value >> (WORD_BITS - bit_off);
        }
    }
}

fn copy_bit_range(
    src: &[u64; HDC_WORDS],
    dst: &mut [u64; HDC_WORDS],
    src_start: usize,
    dst_start: usize,
    total_len: usize,
) {
    let mut copied = 0usize;
    while copied < total_len {
        let remaining = total_len - copied;
        let width = remaining.min(WORD_BITS);
        let bits = read_bits_at(src, src_start.saturating_add(copied), width);
        or_bits_at(dst, dst_start.saturating_add(copied), width, bits);
        copied = copied.saturating_add(width);
    }
}

fn normalize_ascii_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() {
            current.push(ch.to_ascii_lowercase());
        } else if !current.is_empty() {
            words.push(std::mem::take(&mut current));
            if words.len() >= MAX_LEXICAL_TOKENS {
                break;
            }
        }
    }
    if !current.is_empty() && words.len() < MAX_LEXICAL_TOKENS {
        words.push(current);
    }
    words
}

fn push_word_ngrams(word: &str, out: &mut Vec<HyperVector>) {
    let bytes = word.as_bytes();
    if bytes.len() < NGRAM_LEN {
        out.push(HyperVector::from_token(DOMAIN_NGRAM, word));
        return;
    }
    for (idx, window) in bytes.windows(NGRAM_LEN).enumerate() {
        if let Ok(gram) = std::str::from_utf8(window) {
            let hv = HyperVector::from_token(DOMAIN_NGRAM, gram);
            out.push(hv.rotate_left_bits(idx.saturating_mul(NGRAM_ROTATE_STRIDE)));
        }
    }
}

impl HyperVector {
    /// Returns the all-zero 10,000-bit hypervector.
    pub const fn zero() -> Self {
        Self {
            words: [0u64; HDC_WORDS],
        }
    }

    fn mask_tail(&mut self) {
        if let Some(last) = self.words.last_mut() {
            *last &= HDC_LAST_WORD_MASK;
        }
    }

    /// Deterministically derives a 10,000-bit hypervector via BLAKE3 XOF.
    pub fn from_token(domain: &[u8], token: &str) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(domain);
        hasher.update(b":");
        hasher.update(token.as_bytes());
        let mut raw = [0u8; HDC_BYTE_LEN];
        hasher.finalize_xof().fill(&mut raw);
        let mut words = [0u64; HDC_WORDS];
        for (dst, chunk) in words.iter_mut().zip(raw.chunks_exact(8)) {
            if let Ok(bytes) = <[u8; 8]>::try_from(chunk) {
                *dst = u64::from_le_bytes(bytes);
            }
        }
        let mut hv = Self { words };
        hv.mask_tail();
        hv
    }

    /// Binds two hypervectors with bitwise XOR (self-inverse).
    pub fn xor_bind(&self, other: &Self) -> Self {
        let mut words = [0u64; HDC_WORDS];
        for ((dst, a), b) in words
            .iter_mut()
            .zip(self.words.iter())
            .zip(other.words.iter())
        {
            *dst = a ^ b;
        }
        let mut out = Self { words };
        out.mask_tail();
        out
    }

    /// Exact circular left rotation modulo `10_000` active bits (no 48-bit wrap leakage).
    pub fn rotate_left_bits(&self, shift: usize) -> Self {
        let s = shift % HDC_BITS;
        if s == 0 {
            return *self;
        }
        let mut out = Self::zero();
        let lower_len = HDC_BITS - s;
        copy_bit_range(&self.words, &mut out.words, 0, s, lower_len);
        copy_bit_range(&self.words, &mut out.words, lower_len, 0, s);
        out.mask_tail();
        out
    }

    /// Majority-vote bundling with stack-only counters and deterministic tie-breaking.
    pub fn bundle_majority(vectors: &[Self]) -> Self {
        let Some(first) = vectors.first() else {
            return Self::zero();
        };
        let mut out = Self::zero();
        for (word_idx, dst) in out.words.iter_mut().enumerate() {
            let mut counts = [0i32; WORD_BITS];
            for vec in vectors {
                let word = vec.words.get(word_idx).copied().unwrap_or(0);
                for (bit_idx, count) in counts.iter_mut().enumerate() {
                    let delta = if ((word >> bit_idx) & 1) == 1 { 1 } else { -1 };
                    *count = count.saturating_add(delta);
                }
            }
            let tie_word = first.words.get(word_idx).copied().unwrap_or(0);
            let mut packed = 0u64;
            for (bit_idx, &count) in counts.iter().enumerate() {
                let is_one = count > 0 || (count == 0 && ((tie_word >> bit_idx) & 1) == 1);
                if is_one {
                    packed |= 1u64 << bit_idx;
                }
            }
            *dst = packed;
        }
        out.mask_tail();
        out
    }

    /// Encodes normalized words and character 3-grams into a single 10,000-bit hypervector.
    pub fn encode_text_ngrams(text: &str) -> Self {
        let tokens = normalize_ascii_words(text);
        if tokens.is_empty() {
            return Self::zero();
        }
        let mut components = Vec::new();
        for (idx, word) in tokens.iter().enumerate() {
            let hv = Self::from_token(DOMAIN_TOKEN, word);
            components.push(hv.rotate_left_bits(idx.saturating_mul(WORD_ROTATE_STRIDE)));
            push_word_ngrams(word, &mut components);
        }
        Self::bundle_majority(&components)
    }

    /// Exact Hamming distance over the `10_000` active bits using hardware `POPCNT`.
    pub fn hamming_distance(&self, other: &Self) -> u32 {
        let mut dist = 0u32;
        for (a, b) in self.words.iter().zip(other.words.iter()) {
            dist = dist.saturating_add((a ^ b).count_ones());
        }
        dist
    }

    /// Similarity in basis points (`0..=10_000`), directly equal to `10_000 - hamming_distance`.
    pub fn similarity_bps(&self, other: &Self) -> u16 {
        let matching = u32::try_from(HDC_BITS)
            .unwrap_or(10_000)
            .saturating_sub(self.hamming_distance(other));
        u16::try_from(matching).unwrap_or(0)
    }

    /// Exposes the underlying 157-word bit array for deterministic audits.
    pub const fn as_words(&self) -> &[u64; HDC_WORDS] {
        &self.words
    }
}
