//! Zero-UI Ambient voice transcript compiler into normalized sensor tokens (ADR-0173).
//!
//! Pure draft-only preprocessing: never writes to the ledger and never touches `admit()`.

use atago_neuro_core::ClusterPriorPack;

use crate::constants::{COORD_SCALE, MAX_OCR_TOKEN_TEXT_BYTES, MAX_STT_SEGMENTS};
use crate::error::NeuroRuntimeError;
use crate::sensor::{
    NormalizedBox, OcrFrameInput, SensorOcrToken, SensorSourceKind, SttTranscriptInput,
};

const STT_DIGEST_DOMAIN: &[u8] = b"ATAGO_NEURO_AMBIENT_STT_V1:";
const CONJUNCTIONS: [&str; 5] = ["terus", "lalu", "sama", "tambah", "dan"];
const SPOKEN_NUMBERS: [(&str, &str); 13] = [
    ("satu", "1"),
    ("dua", "2"),
    ("tiga", "3"),
    ("empat", "4"),
    ("lima", "5"),
    ("enam", "6"),
    ("tujuh", "7"),
    ("delapan", "8"),
    ("sembilan", "9"),
    ("sepuluh", "10"),
    ("setengah", "0.5"),
    ("selusin", "12"),
    ("sekodi", "20"),
];

fn is_conjunction(word: &str) -> bool {
    CONJUNCTIONS.iter().any(|&kw| word.eq_ignore_ascii_case(kw))
}

fn map_spoken_number(word: &str) -> Option<&'static str> {
    for &(spoken, digit) in &SPOKEN_NUMBERS {
        if word.eq_ignore_ascii_case(spoken) {
            return Some(digit);
        }
    }
    None
}

fn normalize_word(word: &str, prior: &ClusterPriorPack) -> String {
    let cleaned = word.trim_matches(['.', ',', ';', ':', '!', '?']);
    if cleaned.is_empty() {
        return String::new();
    }
    if let Some(num) = map_spoken_number(cleaned) {
        return num.to_owned();
    }
    if let Some(uom) = prior.lookup_uom(cleaned) {
        return uom.to_owned();
    }
    if let Some(slang) = prior.lookup_slang(cleaned) {
        return slang.to_owned();
    }
    cleaned.to_owned()
}

fn flush_segment(current: &mut String, out: &mut Vec<String>) -> Result<(), NeuroRuntimeError> {
    let trimmed = current.trim();
    if !trimmed.is_empty() {
        if out.len() >= MAX_STT_SEGMENTS {
            return Err(NeuroRuntimeError::TooManyTokens);
        }
        out.push(trimmed.to_owned());
    }
    current.clear();
    Ok(())
}

fn split_and_normalize_segments(
    transcript: &str,
    prior: &ClusterPriorPack,
) -> Result<Vec<String>, NeuroRuntimeError> {
    let mut segments = Vec::new();
    let mut current = String::new();
    for clause in transcript.split(['\n', '\r', ',', ';']) {
        for raw_word in clause.split_whitespace() {
            let trimmed = raw_word.trim_matches(['.', '!', '?']);
            if is_conjunction(trimmed) {
                flush_segment(&mut current, &mut segments)?;
                continue;
            }
            let norm = normalize_word(raw_word, prior);
            if norm.is_empty() {
                continue;
            }
            let sep = usize::from(!current.is_empty());
            if current.len().saturating_add(sep).saturating_add(norm.len())
                > MAX_OCR_TOKEN_TEXT_BYTES
            {
                return Err(NeuroRuntimeError::TokenTextTooLong);
            }
            if !current.is_empty() {
                current.push(' ');
            }
            current.push_str(&norm);
        }
        flush_segment(&mut current, &mut segments)?;
    }
    if segments.is_empty() {
        return Err(NeuroRuntimeError::EmptySensorInput);
    }
    Ok(segments)
}

fn compute_stt_digest(segments: &[String]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(STT_DIGEST_DOMAIN);
    for seg in segments {
        hasher.update(seg.as_bytes());
        hasher.update(&[0u8]);
    }
    *hasher.finalize().as_bytes()
}

/// Compiles a validated ambient STT transcript into normalized `SensorOcrToken` rows.
pub fn compile_stt_transcript(
    input: &SttTranscriptInput,
    prior: &ClusterPriorPack,
) -> Result<OcrFrameInput, NeuroRuntimeError> {
    input.validate()?;
    let segments = split_and_normalize_segments(&input.transcript, prior)?;
    let count_u16 = u16::try_from(segments.len()).map_err(|_| NeuroRuntimeError::TooManyTokens)?;
    let band_height = (COORD_SCALE / count_u16.max(1)).max(1);
    let mut tokens = Vec::with_capacity(segments.len());

    for (idx, seg) in segments.iter().enumerate() {
        let idx_u16 = u16::try_from(idx).map_err(|_| NeuroRuntimeError::TooManyTokens)?;
        let y = idx_u16.saturating_mul(band_height).min(COORD_SCALE - 1);
        let h = band_height.min(COORD_SCALE.saturating_sub(y)).max(1);
        let bbox = NormalizedBox::new(200, y, 9_600, h)?;
        let tok = SensorOcrToken::validated(
            seg.clone(),
            bbox,
            input.confidence_bps,
            SensorSourceKind::VoiceStt,
        )?;
        tokens.push(tok);
    }
    let input_digest = compute_stt_digest(&segments);
    let frame = OcrFrameInput {
        epoch_session_gen: input.epoch_session_gen,
        role: input.role,
        cluster: input.cluster,
        tokens,
        input_digest,
    };
    frame.validate()?;
    Ok(frame)
}
