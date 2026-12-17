//! Bounded `< 2 MiB` non-AI integer Luma8 image preprocessing (shadow reduction & row bands).
//!
//! Operates directly on the Y-plane (`Luma8`) emitted by Android CameraX / Apple CoreVideo
//! with zero floating-point math and cooperative stripe cancellation.

use crate::cancel::RuntimeCancelToken;
use crate::constants::{
    COORD_SCALE, MAX_IMAGE_DIM, MAX_PREPROCESS_BYTES, MAX_ROW_BANDS, MIN_IMAGE_DIM,
    PREPROCESS_CANCEL_STRIPE_ROWS,
};
use crate::error::NeuroRuntimeError;

const ROW_INK_THRESHOLD_BPS: u16 = 150;
const MIN_CONTRAST_SPAN: u8 = 8;
const MIN_INK_MARGIN: u8 = 12;
const PREPROC_DIGEST_DOMAIN: &[u8] = b"ATAGO_NEURO_PREPROC_LUMA8_V1:";

/// Borrowed 8-bit luminance plane (`Y8`) from OS camera/scanner HAL.
#[derive(Debug, Clone, Copy)]
pub struct GrayImageView<'a> {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub luma: &'a [u8],
}

/// Detected horizontal text row band normalized to `0..=10_000`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowBand {
    pub y_start: u16,
    pub y_end: u16,
    pub ink_density_bps: u16,
}

/// Compact 1-bit-per-pixel binarized image and row segmentation output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreprocessedLuma {
    pub width: u32,
    pub height: u32,
    pub binary_pixels: Vec<u8>,
    pub mean_luma: u8,
    pub contrast_span: u8,
    pub row_bands: Vec<RowBand>,
    pub working_bytes: usize,
    pub blake3_digest: [u8; 32],
}

struct ImageMetrics {
    row_means: Vec<u8>,
    global_mean: u8,
    contrast_span: u8,
}

fn validate_view_and_budget(input: GrayImageView<'_>) -> Result<(usize, usize), NeuroRuntimeError> {
    if input.width < MIN_IMAGE_DIM
        || input.width > MAX_IMAGE_DIM
        || input.height < MIN_IMAGE_DIM
        || input.height > MAX_IMAGE_DIM
    {
        return Err(NeuroRuntimeError::InvalidImageDimensions);
    }
    if input.stride < input.width {
        return Err(NeuroRuntimeError::InvalidImageStride);
    }
    let w = usize::try_from(input.width).map_err(|_| NeuroRuntimeError::InvalidImageDimensions)?;
    let h = usize::try_from(input.height).map_err(|_| NeuroRuntimeError::InvalidImageDimensions)?;
    let s = usize::try_from(input.stride).map_err(|_| NeuroRuntimeError::InvalidImageStride)?;
    let required_luma = h
        .saturating_sub(1)
        .checked_mul(s)
        .and_then(|v| v.checked_add(w))
        .ok_or(NeuroRuntimeError::ImageMemoryBudgetExceeded)?;
    let pixel_count = w
        .checked_mul(h)
        .ok_or(NeuroRuntimeError::ImageMemoryBudgetExceeded)?;
    let packed_bytes = pixel_count.div_ceil(8);
    let scratch_bytes = h
        .checked_mul(3)
        .ok_or(NeuroRuntimeError::ImageMemoryBudgetExceeded)?;
    let effective_luma = input.luma.len().max(required_luma);
    let working_bytes = effective_luma
        .checked_add(packed_bytes)
        .and_then(|v| v.checked_add(scratch_bytes))
        .ok_or(NeuroRuntimeError::ImageMemoryBudgetExceeded)?;
    if working_bytes > MAX_PREPROCESS_BYTES {
        return Err(NeuroRuntimeError::ImageMemoryBudgetExceeded);
    }
    if input.luma.len() < required_luma {
        return Err(NeuroRuntimeError::TruncatedImageBuffer);
    }
    Ok((packed_bytes, working_bytes))
}

fn scan_luma_metrics(
    input: GrayImageView<'_>,
    cancel: &RuntimeCancelToken,
) -> Result<ImageMetrics, NeuroRuntimeError> {
    let w = usize::try_from(input.width).map_err(|_| NeuroRuntimeError::InvalidImageDimensions)?;
    let h = usize::try_from(input.height).map_err(|_| NeuroRuntimeError::InvalidImageDimensions)?;
    let s = usize::try_from(input.stride).map_err(|_| NeuroRuntimeError::InvalidImageStride)?;
    let mut row_means = Vec::with_capacity(h);
    let mut global_sum: u64 = 0;
    let mut min_v: u8 = u8::MAX;
    let mut max_v: u8 = 0;

    for y in 0..h {
        if y % (PREPROCESS_CANCEL_STRIPE_ROWS as usize) == 0 && cancel.is_cancelled() {
            return Err(NeuroRuntimeError::Cancelled);
        }
        let start = y
            .checked_mul(s)
            .ok_or(NeuroRuntimeError::InvalidImageStride)?;
        let end = start
            .checked_add(w)
            .ok_or(NeuroRuntimeError::InvalidImageStride)?;
        let row = input
            .luma
            .get(start..end)
            .ok_or(NeuroRuntimeError::TruncatedImageBuffer)?;
        let mut row_sum: u64 = 0;
        for &px in row {
            row_sum = row_sum.saturating_add(u64::from(px));
            if px < min_v {
                min_v = px;
            }
            if px > max_v {
                max_v = px;
            }
        }
        let rmean = u8::try_from(row_sum / u64::from(input.width)).unwrap_or(0);
        row_means.push(rmean);
        global_sum = global_sum.saturating_add(row_sum);
    }
    let total_px = u64::from(input.width).saturating_mul(u64::from(input.height));
    let global_mean = u8::try_from(global_sum / total_px.max(1)).unwrap_or(0);
    Ok(ImageMetrics {
        row_means,
        global_mean,
        contrast_span: max_v.saturating_sub(min_v),
    })
}

fn binarize_with_shadow_compensation(
    input: GrayImageView<'_>,
    metrics: &ImageMetrics,
    packed_bytes: usize,
    cancel: &RuntimeCancelToken,
) -> Result<(Vec<u8>, Vec<u16>), NeuroRuntimeError> {
    let w = usize::try_from(input.width).map_err(|_| NeuroRuntimeError::InvalidImageDimensions)?;
    let s = usize::try_from(input.stride).map_err(|_| NeuroRuntimeError::InvalidImageStride)?;
    let mut binary = vec![0u8; packed_bytes];
    let mut row_densities = Vec::with_capacity(metrics.row_means.len());
    let margin = (metrics.contrast_span / 6).max(MIN_INK_MARGIN);
    let threshold = metrics.global_mean.saturating_sub(margin);
    let active_contrast = metrics.contrast_span >= MIN_CONTRAST_SPAN;

    for (y, &rmean) in metrics.row_means.iter().enumerate() {
        if y % (PREPROCESS_CANCEL_STRIPE_ROWS as usize) == 0 && cancel.is_cancelled() {
            return Err(NeuroRuntimeError::Cancelled);
        }
        let start = y
            .checked_mul(s)
            .ok_or(NeuroRuntimeError::InvalidImageStride)?;
        let end = start
            .checked_add(w)
            .ok_or(NeuroRuntimeError::InvalidImageStride)?;
        let row = input
            .luma
            .get(start..end)
            .ok_or(NeuroRuntimeError::TruncatedImageBuffer)?;
        let mut ink_count: u64 = 0;
        let row_bit_base = y
            .checked_mul(w)
            .ok_or(NeuroRuntimeError::ImageMemoryBudgetExceeded)?;
        for (x, &px) in row.iter().enumerate() {
            let compensated =
                (i32::from(px) + i32::from(metrics.global_mean) - i32::from(rmean)).clamp(0, 255);
            if active_contrast && compensated < i32::from(threshold) {
                ink_count = ink_count.saturating_add(1);
                let bit_idx = row_bit_base.saturating_add(x);
                if let Some(slot) = binary.get_mut(bit_idx / 8) {
                    *slot |= 1u8 << (bit_idx % 8);
                }
            }
        }
        let density_u64 = ink_count.saturating_mul(u64::from(COORD_SCALE)) / u64::from(input.width);
        let density = u16::try_from(density_u64.min(u64::from(COORD_SCALE))).unwrap_or(COORD_SCALE);
        row_densities.push(density);
    }
    Ok((binary, row_densities))
}

fn build_row_band(start: usize, end: usize, sum_density: u64, count: u32, height: u32) -> RowBand {
    let h_u64 = u64::from(height.max(1));
    let scale = u64::from(COORD_SCALE);
    let y_start = u16::try_from(
        u64::try_from(start)
            .unwrap_or(0)
            .saturating_mul(scale)
            .checked_div(h_u64)
            .unwrap_or(0)
            .min(scale),
    )
    .unwrap_or(0);
    let y_end = u16::try_from(
        u64::try_from(end)
            .unwrap_or(0)
            .saturating_mul(scale)
            .checked_div(h_u64)
            .unwrap_or(0)
            .min(scale),
    )
    .unwrap_or(COORD_SCALE);
    let avg = u16::try_from(
        sum_density
            .checked_div(u64::from(count.max(1)))
            .unwrap_or(0)
            .min(scale),
    )
    .unwrap_or(0);
    RowBand {
        y_start,
        y_end: y_end.max(y_start),
        ink_density_bps: avg,
    }
}

fn detect_row_bands(row_densities: &[u16], height: u32) -> Vec<RowBand> {
    let mut bands = Vec::new();
    let mut active: Option<(usize, u64, u32)> = None;
    for (y, &density) in row_densities.iter().enumerate() {
        if density >= ROW_INK_THRESHOLD_BPS {
            active = match active {
                Some((s, sum, cnt)) => Some((
                    s,
                    sum.saturating_add(u64::from(density)),
                    cnt.saturating_add(1),
                )),
                None => Some((y, u64::from(density), 1)),
            };
        } else if let Some((s, sum, cnt)) = active.take() {
            if bands.len() < MAX_ROW_BANDS {
                bands.push(build_row_band(s, y, sum, cnt, height));
            }
        }
    }
    if let Some((s, sum, cnt)) = active {
        if bands.len() < MAX_ROW_BANDS {
            bands.push(build_row_band(s, row_densities.len(), sum, cnt, height));
        }
    }
    bands
}

fn compute_preproc_digest(width: u32, height: u32, binary: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PREPROC_DIGEST_DOMAIN);
    hasher.update(&width.to_le_bytes());
    hasher.update(&height.to_le_bytes());
    hasher.update(binary);
    *hasher.finalize().as_bytes()
}

/// Runs shadow-compensated integer binarization and row-band segmentation within `< 2 MiB`.
pub fn preprocess_luma_bounded(
    input: GrayImageView<'_>,
    cancel: &RuntimeCancelToken,
) -> Result<PreprocessedLuma, NeuroRuntimeError> {
    if cancel.is_cancelled() {
        return Err(NeuroRuntimeError::Cancelled);
    }
    let (packed_bytes, working_bytes) = validate_view_and_budget(input)?;
    let metrics = scan_luma_metrics(input, cancel)?;
    let (binary_pixels, row_densities) =
        binarize_with_shadow_compensation(input, &metrics, packed_bytes, cancel)?;
    let row_bands = detect_row_bands(&row_densities, input.height);
    let blake3_digest = compute_preproc_digest(input.width, input.height, &binary_pixels);
    Ok(PreprocessedLuma {
        width: input.width,
        height: input.height,
        binary_pixels,
        mean_luma: metrics.global_mean,
        contrast_span: metrics.contrast_span,
        row_bands,
        working_bytes,
        blake3_digest,
    })
}
