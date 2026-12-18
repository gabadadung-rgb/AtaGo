//! Deterministic Fase 13B runtime evaluation harness (`13B-delta`, ADR-0173).
//!
//! Pure safe Rust, zero floating-point arithmetic, zero wall-clock assertions.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use atago_neuro_core::{
    cluster_prior_pack, BusinessCluster, NeuroRoleKind, SessionEpochToken, ALL_BUSINESS_CLUSTERS,
};
use atago_neuro_memory::{
    AppNeuroPaths, CashierMemoryStore, DeferredVlmEntry, DeferredVlmStatus, OwnerMemoryStore,
    NEURO_MASTER_KEY_LEN,
};
use atago_neuro_runtime::{
    build_allowlist_redaction_preview, compile_stt_transcript, confirm_vlm_payload,
    preprocess_luma_bounded, BoundedRedactedCrop, ConfirmedCloudVlmPayload, GrayImageView,
    InProcessSimSandboxWorker, NeuroOperatingMode, NeuroRuntimeError, NeuroSandboxSupervisor,
    NormalizedBox, ReceiptZoneInput, ReceiptZoneRow, RuntimeCancelToken, SandboxPrivilegeSpec,
    SttTranscriptInput, WorkerFaultKind,
};

static EVAL_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct EvalTempDir(PathBuf);

impl EvalTempDir {
    fn new(tag: &str) -> Result<Self, String> {
        let seq = EVAL_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "atago_neuro_eval_13bd_{tag}_{}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).map_err(|e| format!("create temp dir: {e}"))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for EvalTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Deterministic summary across all five Fase 13B runtime verification domains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Runtime13bEvalReport {
    pub clusters_verified: u32,
    pub luma_checks_passed: u32,
    pub pii_checks_passed: u32,
    pub sandbox_checks_passed: u32,
    pub storage_checks_passed: u32,
    pub eval_digest: [u8; 32],
}

fn eval_clusters(hasher: &mut blake3::Hasher) -> Result<u32, String> {
    let mut count = 0u32;
    for cluster in ALL_BUSINESS_CLUSTERS {
        let pack = cluster_prior_pack(cluster);
        if pack.uom_aliases.is_empty() || pack.slang_hints.is_empty() {
            return Err(format!("empty prior pack for {:?}", cluster));
        }
        let stt = SttTranscriptInput {
            epoch_session_gen: 1,
            role: NeuroRoleKind::Cashier,
            cluster,
            transcript: "2 pcs barang".to_owned(),
            confidence_bps: 9_000,
        };
        let ocr = compile_stt_transcript(&stt, &pack)
            .map_err(|e| format!("stt compile failed for {:?}: {e}", cluster))?;
        hasher.update(pack.code.as_bytes());
        hasher.update(&ocr.input_digest);
        count = count.saturating_add(1);
    }
    Ok(count)
}

fn eval_luma_budget(hasher: &mut blake3::Hasher) -> Result<u32, String> {
    let mut img = vec![230u8; 64 * 64];
    for r in 16..26 {
        for c in 8..56 {
            if let Some(slot) = img.get_mut(r * 64 + c) {
                *slot = 20;
            }
        }
    }
    let cancel_live = RuntimeCancelToken::new();
    let ok = preprocess_luma_bounded(
        GrayImageView {
            width: 64,
            height: 64,
            stride: 64,
            luma: &img,
        },
        &cancel_live,
    )
    .map_err(|e| format!("luma bounded failed: {e}"))?;
    if ok.row_bands.is_empty() {
        return Err("expected detected row bands".to_owned());
    }
    hasher.update(&ok.blake3_digest);

    // Oversized > 2 MiB must fail closed before allocation.
    let big_view = GrayImageView {
        width: 2_048,
        height: 1_200,
        stride: 2_048,
        luma: &[],
    };
    if preprocess_luma_bounded(big_view, &cancel_live)
        != Err(NeuroRuntimeError::ImageMemoryBudgetExceeded)
    {
        return Err("expected ImageMemoryBudgetExceeded".to_owned());
    }

    // Cancelled token must stop immediately.
    let cancel_now = RuntimeCancelToken::new();
    cancel_now.cancel();
    if preprocess_luma_bounded(
        GrayImageView {
            width: 64,
            height: 64,
            stride: 64,
            luma: &img,
        },
        &cancel_now,
    ) != Err(NeuroRuntimeError::Cancelled)
    {
        return Err("expected Cancelled".to_owned());
    }
    hasher.update(b"LUMA_OK_3");
    Ok(3)
}

fn eval_pii_redactor(hasher: &mut blake3::Hasher) -> Result<u32, String> {
    let input = ReceiptZoneInput {
        line_zone_y_min: 1_000,
        line_zone_y_max: 8_000,
        rows: vec![
            ReceiptZoneRow {
                row_index: 0,
                bbox: NormalizedBox::new(100, 200, 4_000, 300).map_err(|e| e.to_string())?,
                item_text: "Pelanggan: Budi 081234567890".to_owned(),
                qty_text: String::new(),
                uom_text: String::new(),
                price_text: String::new(),
            },
            ReceiptZoneRow {
                row_index: 1,
                bbox: NormalizedBox::new(100, 2_500, 6_000, 400).map_err(|e| e.to_string())?,
                item_text: "Semen 50kg 0812-3456-7890 budi@toko.id".to_owned(),
                qty_text: "5".to_owned(),
                uom_text: "sak".to_owned(),
                price_text: "65000".to_owned(),
            },
        ],
        crops: vec![BoundedRedactedCrop {
            hole_id: 1,
            bbox: NormalizedBox::new(100, 2_500, 1_500, 400).map_err(|e| e.to_string())?,
            luma_bytes: vec![0x55; 32],
        }],
    };
    let prev = build_allowlist_redaction_preview(&input).map_err(|e| e.to_string())?;
    if prev.pruned_row_count != 1 || prev.redaction_count < 2 {
        return Err("unexpected redaction counts".to_owned());
    }
    let digest = prev.preview_digest;
    if confirm_vlm_payload(prev.clone(), false, true, digest)
        != Err(NeuroRuntimeError::CloudOptInDisabled)
    {
        return Err("expected CloudOptInDisabled".to_owned());
    }
    let mut wrong_digest = digest;
    if let Some(first) = wrong_digest.first_mut() {
        *first ^= 0xFF;
    }
    if confirm_vlm_payload(prev.clone(), true, true, wrong_digest)
        != Err(NeuroRuntimeError::PreviewDigestMismatch)
    {
        return Err("expected PreviewDigestMismatch".to_owned());
    }
    let confirmed = confirm_vlm_payload(prev, true, true, digest).map_err(|e| e.to_string())?;
    let wire = confirmed.encode_wire().map_err(|e| e.to_string())?;
    let decoded = ConfirmedCloudVlmPayload::decode_wire(&wire).map_err(|e| e.to_string())?;
    if decoded.request_blake3() != confirmed.request_blake3() {
        return Err("wire request_blake3 mismatch".to_owned());
    }
    hasher.update(decoded.request_blake3());
    hasher.update(decoded.preview_digest());
    Ok(4)
}

fn eval_sandbox(hasher: &mut blake3::Hasher) -> Result<u32, String> {
    let mut bad_spec = SandboxPrivilegeSpec::strict_default();
    bad_spec.allow_network_egress = true;
    if bad_spec.validate() != Err(NeuroRuntimeError::SandboxPrivilegeViolation) {
        return Err("expected SandboxPrivilegeViolation".to_owned());
    }
    let mut sup = NeuroSandboxSupervisor::new(
        SandboxPrivilegeSpec::strict_default(),
        1,
        InProcessSimSandboxWorker::new(),
    )
    .map_err(|e| e.to_string())?;
    let stt = SttTranscriptInput {
        epoch_session_gen: 1,
        role: NeuroRoleKind::Cashier,
        cluster: BusinessCluster::Sembako,
        transcript: "beras 5 kg".to_owned(),
        confidence_bps: 9_300,
    };
    let ocr = sup
        .run_stt_compile(&stt, 100, 50)
        .map_err(|e| e.to_string())?;
    hasher.update(&ocr.input_digest);
    sup.on_session_lock(2).map_err(|e| e.to_string())?;
    if sup.run_stt_compile(&stt, 150, 50) != Err(NeuroRuntimeError::StaleEpochGeneration) {
        return Err("expected StaleEpochGeneration".to_owned());
    }
    sup.worker_mut()
        .inject_next_fault(WorkerFaultKind::ProcessCrash);
    sup.worker_mut()
        .inject_next_fault(WorkerFaultKind::OomKilled);
    let stt2 = SttTranscriptInput {
        epoch_session_gen: 2,
        role: NeuroRoleKind::Cashier,
        cluster: BusinessCluster::Sembako,
        transcript: "telur 1 kg".to_owned(),
        confidence_bps: 9_200,
    };
    let _ = sup.run_stt_compile(&stt2, 200, 50);
    let _ = sup.run_stt_compile(&stt2, 250, 50);
    if sup.operating_mode() != NeuroOperatingMode::DegradedManualTier0 {
        return Err("expected DegradedManualTier0 after 2 crashes".to_owned());
    }
    hasher.update(b"SANDBOX_OK_5");
    Ok(5)
}

fn eval_storage_isolation(hasher: &mut blake3::Hasher) -> Result<u32, String> {
    let tmp = EvalTempDir::new("storage")?;
    if AppNeuroPaths::from_canonical_app_dir(Path::new("../forbidden")).is_ok() {
        return Err("expected parent traversal rejection".to_owned());
    }
    let paths = AppNeuroPaths::from_canonical_app_dir(tmp.path()).map_err(|e| e.to_string())?;
    let master_key = [0x6Bu8; NEURO_MASTER_KEY_LEN];
    let tenant = [0x19u8; 16];
    let owner_store = OwnerMemoryStore::open_in_app_dir(&paths, &master_key, tenant)
        .map_err(|e| e.to_string())?;
    let cashier_store = CashierMemoryStore::open_in_app_dir(&paths, &master_key, tenant)
        .map_err(|e| e.to_string())?;

    let owner_tok = SessionEpochToken::new(
        tenant,
        [0x21u8; 16],
        [0x22u8; 16],
        NeuroRoleKind::Owner,
        1,
        [0x33u8; 32],
    )
    .map_err(|e| e.to_string())?;
    let entry = DeferredVlmEntry {
        queue_id: [0x71u8; 16],
        epoch_session_gen: 1,
        created_at_us: 1_750_000_000_000_000,
        request_blake3: [0x72u8; 32],
        preview_digest: [0x73u8; 32],
        status: DeferredVlmStatus::Queued,
        sealed_payload: vec![0x99u8; 48],
        result_blob: None,
    };
    owner_store
        .enqueue_deferred_vlm(&owner_tok, &entry)
        .map_err(|e| e.to_string())?;
    let rows = owner_store
        .list_deferred_vlm_summaries(&owner_tok, 10)
        .map_err(|e| e.to_string())?;
    if rows.len() != 1 {
        return Err("expected 1 deferred vlm row in owner store".to_owned());
    }
    let cashier_tok = SessionEpochToken::new(
        tenant,
        [0x23u8; 16],
        [0x22u8; 16],
        NeuroRoleKind::Cashier,
        1,
        [0x33u8; 32],
    )
    .map_err(|e| e.to_string())?;
    if owner_store
        .list_deferred_vlm_summaries(&cashier_tok, 10)
        .is_ok()
    {
        return Err("cashier token must be rejected by owner deferred vlm inbox".to_owned());
    }
    if cashier_store
        .upsert_alias(&owner_tok, "forbid_owner", [0x44u8; 16], 9_000)
        .is_ok()
    {
        return Err("owner token must be rejected by cashier memory store".to_owned());
    }
    if !paths.cashier_db().exists() || !paths.owner_db().exists() {
        return Err("expected two distinct physical sqlcipher store files".to_owned());
    }
    hasher.update(&entry.request_blake3);
    hasher.update(b"STORAGE_OK_3");
    Ok(3)
}

/// Runs the complete deterministic Fase 13B runtime evaluation suite and returns its digest.
pub fn run_runtime_13b_eval() -> Result<Runtime13bEvalReport, String> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ATAGO_NEURO_13B_RUNTIME_EVAL_V1:");
    let clusters_verified = eval_clusters(&mut hasher)?;
    let luma_checks_passed = eval_luma_budget(&mut hasher)?;
    let pii_checks_passed = eval_pii_redactor(&mut hasher)?;
    let sandbox_checks_passed = eval_sandbox(&mut hasher)?;
    let storage_checks_passed = eval_storage_isolation(&mut hasher)?;
    Ok(Runtime13bEvalReport {
        clusters_verified,
        luma_checks_passed,
        pii_checks_passed,
        sandbox_checks_passed,
        storage_checks_passed,
        eval_digest: *hasher.finalize().as_bytes(),
    })
}
