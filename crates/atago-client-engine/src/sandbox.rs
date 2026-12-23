//! Isolated Sandbox Training Mode (`RFC 12B-5 P5`).
//!
//! Opens a physically separate ephemeral SQLCipher file inside `<base_dir>/sandbox_training/`
//! keyed with a fresh random DEK (never touching `vault.db`, `owner_vault.db`, or `neuro_*.db`),
//! enforces mandatory `[LATIHAN — BUKAN STRUK RESMI]` watermarks on every receipt and picking
//! slip, blocks all external/monetary side effects fail-closed, and performs idempotent 3-path
//! cleanup (normal exit, startup crash recovery, `PinWipe`/`RecoveryWipe`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use atago_core::constants::{UUID_LEN, VAULT_DEK_LEN};
use atago_core::ids::{ActorId, EventId, ItemId};
use atago_core::pos_m1::QTY_SCALE;
use atago_vault_sql::SandboxVaultDb;
use zeroize::Zeroizing;

use crate::error::ClientEngineError;
use crate::picking_slip::{build_zone_split_picking_slips, PickingSlipInput, ZonePickingSlipView};
use crate::receipt::{
    build_receipt_view, BuildReceiptInput, ReceiptKind, ReceiptLineView, ReceiptPaymentLegView,
    ReceiptViewState,
};

/// Subdirectory isolating ephemeral sandbox files from production vaults.
pub const SANDBOX_DIR_NAME: &str = "sandbox_training";
/// Ephemeral SQLCipher database file inside [`SANDBOX_DIR_NAME`].
pub const SANDBOX_DB_FILE_NAME: &str = "sandbox_vault.db";
/// Mandatory header and footer watermark stamped on every sandbox receipt & picking slip.
pub const SANDBOX_WATERMARK: &str = "[LATIHAN — BUKAN STRUK RESMI]";

const SANDBOX_SIDECARS: [&str; 3] = ["-wal", "-shm", "-journal"];

/// External or monetary side effects strictly forbidden while Sandbox Training Mode is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxBlockedSideEffect {
    PaymentGateway,
    EdcTerminal,
    PpobBiller,
    CashDrawerRj11,
    ServerSync,
    LanPeerSync,
    ProductionLedgerWrite,
}

impl SandboxBlockedSideEffect {
    /// Neutral Indonesian (*no-blame*) label describing the blocked action.
    pub const fn label_id(self) -> &'static str {
        match self {
            Self::PaymentGateway => "pembayaran digital online (QRIS/VA)",
            Self::EdcTerminal => "transaksi terminal EDC",
            Self::PpobBiller => "layanan biller PPOB",
            Self::CashDrawerRj11 => "pembukaan laci kasir fisik (RJ11)",
            Self::ServerSync => "sinkronisasi server produksi",
            Self::LanPeerSync => "sinkronisasi LAN antar perangkat",
            Self::ProductionLedgerWrite => "penulisan buku besar produksi",
        }
    }
}

/// Zero-HPP catalog entry copied into the isolated sandbox session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCatalogItem {
    pub item_id: ItemId,
    pub sku: Option<String>,
    pub item_name: String,
    pub selling_price_minor: i64,
}

/// Active isolated Sandbox Training Mode session.
/// Dropping this handle closes the SQLCipher DB and sweeps `<base_dir>/sandbox_training/`.
pub struct SandboxSessionState {
    base_dir: PathBuf,
    sandbox_dir: PathBuf,
    sandbox_db_path: PathBuf,
    db: Option<SandboxVaultDb>,
    _ephemeral_dek: Zeroizing<[u8; VAULT_DEK_LEN]>,
    catalog: BTreeMap<ItemId, SandboxCatalogItem>,
    training_tx_seq: u64,
}

impl Drop for SandboxSessionState {
    fn drop(&mut self) {
        self.db = None;
        let _ = cleanup_sandbox_dir_safely(&self.base_dir);
    }
}

impl SandboxSessionState {
    /// Opens a fresh isolated SQLCipher sandbox inside `<base_dir>/sandbox_training/`
    /// populated only with the supplied Zero-HPP catalog items.
    pub fn open(
        base_dir: &Path,
        ephemeral_dek: Zeroizing<[u8; VAULT_DEK_LEN]>,
        items: Vec<SandboxCatalogItem>,
    ) -> Result<Self, ClientEngineError> {
        let sandbox_dir = validate_sandbox_dir_path(base_dir)?;
        let _ = cleanup_sandbox_dir_safely(base_dir)?;
        create_sandbox_dir_strict(&sandbox_dir)?;
        let sandbox_db_path = sandbox_dir.join(SANDBOX_DB_FILE_NAME);
        let db = SandboxVaultDb::open(&sandbox_db_path, &ephemeral_dek)?;
        enforce_sandbox_file_perms(&sandbox_db_path);
        let mut catalog = BTreeMap::new();
        for item in items {
            catalog.insert(item.item_id, item);
        }
        Ok(Self {
            base_dir: base_dir.to_path_buf(),
            sandbox_dir,
            sandbox_db_path,
            db: Some(db),
            _ephemeral_dek: ephemeral_dek,
            catalog,
            training_tx_seq: 0,
        })
    }

    /// Returns the isolated sandbox directory path.
    pub fn sandbox_dir(&self) -> &Path {
        &self.sandbox_dir
    }

    /// Returns the isolated ephemeral SQLCipher DB path.
    pub fn sandbox_db_path(&self) -> &Path {
        &self.sandbox_db_path
    }

    /// Number of Zero-HPP catalog items loaded into the sandbox.
    pub fn catalog_len(&self) -> usize {
        self.catalog.len()
    }

    /// Number of training sales recorded in the current sandbox session.
    pub fn training_tx_count(&self) -> usize {
        usize::try_from(self.training_tx_seq).unwrap_or(0)
    }

    /// Builds a watermarked training receipt without touching production `vault.db`.
    pub fn record_training_sale(
        &mut self,
        store_name: String,
        cashier_actor_id: ActorId,
        occurred_at_micros: i64,
        requested: &[(ItemId, u64)],
        cash_received_minor: i64,
    ) -> Result<ReceiptViewState, ClientEngineError> {
        if requested.is_empty() {
            return Err(ClientEngineError::EmptyCart);
        }
        if cash_received_minor < 0 {
            return Err(ClientEngineError::InvalidQuantity);
        }
        let mut lines = Vec::with_capacity(requested.len());
        let mut total_minor: i64 = 0;
        let scale = u128::from(QTY_SCALE);
        for &(item_id, qty_scaled) in requested {
            if qty_scaled == 0 {
                return Err(ClientEngineError::InvalidQuantity);
            }
            let item = self
                .catalog
                .get(&item_id)
                .ok_or(ClientEngineError::ItemNotFound)?;
            let price_u128 = u128::try_from(item.selling_price_minor)
                .map_err(|_| ClientEngineError::InvalidQuantity)?;
            let sub_u128 = u128::from(qty_scaled)
                .checked_mul(price_u128)
                .ok_or(ClientEngineError::InvalidQuantity)?
                .checked_add(scale / 2)
                .ok_or(ClientEngineError::InvalidQuantity)?
                / scale;
            let subtotal_minor =
                i64::try_from(sub_u128).map_err(|_| ClientEngineError::InvalidQuantity)?;
            total_minor = total_minor
                .checked_add(subtotal_minor)
                .ok_or(ClientEngineError::InvalidQuantity)?;
            lines.push(ReceiptLineView {
                item_id,
                sku: item.sku.clone(),
                item_name: item.item_name.clone(),
                qty_scaled,
                unit_price_minor: item.selling_price_minor,
                subtotal_minor,
            });
        }
        if cash_received_minor < total_minor {
            return Err(ClientEngineError::InsufficientCashReceived);
        }
        self.training_tx_seq = self.training_tx_seq.saturating_add(1);
        let mut id_bytes = [0xAAu8; UUID_LEN];
        let seq_le = self.training_tx_seq.to_le_bytes();
        if let Some(slot) = id_bytes.get_mut(8..16) {
            slot.copy_from_slice(&seq_le);
        }
        let mut receipt = build_receipt_view(BuildReceiptInput {
            receipt_id: EventId::from_bytes(id_bytes),
            kind: ReceiptKind::Sale,
            store_name,
            occurred_at_micros,
            cashier_actor_id,
            approver_actor_id: None,
            reversal_of: None,
            receipt_seq: Some(self.training_tx_seq),
            order_label: Some("LATIHAN".to_owned()),
            lines,
            discount_minor: 0,
            service_charge_minor: 0,
            tax_minor: 0,
            rounding_minor: 0,
            total_minor,
            payment_legs: vec![ReceiptPaymentLegView {
                method_label: "TUNAI (LATIHAN)".to_owned(),
                amount_minor: total_minor,
            }],
            container_summary: Vec::new(),
            ppob_details: None,
            note: Some(SANDBOX_WATERMARK.to_owned()),
            cash_received_minor: Some(cash_received_minor),
            change_minor: Some(cash_received_minor.saturating_sub(total_minor)),
        });
        apply_receipt_sandbox_watermark(&mut receipt);
        Ok(receipt)
    }

    /// Renders zone-split picking slips stamped with mandatory sandbox watermarks.
    pub fn build_picking_slips(
        &self,
        input: PickingSlipInput<'_>,
    ) -> Result<Vec<ZonePickingSlipView>, ClientEngineError> {
        let mut slips = build_zone_split_picking_slips(input)?;
        for slip in &mut slips {
            apply_picking_slip_sandbox_watermark(slip);
        }
        Ok(slips)
    }
}

/// Validates `<base_dir>/sandbox_training` against path traversal (`..`) and symlinks.
pub fn validate_sandbox_dir_path(base_dir: &Path) -> Result<PathBuf, ClientEngineError> {
    if base_dir.as_os_str().is_empty() {
        return Err(ClientEngineError::SandboxPathInvalid);
    }
    if base_dir
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(ClientEngineError::SandboxPathInvalid);
    }
    reject_if_symlink(base_dir)?;
    let sandbox_dir = base_dir.join(SANDBOX_DIR_NAME);
    reject_if_symlink(&sandbox_dir)?;
    Ok(sandbox_dir)
}

/// Idempotently removes `<base_dir>/sandbox_training/` and any `-wal`/`-shm`/`-journal` residue.
pub fn cleanup_sandbox_dir_safely(base_dir: &Path) -> Result<bool, ClientEngineError> {
    let sandbox_dir = validate_sandbox_dir_path(base_dir)?;
    if !sandbox_dir.exists() {
        return Ok(false);
    }
    let db_path = sandbox_dir.join(SANDBOX_DB_FILE_NAME);
    reject_if_symlink(&db_path)?;
    let mut removed = false;
    removed |= remove_file_if_exists(&db_path);
    let base_str = db_path.as_os_str().to_string_lossy();
    for suffix in SANDBOX_SIDECARS {
        let sidecar = PathBuf::from(format!("{base_str}{suffix}"));
        if sidecar.exists() && reject_if_symlink(&sidecar).is_ok() {
            removed |= remove_file_if_exists(&sidecar);
        }
    }
    if fs::remove_dir_all(&sandbox_dir).is_ok() {
        removed = true;
    }
    Ok(removed)
}

/// Stamps mandatory [`SANDBOX_WATERMARK`] at both header and footer of a receipt.
pub fn apply_receipt_sandbox_watermark(receipt: &mut ReceiptViewState) {
    stamp_watermark_lines(&mut receipt.escpos_lines);
    receipt.escpos_text = receipt.escpos_lines.join("\n");
}

/// Stamps mandatory [`SANDBOX_WATERMARK`] at both header and footer of a picking slip.
pub fn apply_picking_slip_sandbox_watermark(slip: &mut ZonePickingSlipView) {
    stamp_watermark_lines(&mut slip.escpos_lines);
    slip.escpos_text = slip.escpos_lines.join("\n");
}

fn stamp_watermark_lines(lines: &mut Vec<String>) {
    if lines.first().map(String::as_str) != Some(SANDBOX_WATERMARK) {
        lines.insert(0, SANDBOX_WATERMARK.to_owned());
    }
    if lines.last().map(String::as_str) != Some(SANDBOX_WATERMARK) {
        lines.push(SANDBOX_WATERMARK.to_owned());
    }
}

fn reject_if_symlink(path: &Path) -> Result<(), ClientEngineError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(ClientEngineError::SandboxPathInvalid);
        }
    }
    Ok(())
}

fn remove_file_if_exists(path: &Path) -> bool {
    if path.exists() {
        fs::remove_file(path).is_ok()
    } else {
        false
    }
}

fn create_sandbox_dir_strict(sandbox_dir: &Path) -> Result<(), ClientEngineError> {
    fs::create_dir_all(sandbox_dir).map_err(|_| ClientEngineError::SandboxPathInvalid)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(sandbox_dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn enforce_sandbox_file_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
}
