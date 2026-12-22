use super::*;
use crate::types::FfiCatalogItemView;

struct NoopObserver;
impl FfiEngineObserver for NoopObserver {
    fn on_event(&self, _event: FfiEngineEvent) {}
}

fn dummy_catalog_item() -> FfiCatalogItemView {
    FfiCatalogItemView {
        item_id_hex: "11".repeat(16),
        base_uom_code: "pcs".to_owned(),
        sku: Some("SKU-1".to_owned()),
        item_name: Some("Gula".to_owned()),
        selling_price_minor: 15_000,
        selling_price_formatted: "Rp 15.000".to_owned(),
        stock_qty_scaled: 10_000,
        stock_qty_formatted: "1".to_owned(),
        available_stock_scaled: 10_000,
        available_stock_formatted: "1".to_owned(),
        oversell_flag: false,
        is_active: true,
        uom_options: Vec::new(),
    }
}

#[test]
fn lock_session_and_pin_wipe_clear_catalog_and_last_sync_error() -> Result<(), FfiClientError> {
    let handle = FfiEngineHandle::new(
        "Toko".to_owned(),
        "aa".repeat(16),
        FfiProtectionLevel::Hardware,
        Arc::new(NoopObserver),
    )?;
    handle.provision_vault(b"123456".to_vec())?;
    handle.unlock_with_pin(b"123456".to_vec(), "bb".repeat(16))?;
    {
        let mut inner = handle.lock_inner()?;
        inner.state.catalog.push(dummy_catalog_item());
        inner.state.last_sync_error = Some("sync err".to_owned());
    }
    handle.lock_session(FfiSessionLockReason::IdleTimeout)?;
    let locked = handle.current_state()?;
    assert!(locked.catalog.is_empty());
    assert!(locked.last_sync_error.is_none());

    handle.unlock_with_pin(b"123456".to_vec(), "bb".repeat(16))?;
    {
        let mut inner = handle.lock_inner()?;
        inner.state.catalog.push(dummy_catalog_item());
        inner.state.last_sync_error = Some("sync err 2".to_owned());
    }
    for _ in 0..MAX_FAILED_PIN_ATTEMPTS {
        let _ = handle.record_failed_pin_attempt()?;
    }
    let wiped = handle.current_state()?;
    assert_eq!(wiped.vault_status, FfiVaultStatus::WipedLocked);
    assert!(wiped.catalog.is_empty());
    assert!(wiped.last_sync_error.is_none());
    Ok(())
}
