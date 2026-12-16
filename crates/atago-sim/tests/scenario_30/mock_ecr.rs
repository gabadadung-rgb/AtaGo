//! Deterministic Mode 2 Integrated ECR mock for Scenario 30 (`RFC 12B-4 §2.3`).

use std::sync::Mutex;

use atago_client_engine::{
    EcrApprovedSlip, EcrInquiryRequest, EcrSaleRequest, EcrTxOutcome, EdcPortError, EdcTerminalPort,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MockEcrStats {
    pub sale_calls: u64,
    pub inquiry_calls: u64,
    pub charges_executed: u64,
}

struct MockEcrState {
    drop_next_sale: bool,
    approved_slip: EcrApprovedSlip,
    charged_key: Option<(String, String)>,
    stats: MockEcrStats,
}

/// Deterministic ECR terminal simulator: drops connection after debiting once, then answers
/// `ecr_last_tx_inquiry` with the original approved slip without charging again.
pub struct MockEcr {
    state: Mutex<MockEcrState>,
}

impl MockEcr {
    pub fn new_drop_once_then_approve(approved_slip: EcrApprovedSlip) -> Self {
        Self {
            state: Mutex::new(MockEcrState {
                drop_next_sale: true,
                approved_slip,
                charged_key: None,
                stats: MockEcrStats {
                    sale_calls: 0,
                    inquiry_calls: 0,
                    charges_executed: 0,
                },
            }),
        }
    }

    pub fn stats(&self) -> Result<MockEcrStats, EdcPortError> {
        self.state
            .lock()
            .map(|guard| guard.stats)
            .map_err(|_| EdcPortError::TerminalUnavailable)
    }
}

impl EdcTerminalPort for MockEcr {
    fn ecr_sale(&self, req: &EcrSaleRequest) -> Result<EcrTxOutcome, EdcPortError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| EdcPortError::TerminalUnavailable)?;
        guard.stats.sale_calls = guard.stats.sale_calls.saturating_add(1);
        let key = (req.invoice_ref.clone(), req.ecr_idempotency_key.clone());
        if guard.charged_key.as_ref() != Some(&key) {
            guard.stats.charges_executed = guard.stats.charges_executed.saturating_add(1);
            guard.charged_key = Some(key);
        }
        if guard.drop_next_sale {
            guard.drop_next_sale = false;
            return Err(EdcPortError::ConnectionInterrupted);
        }
        Ok(EcrTxOutcome::Approved(guard.approved_slip.clone()))
    }

    fn ecr_last_tx_inquiry(&self, req: &EcrInquiryRequest) -> Result<EcrTxOutcome, EdcPortError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| EdcPortError::TerminalUnavailable)?;
        guard.stats.inquiry_calls = guard.stats.inquiry_calls.saturating_add(1);
        let expected = (req.invoice_ref.clone(), req.ecr_idempotency_key.clone());
        if guard.charged_key.as_ref() == Some(&expected) {
            Ok(EcrTxOutcome::Approved(guard.approved_slip.clone()))
        } else {
            Ok(EcrTxOutcome::NotFound)
        }
    }
}
